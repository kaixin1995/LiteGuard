use super::auth_handlers::{
    json_with_request_id, request_id_from_headers, require_session, require_session_write,
    V2ApiError,
};
use super::auth_repo::AuditLogEntry;
use super::auth_v2::{effective_client_ip, UserRole};
use super::geoip::{
    fetch_remote_ip_geo_batch, geoip_candidate, load_ip_geo_cache_map, resolve_ip_geo_offline,
    sync_default_country_mmdb, upsert_ip_geo_cache, PanelGeoIpResolver,
};
use super::v2_repo::query_params_nonempty;
use super::{sqlite_lock_error, AppState, PanelApiError};
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use sentinel_core::control_plane::is_tailscale_or_mesh_ip;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};

#[derive(Debug, Deserialize)]
pub(super) struct NetworkInventoryQuery {
    node_id: Option<String>,
    direction: Option<String>,
    scope: Option<String>,
    q: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub(super) struct PostureReportQuery {
    node_id: Option<String>,
    format: Option<String>,
}

fn scope_contains(allowed: Option<&[String]>, node_id: &str) -> bool {
    match allowed {
        None => true,
        Some(list) => list.iter().any(|item| item == node_id),
    }
}

fn severity_rank(sev: &str) -> u8 {
    match sev.trim().to_ascii_lowercase().as_str() {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

fn check_weight(sev: &str) -> i64 {
    match sev.trim().to_ascii_lowercase().as_str() {
        "critical" => 5,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 1,
    }
}

fn risky_service_label(port: i64) -> Option<&'static str> {
    match port {
        22 => Some("SSH"),
        111 => Some("RPC/NFS"),
        139 => Some("NetBIOS/SMB"),
        445 => Some("SMB/NAS"),
        2049 => Some("NFS"),
        2375 => Some("Docker API (未加密)"),
        2376 => Some("Docker TLS"),
        3306 => Some("MySQL"),
        3389 => Some("RDP"),
        5000 => Some("Synology DSM HTTP"),
        5001 => Some("Synology DSM HTTPS"),
        5432 => Some("PostgreSQL"),
        5900 => Some("VNC"),
        6379 => Some("Redis"),
        8006 => Some("Proxmox VE"),
        9000 => Some("Portainer/内部管理"),
        9200 => Some("Elasticsearch"),
        27017 => Some("MongoDB"),
        _ => None,
    }
}

struct NodeMetaSnapshot {
    names: HashMap<String, String>,
    nodes: HashMap<String, NodeSummaryRecord>,
}

struct NodeSummaryRecord {
    name: String,
    agent_version: String,
    last_seen_at: String,
    remote_control_enabled: bool,
    status: String,
}

fn node_names_and_meta(conn: &Connection) -> Result<NodeMetaSnapshot, PanelApiError> {
    let mut names = HashMap::new();
    let mut nodes = HashMap::new();
    let mut stmt = conn.prepare(
        "SELECT n.node_id, COALESCE(NULLIF(m.display_name, ''), n.node_name, n.node_id),
                n.agent_version, n.last_seen_at, COALESCE(m.remote_control_enabled, 0),
                COALESCE(m.status, 'active')
         FROM nodes n
         LEFT JOIN node_meta m ON m.node_id = n.node_id",
    )?;
    for row in stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, i64>(4)? != 0,
            r.get::<_, String>(5)?,
        ))
    })? {
        let (nid, name, ver, seen, rc, status) = row?;
        names.insert(nid.clone(), name.clone());
        nodes.insert(
            nid,
            NodeSummaryRecord {
                name,
                agent_version: ver,
                last_seen_at: seen,
                remote_control_enabled: rc,
                status,
            },
        );
    }
    Ok(NodeMetaSnapshot { names, nodes })
}

#[derive(Clone)]
struct IntelHitInfo {
    feed_name: String,
    scenario: String,
    confidence: String,
}

fn load_intel_ip_map(conn: &Connection) -> HashMap<String, IntelHitInfo> {
    let mut map = HashMap::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT i.value, COALESCE(f.name, 'threat_intel'), i.scenario, i.confidence
         FROM threat_intel_indicators i
         LEFT JOIN threat_intel_feeds f ON f.id = i.feed_id
         WHERE i.indicator_type IN ('ip', 'ipv4', 'ipv6')
         LIMIT 5000",
    ) {
        if let Ok(rows) = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                IntelHitInfo {
                    feed_name: r.get::<_, String>(1)?,
                    scenario: r.get::<_, String>(2)?,
                    confidence: r.get::<_, String>(3)?,
                },
            ))
        }) {
            for (ip, info) in rows.flatten() {
                map.entry(ip.trim().to_string()).or_insert(info);
            }
        }
    }
    map
}

fn load_active_blocks_map(
    conn: &Connection,
) -> HashMap<(String, String), (String, Option<String>)> {
    let mut map = HashMap::new();
    let now_rfc3339 = Utc::now().to_rfc3339();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT node_id, ip, rule_id, expires_at
         FROM active_blocks
         WHERE expired = 0 AND (expires_at IS NULL OR expires_at = '' OR expires_at > ?1)",
    ) {
        if let Ok(rows) = stmt.query_map(params![now_rfc3339], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        }) {
            for (nid, ip, rule_id, exp) in rows.flatten() {
                map.insert((nid, ip), (rule_id, exp));
            }
        }
    }
    map
}

#[derive(Debug, Clone)]
pub(crate) struct LiveNetworkFilter<'a> {
    pub node_filter: Option<&'a str>,
    pub direction_filter: Option<&'a str>,
    pub scope_filter: Option<&'a str>,
    pub search_q: Option<&'a str>,
    pub allowed_nodes: Option<&'a [String]>,
    pub limit: usize,
    pub offset: usize,
}

impl Default for LiveNetworkFilter<'_> {
    fn default() -> Self {
        Self {
            node_filter: None,
            direction_filter: None,
            scope_filter: None,
            search_q: None,
            allowed_nodes: None,
            limit: 100,
            offset: 0,
        }
    }
}

pub(crate) fn query_live_network_items(
    conn: &Connection,
    geoip: Option<&PanelGeoIpResolver>,
    filter: LiveNetworkFilter<'_>,
) -> Result<Value, PanelApiError> {
    let LiveNetworkFilter {
        node_filter,
        direction_filter,
        scope_filter,
        search_q,
        allowed_nodes,
        limit,
        offset,
    } = filter;
    let NodeMetaSnapshot {
        names: node_names,
        nodes: _,
    } = node_names_and_meta(conn)?;
    let intel_map = load_intel_ip_map(conn);
    let block_map = load_active_blocks_map(conn);
    let geo_cache = load_ip_geo_cache_map(conn);

    let dir_norm = direction_filter
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let scope_norm = scope_filter
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let q_norm = search_q
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    let mut stmt = conn.prepare(
        "SELECT id, node_id, direction, protocol, local_addr, local_port,
                remote_addr, remote_port, socket_state, process_name, executable, pid, scope, updated_at
         FROM node_live_network",
    )?;

    let mut counts = json!({
        "total": 0,
        "listening": 0,
        "outbound": 0,
        "public_listeners": 0,
        "mesh_listeners": 0,
        "outbound_public": 0,
        "outbound_mesh": 0,
        "syn_sent": 0,
        "intel_hits": 0,
    });
    let mut rows_scored: Vec<(u8, String, i64, Value)> = Vec::new();

    for row in stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, i64>(5)?,
            r.get::<_, String>(6)?,
            r.get::<_, i64>(7)?,
            r.get::<_, String>(8)?,
            r.get::<_, String>(9)?,
            r.get::<_, String>(10)?,
            r.get::<_, String>(11)?,
            r.get::<_, String>(12)?,
            r.get::<_, String>(13)?,
        ))
    })? {
        let (
            id,
            node_id,
            direction,
            protocol,
            local_addr,
            local_port,
            remote_addr,
            remote_port,
            socket_state,
            process_name,
            executable,
            pid,
            scope,
            updated_at,
        ) = row?;

        if !scope_contains(allowed_nodes, &node_id) {
            continue;
        }
        let node_name = node_names
            .get(&node_id)
            .cloned()
            .unwrap_or_else(|| node_id.clone());
        if let Some(nf) = node_filter.filter(|s| !s.trim().is_empty()) {
            if node_id != nf && node_name != nf {
                continue;
            }
        }

        let intel_hit = if !remote_addr.is_empty() {
            intel_map.get(remote_addr.trim())
        } else {
            None
        };
        let block_entry = if !remote_addr.is_empty() {
            block_map.get(&(node_id.clone(), remote_addr.clone()))
        } else {
            None
        };
        let is_blocked = block_entry.is_some();
        let is_contained = block_entry
            .as_ref()
            .is_some_and(|(rule, _)| rule == "REMOTE-CONTAIN");
        let is_mesh_target = (!remote_addr.is_empty()
            && remote_addr
                .parse::<IpAddr>()
                .ok()
                .is_some_and(is_tailscale_or_mesh_ip))
            || scope == "mesh";

        if let Some(obj) = counts.as_object_mut() {
            *obj.get_mut("total").unwrap() = json!(obj["total"].as_i64().unwrap_or(0) + 1);
            if direction == "listening" {
                *obj.get_mut("listening").unwrap() =
                    json!(obj["listening"].as_i64().unwrap_or(0) + 1);
                if scope == "public" {
                    *obj.get_mut("public_listeners").unwrap() =
                        json!(obj["public_listeners"].as_i64().unwrap_or(0) + 1);
                } else if scope == "mesh" {
                    *obj.get_mut("mesh_listeners").unwrap() =
                        json!(obj["mesh_listeners"].as_i64().unwrap_or(0) + 1);
                }
            } else {
                *obj.get_mut("outbound").unwrap() =
                    json!(obj["outbound"].as_i64().unwrap_or(0) + 1);
                if scope == "public" {
                    *obj.get_mut("outbound_public").unwrap() =
                        json!(obj["outbound_public"].as_i64().unwrap_or(0) + 1);
                } else if scope == "mesh" {
                    *obj.get_mut("outbound_mesh").unwrap() =
                        json!(obj["outbound_mesh"].as_i64().unwrap_or(0) + 1);
                }
                if socket_state == "syn_sent" {
                    *obj.get_mut("syn_sent").unwrap() =
                        json!(obj["syn_sent"].as_i64().unwrap_or(0) + 1);
                }
            }
            if intel_hit.is_some() {
                *obj.get_mut("intel_hits").unwrap() =
                    json!(obj["intel_hits"].as_i64().unwrap_or(0) + 1);
            }
        }

        let remote_geo = if !remote_addr.is_empty() {
            resolve_ip_geo_offline(&remote_addr, geoip, &geo_cache)
        } else {
            None
        };
        let remote_geo_label = remote_geo
            .as_ref()
            .map(|g| g.format_label())
            .unwrap_or_default();

        if !dir_norm.is_empty() && dir_norm != "all" && direction != dir_norm {
            continue;
        }
        if !scope_norm.is_empty() && scope_norm != "all" && scope != scope_norm {
            continue;
        }
        if !q_norm.is_empty() {
            let hay = format!(
                "{node_name} {direction} {protocol} {local_addr}:{local_port} {remote_addr}:{remote_port} {process_name} {executable} {scope} {remote_geo_label}"
            )
            .to_ascii_lowercase();
            if !hay.contains(&q_norm) {
                continue;
            }
        }

        let target_port = if direction == "listening" {
            local_port
        } else {
            remote_port
        };
        let service_hint = risky_service_label(target_port).unwrap_or("");
        let known_info = u16::try_from(target_port)
            .ok()
            .and_then(sentinel_core::known_ports::lookup_known_port);
        let known_service = known_info.map(|k| k.label_zh).unwrap_or("");
        let known_service_category = known_info.map(|k| k.category).unwrap_or("");
        let risk_priority = if intel_hit.is_some() {
            0_u8
        } else if direction == "outbound" && socket_state == "syn_sent" {
            1
        } else if direction == "listening"
            && (scope == "mesh" || (scope == "public" && !service_hint.is_empty()))
        {
            2
        } else if direction == "outbound" && (scope == "mesh" || scope == "public") {
            3
        } else if direction == "listening" && scope == "public" {
            4
        } else {
            5
        };

        rows_scored.push((
            risk_priority,
            node_name.clone(),
            target_port,
            json!({
                "id": id,
                "node_id": node_id,
                "node_name": node_name,
                "direction": direction,
                "protocol": protocol,
                "local_addr": local_addr,
                "local_port": local_port,
                "remote_addr": remote_addr,
                "remote_port": remote_port,
                "socket_state": socket_state,
                "process_name": process_name,
                "executable": executable,
                "pid": pid,
                "scope": scope,
                "service_hint": service_hint,
                "known_service": known_service,
                "known_service_category": known_service_category,
                "is_mesh_target": is_mesh_target,
                "intel_hit": intel_hit.is_some(),
                "intel_feed": intel_hit.map(|h| h.feed_name.as_str()).unwrap_or(""),
                "intel_scenario": intel_hit.map(|h| h.scenario.as_str()).unwrap_or(""),
                "intel_confidence": intel_hit.map(|h| h.confidence.as_str()).unwrap_or(""),
                "remote_country_code": remote_geo.as_ref().and_then(|g| g.country_code.as_deref()).unwrap_or(""),
                "remote_country": remote_geo.as_ref().and_then(|g| g.country.as_deref()).unwrap_or(""),
                "remote_region": remote_geo.as_ref().and_then(|g| g.region.as_deref()).unwrap_or(""),
                "remote_city": remote_geo.as_ref().and_then(|g| g.city.as_deref()).unwrap_or(""),
                "remote_asn": remote_geo.as_ref().and_then(|g| g.asn.as_deref()).unwrap_or(""),
                "remote_org": remote_geo.as_ref().and_then(|g| g.organization.as_deref()).unwrap_or(""),
                "remote_geo_label": remote_geo_label,
                "remote_geo_source": remote_geo.as_ref().and_then(|g| g.source.as_deref()).unwrap_or(""),
                "is_blocked": is_blocked,
                "is_contained": is_contained,
                "block_rule_id": block_entry.as_ref().map(|(r, _)| r.as_str()).unwrap_or(""),
                "block_expires_at": block_entry.as_ref().and_then(|(_, e)| e.as_deref()).unwrap_or(""),
                "updated_at": updated_at,
            }),
        ));
    }

    rows_scored.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    let total = rows_scored.len() as i64;
    let start = offset.min(rows_scored.len());
    let end = (start + limit).min(rows_scored.len());
    let items: Vec<Value> = rows_scored[start..end]
        .iter()
        .map(|r| r.3.clone())
        .collect();

    Ok(json!({
        "counts": counts,
        "items": items,
        "total": total,
        "limit": limit,
        "offset": offset,
    }))
}

pub(crate) fn build_posture_report_snapshot(
    conn: &Connection,
    geoip: Option<&PanelGeoIpResolver>,
    node_filter: Option<&str>,
    allowed_nodes: Option<&[String]>,
) -> Result<Value, PanelApiError> {
    let now = Utc::now();
    let now_str = now.to_rfc3339();
    let NodeMetaSnapshot {
        names: node_names,
        nodes: nodes_info,
    } = node_names_and_meta(conn)?;

    let matches_node = |nid: &str| -> bool {
        if !scope_contains(allowed_nodes, nid) {
            return false;
        }
        if let Some(nf) = node_filter.filter(|s| !s.trim().is_empty()) {
            let nname = node_names.get(nid).map(String::as_str).unwrap_or(nid);
            return nid == nf || nname == nf;
        }
        !nodes_info
            .get(nid)
            .is_some_and(|info| matches!(info.status.as_str(), "archived" | "revoked"))
    };

    // 1. Node summary
    let liveness_policy = crate::liveness_v2::load_liveness_policy(conn);
    let mut node_rows = Vec::new();
    let mut online_nodes = 0_i64;
    for (nid, info) in &nodes_info {
        if !matches_node(nid) {
            continue;
        }
        let status = crate::liveness_v2::classify_node_liveness_status(
            &info.name,
            &info.agent_version,
            Some(&Value::String(info.last_seen_at.clone())),
            now,
            &liveness_policy,
            false,
        );
        if status == "fresh" {
            online_nodes += 1;
        }
        node_rows.push(json!({
            "node_id": nid,
            "node_name": info.name,
            "status": status,
            "agent_version": info.agent_version,
            "last_seen_at": info.last_seen_at,
            "remote_control_enabled": info.remote_control_enabled,
        }));
    }
    node_rows.sort_by(|a, b| a["node_name"].as_str().cmp(&b["node_name"].as_str()));

    // 2. Unreviewed findings breakdown + Docker/Key/Mesh counts
    let mut unreviewed_critical = 0_i64;
    let mut unreviewed_high = 0_i64;
    let mut unreviewed_total = 0_i64;
    let mut docker_risks = 0_i64;
    let mut key_exposure_risks = 0_i64;
    let mut mesh_risks = 0_i64;
    let mut top_findings_scored: Vec<(u8, String, Value)> = Vec::new();

    if let Ok(mut stmt) = conn.prepare(
        "SELECT f.id, f.node_id, f.rule_id, f.title, f.severity, f.category, f.subject, f.timestamp,
                COALESCE(er.state, pr.verdict, fr.verdict, 'needs_review') AS state
         FROM findings f
         LEFT JOIN event_reviews er ON er.target_type = 'finding' AND er.target_id = f.id
           AND NOT EXISTS (
             SELECT 1 FROM event_reviews er2
             WHERE er2.target_type = 'finding' AND er2.target_id = f.id
               AND (er2.created_at > er.created_at OR (er2.created_at = er.created_at AND er2.id > er.id))
           )
         LEFT JOIN panel_reviews pr ON pr.target_type = 'finding' AND pr.target_id = f.id
         LEFT JOIN finding_reviews fr ON fr.finding_id = f.id
         ORDER BY f.timestamp DESC LIMIT 600",
    ) {
        if let Ok(rows) = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, String>(8)?,
            ))
        }) {
            for (id, nid, rule_id, title, severity, category, subject, ts, st) in rows.flatten() {
                if !matches_node(&nid) {
                    continue;
                }
                if matches!(st.as_str(), "false_positive" | "accepted" | "closed") {
                    continue;
                }
                unreviewed_total += 1;
                let sev_lower = severity.to_ascii_lowercase();
                if sev_lower == "critical" {
                    unreviewed_critical += 1;
                } else if sev_lower == "high" {
                    unreviewed_high += 1;
                }
                if rule_id.starts_with("DOCKER-") && sev_lower != "info" {
                    docker_risks += 1;
                }
                if rule_id.starts_with("KEY-") || rule_id == "SSH-006" {
                    key_exposure_risks += 1;
                }
                if rule_id.starts_with("MESH-") {
                    mesh_risks += 1;
                }
                let node_name = node_names.get(&nid).cloned().unwrap_or_else(|| nid.clone());
                top_findings_scored.push((
                    severity_rank(&sev_lower),
                    ts.clone(),
                    json!({
                        "id": id,
                        "node_id": nid,
                        "node_name": node_name,
                        "rule_id": rule_id,
                        "title": title,
                        "severity": sev_lower,
                        "category": category,
                        "subject": subject,
                        "status": st,
                        "timestamp": ts,
                    }),
                ));
            }
        }
    }
    top_findings_scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let top_findings: Vec<Value> = top_findings_scored
        .into_iter()
        .take(25)
        .map(|x| x.2)
        .collect();

    // 3. SCA Baseline Checks
    let mut pass_weight = 0_i64;
    let mut determined_weight = 0_i64;
    let mut sca_pass = 0_i64;
    let mut sca_fail = 0_i64;
    let mut sca_unknown = 0_i64;
    let mut sca_na = 0_i64;
    let mut sca_items_sorted: Vec<(u8, u8, String, Value)> = Vec::new();
    let mut failed_checks_raw: Vec<(String, String, String, String, String)> = Vec::new();

    if let Ok(mut stmt) = conn.prepare(
        "SELECT node_id, check_id, title, category, severity, status, evidence_summary, remediation, verification, checked_at
         FROM check_results",
    ) {
        if let Ok(rows) = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, String>(8)?,
                r.get::<_, String>(9)?,
            ))
        }) {
            for (nid, check_id, title, cat, sev, st, ev, rem, ver, checked_at) in rows.flatten() {
                if !matches_node(&nid) {
                    continue;
                }
                match st.as_str() {
                    "pass" => {
                        sca_pass += 1;
                        let w = check_weight(&sev);
                        determined_weight += w;
                        pass_weight += w;
                    }
                    "fail" => {
                        sca_fail += 1;
                        determined_weight += check_weight(&sev);
                        failed_checks_raw.push((
                            nid.clone(),
                            check_id.clone(),
                            title.clone(),
                            ev.clone(),
                            rem.clone(),
                        ));
                    }
                    "unknown" => sca_unknown += 1,
                    _ => sca_na += 1,
                }
                let pri = match st.as_str() {
                    "fail" => 0_u8,
                    "unknown" => 1,
                    "pass" => 2,
                    _ => 3,
                };
                let nname = node_names.get(&nid).cloned().unwrap_or_else(|| nid.clone());
                sca_items_sorted.push((
                    pri,
                    u8::MAX - severity_rank(&sev),
                    check_id.clone(),
                    json!({
                        "node_id": nid,
                        "node_name": nname,
                        "check_id": check_id,
                        "title": title,
                        "category": cat,
                        "severity": sev,
                        "status": st,
                        "evidence_summary": ev,
                        "remediation": rem,
                        "verification": ver,
                        "checked_at": checked_at,
                    }),
                ));
            }
        }
    }
    sca_items_sorted.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    let sca_checks: Vec<Value> = sca_items_sorted.into_iter().map(|x| x.3).collect();
    let sca_score = if determined_weight > 0 {
        Some(((pass_weight as f64 / determined_weight as f64) * 100.0).round() as i64)
    } else {
        None
    };

    // 4. Active blocks / containments
    let mut active_blocks_list = Vec::new();
    let mut active_blocks = 0_i64;
    let mut contained_blocks = 0_i64;
    if let Ok(mut stmt) = conn.prepare(
        "SELECT node_id, ip, rule_id, reason, backend, blocked_at, expires_at
         FROM active_blocks
         WHERE expired = 0 AND (expires_at IS NULL OR expires_at = '' OR expires_at > ?1)
         ORDER BY blocked_at DESC LIMIT 100",
    ) {
        if let Ok(rows) = stmt.query_map(params![now_str], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, Option<String>>(6)?,
            ))
        }) {
            for (nid, ip, rule_id, reason, backend, blocked_at, expires_at) in rows.flatten() {
                if !matches_node(&nid) {
                    continue;
                }
                active_blocks += 1;
                let is_contained = rule_id == "REMOTE-CONTAIN";
                if is_contained {
                    contained_blocks += 1;
                }
                let nname = node_names.get(&nid).cloned().unwrap_or_else(|| nid.clone());
                active_blocks_list.push(json!({
                    "node_id": nid,
                    "node_name": nname,
                    "ip": ip,
                    "rule_id": rule_id,
                    "is_contained": is_contained,
                    "reason": reason,
                    "backend": backend,
                    "blocked_at": blocked_at,
                    "expires_at": expires_at,
                }));
            }
        }
    }

    // 5. Live network inventory + highlights
    let net_data = query_live_network_items(
        conn,
        geoip,
        LiveNetworkFilter {
            node_filter,
            allowed_nodes,
            limit: 30,
            ..Default::default()
        },
    )?;
    let net_counts = &net_data["counts"];
    let intel_hits = net_counts["intel_hits"].as_i64().unwrap_or(0);
    let public_listeners = net_counts["public_listeners"].as_i64().unwrap_or(0);
    let mesh_exposed_listeners = net_counts["mesh_listeners"].as_i64().unwrap_or(0);
    let outbound_public = net_counts["outbound_public"].as_i64().unwrap_or(0);
    let outbound_mesh = net_counts["outbound_mesh"].as_i64().unwrap_or(0);

    // 6. Latest AI analyses
    let mut latest_ai = Vec::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT id, scope, target_id, title, risk_level, summary_plain, model, created_at
         FROM ai_analyses ORDER BY created_at DESC LIMIT 5",
    ) {
        if let Ok(rows) = stmt.query_map([], |r| {
            Ok(json!({
                "id": r.get::<_, String>(0)?,
                "scope": r.get::<_, String>(1)?,
                "target_id": r.get::<_, String>(2)?,
                "title": r.get::<_, String>(3)?,
                "risk_level": r.get::<_, String>(4)?,
                "summary_plain": r.get::<_, String>(5)?,
                "model": r.get::<_, String>(6)?,
                "created_at": r.get::<_, String>(7)?,
            }))
        }) {
            latest_ai = rows.flatten().collect();
        }
    }

    // 7. Compute overall composite health score (0-100) + actionable P0/P1 checklist
    let mut score = sca_score.unwrap_or(78);
    score -= (unreviewed_critical * 10).min(25);
    score -= (unreviewed_high * 3).min(15);
    score -= (intel_hits * 15).min(30);
    if docker_risks > 0 {
        score -= 4;
    }
    if key_exposure_risks > 0 {
        score -= 6;
    }
    if active_blocks > 0 && unreviewed_critical == 0 {
        score += 3;
    }
    let health_score = score.clamp(10, 100);
    let health_grade = if health_score >= 88 {
        "优秀"
    } else if health_score >= 72 {
        "良好（有待优化项）"
    } else if health_score >= 50 {
        "存在安全隐患"
    } else {
        "高危告警（建议立即处置）"
    };

    let mut p0_actions: Vec<Value> = Vec::new();
    let mut seen_action_keys = BTreeSet::new();

    if let Some(items) = net_data["items"].as_array() {
        for row in items {
            if row["intel_hit"].as_bool() == Some(true)
                && row["is_contained"].as_bool() != Some(true)
            {
                let ip = row["remote_addr"].as_str().unwrap_or("");
                let nid = row["node_id"].as_str().unwrap_or("");
                if !ip.is_empty() && seen_action_keys.insert(format!("contain:{nid}:{ip}")) {
                    p0_actions.push(json!({
                        "priority": "P0",
                        "title": format!("立即双向包围命中情报的出站连接 {ip}"),
                        "detail": format!("进程 {} 正连接恶意情报 IP {ip}（{}），建议双向阻断并隔离会话。", row["process_name"].as_str().unwrap_or("unknown"), row["intel_scenario"].as_str().unwrap_or("CrowdSec 恶意源")),
                        "target_node_id": nid,
                        "command_type": "contain_ip",
                        "args": { "ip": ip, "ttl_seconds": 3600 },
                        "cli_fallback": format!("sudo vps-sentinel blocks contain {ip} --ttl-seconds 3600"),
                    }));
                }
            }
        }
    }

    for (nid, check_id, _title, ev, rem) in &failed_checks_raw {
        let mapped = match check_id.as_str() {
            "SCA-001" => Some(("harden_ssh_password_auth", "关闭 SSH 密码认证（防爆破）")),
            "SCA-002" => Some(("harden_ssh_root_login", "安全收紧 Root SSH 登录")),
            "SCA-004" | "SCA-020" => Some((
                "fix_ssh_key_permissions",
                "一键收紧 SSH 目录与私钥权限 (700/600)",
            )),
            "SCA-016" | "SCA-017" => {
                Some(("isolate_mesh_ports", "隔离 Tailscale/Mesh 侧高危内网端口"))
            }
            _ => None,
        };
        if let Some((action_name, label)) = mapped {
            if seen_action_keys.insert(format!("remed:{nid}:{action_name}")) {
                p0_actions.push(json!({
                    "priority": if matches!(check_id.as_str(), "SCA-020" | "SCA-016" | "SCA-017") { "P0" } else { "P1" },
                    "title": label.to_string(),
                    "detail": format!("基线 {check_id} 未通过：{}。建议：{}", ev, rem),
                    "target_node_id": nid,
                    "command_type": "remediate_risk",
                    "args": { "action": action_name },
                    "cli_fallback": format!("sudo vps-sentinel remediate {action_name}"),
                }));
            }
        }
    }

    if p0_actions.is_empty() && docker_risks > 0 {
        p0_actions.push(json!({
            "priority": "P1",
            "title": "加固挂载了 docker.sock 或高权限的 Docker 容器",
            "detail": format!("检测到 {docker_risks} 条 Docker 安全告警，请检查面板/管理容器是否将管理口暴露到公网并改用受限代理/认证。"),
            "target_node_id": "",
            "command_type": "",
            "args": {},
            "cli_fallback": "docker ps --format 'table {{.Names}}\\t{{.Ports}}'",
        }));
    }

    let headline_plain = format!(
        "当前安全总分 {health_score}/100（{health_grade}）：共纳管 {} 台服务器（{} 台在线），待复核高危/严重事件 {} 条，主动封禁/包围 {} 个恶意来源，{}。",
        node_rows.len(),
        online_nodes,
        unreviewed_critical + unreviewed_high,
        active_blocks,
        if intel_hits > 0 {
            format!("注意：实时出站连接中发现 {intel_hits} 个威胁情报命中")
        } else if p0_actions.is_empty() {
            "暂未发现紧急待处置失陷指标".to_string()
        } else {
            format!("建议优先处理下方 {} 项高优加固动作", p0_actions.len())
        }
    );

    Ok(json!({
        "generated_at": now_str,
        "scope_node_id": node_filter.unwrap_or(""),
        "health_score": health_score,
        "health_grade": health_grade,
        "sca_score": sca_score,
        "headline_plain": headline_plain,
        "counts": {
            "total_nodes": node_rows.len(),
            "online_nodes": online_nodes,
            "unreviewed_critical": unreviewed_critical,
            "unreviewed_high": unreviewed_high,
            "unreviewed_total": unreviewed_total,
            "docker_risks": docker_risks,
            "key_exposure_risks": key_exposure_risks,
            "mesh_risks": mesh_risks,
            "active_blocks": active_blocks,
            "contained_blocks": contained_blocks,
            "public_listeners": public_listeners,
            "mesh_exposed_listeners": mesh_exposed_listeners,
            "outbound_public": outbound_public,
            "outbound_mesh": outbound_mesh,
            "intel_hits": intel_hits,
            "sca_pass": sca_pass,
            "sca_fail": sca_fail,
            "sca_unknown": sca_unknown,
            "sca_not_applicable": sca_na,
        },
        "nodes": node_rows,
        "p0_actions": p0_actions,
        "sca_checks": sca_checks,
        "top_findings": top_findings,
        "active_blocks": active_blocks_list,
        "live_network_highlights": net_data["items"],
        "latest_ai_analyses": latest_ai,
    }))
}

pub(super) async fn network_inventory_v2(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<NetworkInventoryQuery>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) = require_session(&state, &headers, &request_id).await?;
    let allowed = user.allowed_node_list();
    let limit = query.limit.unwrap_or(100).clamp(1, 300);
    let offset = query.offset.unwrap_or(0);

    let (mut data, geoip_status) = {
        let geo_guard = state.geoip.read().ok();
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let data = query_live_network_items(
            &conn,
            geo_guard.as_deref(),
            LiveNetworkFilter {
                node_filter: query_params_nonempty(&query.node_id),
                direction_filter: query_params_nonempty(&query.direction),
                scope_filter: query_params_nonempty(&query.scope),
                search_q: query_params_nonempty(&query.q),
                allowed_nodes: allowed.as_deref(),
                limit,
                offset,
            },
        )
        .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let status = geo_guard
            .as_ref()
            .map(|g| g.status_json(&state.geoip_dir))
            .unwrap_or_else(|| json!({ "city_db_loaded": false, "asn_db_loaded": false }));
        (data, status)
    };
    if let Some(obj) = data.as_object_mut() {
        obj.insert("geoip_status".to_string(), geoip_status);
    }

    Ok(json_with_request_id(&request_id, data))
}

#[derive(Debug, Deserialize)]
pub(super) struct EnrichNetworkGeoRequest {
    #[serde(default)]
    ips: Vec<String>,
    #[serde(default)]
    force: bool,
}

pub(super) async fn network_geoip_status_v2(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let _ = require_session(&state, &headers, &request_id).await?;
    let (status, cached_count) = {
        let status = state
            .geoip
            .read()
            .ok()
            .map(|g| g.status_json(&state.geoip_dir))
            .unwrap_or_else(|| json!({ "city_db_loaded": false, "asn_db_loaded": false }));
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM ip_geo_cache", [], |r| r.get(0))
            .unwrap_or(0);
        (status, cnt)
    };
    Ok(json_with_request_id(
        &request_id,
        json!({ "status": status, "cached_ips": cached_count }),
    ))
}

pub(super) async fn network_geoip_enrich_v2(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<EnrichNetworkGeoRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let _ = require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;

    let mut public_ips = BTreeSet::new();
    for raw in body.ips.into_iter().take(120) {
        if let Ok(ip) = raw.trim().parse::<IpAddr>() {
            if geoip_candidate(ip) {
                public_ips.insert(super::geoip::unwrap_mapped_ip(ip));
            }
        }
    }

    let to_fetch: Vec<IpAddr> = {
        let geo_guard = state.geoip.read().ok();
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let cache = load_ip_geo_cache_map(&conn);
        public_ips
            .into_iter()
            .filter(|ip| {
                if body.force {
                    return true;
                }
                let s = ip.to_string();
                !resolve_ip_geo_offline(&s, geo_guard.as_deref(), &cache)
                    .is_some_and(|loc| loc.has_detail())
            })
            .collect()
    };

    let fetched = if to_fetch.is_empty() {
        Vec::new()
    } else {
        fetch_remote_ip_geo_batch(&to_fetch).await.map_err(|msg| {
            V2ApiError::new(
                StatusCode::BAD_GATEWAY,
                "geoip_enrich_failed",
                format!("IP 来源地查询失败: {msg}"),
                &request_id,
            )
        })?
    };

    let updated_count = fetched.len();
    if !fetched.is_empty() {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let _ = upsert_ip_geo_cache(&conn, &fetched);
    }

    let entries: Vec<Value> = fetched
        .into_iter()
        .map(|(ip, loc)| {
            let label = loc.format_label();
            json!({
                "ip": ip,
                "label": label,
                "location": loc,
            })
        })
        .collect();

    Ok(json_with_request_id(
        &request_id,
        json!({
            "queried_count": to_fetch.len(),
            "updated_count": updated_count,
            "entries": entries,
        }),
    ))
}

pub(super) async fn network_geoip_sync_mmdb_v2(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !matches!(user.role, UserRole::Admin) {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可同步离线 GeoIP 数据库",
            &request_id,
        ));
    }

    let (path, bytes) = sync_default_country_mmdb(&state.geoip_dir)
        .await
        .map_err(|msg| {
            V2ApiError::new(
                StatusCode::BAD_GATEWAY,
                "geoip_mmdb_sync_failed",
                format!("下载离线 IP 库失败: {msg}"),
                &request_id,
            )
        })?;

    let status = {
        let mut guard = state.geoip.write().map_err(|_| {
            V2ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "geoip_lock_error",
                "GeoIP 状态锁异常",
                &request_id,
            )
        })?;
        guard
            .reload_in_place(
                &state.database_url,
                state.geoip_city_db.as_deref(),
                state.geoip_asn_db.as_deref(),
            )
            .map_err(|err| {
                V2ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "geoip_reload_failed",
                    format!("加载离线 IP 库失败: {err}"),
                    &request_id,
                )
            })?;
        guard.status_json(&state.geoip_dir)
    };

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&user.id),
            actor: &user.username,
            action: "geoip_mmdb_synced",
            target_type: "geoip",
            target_id: "Country.mmdb",
            result: "success",
            detail: json!({ "path": path.display().to_string(), "bytes": bytes }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    Ok(json_with_request_id(
        &request_id,
        json!({
            "ok": true,
            "path": path.display().to_string(),
            "bytes": bytes,
            "status": status,
        }),
    ))
}

pub(super) async fn report_summary_v2(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<PostureReportQuery>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) = require_session(&state, &headers, &request_id).await?;
    let allowed = user.allowed_node_list();

    let report = {
        let geo_guard = state.geoip.read().ok();
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        build_posture_report_snapshot(
            &conn,
            geo_guard.as_deref(),
            query_params_nonempty(&query.node_id),
            allowed.as_deref(),
        )
        .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?
    };

    Ok(json_with_request_id(&request_id, report))
}

pub(super) async fn report_export_v2(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<PostureReportQuery>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) = require_session(&state, &headers, &request_id).await?;
    if !user.can_export && user.role != UserRole::Admin {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden_export",
            "当前账户未获授权导出安全报告",
            &request_id,
        ));
    }
    let allowed = user.allowed_node_list();
    let fmt = query
        .format
        .as_deref()
        .unwrap_or("html")
        .trim()
        .to_ascii_lowercase();

    let snapshot = {
        let geo_guard = state.geoip.read().ok();
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        build_posture_report_snapshot(
            &conn,
            geo_guard.as_deref(),
            query_params_nonempty(&query.node_id),
            allowed.as_deref(),
        )
        .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?
    };

    let (content, content_type, filename, fmt_label) = if fmt == "markdown" || fmt == "md" {
        (
            render_markdown_report(&snapshot),
            "text/markdown; charset=utf-8",
            "attachment; filename=\"liteguard-security-report.md\"",
            "markdown",
        )
    } else {
        (
            render_html_report(&snapshot),
            "text/html; charset=utf-8",
            "inline; filename=\"liteguard-security-report.html\"",
            "html",
        )
    };

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&user.id),
            actor: &user.username,
            action: "report_exported",
            target_type: "report",
            target_id: fmt_label,
            result: "success",
            detail: json!({
                "format": fmt_label,
                "health_score": snapshot["health_score"],
            }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    let mut response = (StatusCode::OK, content).into_response();
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    response.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static(filename),
    );
    if let Ok(val) = HeaderValue::from_str(&request_id) {
        response.headers_mut().insert("x-request-id", val);
    }
    Ok(response)
}

fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn render_markdown_report(snap: &Value) -> String {
    let mut md = String::new();
    md.push_str("# LiteGuard 服务器安全体检报告\n\n");
    md.push_str(&format!(
        "- **生成时间**: {}\n- **健康评分**: {} / 100（{}）\n- **结论摘要**: {}\n\n",
        snap["generated_at"].as_str().unwrap_or("-"),
        snap["health_score"].as_i64().unwrap_or(0),
        snap["health_grade"].as_str().unwrap_or("-"),
        snap["headline_plain"].as_str().unwrap_or("-"),
    ));

    let c = &snap["counts"];
    md.push_str("## 核心安全指标总览\n\n");
    md.push_str(&format!(
        "| 指标 | 数值 |\n|---|---|\n| 纳管节点（在线/总数） | {} / {} |\n| 待复核严重/高危告警 | {} |\n| 活跃封禁 / 双向包围 IP | {} / {} |\n| Docker 容器安全风险 | {} |\n| 私钥与 Web 凭据暴露 | {} |\n| Tailscale/组网侧风险 | {} |\n| 实时监听端口（公网 / 组网） | {} / {} |\n| 实时出站连接（公网 / 组网 / 情报命中） | {} / {} / {} |\n\n",
        c["online_nodes"],
        c["total_nodes"],
        c["unreviewed_critical"].as_i64().unwrap_or(0) + c["unreviewed_high"].as_i64().unwrap_or(0),
        c["active_blocks"],
        c["contained_blocks"],
        c["docker_risks"],
        c["key_exposure_risks"],
        c["mesh_risks"],
        c["public_listeners"],
        c["mesh_exposed_listeners"],
        c["outbound_public"],
        c["outbound_mesh"],
        c["intel_hits"],
    ));

    md.push_str("## 优先处置与加固清单 (P0 / P1)\n\n");
    if let Some(actions) = snap["p0_actions"].as_array() {
        if actions.is_empty() {
            md.push_str("- 当前无紧急待修复动作，建议继续保持定期巡检。\n\n");
        } else {
            for a in actions {
                md.push_str(&format!(
                    "- **[{}] {}**: {}\n  - 本机命令备选: `{}`\n",
                    a["priority"].as_str().unwrap_or("P1"),
                    a["title"].as_str().unwrap_or("-"),
                    a["detail"].as_str().unwrap_or("-"),
                    a["cli_fallback"].as_str().unwrap_or("-"),
                ));
            }
            md.push('\n');
        }
    }

    md.push_str("## 安全基线巡检明细 (SCA-001 ~ SCA-024)\n\n| 基线编号 | 检查项 | 状态 | 风险级别 | 实测依据 |\n|---|---|---|---|---|\n");
    if let Some(checks) = snap["sca_checks"].as_array() {
        for chk in checks {
            md.push_str(&format!(
                "| {} | {} | {} | {} | {} |\n",
                chk["check_id"].as_str().unwrap_or("-"),
                chk["title"].as_str().unwrap_or("-"),
                chk["status"].as_str().unwrap_or("-"),
                chk["severity"].as_str().unwrap_or("-"),
                chk["evidence_summary"]
                    .as_str()
                    .unwrap_or("-")
                    .replace('|', "\\|"),
            ));
        }
    }
    md.push('\n');

    md.push_str("## 实时高关注端口与出站连接 (Top 20)\n\n| 节点 | 方向 | 协议 | 本地端口 | 远端地址 | 进程 | 域 | 情报 |\n|---|---|---|---|---|---|---|---|\n");
    if let Some(nets) = snap["live_network_highlights"].as_array() {
        for item in nets.iter().take(20) {
            md.push_str(&format!(
                "| {} | {} | {} | {}:{} | {}:{} | {} | {} | {} |\n",
                item["node_name"].as_str().unwrap_or("-"),
                item["direction"].as_str().unwrap_or("-"),
                item["protocol"].as_str().unwrap_or("-"),
                item["local_addr"].as_str().unwrap_or("-"),
                item["local_port"].as_i64().unwrap_or(0),
                item["remote_addr"].as_str().unwrap_or("-"),
                item["remote_port"].as_i64().unwrap_or(0),
                item["process_name"].as_str().unwrap_or("-"),
                item["scope"].as_str().unwrap_or("-"),
                if item["intel_hit"].as_bool() == Some(true) {
                    "命中恶意情报"
                } else {
                    "正常/未命中"
                },
            ));
        }
    }
    md.push('\n');
    md
}

fn render_html_report(snap: &Value) -> String {
    let generated_at = escape_html(snap["generated_at"].as_str().unwrap_or("-"));
    let score = snap["health_score"].as_i64().unwrap_or(0);
    let grade = escape_html(snap["health_grade"].as_str().unwrap_or("-"));
    let headline = escape_html(snap["headline_plain"].as_str().unwrap_or("-"));
    let c = &snap["counts"];

    let mut actions_html = String::new();
    if let Some(actions) = snap["p0_actions"].as_array() {
        if actions.is_empty() {
            actions_html.push_str("<p style=\"color:#15803d\">当前未发现紧急高危修复项，基础防护与防失联保护均在正常运行。</p>");
        } else {
            for a in actions {
                actions_html.push_str(&format!(
                    "<div class=\"action-card\"><strong>[{}] {}</strong><p>{}</p><code>{}</code></div>",
                    escape_html(a["priority"].as_str().unwrap_or("P1")),
                    escape_html(a["title"].as_str().unwrap_or("-")),
                    escape_html(a["detail"].as_str().unwrap_or("-")),
                    escape_html(a["cli_fallback"].as_str().unwrap_or("-")),
                ));
            }
        }
    }

    let mut sca_rows = String::new();
    if let Some(checks) = snap["sca_checks"].as_array() {
        for chk in checks {
            let status = chk["status"].as_str().unwrap_or("-");
            let badge_cls = match status {
                "pass" => "badge-pass",
                "fail" => "badge-fail",
                _ => "badge-warn",
            };
            sca_rows.push_str(&format!(
                "<tr><td><code>{}</code></td><td>{}</td><td><span class=\"badge {badge_cls}\">{}</span></td><td>{}</td><td>{}</td></tr>",
                escape_html(chk["check_id"].as_str().unwrap_or("-")),
                escape_html(chk["title"].as_str().unwrap_or("-")),
                escape_html(status),
                escape_html(chk["severity"].as_str().unwrap_or("-")),
                escape_html(chk["evidence_summary"].as_str().unwrap_or("-")),
            ));
        }
    }

    let mut net_rows = String::new();
    if let Some(items) = snap["live_network_highlights"].as_array() {
        for item in items.iter().take(25) {
            let hit = item["intel_hit"].as_bool() == Some(true);
            net_rows.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}:{}</td><td>{}:{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                escape_html(item["node_name"].as_str().unwrap_or("-")),
                escape_html(item["direction"].as_str().unwrap_or("-")),
                escape_html(item["local_addr"].as_str().unwrap_or("-")),
                item["local_port"].as_i64().unwrap_or(0),
                escape_html(item["remote_addr"].as_str().unwrap_or("-")),
                item["remote_port"].as_i64().unwrap_or(0),
                escape_html(item["process_name"].as_str().unwrap_or("-")),
                escape_html(item["scope"].as_str().unwrap_or("-")),
                if hit { "<span class=\"badge badge-fail\">情报命中</span>" } else { "正常" },
            ));
        }
    }

    format!(
        r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>LiteGuard 服务器安全体检报告</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif; color: #0f172a; margin: 0; background: #f8fafc; }}
  .wrap {{ max-width: 1080px; margin: 24px auto; background: #fff; padding: 32px; border-radius: 12px; box-shadow: 0 2px 12px rgba(15,23,42,.06); }}
  .hero {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #e2e8f0; padding-bottom: 18px; margin-bottom: 20px; gap: 16px; flex-wrap: wrap; }}
  .score {{ font-size: 38px; font-weight: 800; color: {score_color}; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin: 16px 0 24px; }}
  .kpi {{ border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px 14px; background: #f8fafc; }}
  .kpi span {{ font-size: 12px; color: #64748b; display: block; }}
  .kpi strong {{ font-size: 20px; color: #0f172a; }}
  .action-card {{ border-left: 4px solid #dc2626; background: #fef2f2; padding: 12px 14px; border-radius: 6px; margin-bottom: 10px; }}
  .action-card p {{ margin: 6px 0; font-size: 13px; color: #334155; }}
  .action-card code {{ font-size: 12px; background: #fff; padding: 3px 6px; border-radius: 4px; border: 1px solid #fecaca; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }}
  th, td {{ border: 1px solid #e2e8f0; padding: 8px 10px; text-align: left; word-break: break-word; }}
  th {{ background: #f1f5f9; font-weight: 600; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 12px; font-weight: 600; }}
  .badge-pass {{ background: #dcfce7; color: #166534; }}
  .badge-fail {{ background: #fee2e2; color: #991b1b; }}
  .badge-warn {{ background: #fef3c7; color: #92400e; }}
  .print-btn {{ padding: 8px 14px; background: #0f172a; color: #fff; border: 0; border-radius: 6px; cursor: pointer; }}
  @media print {{ body {{ background: #fff; }} .wrap {{ box-shadow: none; margin: 0; padding: 12px; }} .print-btn {{ display: none; }} }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <div>
      <h1 style="margin:0 0 6px">LiteGuard 服务器安全体检报告</h1>
      <div style="color:#64748b;font-size:13px">生成时间：{generated_at} ｜ 状态评估：{grade}</div>
      <p style="margin:10px 0 0;font-size:14px;color:#1e293b">{headline}</p>
    </div>
    <div style="text-align:right">
      <div class="score">{score} <small style="font-size:16px;color:#64748b">/100</small></div>
      <button class="print-btn" onclick="window.print()">打印 / 另存 PDF</button>
    </div>
  </div>
  <div class="kpi-grid">
    <div class="kpi"><span>纳管在线节点</span><strong>{} / {}</strong></div>
    <div class="kpi"><span>待处置严重/高危告警</span><strong>{}</strong></div>
    <div class="kpi"><span>活跃封禁 / 双向包围</span><strong>{} / {}</strong></div>
    <div class="kpi"><span>Docker / 凭据风险</span><strong>{} / {}</strong></div>
    <div class="kpi"><span>实时公网/组网监听</span><strong>{} / {}</strong></div>
    <div class="kpi"><span>出站恶意情报命中</span><strong>{}</strong></div>
  </div>
  <h2>一、优先处置与加固行动清单</h2>
  {actions_html}
  <h2>二、安全基线巡检明细 (SCA-001 ~ SCA-024)</h2>
  <table>
    <thead><tr><th>编号</th><th>基线项</th><th>状态</th><th>级别</th><th>检测依据</th></tr></thead>
    <tbody>{sca_rows}</tbody>
  </table>
  <h2>三、实时监听端口与高关注出站连接</h2>
  <table>
    <thead><tr><th>节点</th><th>方向</th><th>本地地址</th><th>远端地址</th><th>进程</th><th>网络域</th><th>情报状态</th></tr></thead>
    <tbody>{net_rows}</tbody>
  </table>
</div>
</body>
</html>"#,
        c["online_nodes"].as_i64().unwrap_or(0),
        c["total_nodes"].as_i64().unwrap_or(0),
        c["unreviewed_critical"].as_i64().unwrap_or(0) + c["unreviewed_high"].as_i64().unwrap_or(0),
        c["active_blocks"].as_i64().unwrap_or(0),
        c["contained_blocks"].as_i64().unwrap_or(0),
        c["docker_risks"].as_i64().unwrap_or(0),
        c["key_exposure_risks"].as_i64().unwrap_or(0),
        c["public_listeners"].as_i64().unwrap_or(0),
        c["mesh_exposed_listeners"].as_i64().unwrap_or(0),
        c["intel_hits"].as_i64().unwrap_or(0),
        score_color = if score >= 85 {
            "#15803d"
        } else if score >= 65 {
            "#b45309"
        } else {
            "#dc2626"
        },
    )
}

#[derive(Debug, Deserialize)]
pub(super) struct NodeProcessesQuery {
    q: Option<String>,
    sort: Option<String>,
    order: Option<String>,
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub(super) struct NodeProcessKillRequest {
    pid: u32,
    #[serde(default)]
    signal: Option<String>,
    #[serde(default)]
    expected_name: Option<String>,
    #[serde(default)]
    expected_start_ticks: Option<u64>,
}

fn filter_and_sort_process_items(
    mut items: Vec<Value>,
    q: Option<&str>,
    sort: Option<&str>,
    order: Option<&str>,
    limit: usize,
) -> (Vec<Value>, usize) {
    if let Some(qf) = q.map(str::trim).filter(|s| !s.is_empty()) {
        let ql = qf.to_ascii_lowercase();
        items.retain(|item| {
            let pid_s = item["pid"].as_u64().map(|v| v.to_string()).unwrap_or_default();
            let name = item["name"].as_str().unwrap_or("").to_ascii_lowercase();
            let user = item["user"].as_str().unwrap_or("").to_ascii_lowercase();
            let exe = item["exe"].as_str().unwrap_or("").to_ascii_lowercase();
            let cmd = item["cmdline"].as_str().unwrap_or("").to_ascii_lowercase();
            let ctr = item["container"].as_str().unwrap_or("").to_ascii_lowercase();
            pid_s.contains(&ql)
                || name.contains(&ql)
                || user.contains(&ql)
                || exe.contains(&ql)
                || cmd.contains(&ql)
                || ctr.contains(&ql)
        });
    }
    let total = items.len();
    let asc = order
        .map(|o| o.trim().eq_ignore_ascii_case("asc"))
        .unwrap_or(false);
    let sort_key = sort
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "cpu".to_string());
    items.sort_by(|a, b| {
        let cmp = match sort_key.as_str() {
            "mem" | "memory" | "rss" => {
                let ar = a["rss_bytes"].as_u64().unwrap_or(0);
                let br = b["rss_bytes"].as_u64().unwrap_or(0);
                ar.cmp(&br)
            }
            "pid" => {
                let ap = a["pid"].as_u64().unwrap_or(0);
                let bp = b["pid"].as_u64().unwrap_or(0);
                ap.cmp(&bp)
            }
            "name" => {
                let an = a["name"].as_str().unwrap_or("").to_ascii_lowercase();
                let bn = b["name"].as_str().unwrap_or("").to_ascii_lowercase();
                an.cmp(&bn)
            }
            _ => {
                let ac = a["cpu_percent"].as_f64().unwrap_or(0.0);
                let bc = b["cpu_percent"].as_f64().unwrap_or(0.0);
                ac.total_cmp(&bc)
            }
        };
        let ordered = if asc { cmp } else { cmp.reverse() };
        ordered.then_with(|| {
            a["pid"]
                .as_u64()
                .unwrap_or(0)
                .cmp(&b["pid"].as_u64().unwrap_or(0))
        })
    });
    items.truncate(limit.clamp(1, 200));
    (items, total)
}

pub(super) async fn node_processes_v2(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(node_id): Path<String>,
    Query(query): Query<NodeProcessesQuery>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) = require_session(&state, &headers, &request_id).await?;
    let node_id = node_id.trim().to_string();
    if node_id.is_empty() || !user.allows_node(&node_id) {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "node_access_denied",
            "无权查看该节点进程信息",
            &request_id,
        ));
    }

    let now = Utc::now();
    let (node_name, agent_ver, last_seen, remote_enabled, metrics, summary, raw_items, updated_at) = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let node_row: Option<(String, String, String, String, i64)> = conn
            .query_row(
                "SELECT COALESCE(NULLIF(TRIM(m.display_name), ''), n.node_name),
                        n.agent_version,
                        n.last_seen_at,
                        n.metrics_json,
                        COALESCE(m.remote_control_enabled, 0)
                 FROM nodes n
                 LEFT JOIN node_meta m ON m.node_id = n.node_id
                 WHERE n.node_id = ?1",
                params![node_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let Some((nname, aver, lseen, mjson, ren)) = node_row else {
            return Err(V2ApiError::new(
                StatusCode::NOT_FOUND,
                "node_not_found",
                "目标节点不存在",
                &request_id,
            ));
        };
        let proc_row: Option<(String, String, String)> = conn
            .query_row(
                "SELECT summary_json, items_json, updated_at
                 FROM node_live_processes
                 WHERE node_id = ?1",
                params![node_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let metrics_val: Value = serde_json::from_str(&mjson).unwrap_or_else(|_| json!({}));
        let (summary_val, items_vec, upd) = match proc_row {
            Some((sj, ij, u)) => (
                serde_json::from_str::<Value>(&sj).unwrap_or_else(|_| json!({})),
                serde_json::from_str::<Vec<Value>>(&ij).unwrap_or_default(),
                u,
            ),
            None => (
                json!({
                    "total_count": 0,
                    "running_count": 0,
                    "sleeping_count": 0,
                    "zombie_count": 0,
                    "total_cpu_percent": 0.0,
                    "total_rss_bytes": 0
                }),
                Vec::new(),
                String::new(),
            ),
        };
        (nname, aver, lseen, ren != 0, metrics_val, summary_val, items_vec, upd)
    };

    let liveness_policy = state
        .liveness_policy
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();
    let in_grace = crate::liveness_v2::is_in_boot_or_unseal_grace(&state, now);
    let last_seen_val = Value::String(last_seen.clone());
    let live_status = crate::liveness_v2::classify_node_liveness_status(
        &node_name,
        &agent_ver,
        Some(&last_seen_val),
        now,
        &liveness_policy,
        in_grace,
    );
    let node_online = live_status == "fresh" || live_status == "stale";
    let (items, total) = filter_and_sort_process_items(
        raw_items,
        query.q.as_deref(),
        query.sort.as_deref(),
        query.order.as_deref(),
        query.limit.unwrap_or(150),
    );

    Ok(json_with_request_id(
        &request_id,
        json!({
            "node_id": node_id,
            "node_name": node_name,
            "node_online": node_online,
            "remote_control_enabled": remote_enabled,
            "updated_at": updated_at,
            "source": "cached_heartbeat",
            "metrics": metrics,
            "summary": summary,
            "items": items,
            "total": total,
        }),
    ))
}

pub(super) async fn node_processes_refresh_v2(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(node_id): Path<String>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !user.role.can_review() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "只读账号无权触发实机进程实时采集",
            &request_id,
        ));
    }
    let node_id = node_id.trim().to_string();
    if node_id.is_empty() || !user.allows_node(&node_id) {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "node_access_denied",
            "无权操作目标节点",
            &request_id,
        ));
    }

    let allowed = user.allowed_node_list();
    let res = super::policy_v2::dispatch_readonly_forensic_command(
        &state,
        &node_id,
        json!({ "mode": "live_processes", "limit": 160 }),
        &user.username,
        allowed.as_deref(),
        14,
    )
    .await;

    if res["ok"].as_bool() != Some(true) {
        let detail = res["detail"]
            .as_str()
            .unwrap_or("实时进程采集失败或节点暂未响应")
            .to_string();
        return Err(V2ApiError::new(
            StatusCode::BAD_GATEWAY,
            res["error"].as_str().unwrap_or("live_probe_failed"),
            detail,
            &request_id,
        ));
    }

    let payload = res.get("result").cloned().unwrap_or_else(|| json!({}));
    let now_str = Utc::now().to_rfc3339();
    let summary_val = payload.get("summary").cloned().unwrap_or_else(|| json!({}));
    let items_vec: Vec<Value> = payload
        .get("items")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let live_metrics_patch = payload.get("metrics").cloned();

    let (node_name, merged_metrics) = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let summary_json =
            serde_json::to_string(&summary_val).unwrap_or_else(|_| "{}".to_string());
        let items_json =
            serde_json::to_string(&items_vec).unwrap_or_else(|_| "[]".to_string());
        let _ = conn.execute(
            "INSERT INTO node_live_processes (node_id, summary_json, items_json, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(node_id) DO UPDATE SET
               summary_json = excluded.summary_json,
               items_json = excluded.items_json,
               updated_at = excluded.updated_at",
            params![node_id, summary_json, items_json, now_str],
        );
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT COALESCE(NULLIF(TRIM(m.display_name), ''), n.node_name), n.metrics_json
                 FROM nodes n
                 LEFT JOIN node_meta m ON m.node_id = n.node_id
                 WHERE n.node_id = ?1",
                params![node_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .unwrap_or(None);
        let (nname, mjson) = row.unwrap_or_else(|| (node_id.clone(), "{}".to_string()));
        let mut merged: Value = serde_json::from_str(&mjson).unwrap_or_else(|_| json!({}));
        if let (Some(dst), Some(src)) = (
            merged.as_object_mut(),
            live_metrics_patch.as_ref().and_then(Value::as_object),
        ) {
            for (k, v) in src {
                if !v.is_null() {
                    dst.insert(k.clone(), v.clone());
                }
            }
            if let Ok(updated_mjson) = serde_json::to_string(&merged) {
                let _ = conn.execute(
                    "UPDATE nodes SET metrics_json = ?1, updated_at = ?2 WHERE node_id = ?3",
                    params![updated_mjson, now_str, node_id],
                );
            }
        }
        (nname, merged)
    };

    let total = items_vec.len();
    Ok(json_with_request_id(
        &request_id,
        json!({
            "node_id": node_id,
            "node_name": node_name,
            "node_online": true,
            "remote_control_enabled": true,
            "updated_at": now_str,
            "source": "live_probe",
            "metrics": merged_metrics,
            "summary": summary_val,
            "items": items_vec,
            "total": total,
        }),
    ))
}

pub(super) async fn node_process_kill_v2(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(node_id): Path<String>,
    Json(body): Json<NodeProcessKillRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, session) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    let signal = body
        .signal
        .as_deref()
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "TERM".to_string());
    let mut args = json!({
        "action": "terminate_process",
        "pid": body.pid,
        "signal": signal,
    });
    if let Some(name) = body.expected_name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        args["expected_name"] = json!(name);
    }
    if let Some(ticks) = body.expected_start_ticks.filter(|v| *v > 0) {
        args["expected_start_ticks"] = json!(ticks);
    }

    let command = super::policy_v2::issue_signed_node_command(
        super::policy_v2::IssueSignedCommandInput {
            state: &state,
            actor: &actor,
            session: &session,
            remote_ip: remote_addr.ip(),
            headers: &headers,
            node_id: &node_id,
            command_type: "remediate_risk",
            args,
            expires_in_seconds: Some(120),
            idempotency_key: "",
            audit_action: "process_terminated",
            request_id: &request_id,
        },
    )
    .await?;

    let cmd_id = command["id"].as_str().unwrap_or("").to_string();
    let mut final_state = "queued".to_string();
    let mut final_detail = "已签发终止进程指令，正在等待节点执行…".to_string();
    if !cmd_id.is_empty() {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(350)).await;
            let row: Option<(String, String)> = state
                .repo
                .connection
                .lock()
                .ok()
                .and_then(|conn| {
                    conn.query_row(
                        "SELECT c.state, COALESCE(cr.detail, '')
                         FROM commands c
                         LEFT JOIN command_results cr ON cr.command_id = c.id
                         WHERE c.id = ?1",
                        params![cmd_id],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()
                    .ok()
                    .flatten()
                });
            if let Some((st, det)) = row {
                final_state = st.clone();
                if !det.trim().is_empty() {
                    final_detail = det;
                }
                if matches!(st.as_str(), "succeeded" | "failed" | "rejected" | "expired") {
                    break;
                }
            }
        }
    }

    Ok(json_with_request_id(
        &request_id,
        json!({
            "ok": final_state == "succeeded" || final_state == "queued" || final_state == "delivered",
            "command": command,
            "state": final_state,
            "detail": final_detail,
        }),
    ))
}
