use super::{sqlite_lock_error, PanelApiError, Repository, ReviewTargetType};
use axum::http::StatusCode;
use chrono::{Duration, Utc};
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;
use uuid::Uuid;

const RESOLVED_STATES: [&str; 3] = ["false_positive", "accepted", "closed"];

#[derive(Debug, Clone)]
pub(super) struct EventsV2Filter {
    pub target_type: String,
    pub node_id: Option<String>,
    pub severity: Option<String>,
    pub category: Option<String>,
    pub status: Option<String>,
    pub q: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub limit: usize,
    pub offset: usize,
}

pub(super) struct EventReviewV2Input<'a> {
    pub target_type_str: &'a str,
    pub target_id: &'a str,
    pub state: &'a str,
    pub reason: &'a str,
    pub reviewer_user_id: Option<&'a str>,
    pub reviewer_name: &'a str,
}

#[derive(Debug, Clone)]
pub(super) struct V2EventItem {
    pub id: String,
    pub target_type: &'static str,
    pub node_id: String,
    pub node_name: String,
    pub rule_id: String,
    pub title: String,
    pub severity: String,
    pub confidence: String,
    pub category: String,
    pub subject: String,
    pub summary: String,
    pub timestamp: String,
    pub state: String,
    pub count: i64,
    pub evidence: Value,
}

impl V2EventItem {
    pub(super) fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "target_type": self.target_type,
            "node_id": self.node_id,
            "node_name": self.node_name,
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "confidence": self.confidence,
            "category": self.category,
            "subject": self.subject,
            "summary": self.summary,
            "timestamp": self.timestamp,
            "status": self.state,
            "count": self.count,
            "evidence": self.evidence,
        })
    }
}

pub(super) fn normalize_v2_event_state(raw: &str) -> Result<&'static str, PanelApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "needs_review" | "pending" => Ok("needs_review"),
        "investigating" | "in_progress" => Ok("investigating"),
        "confirmed" => Ok("confirmed"),
        "false_positive" | "fp" => Ok("false_positive"),
        "accepted" | "accepted_risk" => Ok("accepted"),
        "closed" => Ok("closed"),
        _ => Err(PanelApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_review_verdict",
        )),
    }
}

fn scope_contains(allowed: Option<&[String]>, node_id: &str) -> bool {
    match allowed {
        None => true,
        Some(list) => list.iter().any(|item| item == node_id),
    }
}

fn parse_range_hours(range: &str) -> i64 {
    match range.trim().to_ascii_lowercase().as_str() {
        "7d" => 24 * 7,
        "30d" => 24 * 30,
        _ => 24,
    }
}

fn sev_rank(sev: &str) -> u8 {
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

fn is_unresolved_state(state: &str) -> bool {
    !RESOLVED_STATES.contains(&state)
}

fn host_section_matches(section: &str, category: &str, rule_id: &str) -> bool {
    let cat = category.trim().to_ascii_lowercase();
    let rule = rule_id.trim().to_ascii_lowercase();
    match section {
        "ssh" => cat == "ssh" || rule.starts_with("ssh"),
        "accounts" | "account" => {
            cat.contains("user")
                || cat.contains("account")
                || cat.contains("privilege")
                || rule.starts_with("usr")
                || rule.starts_with("user")
                || rule.contains("uid0")
                || rule.contains("sudo")
        }
        "integrity" | "file" | "file_integrity" => {
            cat.contains("file")
                || cat.contains("integrity")
                || cat.contains("fim")
                || rule.starts_with("fim")
                || rule.starts_with("file")
                || rule.contains("web_shell")
                || rule.contains("webshell")
        }
        "persistence" => {
            cat.contains("persist")
                || cat.contains("cron")
                || cat.contains("systemd")
                || rule.starts_with("per")
                || rule.contains("cron")
                || rule.contains("systemd")
        }
        "processes" | "process" => {
            cat.contains("proc")
                || cat.contains("miner")
                || cat.contains("rootkit")
                || rule.starts_with("proc")
                || rule.starts_with("rk")
        }
        "network" => {
            cat.contains("net")
                || cat.contains("web")
                || cat.contains("listen")
                || rule.starts_with("net")
                || rule.starts_with("web")
        }
        _ => true,
    }
}

fn event_category_matches(filter: &str, category: &str, rule_id: &str) -> bool {
    let f = filter.trim().to_ascii_lowercase();
    let c = category.trim().to_ascii_lowercase();
    if c == f {
        return true;
    }
    match f.as_str() {
        "ssh" | "account" | "accounts" | "file" | "integrity" | "file_integrity"
        | "persistence" | "process" | "processes" | "network" => {
            host_section_matches(&f, &c, rule_id)
        }
        _ => false,
    }
}

fn validate_cidr_or_ip(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    let (addr_part, prefix_part) = trimmed.split_once('/')?;
    let ip: IpAddr = addr_part.trim().parse().ok()?;
    let prefix: u8 = prefix_part.trim().parse().ok()?;
    match ip {
        IpAddr::V4(_) if prefix <= 32 => Some(format!("{ip}/{prefix}")),
        IpAddr::V6(_) if prefix <= 128 => Some(format!("{ip}/{prefix}")),
        _ => None,
    }
}

impl Repository {
    pub(super) fn sqlite_file_paths(&self) -> Option<(PathBuf, PathBuf)> {
        let connection = self.connection.lock().ok()?;
        let mut stmt = connection.prepare("PRAGMA database_list").ok()?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(1)?, row.get::<_, String>(2)?))
            })
            .ok()?;
        for row in rows.flatten() {
            if row.0 == "main" && !row.1.is_empty() {
                let db_path = PathBuf::from(&row.1);
                let wal_path = PathBuf::from(format!("{}-wal", row.1));
                return Some((db_path, wal_path));
            }
        }
        None
    }

    fn db_size_bytes(&self) -> (u64, u64) {
        if let Some((db_path, wal_path)) = self.sqlite_file_paths() {
            let db_bytes = fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
            let wal_bytes = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
            return (db_bytes, wal_bytes);
        }
        let Ok(connection) = self.connection.lock() else {
            return (0, 0);
        };
        let pages: u64 = connection
            .query_row("PRAGMA page_count", [], |r| r.get::<_, i64>(0))
            .unwrap_or(0)
            .max(0) as u64;
        let page_size: u64 = connection
            .query_row("PRAGMA page_size", [], |r| r.get::<_, i64>(0))
            .unwrap_or(4096)
            .max(0) as u64;
        (pages * page_size, 0)
    }

    fn latest_review_state_map(
        connection: &rusqlite::Connection,
    ) -> Result<BTreeMap<(String, String), String>, PanelApiError> {
        let mut map = BTreeMap::new();
        // Seed with panel_reviews first, then overlay event_reviews newest per target.
        let mut stmt =
            connection.prepare("SELECT target_type, target_id, verdict FROM panel_reviews")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (t, id, v) = row?;
            map.insert((t, id), v);
        }

        let mut stmt2 = connection.prepare(
            "SELECT target_type, target_id, state
             FROM event_reviews
             ORDER BY created_at ASC, id ASC",
        )?;
        let rows2 = stmt2.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        for row in rows2 {
            let (t, id, s) = row?;
            map.insert((t, id), s);
        }
        Ok(map)
    }

    fn node_names_map(
        connection: &rusqlite::Connection,
    ) -> Result<BTreeMap<String, String>, PanelApiError> {
        let mut names = BTreeMap::new();
        let mut stmt = connection.prepare(
            "SELECT n.node_id, COALESCE(NULLIF(m.display_name, ''), n.node_name) AS label
             FROM nodes n
             LEFT JOIN node_meta m ON m.node_id = n.node_id",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (id, name) = row?;
            names.insert(id, name);
        }
        Ok(names)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn overview_v2(
        &self,
        range: &str,
        node_filter: Option<&str>,
        group_filter: Option<&str>,
        allowed_nodes: Option<&[String]>,
        display_timezone: &str,
        default_timezone: &str,
        in_grace_window: bool,
    ) -> Result<Value, PanelApiError> {
        let hours = parse_range_hours(range);
        let now = Utc::now();
        let cutoff = (now - Duration::hours(hours)).to_rfc3339();
        let (db_bytes, wal_bytes) = self.db_size_bytes();

        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let review_states = Self::latest_review_state_map(&connection)?;

        // Load scoped nodes joined with node_meta, groups, and policy_results.
        let mut stmt = connection.prepare(
            "SELECT n.node_id, n.node_name, n.agent_version, n.last_seen_at,
                    n.enabled_features_json, COALESCE(m.display_name, '') AS display_name,
                    m.group_id, COALESCE(g.name, '') AS group_name,
                    COALESCE(m.status, 'active') AS meta_status,
                    COALESCE(pr.revision, COALESCE(m.policy_revision, 0)) AS policy_revision
             FROM nodes n
             LEFT JOIN node_meta m ON m.node_id = n.node_id
             LEFT JOIN node_groups g ON g.id = m.group_id
             LEFT JOIN policy_results pr ON pr.node_id = n.node_id
             ORDER BY LOWER(COALESCE(NULLIF(TRIM(m.display_name), ''), n.node_name)) ASC, n.node_id ASC",
        )?;
        let mut scoped_nodes = BTreeSet::new();
        let mut node_rows = Vec::new();
        let mut online_nodes = 0_i64;
        let mut stale_nodes = 0_i64;
        let mut offline_nodes = 0_i64;
        let mut suspicious_offline_nodes = 0_i64;
        let mut offline_node_last_seen: BTreeMap<String, String> = BTreeMap::new();
        let mut urgent_items = Vec::new();

        let mapped = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, String>(8)?,
                r.get::<_, i64>(9)?,
            ))
        })?;
        for row in mapped {
            let (
                node_id,
                node_name,
                agent_version,
                last_seen_at,
                features_json,
                display_name,
                group_id,
                group_name,
                meta_status,
                policy_revision,
            ) = row?;
            if !scope_contains(allowed_nodes, &node_id) {
                continue;
            }
            if let Some(nf) = node_filter.filter(|s| !s.trim().is_empty()) {
                if node_id != nf && node_name != nf {
                    continue;
                }
            }
            if let Some(gf) = group_filter.filter(|s| !s.trim().is_empty()) {
                if group_id.as_deref() != Some(gf) {
                    continue;
                }
            }
            if meta_status == "archived" || meta_status == "revoked" {
                continue;
            }
            let effective_name = if display_name.is_empty() {
                node_name.clone()
            } else {
                display_name.clone()
            };
            let liveness_policy = crate::liveness_v2::load_liveness_policy(&connection);
            let last_seen_val = Value::String(last_seen_at.clone());
            let health_status = crate::liveness_v2::classify_node_liveness_status(
                &node_name,
                &agent_version,
                Some(&last_seen_val),
                now,
                &liveness_policy,
                in_grace_window,
            );
            match health_status {
                "fresh" => online_nodes += 1,
                "stale" => stale_nodes += 1,
                _ => {
                    offline_nodes += 1;
                    offline_node_last_seen.insert(node_id.clone(), last_seen_at.clone());
                    urgent_items.push(json!({
                        "kind": "node_offline",
                        "severity": "high",
                        "node_id": node_id,
                        "node_name": effective_name,
                        "title": format!("节点 {} 离线或长期未上报", effective_name),
                        "timestamp": last_seen_at,
                        "target_type": "node",
                        "target_id": node_id,
                    }));
                }
            }
            let features: Vec<String> = serde_json::from_str(&features_json).unwrap_or_default();
            scoped_nodes.insert(node_id.clone());
            node_rows.push((
                node_id,
                effective_name,
                agent_version,
                last_seen_at,
                health_status.to_string(),
                group_name,
                features.len(),
                policy_revision,
            ));
        }

        // Gather findings in window & totals for pending risk + trend buckets + cross-node correlation.
        let mut f_stmt = connection.prepare(
            "SELECT id, node_id, rule_id, title, severity, category, subject, timestamp, evidence_json
             FROM findings
             ORDER BY timestamp DESC",
        )?;
        let f_rows = f_stmt.query_map([], |r| {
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
        })?;
        let node_label_map: BTreeMap<String, String> = node_rows
            .iter()
            .map(|r| (r.0.clone(), r.1.clone()))
            .collect();

        let mut pending_high = 0_i64;
        let mut pending_total = 0_i64;
        let mut pending_group_keys = BTreeSet::<String>::new();
        let mut window_attacks = 0_i64;
        let mut per_node_pending: BTreeMap<String, (i64, i64)> = BTreeMap::new();
        let mut bucket_map: BTreeMap<(i64, String), [i64; 5]> = BTreeMap::new();
        let mut recent_events = Vec::new();
        let mut suspicious_offline_triggered = BTreeSet::<String>::new();
        let mut cross_node_key_fps: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>, String)> =
            BTreeMap::new();
        let mut cross_node_high_ips: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>, String)> =
            BTreeMap::new();
        let by_hour = hours <= 48;

        for row in f_rows {
            let (id, node_id, rule_id, title, severity, category, subject, timestamp, evidence_json) =
                row?;
            if !scoped_nodes.contains(&node_id) {
                continue;
            }
            let state = review_states
                .get(&("finding".to_string(), id.clone()))
                .cloned()
                .unwrap_or_else(|| "needs_review".to_string());
            let unresolved = is_unresolved_state(&state);
            let rank = sev_rank(&severity);
            if unresolved && rank >= 3 {
                if let Some(last_seen) = offline_node_last_seen.get(&node_id) {
                    if is_suspicious_pre_offline_event(&rule_id, rank, &timestamp, last_seen) {
                        suspicious_offline_triggered.insert(node_id.clone());
                    }
                }
            }
            if timestamp >= cutoff {
                collect_cross_node_signals(
                    &node_id,
                    &rule_id,
                    rank,
                    &timestamp,
                    &evidence_json,
                    &mut cross_node_key_fps,
                    &mut cross_node_high_ips,
                );
            }
            if unresolved {
                pending_total += 1;
                pending_group_keys.insert(format!("{node_id}||{rule_id}||{subject}"));
                let entry = per_node_pending.entry(node_id.clone()).or_insert((0, 0));
                entry.0 += 1;
                if rank >= 3 {
                    entry.1 += 1;
                    pending_high += 1;
                }
            }
            if timestamp >= cutoff {
                window_attacks += 1;
                let bucket_key = crate::timezone::bucket_for_timestamp(
                    &timestamp,
                    display_timezone,
                    by_hour,
                    default_timezone,
                )
                .unwrap_or_else(|| {
                    let fallback = if by_hour {
                        timestamp.get(..13).unwrap_or(&timestamp).to_string() + ":00"
                    } else {
                        timestamp.get(..10).unwrap_or(&timestamp).to_string()
                    };
                    (0, fallback)
                });
                let counts = bucket_map.entry(bucket_key).or_insert([0; 5]);
                counts[0] += 1;
                match rank {
                    4 => counts[1] += 1,
                    3 => counts[2] += 1,
                    2 => counts[3] += 1,
                    _ => counts[4] += 1,
                }
            }
            let node_name = node_label_map
                .get(&node_id)
                .cloned()
                .unwrap_or_else(|| node_id.clone());
            if unresolved
                && (rank >= 3
                    || category == "ssh"
                    || rule_id.contains("KEY")
                    || rule_id.contains("UID"))
                && urgent_items.len() < 12
            {
                urgent_items.push(json!({
                    "kind": "finding",
                    "severity": severity.to_ascii_lowercase(),
                    "node_id": node_id,
                    "node_name": node_name,
                    "title": title,
                    "rule_id": rule_id,
                    "timestamp": timestamp,
                    "target_type": "finding",
                    "target_id": id,
                }));
            }
            if recent_events.len() < 12 {
                recent_events.push(json!({
                    "id": id,
                    "target_type": "finding",
                    "node_id": node_id,
                    "node_name": node_name,
                    "rule_id": rule_id,
                    "title": title,
                    "severity": severity.to_ascii_lowercase(),
                    "category": category,
                    "subject": subject,
                    "timestamp": timestamp,
                    "status": state,
                }));
            }
        }

        // Include unresolved baseline_drifts & incidents in pending_total / pending_groups / pending_high
        // so sidebar & overview counts match /api/v2/events/groups 1:1.
        {
            let mut d_stmt = connection.prepare(
                "SELECT id, node_id, rule_id, severity, subject, timestamp FROM baseline_drifts",
            )?;
            for row in d_stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                ))
            })? {
                let (id, node_id, rule_id, severity, subject, timestamp) = row?;
                if !scoped_nodes.contains(&node_id) {
                    continue;
                }
                let state = review_states
                    .get(&("baseline_drift".to_string(), id.clone()))
                    .map(String::as_str)
                    .unwrap_or("needs_review");
                if is_unresolved_state(state) {
                    pending_total += 1;
                    pending_group_keys.insert(format!("{node_id}||{rule_id}||{subject}"));
                    let rank = sev_rank(&severity);
                    let entry = per_node_pending.entry(node_id.clone()).or_insert((0, 0));
                    entry.0 += 1;
                    if rank >= 3 {
                        entry.1 += 1;
                        pending_high += 1;
                        if urgent_items.len() < 12 {
                            let node_name = node_label_map
                                .get(&node_id)
                                .cloned()
                                .unwrap_or_else(|| node_id.clone());
                            urgent_items.push(json!({
                                "kind": "baseline_drift",
                                "severity": severity.to_ascii_lowercase(),
                                "node_id": node_id,
                                "node_name": node_name,
                                "title": format!("基线变更 ({rule_id})"),
                                "rule_id": rule_id,
                                "timestamp": timestamp,
                                "target_type": "baseline_drift",
                                "target_id": id,
                            }));
                        }
                    }
                }
            }
        }
        {
            let mut i_stmt = connection.prepare(
                "SELECT id, node_id, severity, title, last_seen FROM incidents",
            )?;
            for row in i_stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })? {
                let (id, node_id, severity, title, timestamp) = row?;
                if !scoped_nodes.contains(&node_id) {
                    continue;
                }
                let state = review_states
                    .get(&("incident".to_string(), id.clone()))
                    .map(String::as_str)
                    .unwrap_or("needs_review");
                if is_unresolved_state(state) {
                    pending_total += 1;
                    pending_group_keys.insert(format!("{node_id}||INCIDENT||{title}"));
                    let rank = sev_rank(&severity);
                    let entry = per_node_pending.entry(node_id.clone()).or_insert((0, 0));
                    entry.0 += 1;
                    if rank >= 3 {
                        entry.1 += 1;
                        pending_high += 1;
                        if urgent_items.len() < 12 {
                            let node_name = node_label_map
                                .get(&node_id)
                                .cloned()
                                .unwrap_or_else(|| node_id.clone());
                            urgent_items.push(json!({
                                "kind": "incident",
                                "severity": severity.to_ascii_lowercase(),
                                "node_id": node_id,
                                "node_name": node_name,
                                "title": title,
                                "rule_id": "INCIDENT",
                                "timestamp": timestamp,
                                "target_type": "incident",
                                "target_id": id,
                            }));
                        }
                    }
                }
            }
        }

        // Active bans + unique blocked/observed sources
        let mut b_stmt = connection.prepare(
            "SELECT node_id, ip, rule_id, blocked_at, expires_at FROM active_blocks WHERE expired = 0",
        )?;
        let mut active_bans = 0_i64;
        for row in b_stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })? {
            let (node_id, ip, rule_id, blocked_at) = row?;
            if scoped_nodes.contains(&node_id) {
                active_bans += 1;
                if blocked_at >= cutoff {
                    record_cross_node_public_ip(
                        &node_id,
                        &rule_id,
                        &blocked_at,
                        &ip,
                        &mut cross_node_high_ips,
                    );
                }
            }
        }

        let mut p_stmt = connection.prepare(
            "SELECT node_id, source_ip, block_status, seen_count, last_seen FROM probe_sources",
        )?;
        let mut unique_ips = BTreeSet::new();
        let mut blocked_sources = 0_i64;
        for row in p_stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, String>(4)?,
            ))
        })? {
            let (node_id, source_ip, block_status, seen_count, last_seen) = row?;
            if !scoped_nodes.contains(&node_id) {
                continue;
            }
            if last_seen >= cutoff {
                unique_ips.insert(source_ip.clone());
                if block_status != "observed" || seen_count >= 5 {
                    record_cross_node_public_ip(
                        &node_id,
                        "PROBE-MULTI",
                        &last_seen,
                        &source_ip,
                        &mut cross_node_high_ips,
                    );
                }
            }
            if block_status != "observed" {
                blocked_sources += 1;
            }
        }

        // Latest heartbeat & collector errors
        let mut hb_stmt = connection.prepare(
            "SELECT node_id, received_at, scan_json FROM heartbeats ORDER BY received_at DESC LIMIT 64",
        )?;
        let mut latest_heartbeat: Option<String> = None;
        let mut collector_errors = 0_i64;
        for row in hb_stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })? {
            let (node_id, received_at, scan_json) = row?;
            if !scoped_nodes.contains(&node_id) {
                continue;
            }
            if latest_heartbeat.is_none() {
                latest_heartbeat = Some(received_at);
            }
            if let Ok(scan_val) = serde_json::from_str::<Value>(&scan_json) {
                collector_errors += scan_val["collector_errors"].as_i64().unwrap_or(0);
            }
        }

        let trends: Vec<Value> = bucket_map
            .into_iter()
            .map(|((_, bucket), counts)| {
                json!({
                    "bucket": bucket,
                    "total": counts[0],
                    "critical": counts[1],
                    "high": counts[2],
                    "medium": counts[3],
                    "low": counts[4],
                })
            })
            .collect();

        let mut node_rankings: Vec<Value> = node_rows
            .into_iter()
            .map(
                |(
                    node_id,
                    name,
                    version,
                    last_seen,
                    status,
                    group_name,
                    feature_count,
                    policy_rev,
                )| {
                    let (pending, high) = per_node_pending.get(&node_id).copied().unwrap_or((0, 0));
                    json!({
                        "node_id": node_id,
                        "node_name": name,
                        "agent_version": version,
                        "last_seen_at": last_seen,
                        "status": status,
                        "group_name": group_name,
                        "pending_count": pending,
                        "high_count": high,
                        "enabled_features_count": feature_count,
                        "policy_revision": policy_rev,
                    })
                },
            )
            .collect();
        node_rankings.sort_by(|a, b| {
            let ah = a["high_count"].as_i64().unwrap_or(0);
            let bh = b["high_count"].as_i64().unwrap_or(0);
            let ap = a["pending_count"].as_i64().unwrap_or(0);
            let bp = b["pending_count"].as_i64().unwrap_or(0);
            bh.cmp(&ah).then_with(|| bp.cmp(&ap))
        });

        // Upgrade offline urgent items when high/critical alerts preceded node silence.
        for item in &mut urgent_items {
            if item["kind"].as_str() == Some("node_offline") {
                if let Some(nid) = item["node_id"].as_str() {
                    if suspicious_offline_triggered.contains(nid) {
                        suspicious_offline_nodes += 1;
                        let nname = item["node_name"].as_str().unwrap_or(nid).to_string();
                        item["kind"] = json!("suspicious_offline");
                        item["severity"] = json!("critical");
                        item["title"] = json!(format!(
                            "节点 {} 疑似遭入侵后失联（离线前存在高危/严重告警）",
                            nname
                        ));
                    }
                }
            }
        }
        urgent_items.sort_by(|a, b| {
            let ar = sev_rank(a["severity"].as_str().unwrap_or("info"));
            let br = sev_rank(b["severity"].as_str().unwrap_or("info"));
            let at = a["timestamp"].as_str().unwrap_or("");
            let bt = b["timestamp"].as_str().unwrap_or("");
            br.cmp(&ar).then_with(|| bt.cmp(at))
        });

        let cross_node_correlations = build_cross_node_correlations(
            &cross_node_key_fps,
            &cross_node_high_ips,
            &node_label_map,
        );

        let pending_groups = pending_group_keys.len() as i64;
        let total_nodes = scoped_nodes.len() as i64;
        let mut resp = json!({
            "range": range,
            "display_timezone": display_timezone,
            "cards": {
                "pending_high": pending_high,
                "pending_total": pending_total,
                "pending_groups": pending_groups,
                "online_nodes": online_nodes,
                "stale_nodes": stale_nodes,
                "offline_nodes": offline_nodes,
                "suspicious_offline_nodes": suspicious_offline_nodes,
                "total_nodes": total_nodes,
                "today_attacks": window_attacks,
                "unique_sources": unique_ips.len(),
                "active_bans": active_bans,
            },
            "urgent_items": urgent_items,
            "trends": trends,
            "node_rankings": node_rankings,
            "recent_events": recent_events,
            "source_stats": {
                "unique_sources": unique_ips.len(),
                "blocked_sources": blocked_sources,
                "active_bans": active_bans,
            },
            "center_health": {
                "latest_heartbeat_at": latest_heartbeat,
                "collector_errors": collector_errors,
                "db_size_bytes": db_bytes,
                "wal_size_bytes": wal_bytes,
                "updated_at": now.to_rfc3339(),
            }
        });
        // Private authenticated v2 API preserves raw IPs for admin investigation & AI forensics.
        resp["cross_node_correlations"] = json!(cross_node_correlations);
        Ok(resp)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn nodes_v2_list(
        &self,
        q: Option<&str>,
        status_filter: Option<&str>,
        group_id_filter: Option<&str>,
        allowed_nodes: Option<&[String]>,
        limit: usize,
        offset: usize,
        in_grace_window: bool,
    ) -> Result<(Vec<Value>, i64), PanelApiError> {
        let now = Utc::now();
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let review_states = Self::latest_review_state_map(&connection)?;

        let mut pending_by_node: BTreeMap<String, i64> = BTreeMap::new();
        {
            let mut f_stmt = connection.prepare("SELECT id, node_id FROM findings")?;
            for row in f_stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
                let (id, node_id) = row?;
                let state = review_states
                    .get(&("finding".to_string(), id))
                    .map(String::as_str)
                    .unwrap_or("needs_review");
                if is_unresolved_state(state) {
                    *pending_by_node.entry(node_id).or_insert(0) += 1;
                }
            }
        }
        {
            let mut d_stmt = connection.prepare("SELECT id, node_id FROM baseline_drifts")?;
            for row in d_stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
                let (id, node_id) = row?;
                let state = review_states
                    .get(&("baseline_drift".to_string(), id))
                    .map(String::as_str)
                    .unwrap_or("needs_review");
                if is_unresolved_state(state) {
                    *pending_by_node.entry(node_id).or_insert(0) += 1;
                }
            }
        }
        {
            let mut i_stmt = connection.prepare("SELECT id, node_id FROM incidents")?;
            for row in i_stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
                let (id, node_id) = row?;
                let state = review_states
                    .get(&("incident".to_string(), id))
                    .map(String::as_str)
                    .unwrap_or("needs_review");
                if is_unresolved_state(state) {
                    *pending_by_node.entry(node_id).or_insert(0) += 1;
                }
            }
        }

        let mut stmt = connection.prepare(
            "SELECT n.node_id, n.node_name, n.hostname, n.agent_version, n.privacy_mode,
                    n.enabled_features_json, n.metrics_json, n.storage_json, n.last_seen_at,
                    COALESCE(m.display_name, ''), m.group_id, COALESCE(g.name, ''),
                    COALESCE(m.tags_json, '[]'), COALESCE(m.status, 'active'),
                    COALESCE(m.remote_control_enabled, 0),
                    COALESCE(pr.revision, COALESCE(m.policy_revision, 0)),
                    COALESCE(pr.state, 'unconfigured'),
                    COALESCE(m.os_info_json, '{}'),
                    COALESCE(m.clock_skew_seconds, 0),
                    m.enrolled_at,
                    COALESCE(m.capabilities_json, '{}')
             FROM nodes n
             LEFT JOIN node_meta m ON m.node_id = n.node_id
             LEFT JOIN node_groups g ON g.id = m.group_id
             LEFT JOIN policy_results pr ON pr.node_id = n.node_id
             ORDER BY LOWER(COALESCE(NULLIF(TRIM(m.display_name), ''), n.node_name)) ASC, n.node_id ASC",
        )?;

        let q_norm = q.map(|s| s.trim().to_ascii_lowercase()).unwrap_or_default();
        let st_norm = status_filter
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let mut items = Vec::new();
        for row in stmt.query_map([], |r| {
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
                r.get::<_, Option<String>>(10)?,
                r.get::<_, String>(11)?,
                r.get::<_, String>(12)?,
                r.get::<_, String>(13)?,
                r.get::<_, i64>(14)?,
                r.get::<_, i64>(15)?,
                r.get::<_, String>(16)?,
                r.get::<_, String>(17)?,
                r.get::<_, i64>(18)?,
                r.get::<_, Option<String>>(19)?,
                r.get::<_, String>(20)?,
            ))
        })? {
            let (
                node_id,
                node_name,
                hostname,
                agent_version,
                privacy_mode,
                features_json,
                metrics_json,
                storage_json,
                last_seen_at,
                display_name,
                group_id,
                group_name,
                tags_json,
                meta_status,
                remote_control_enabled,
                policy_revision,
                policy_state,
                os_info_json,
                clock_skew_seconds,
                enrolled_at,
                capabilities_json,
            ) = row?;
            if !scope_contains(allowed_nodes, &node_id) {
                continue;
            }
            if let Some(gf) = group_id_filter.filter(|s| !s.trim().is_empty()) {
                if group_id.as_deref() != Some(gf) {
                    continue;
                }
            }
            let liveness_policy = crate::liveness_v2::load_liveness_policy(&connection);
            let last_seen_val = Value::String(last_seen_at.clone());
            let live_status = if meta_status == "archived" || meta_status == "revoked" {
                "archived"
            } else {
                crate::liveness_v2::classify_node_liveness_status(
                    &node_name,
                    &agent_version,
                    Some(&last_seen_val),
                    now,
                    &liveness_policy,
                    in_grace_window,
                )
            };
            if st_norm.is_empty() || st_norm == "all" {
                if live_status == "archived" {
                    continue;
                }
            } else if st_norm != "all_including_archived" && live_status != st_norm {
                continue;
            }
            let effective_name = if display_name.is_empty() {
                node_name.clone()
            } else {
                display_name.clone()
            };
            if !q_norm.is_empty()
                && !effective_name.to_ascii_lowercase().contains(&q_norm)
                && !node_id.to_ascii_lowercase().contains(&q_norm)
                && !hostname.to_ascii_lowercase().contains(&q_norm)
                && !group_name.to_ascii_lowercase().contains(&q_norm)
            {
                continue;
            }
            let features: Value =
                serde_json::from_str(&features_json).unwrap_or_else(|_| json!([]));
            let metrics: Value = serde_json::from_str(&metrics_json).unwrap_or_else(|_| json!({}));
            let storage: Value = serde_json::from_str(&storage_json).unwrap_or_else(|_| json!({}));
            let tags: Value = serde_json::from_str(&tags_json).unwrap_or_else(|_| json!([]));
            let os_info: Value = serde_json::from_str(&os_info_json).unwrap_or_else(|_| json!({}));
            let capabilities: Value =
                serde_json::from_str(&capabilities_json).unwrap_or_else(|_| json!({}));
            let host_control = capabilities
                .get("host_control")
                .cloned()
                .unwrap_or(Value::Null);
            let val = json!({
                "node_id": node_id,
                "node_name": effective_name,
                "raw_node_name": node_name,
                "hostname": hostname,
                "agent_version": agent_version,
                "privacy_mode": privacy_mode,
                "status": live_status,
                "meta_status": meta_status,
                "last_seen_at": last_seen_at,
                "group_id": group_id,
                "group_name": group_name,
                "tags": tags,
                "enabled_features": features,
                "metrics": metrics,
                "storage": storage,
                "os_info": os_info,
                "host_control": host_control,
                "pending_risks": pending_by_node.get(&node_id).copied().unwrap_or(0),
                "remote_control_enabled": remote_control_enabled != 0,
                "policy_revision": policy_revision,
                "policy_state": policy_state,
                "clock_skew_seconds": clock_skew_seconds,
                "enrolled_at": enrolled_at,
            });
            items.push(val);
        }
        let total = items.len() as i64;
        let start = offset.min(items.len());
        let end = (start + limit).min(items.len());
        Ok((items[start..end].to_vec(), total))
    }

    pub(super) async fn node_v2_detail(
        &self,
        id_or_name: &str,
        allowed_nodes: Option<&[String]>,
        in_grace_window: bool,
    ) -> Result<Value, PanelApiError> {
        let now = Utc::now();
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        struct NodeCoreRow {
            node_id: String,
            node_name: String,
            hostname: String,
            agent_version: String,
            privacy_mode: String,
            features_json: String,
            storage_json: String,
            metrics_json: String,
            last_seen_at: String,
        }
        let row: Option<NodeCoreRow> = connection
            .query_row(
                "SELECT node_id, node_name, hostname, agent_version, privacy_mode,
                        enabled_features_json, storage_json, metrics_json, last_seen_at
                 FROM nodes
                 WHERE node_id = ?1 OR node_name = ?1
                 ORDER BY last_seen_at DESC LIMIT 1",
                params![id_or_name],
                |r| {
                    Ok(NodeCoreRow {
                        node_id: r.get(0)?,
                        node_name: r.get(1)?,
                        hostname: r.get(2)?,
                        agent_version: r.get(3)?,
                        privacy_mode: r.get(4)?,
                        features_json: r.get(5)?,
                        storage_json: r.get(6)?,
                        metrics_json: r.get(7)?,
                        last_seen_at: r.get(8)?,
                    })
                },
            )
            .optional()?;
        let Some(core) = row else {
            return Err(PanelApiError::new(StatusCode::NOT_FOUND, "node_not_found"));
        };
        let (
            node_id,
            node_name,
            hostname,
            agent_version,
            privacy_mode,
            features_json,
            storage_json,
            metrics_json,
            last_seen_at,
        ) = (
            core.node_id,
            core.node_name,
            core.hostname,
            core.agent_version,
            core.privacy_mode,
            core.features_json,
            core.storage_json,
            core.metrics_json,
            core.last_seen_at,
        );
        if !scope_contains(allowed_nodes, &node_id) {
            return Err(PanelApiError::new(
                StatusCode::FORBIDDEN,
                "forbidden_node_scope",
            ));
        }

        struct NodeMetaRow {
            display_name: String,
            group_id: Option<String>,
            group_name: String,
            tags_json: String,
            meta_status: String,
            remote_control_enabled: i64,
            max_ban_seconds: i64,
            capabilities_json: String,
            os_info_json: String,
            clock_skew_seconds: i64,
            enrolled_at: Option<String>,
        }
        let meta_row: Option<NodeMetaRow> = connection
            .query_row(
                "SELECT COALESCE(m.display_name, ''), m.group_id, COALESCE(g.name, ''),
                        COALESCE(m.tags_json, '[]'), COALESCE(m.status, 'active'),
                        COALESCE(m.remote_control_enabled, 0), COALESCE(m.max_ban_seconds, 86400),
                        COALESCE(m.capabilities_json, '{}'), COALESCE(m.os_info_json, '{}'),
                        COALESCE(m.clock_skew_seconds, 0), m.enrolled_at
                 FROM node_meta m
                 LEFT JOIN node_groups g ON g.id = m.group_id
                 WHERE m.node_id = ?1",
                params![node_id],
                |r| {
                    Ok(NodeMetaRow {
                        display_name: r.get(0)?,
                        group_id: r.get(1)?,
                        group_name: r.get(2)?,
                        tags_json: r.get(3)?,
                        meta_status: r.get(4)?,
                        remote_control_enabled: r.get(5)?,
                        max_ban_seconds: r.get(6)?,
                        capabilities_json: r.get(7)?,
                        os_info_json: r.get(8)?,
                        clock_skew_seconds: r.get(9)?,
                        enrolled_at: r.get(10)?,
                    })
                },
            )
            .optional()?;

        let (
            display_name,
            group_id,
            group_name,
            tags_json,
            meta_status,
            remote_control_enabled,
            max_ban_seconds,
            capabilities_json,
            os_info_json,
            clock_skew_seconds,
            enrolled_at,
        ) = match meta_row {
            Some(m) => (
                m.display_name,
                m.group_id,
                m.group_name,
                m.tags_json,
                m.meta_status,
                m.remote_control_enabled,
                m.max_ban_seconds,
                m.capabilities_json,
                m.os_info_json,
                m.clock_skew_seconds,
                m.enrolled_at,
            ),
            None => (
                String::new(),
                None,
                String::new(),
                "[]".to_string(),
                "active".to_string(),
                0,
                86400,
                "{}".to_string(),
                "{}".to_string(),
                0,
                None,
            ),
        };
        let liveness_policy = crate::liveness_v2::load_liveness_policy(&connection);
        let last_seen_val = Value::String(last_seen_at.clone());
        let live_status = if meta_status == "archived" || meta_status == "revoked" {
            "archived"
        } else {
            crate::liveness_v2::classify_node_liveness_status(
                &node_name,
                &agent_version,
                Some(&last_seen_val),
                now,
                &liveness_policy,
                in_grace_window,
            )
        };
        let effective_name = if display_name.is_empty() {
            node_name.clone()
        } else {
            display_name
        };

        let review_states = Self::latest_review_state_map(&connection)?;
        let mut f_stmt = connection.prepare(
            "SELECT id, rule_id, title, severity, confidence, category, subject, timestamp, evidence_json
             FROM findings WHERE node_id = ?1 ORDER BY timestamp DESC LIMIT 120",
        )?;
        let mut ssh_events = Vec::new();
        let mut account_events = Vec::new();
        let mut integrity_events = Vec::new();
        let mut persistence_events = Vec::new();
        let mut process_events = Vec::new();
        let mut network_events = Vec::new();
        let mut process_network_events = Vec::new();
        let mut recent_events = Vec::new();

        for item in f_stmt.query_map(params![node_id], |r| {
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
        })? {
            let (
                id,
                rule_id,
                title,
                severity,
                confidence,
                category,
                subject,
                timestamp,
                evidence_json,
            ) = item?;
            let state = review_states
                .get(&("finding".to_string(), id.clone()))
                .cloned()
                .unwrap_or_else(|| "needs_review".to_string());
            let evidence: Value =
                serde_json::from_str(&evidence_json).unwrap_or_else(|_| json!([]));
            let obj = json!({
                "id": id,
                "target_type": "finding",
                "rule_id": rule_id,
                "title": title,
                "severity": severity.to_ascii_lowercase(),
                "confidence": confidence,
                "category": category,
                "subject": subject,
                "timestamp": timestamp,
                "status": state,
                "evidence": evidence,
            });
            if recent_events.len() < 30 {
                recent_events.push(obj.clone());
            }
            if host_section_matches("ssh", &category, &rule_id) {
                ssh_events.push(obj.clone());
            } else if host_section_matches("accounts", &category, &rule_id) {
                account_events.push(obj.clone());
            } else if host_section_matches("integrity", &category, &rule_id) {
                integrity_events.push(obj.clone());
            } else if host_section_matches("persistence", &category, &rule_id) {
                persistence_events.push(obj.clone());
            } else if host_section_matches("processes", &category, &rule_id) {
                process_events.push(obj.clone());
                process_network_events.push(obj);
            } else if host_section_matches("network", &category, &rule_id) {
                network_events.push(obj.clone());
                process_network_events.push(obj);
            }
        }

        // Baseline drifts for integrity/persistence tabs
        let mut d_stmt = connection.prepare(
            "SELECT id, rule_id, category, severity, subject, timestamp, tier, reasons_json
             FROM baseline_drifts WHERE node_id = ?1 ORDER BY timestamp DESC LIMIT 60",
        )?;
        let mut baseline_drifts = Vec::new();
        for item in d_stmt.query_map(params![node_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
            ))
        })? {
            let (id, rule_id, category, severity, subject, timestamp, tier, reasons_json) = item?;
            let state = review_states
                .get(&("baseline_drift".to_string(), id.clone()))
                .cloned()
                .unwrap_or_else(|| "needs_review".to_string());
            let reasons: Value = serde_json::from_str(&reasons_json).unwrap_or_else(|_| json!([]));
            baseline_drifts.push(json!({
                "id": id,
                "target_type": "baseline_drift",
                "rule_id": rule_id,
                "category": category,
                "severity": severity.to_ascii_lowercase(),
                "subject": subject,
                "timestamp": timestamp,
                "tier": tier,
                "status": state,
                "reasons": reasons,
            }));
        }

        // Active & recent blocks
        let mut b_stmt = connection.prepare(
            "SELECT id, ip, rule_id, reason, backend, blocked_at, expires_at, expired, firewall_present
             FROM active_blocks WHERE node_id = ?1 ORDER BY blocked_at DESC LIMIT 80",
        )?;
        let mut blocks = Vec::new();
        for item in b_stmt.query_map(params![node_id], |r| {
            let reason_raw: String = r.get(3)?;
            Ok(json!({
                "id": r.get::<_, String>(0)?,
                "ip": r.get::<_, String>(1)?,
                "rule_id": r.get::<_, String>(2)?,
                "reason": reason_raw,
                "backend": r.get::<_, String>(4)?,
                "blocked_at": r.get::<_, String>(5)?,
                "expires_at": r.get::<_, Option<String>>(6)?,
                "expired": r.get::<_, i64>(7)? != 0,
                "firewall_present": r.get::<_, Option<i64>>(8)?.map(|v| v != 0),
            }))
        })? {
            blocks.push(item?);
        }

        // Latest heartbeat summary
        let hb_row: Option<(String, String)> = connection
            .query_row(
                "SELECT received_at, scan_json FROM heartbeats WHERE node_id = ?1 ORDER BY received_at DESC LIMIT 1",
                params![node_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let latest_scan = hb_row
            .as_ref()
            .and_then(|(_, txt)| serde_json::from_str::<Value>(txt).ok());

        // Policy application result
        let policy_row: Option<Value> = connection
            .query_row(
                "SELECT policy_id, revision, digest, state, reason, applied_at, updated_at
                 FROM policy_results WHERE node_id = ?1",
                params![node_id],
                |r| {
                    Ok(json!({
                        "policy_id": r.get::<_, String>(0)?,
                        "revision": r.get::<_, i64>(1)?,
                        "digest": r.get::<_, String>(2)?,
                        "state": r.get::<_, String>(3)?,
                        "reason": r.get::<_, String>(4)?,
                        "applied_at": r.get::<_, String>(5)?,
                        "updated_at": r.get::<_, String>(6)?,
                    }))
                },
            )
            .optional()?;

        // Check results on this node
        let mut c_stmt = connection.prepare(
            "SELECT check_id, title, category, severity, status, evidence_summary, remediation, checked_at
             FROM check_results WHERE node_id = ?1 ORDER BY status ASC, severity DESC",
        )?;
        let mut checks = Vec::new();
        for item in c_stmt.query_map(params![node_id], |r| {
            Ok(json!({
                "check_id": r.get::<_, String>(0)?,
                "title": r.get::<_, String>(1)?,
                "category": r.get::<_, String>(2)?,
                "severity": r.get::<_, String>(3)?,
                "status": r.get::<_, String>(4)?,
                "evidence_summary": r.get::<_, String>(5)?,
                "remediation": r.get::<_, String>(6)?,
                "checked_at": r.get::<_, String>(7)?,
            }))
        })? {
            checks.push(item?);
        }

        let capabilities_json_val: Value =
            serde_json::from_str(&capabilities_json).unwrap_or_else(|_| json!({}));
        let rescue_ips_preserved = capabilities_json_val
            .get("remote_control_rescue_ips")
            .cloned();
        let mut result = json!({
            "node": {
                "node_id": node_id,
                "node_name": effective_name,
                "raw_node_name": node_name,
                "hostname": hostname,
                "agent_version": agent_version,
                "privacy_mode": privacy_mode,
                "status": live_status,
                "meta_status": meta_status,
                "last_seen_at": last_seen_at,
                "group_id": group_id,
                "group_name": group_name,
                "tags": serde_json::from_str::<Value>(&tags_json).unwrap_or_else(|_| json!([])),
                "enabled_features": serde_json::from_str::<Value>(&features_json).unwrap_or_else(|_| json!([])),
                "capabilities": capabilities_json_val,
                "os_info": serde_json::from_str::<Value>(&os_info_json).unwrap_or_else(|_| json!({})),
                "metrics": serde_json::from_str::<Value>(&metrics_json).unwrap_or_else(|_| json!({})),
                "storage": serde_json::from_str::<Value>(&storage_json).unwrap_or_else(|_| json!({})),
                "remote_control_enabled": remote_control_enabled != 0,
                "max_ban_seconds": max_ban_seconds,
                "clock_skew_seconds": clock_skew_seconds,
                "enrolled_at": enrolled_at,
            },
            "latest_scan": latest_scan,
            "policy_state": policy_row,
            "recent_events": recent_events,
            "ssh_events": ssh_events,
            "account_events": account_events,
            "integrity_events": integrity_events,
            "persistence_events": persistence_events,
            "process_events": process_events,
            "network_events": network_events,
            "process_network_events": process_network_events,
            "baseline_drifts": baseline_drifts,
            "blocks": [],
            "checks": checks,
        });
        if let Some(obj) = result.as_object_mut() {
            obj.insert("blocks".to_string(), Value::Array(blocks));
        }
        if let (Some(rescue), Some(caps)) = (
            rescue_ips_preserved,
            result
                .get_mut("node")
                .and_then(|n| n.get_mut("capabilities"))
                .and_then(|c| c.as_object_mut()),
        ) {
            caps.insert("remote_control_rescue_ips".to_string(), rescue);
        }
        Ok(result)
    }

    pub(super) async fn node_v2_update(
        &self,
        id_or_name: &str,
        display_name: Option<String>,
        group_id: Option<Option<String>>,
        tags: Option<Vec<String>>,
        archived: Option<bool>,
    ) -> Result<Value, PanelApiError> {
        let now = Utc::now().to_rfc3339();
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let node_id: Option<String> = connection
            .query_row(
                "SELECT node_id FROM nodes WHERE node_id = ?1 OR node_name = ?1 ORDER BY last_seen_at DESC LIMIT 1",
                params![id_or_name],
                |r| r.get(0),
            )
            .optional()?;
        let Some(node_id) = node_id else {
            return Err(PanelApiError::new(StatusCode::NOT_FOUND, "node_not_found"));
        };
        if let Some(Some(ref gid)) = group_id {
            let exists: Option<String> = connection
                .query_row(
                    "SELECT id FROM node_groups WHERE id = ?1",
                    params![gid],
                    |r| r.get(0),
                )
                .optional()?;
            if exists.is_none() {
                return Err(PanelApiError::new(
                    StatusCode::BAD_REQUEST,
                    "group_not_found",
                ));
            }
        }
        connection.execute(
            "INSERT INTO node_meta (node_id, updated_at) VALUES (?1, ?2) ON CONFLICT(node_id) DO NOTHING",
            params![node_id, now],
        )?;
        if let Some(name) = display_name {
            let clean: String = name.trim().chars().take(64).collect();
            connection.execute(
                "UPDATE node_meta SET display_name = ?1, updated_at = ?2 WHERE node_id = ?3",
                params![clean, now, node_id],
            )?;
        }
        if let Some(gid_opt) = group_id {
            connection.execute(
                "UPDATE node_meta SET group_id = ?1, updated_at = ?2 WHERE node_id = ?3",
                params![gid_opt, now, node_id],
            )?;
        }
        if let Some(tag_list) = tags {
            let clean_tags: Vec<String> = tag_list
                .into_iter()
                .map(|t| t.trim().chars().take(32).collect::<String>())
                .filter(|t| !t.is_empty())
                .take(12)
                .collect();
            let serialized =
                serde_json::to_string(&clean_tags).unwrap_or_else(|_| "[]".to_string());
            connection.execute(
                "UPDATE node_meta SET tags_json = ?1, updated_at = ?2 WHERE node_id = ?3",
                params![serialized, now, node_id],
            )?;
        }
        if let Some(arch) = archived {
            let status = if arch { "archived" } else { "active" };
            let archived_at = if arch { Some(now.clone()) } else { None };
            connection.execute(
                "UPDATE node_meta SET status = ?1, archived_at = ?2, updated_at = ?3 WHERE node_id = ?4",
                params![status, archived_at, now, node_id],
            )?;
        }
        Ok(json!({ "ok": true, "node_id": node_id }))
    }

    /// Gracefully decommission (take offline) a node from the active fleet:
    /// marks `node_meta` as offlined/archived (or `revoked` when credentials are revoked),
    /// cancels queued commands, and clears live network/process snapshots so it disappears
    /// from active monitoring and offline alerts while preserving audit history.
    pub(super) async fn node_v2_decommission(
        &self,
        id_or_name: &str,
        revoke_credentials: bool,
    ) -> Result<Value, PanelApiError> {
        let now = Utc::now().to_rfc3339();
        let mut connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let tx = connection.transaction()?;
        let row: Option<(String, String)> = tx
            .query_row(
                "SELECT n.node_id, COALESCE(NULLIF(m.display_name, ''), n.node_name)
                 FROM nodes n
                 LEFT JOIN node_meta m ON m.node_id = n.node_id
                 WHERE n.node_id = ?1 OR n.node_name = ?1
                 ORDER BY n.last_seen_at DESC LIMIT 1",
                params![id_or_name],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((node_id, node_name)) = row else {
            return Err(PanelApiError::new(StatusCode::NOT_FOUND, "node_not_found"));
        };

        let meta_status = if revoke_credentials {
            "revoked"
        } else {
            "archived"
        };
        tx.execute(
            "INSERT INTO node_meta (node_id, status, archived_at, updated_at)
             VALUES (?1, ?2, ?3, ?3)
             ON CONFLICT(node_id) DO UPDATE SET
               status = excluded.status,
               archived_at = excluded.archived_at,
               updated_at = excluded.updated_at",
            params![node_id, meta_status, now],
        )?;
        let revoked_creds = if revoke_credentials {
            tx.execute(
                "UPDATE node_credentials SET status = 'revoked', revoked_at = ?1
                 WHERE node_id = ?2 AND status != 'revoked'",
                params![now, node_id],
            )?
        } else {
            0
        };
        let canceled_cmds = tx.execute(
            "UPDATE commands SET state = 'canceled', updated_at = ?1
             WHERE node_id = ?2 AND state IN ('queued', 'delivered')",
            params![now, node_id],
        )?;
        let _ = tx.execute(
            "DELETE FROM node_live_network WHERE node_id = ?1",
            params![node_id],
        );
        let _ = tx.execute(
            "DELETE FROM node_live_processes WHERE node_id = ?1",
            params![node_id],
        );
        tx.commit()?;
        Ok(json!({
            "ok": true,
            "node_id": node_id,
            "node_name": node_name,
            "status": "archived",
            "meta_status": meta_status,
            "credentials_revoked": revoke_credentials,
            "revoked_credentials_count": revoked_creds,
            "canceled_commands_count": canceled_cmds,
        }))
    }

    /// Permanently delete a node and all of its node-scoped records from the panel database.
    pub(super) async fn node_v2_delete(&self, id_or_name: &str) -> Result<Value, PanelApiError> {
        let mut connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let tx = connection.transaction()?;
        let row: Option<(String, String)> = tx
            .query_row(
                "SELECT n.node_id, COALESCE(NULLIF(m.display_name, ''), n.node_name)
                 FROM nodes n
                 LEFT JOIN node_meta m ON m.node_id = n.node_id
                 WHERE n.node_id = ?1 OR n.node_name = ?1
                 ORDER BY n.last_seen_at DESC LIMIT 1",
                params![id_or_name],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((node_id, node_name)) = row else {
            return Err(PanelApiError::new(StatusCode::NOT_FOUND, "node_not_found"));
        };

        let _ = tx.execute(
            "DELETE FROM finding_reviews WHERE finding_id IN (SELECT id FROM findings WHERE node_id = ?1)",
            params![node_id],
        );
        let _ = tx.execute(
            "DELETE FROM command_results WHERE command_id IN (SELECT id FROM commands WHERE node_id = ?1)",
            params![node_id],
        );
        for sql in [
            "DELETE FROM event_reviews WHERE node_id = ?1",
            "DELETE FROM findings WHERE node_id = ?1",
            "DELETE FROM incidents WHERE node_id = ?1",
            "DELETE FROM baseline_drifts WHERE node_id = ?1",
            "DELETE FROM check_results WHERE node_id = ?1",
            "DELETE FROM active_blocks WHERE node_id = ?1",
            "DELETE FROM probe_sources WHERE node_id = ?1",
            "DELETE FROM heartbeats WHERE node_id = ?1",
            "DELETE FROM node_live_network WHERE node_id = ?1",
            "DELETE FROM node_live_processes WHERE node_id = ?1",
            "DELETE FROM commands WHERE node_id = ?1",
            "DELETE FROM policy_results WHERE node_id = ?1",
            "DELETE FROM node_credentials WHERE node_id = ?1",
            "DELETE FROM user_node_scopes WHERE node_id = ?1",
            "DELETE FROM ingest_nonces WHERE node_id = ?1",
            "DELETE FROM ai_bot_proposals WHERE node_id = ?1",
            "DELETE FROM ai_bot_memories WHERE node_id = ?1",
            "DELETE FROM review_suppressions WHERE node_id = ?1",
            "DELETE FROM node_meta WHERE node_id = ?1",
            "DELETE FROM nodes WHERE node_id = ?1",
        ] {
            let _ = tx.execute(sql, params![node_id]);
        }
        tx.commit()?;
        Ok(json!({
            "ok": true,
            "node_id": node_id,
            "node_name": node_name,
            "deleted": true,
        }))
    }

    pub(super) async fn groups_v2_list(
        &self,
        allowed_nodes: Option<&[String]>,
    ) -> Result<Vec<Value>, PanelApiError> {
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let mut counts: std::collections::HashMap<String, i64> = std::collections::HashMap::new();
        let mut m_stmt = connection.prepare(
            "SELECT node_id, group_id FROM node_meta WHERE status != 'archived' AND group_id IS NOT NULL",
        )?;
        for row in m_stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
            let (nid, gid) = row?;
            if scope_contains(allowed_nodes, &nid) {
                *counts.entry(gid).or_insert(0) += 1;
            }
        }
        let mut stmt = connection.prepare(
            "SELECT id, name, description, created_at, updated_at
             FROM node_groups
             ORDER BY name ASC",
        )?;
        let mut items = Vec::new();
        for row in stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
            ))
        })? {
            let (id, name, description, created_at, updated_at) = row?;
            let node_count = counts.get(&id).copied().unwrap_or(0);
            if allowed_nodes.is_some() && node_count == 0 {
                continue;
            }
            items.push(json!({
                "id": id,
                "name": name,
                "description": description,
                "created_at": created_at,
                "updated_at": updated_at,
                "node_count": node_count,
            }));
        }
        Ok(items)
    }

    pub(super) async fn groups_v2_create(
        &self,
        name: &str,
        description: &str,
    ) -> Result<Value, PanelApiError> {
        let clean_name = name.trim();
        if clean_name.is_empty() || clean_name.chars().count() > 64 {
            return Err(PanelApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_group_name",
            ));
        }
        let now = Utc::now().to_rfc3339();
        let id = Uuid::new_v4().to_string();
        let desc: String = description.trim().chars().take(240).collect();
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let exists: Option<String> = connection
            .query_row(
                "SELECT id FROM node_groups WHERE lower(name) = lower(?1)",
                params![clean_name],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_some() {
            return Err(PanelApiError::new(
                StatusCode::CONFLICT,
                "group_already_exists",
            ));
        }
        connection.execute(
            "INSERT INTO node_groups (id, name, description, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?4)",
            params![id, clean_name, desc, now],
        )?;
        Ok(json!({
            "id": id,
            "name": clean_name,
            "description": desc,
            "node_count": 0,
            "created_at": now,
            "updated_at": now,
        }))
    }

    fn archived_node_ids(connection: &rusqlite::Connection) -> Result<BTreeSet<String>, PanelApiError> {
        let mut set = BTreeSet::new();
        let mut stmt = connection.prepare(
            "SELECT node_id FROM node_meta WHERE status IN ('archived', 'revoked')",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        for id in rows.flatten() {
            set.insert(id);
        }
        Ok(set)
    }

    pub(super) async fn events_v2_list(
        &self,
        filter: &EventsV2Filter,
        allowed_nodes: Option<&[String]>,
    ) -> Result<(Vec<V2EventItem>, i64), PanelApiError> {
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let node_names = Self::node_names_map(&connection)?;
        let archived_nodes = Self::archived_node_ids(&connection)?;
        let review_states = Self::latest_review_state_map(&connection)?;
        let target_filter = filter.target_type.trim().to_ascii_lowercase();
        let sev_filter = filter
            .severity
            .as_ref()
            .map(|s| s.trim().to_ascii_lowercase());
        let cat_filter = filter
            .category
            .as_ref()
            .map(|s| s.trim().to_ascii_lowercase());
        let status_filter = filter
            .status
            .as_ref()
            .map(|s| s.trim().to_ascii_lowercase());
        let q_filter = filter.q.as_ref().map(|s| s.trim().to_ascii_lowercase());

        let mut combined = Vec::new();

        if target_filter == "all" || target_filter == "finding" {
            let mut stmt = connection.prepare(
                "SELECT id, node_id, rule_id, title, severity, confidence, category, subject, timestamp, evidence_json
                 FROM findings",
            )?;
            for row in stmt.query_map([], |r| {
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
            })? {
                let (
                    id,
                    node_id,
                    rule_id,
                    title,
                    severity,
                    confidence,
                    category,
                    subject,
                    timestamp,
                    ev_json,
                ) = row?;
                let state = review_states
                    .get(&("finding".to_string(), id.clone()))
                    .cloned()
                    .unwrap_or_else(|| "needs_review".to_string());
                let node_name = node_names
                    .get(&node_id)
                    .cloned()
                    .unwrap_or_else(|| node_id.clone());
                let evidence: Value =
                    serde_json::from_str(&ev_json).unwrap_or_else(|_| json!([]));
                combined.push(V2EventItem {
                    id,
                    target_type: "finding",
                    node_id,
                    node_name,
                    rule_id,
                    title,
                    severity: severity.to_ascii_lowercase(),
                    confidence,
                    category: category.to_ascii_lowercase(),
                    summary: subject.clone(),
                    subject,
                    timestamp,
                    state,
                    count: 1,
                    evidence,
                });
            }
        }

        if target_filter == "all" || target_filter == "incident" {
            let mut stmt = connection.prepare(
                "SELECT id, node_id, severity, score, last_seen, title, summary, payload_json
                 FROM incidents",
            )?;
            for row in stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                ))
            })? {
                let (id, node_id, severity, score, timestamp, title, summary, payload_json) = row?;
                let state = review_states
                    .get(&("incident".to_string(), id.clone()))
                    .cloned()
                    .unwrap_or_else(|| "needs_review".to_string());
                let node_name = node_names
                    .get(&node_id)
                    .cloned()
                    .unwrap_or_else(|| node_id.clone());
                let payload: Value =
                    serde_json::from_str(&payload_json).unwrap_or_else(|_| json!({}));
                let rule_id = payload["rules"]
                    .as_array()
                    .and_then(|arr| arr.first())
                    .and_then(Value::as_str)
                    .unwrap_or("INCIDENT")
                    .to_string();
                let category = payload["categories"]
                    .as_array()
                    .and_then(|arr| arr.first())
                    .and_then(Value::as_str)
                    .unwrap_or("incident")
                    .to_ascii_lowercase();
                let count = payload["finding_ids"]
                    .as_array()
                    .map(|arr| arr.len() as i64)
                    .unwrap_or(1)
                    .max(1);
                combined.push(V2EventItem {
                    id,
                    target_type: "incident",
                    node_id,
                    node_name,
                    rule_id,
                    title,
                    severity: severity.to_ascii_lowercase(),
                    confidence: format!("score:{score}"),
                    category,
                    subject: summary.clone(),
                    summary,
                    timestamp,
                    state,
                    count,
                    evidence: json!([]),
                });
            }
        }

        if target_filter == "all" || target_filter == "baseline_drift" {
            let mut stmt = connection.prepare(
                "SELECT id, node_id, rule_id, category, severity, subject, timestamp, tier, reasons_json
                 FROM baseline_drifts",
            )?;
            for row in stmt.query_map([], |r| {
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
            })? {
                let (
                    id,
                    node_id,
                    rule_id,
                    category,
                    severity,
                    subject,
                    timestamp,
                    tier,
                    reasons_json,
                ) = row?;
                let state = review_states
                    .get(&("baseline_drift".to_string(), id.clone()))
                    .cloned()
                    .unwrap_or_else(|| "needs_review".to_string());
                let node_name = node_names
                    .get(&node_id)
                    .cloned()
                    .unwrap_or_else(|| node_id.clone());
                let evidence: Value =
                    serde_json::from_str(&reasons_json).unwrap_or_else(|_| json!([]));
                combined.push(V2EventItem {
                    id,
                    target_type: "baseline_drift",
                    node_id,
                    node_name,
                    rule_id,
                    title: format!("基线变更 [{tier}]: {subject}"),
                    severity: severity.to_ascii_lowercase(),
                    confidence: tier,
                    category: category.to_ascii_lowercase(),
                    summary: subject.clone(),
                    subject,
                    timestamp,
                    state,
                    count: 1,
                    evidence,
                });
            }
        }

        combined.retain(|item| {
            if !scope_contains(allowed_nodes, &item.node_id) {
                return false;
            }
            if let Some(nf) = filter.node_id.as_ref().filter(|s| !s.trim().is_empty()) {
                if item.node_id != *nf && item.node_name != *nf {
                    return false;
                }
            } else if archived_nodes.contains(&item.node_id) {
                return false;
            }
            if let Some(sf) = sev_filter.as_ref().filter(|s| !s.is_empty() && *s != "all") {
                if item.severity != *sf {
                    return false;
                }
            }
            if let Some(cf) = cat_filter.as_ref().filter(|s| !s.is_empty() && *s != "all") {
                if !event_category_matches(cf, &item.category, &item.rule_id) {
                    return false;
                }
            }
            if let Some(st) = status_filter
                .as_ref()
                .filter(|s| !s.is_empty() && *s != "all")
            {
                if item.state != *st {
                    return false;
                }
            }
            if let Some(from) = filter.from.as_ref().filter(|s| !s.trim().is_empty()) {
                if item.timestamp.as_str() < from.as_str() {
                    return false;
                }
            }
            if let Some(to) = filter.to.as_ref().filter(|s| !s.trim().is_empty()) {
                if item.timestamp.as_str() > to.as_str() {
                    return false;
                }
            }
            if let Some(q) = q_filter.as_ref().filter(|s| !s.is_empty()) {
                let hay = format!(
                    "{} {} {} {} {} {}",
                    item.title, item.subject, item.rule_id, item.node_name, item.category, item.id
                )
                .to_ascii_lowercase();
                if !hay.contains(q.as_str()) {
                    return false;
                }
            }
            true
        });

        combined.sort_by(|a, b| b.timestamp.cmp(&a.timestamp).then_with(|| b.id.cmp(&a.id)));
        let total = combined.len() as i64;
        let start = filter.offset.min(combined.len());
        let end = (start + filter.limit).min(combined.len());
        Ok((combined[start..end].to_vec(), total))
    }

    pub(super) async fn event_v2_detail(
        &self,
        id: &str,
        target_type_hint: Option<&str>,
        allowed_nodes: Option<&[String]>,
    ) -> Result<Value, PanelApiError> {
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let node_names = Self::node_names_map(&connection)?;
        let hint = target_type_hint.map(|s| s.trim().to_ascii_lowercase());

        let mut found: Option<(String, String, Value)> = None;
        if hint.as_deref().map_or(true, |h| h == "finding") {
            let row: Option<(String, Value)> = connection
                .query_row(
                    "SELECT id, node_id, rule_id, title, severity, confidence, category, subject, timestamp, evidence_json, impact_json, recommendations_json
                     FROM findings WHERE id = ?1",
                    params![id],
                    |r| {
                        let fid: String = r.get(0)?;
                        let node_id: String = r.get(1)?;
                        let rule_id: String = r.get(2)?;
                        let title: String = r.get(3)?;
                        let severity: String = r.get(4)?;
                        let confidence: String = r.get(5)?;
                        let category: String = r.get(6)?;
                        let subject: String = r.get(7)?;
                        let ts: String = r.get(8)?;
                        let ev_j: String = r.get(9)?;
                        let imp_j: String = r.get(10)?;
                        let rec_j: String = r.get(11)?;
                        let node_name = node_names.get(&node_id).cloned().unwrap_or_else(|| node_id.clone());
                        Ok((
                            node_id.clone(),
                            json!({
                                "id": fid,
                                "target_type": "finding",
                                "node_id": node_id,
                                "node_name": node_name,
                                "rule_id": rule_id,
                                "rule_version": 1,
                                "title": title,
                                "severity": severity.to_ascii_lowercase(),
                                "confidence": confidence,
                                "category": category,
                                "subject": subject,
                                "timestamp": ts,
                                "evidence": serde_json::from_str::<Value>(&ev_j).unwrap_or_else(|_| json!([])),
                                "impact": serde_json::from_str::<Value>(&imp_j).unwrap_or_else(|_| json!([])),
                                "recommendations": serde_json::from_str::<Value>(&rec_j).unwrap_or_else(|_| json!([])),
                            }),
                        ))
                    },
                )
                .optional()?;
            if let Some((node_id, detail_json)) = row {
                found = Some(("finding".to_string(), node_id, detail_json));
            }
        }
        if found.is_none() && hint.as_deref().map_or(true, |h| h == "incident") {
            let row: Option<(String, Value)> = connection
                .query_row(
                    "SELECT id, node_id, severity, score, last_seen, title, payload_json
                     FROM incidents WHERE id = ?1",
                    params![id],
                    |r| {
                        let iid: String = r.get(0)?;
                        let node_id: String = r.get(1)?;
                        let severity: String = r.get(2)?;
                        let score: i64 = r.get(3)?;
                        let ts: String = r.get(4)?;
                        let title: String = r.get(5)?;
                        let payload_json: String = r.get(6)?;
                        let node_name = node_names.get(&node_id).cloned().unwrap_or_else(|| node_id.clone());
                        let payload: Value = serde_json::from_str(&payload_json).unwrap_or_else(|_| json!({}));
                        Ok((
                            node_id.clone(),
                            json!({
                                "id": iid,
                                "target_type": "incident",
                                "node_id": node_id,
                                "node_name": node_name,
                                "rule_id": "INCIDENT-CORRELATION",
                                "rule_version": 1,
                                "title": title,
                                "severity": severity.to_ascii_lowercase(),
                                "confidence": format!("score:{score}"),
                                "category": "incident",
                                "subject": payload["summary"],
                                "timestamp": ts,
                                "evidence": payload["timeline"].clone(),
                                "attack_chain": payload["attack_chain"].clone(),
                                "related_finding_ids": payload["finding_ids"].clone(),
                                "impact": ["多源关联检测到组合攻击链或连续风险信号，不等同于已确认系统被入侵。"],
                                "recommendations": ["请核实关联事件中的时间线、攻击来源与对应节点基线变更。"],
                            }),
                        ))
                    },
                )
                .optional()?;
            if let Some((node_id, detail_json)) = row {
                found = Some(("incident".to_string(), node_id, detail_json));
            }
        }
        if found.is_none() && hint.as_deref().map_or(true, |h| h == "baseline_drift") {
            let row: Option<(String, Value)> = connection
                .query_row(
                    "SELECT id, node_id, rule_id, category, severity, subject, timestamp, tier, reasons_json
                     FROM baseline_drifts WHERE id = ?1",
                    params![id],
                    |r| {
                        let did: String = r.get(0)?;
                        let node_id: String = r.get(1)?;
                        let rule_id: String = r.get(2)?;
                        let category: String = r.get(3)?;
                        let severity: String = r.get(4)?;
                        let subject: String = r.get(5)?;
                        let ts: String = r.get(6)?;
                        let tier: String = r.get(7)?;
                        let reasons_json: String = r.get(8)?;
                        let node_name = node_names.get(&node_id).cloned().unwrap_or_else(|| node_id.clone());
                        Ok((
                            node_id.clone(),
                            json!({
                                "id": did,
                                "target_type": "baseline_drift",
                                "node_id": node_id,
                                "node_name": node_name,
                                "rule_id": rule_id,
                                "rule_version": 1,
                                "title": format!("基线漂移 [{}]: {}", tier, subject),
                                "severity": severity.to_ascii_lowercase(),
                                "confidence": tier,
                                "category": category,
                                "subject": subject,
                                "timestamp": ts,
                                "evidence": serde_json::from_str::<Value>(&reasons_json).unwrap_or_else(|_| json!([])),
                                "impact": ["系统基线关键摘要或配置发生变更。"],
                                "recommendations": ["核对是否为计划内变更；确认可信后请在对应主机本机执行基线审批与刷新，中心端不会静默覆盖基线。"],
                            }),
                        ))
                    },
                )
                .optional()?;
            if let Some((node_id, detail_json)) = row {
                found = Some(("baseline_drift".to_string(), node_id, detail_json));
            }
        }

        let Some((target_type, node_id, mut detail)) = found else {
            return Err(PanelApiError::new(StatusCode::NOT_FOUND, "event_not_found"));
        };
        if !scope_contains(allowed_nodes, &node_id) {
            return Err(PanelApiError::new(
                StatusCode::FORBIDDEN,
                "forbidden_node_scope",
            ));
        }

        // Load append-only review history from event_reviews + legacy panel_reviews fallback.
        let mut h_stmt = connection.prepare(
            "SELECT id, state, reason, reviewer_name, created_at
             FROM event_reviews
             WHERE target_type = ?1 AND target_id = ?2
             ORDER BY created_at DESC, id DESC",
        )?;
        let mut history = Vec::new();
        for row in h_stmt.query_map(params![target_type, id], |r| {
            Ok(json!({
                "id": r.get::<_, String>(0)?,
                "state": r.get::<_, String>(1)?,
                "reason": r.get::<_, String>(2)?,
                "reviewer": r.get::<_, String>(3)?,
                "created_at": r.get::<_, String>(4)?,
            }))
        })? {
            history.push(row?);
        }
        let current_state = history
            .first()
            .and_then(|h| h["state"].as_str())
            .map(str::to_string)
            .or_else(|| {
                connection
                    .query_row(
                        "SELECT verdict FROM panel_reviews WHERE target_type = ?1 AND target_id = ?2",
                        params![target_type, id],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()
                    .ok()
                    .flatten()
            })
            .unwrap_or_else(|| "needs_review".to_string());

        detail["status"] = Value::String(current_state);
        detail["review_history"] = Value::Array(history);
        let mut intel_ips = BTreeSet::new();
        if let Some(subj) = detail["subject"].as_str() {
            if subj.trim().parse::<std::net::IpAddr>().is_ok() {
                intel_ips.insert(subj.trim().to_string());
            }
        }
        if let Some(ev_arr) = detail["evidence"].as_array() {
            for item in ev_arr {
                let k = item["key"].as_str().unwrap_or("");
                if matches!(k, "source_ip" | "ip" | "remote_addr" | "client_ip") {
                    if let Some(v) = item["value"].as_str() {
                        if v.trim().parse::<std::net::IpAddr>().is_ok() {
                            intel_ips.insert(v.trim().to_string());
                        }
                    }
                }
            }
        }
        let mut intel_hits = Vec::new();
        for candidate_ip in intel_ips {
            intel_hits.extend(super::intel_v2::lookup_ip_intel(&connection, &candidate_ip));
        }
        detail["intel_hits"] = Value::Array(intel_hits);
        detail["disclaimer"] = Value::String(
            "安全事件属于风险信号与证据聚合，不等于主机已确认被入侵；复核状态变更不会关闭检测规则。"
                .to_string(),
        );
        Ok(detail)
    }

    pub(super) async fn event_v2_review(
        &self,
        input: EventReviewV2Input<'_>,
        allowed_nodes: Option<&[String]>,
    ) -> Result<Value, PanelApiError> {
        let normalized_state = normalize_v2_event_state(input.state)?;
        let target_type = ReviewTargetType::try_from(input.target_type_str)?;
        let clean_reason: String = input.reason.trim().chars().take(1000).collect();

        let node_id = self
            .target_node_id(target_type, input.target_id)
            .await?
            .ok_or_else(|| {
                PanelApiError::new(StatusCode::NOT_FOUND, target_type.not_found_error())
            })?;
        if !scope_contains(allowed_nodes, &node_id) {
            return Err(PanelApiError::new(
                StatusCode::FORBIDDEN,
                "forbidden_node_scope",
            ));
        }

        let signature = self
            .target_review_signature(target_type, input.target_id)
            .await?;
        let now = Utc::now().to_rfc3339();
        let review_id = Uuid::new_v4().to_string();

        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        connection.execute(
            "INSERT INTO event_reviews (id, target_type, target_id, node_id, state, reason, reviewer_user_id, reviewer_name, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                review_id,
                target_type.as_str(),
                input.target_id,
                node_id,
                normalized_state,
                clean_reason,
                input.reviewer_user_id,
                input.reviewer_name,
                now
            ],
        )?;
        let legacy_verdict = match normalized_state {
            "confirmed" | "false_positive" | "needs_review" => normalized_state,
            "investigating" => "needs_review",
            "accepted" | "closed" => "confirmed",
            _ => "needs_review",
        };
        connection.execute(
            "INSERT INTO panel_reviews (target_type, target_id, review_signature, verdict, note, reviewer, reviewed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(target_type, target_id) DO UPDATE SET
               review_signature = excluded.review_signature,
               verdict = excluded.verdict,
               note = excluded.note,
               reviewer = excluded.reviewer,
               reviewed_at = excluded.reviewed_at",
            params![
                target_type.as_str(),
                input.target_id,
                signature,
                legacy_verdict,
                clean_reason,
                input.reviewer_name,
                now
            ],
        )?;
        Ok(json!({
            "id": review_id,
            "target_type": target_type.as_str(),
            "target_id": input.target_id,
            "node_id": node_id,
            "state": normalized_state,
            "reason": clean_reason,
            "reviewer": input.reviewer_name,
            "created_at": now,
        }))
    }

    pub(super) async fn bans_v2_list(
        &self,
        node_id_filter: Option<&str>,
        status_filter: Option<&str>,
        q: Option<&str>,
        allowed_nodes: Option<&[String]>,
        limit: usize,
        offset: usize,
    ) -> Result<(Vec<Value>, i64), PanelApiError> {
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let node_names = Self::node_names_map(&connection)?;
        let mut stmt = connection.prepare(
            "SELECT id, node_id, ip, rule_id, finding_id, reason, backend, blocked_at, expires_at, expired, firewall_present
             FROM active_blocks
             ORDER BY blocked_at DESC",
        )?;
        let q_norm = q.map(|s| s.trim().to_ascii_lowercase()).unwrap_or_default();
        let st_norm = status_filter
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let mut items = Vec::new();
        for row in stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, Option<String>>(8)?,
                r.get::<_, i64>(9)? != 0,
                r.get::<_, Option<i64>>(10)?.map(|v| v != 0),
            ))
        })? {
            let (
                id,
                node_id,
                ip,
                rule_id,
                finding_id,
                reason,
                backend,
                blocked_at,
                expires_at,
                expired,
                firewall_present,
            ) = row?;
            if !scope_contains(allowed_nodes, &node_id) {
                continue;
            }
            let node_name = node_names
                .get(&node_id)
                .cloned()
                .unwrap_or_else(|| node_id.clone());
            if let Some(nf) = node_id_filter.filter(|s| !s.trim().is_empty()) {
                if node_id != nf && node_name != nf {
                    continue;
                }
            }
            if st_norm == "active" && expired {
                continue;
            }
            if st_norm == "expired" && !expired {
                continue;
            }
            if !q_norm.is_empty()
                && !ip.to_ascii_lowercase().contains(&q_norm)
                && !reason.to_ascii_lowercase().contains(&q_norm)
                && !rule_id.to_ascii_lowercase().contains(&q_norm)
                && !node_name.to_ascii_lowercase().contains(&q_norm)
            {
                continue;
            }
            let origin = if backend.starts_with("remote") {
                "remote"
            } else {
                "local"
            };
            items.push(json!({
                "id": id,
                "node_id": node_id,
                "node_name": node_name,
                "ip": ip,
                "rule_id": rule_id,
                "finding_id": finding_id,
                "reason": reason,
                "backend": backend,
                "origin": origin,
                "blocked_at": blocked_at,
                "expires_at": expires_at,
                "expired": expired,
                "firewall_present": firewall_present,
            }));
        }
        let total = items.len() as i64;
        let start = offset.min(items.len());
        let end = (start + limit).min(items.len());
        Ok((items[start..end].to_vec(), total))
    }

    pub(super) async fn whitelist_v2_list(
        &self,
        allowed_nodes: Option<&[String]>,
    ) -> Result<Vec<Value>, PanelApiError> {
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let allowed_groups: Option<std::collections::BTreeSet<String>> = if allowed_nodes.is_some()
        {
            let mut set = std::collections::BTreeSet::new();
            let mut m_stmt = connection.prepare(
                "SELECT node_id, group_id FROM node_meta WHERE status != 'archived' AND group_id IS NOT NULL",
            )?;
            for row in
                m_stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            {
                let (nid, gid) = row?;
                if scope_contains(allowed_nodes, &nid) {
                    set.insert(gid);
                }
            }
            Some(set)
        } else {
            None
        };
        let mut stmt = connection.prepare(
            "SELECT id, cidr, scope, target_id, reason, source, expires_at, created_by, created_at, updated_at
             FROM whitelist_entries
             ORDER BY created_at DESC",
        )?;
        let mut out = Vec::new();
        for row in stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, String>(8)?,
                r.get::<_, String>(9)?,
            ))
        })? {
            let (
                id,
                cidr,
                scope,
                target_id,
                reason,
                source,
                expires_at,
                created_by,
                created_at,
                updated_at,
            ) = row?;
            if scope == "node" && !scope_contains(allowed_nodes, &target_id) {
                continue;
            }
            if scope == "group" {
                if let Some(ref allowed_g) = allowed_groups {
                    if !allowed_g.contains(&target_id) {
                        continue;
                    }
                }
            }
            out.push(json!({
                "id": id,
                "cidr": cidr,
                "scope": scope,
                "target_id": target_id,
                "reason": reason,
                "source": source,
                "expires_at": expires_at,
                "created_by": created_by,
                "created_at": created_at,
                "updated_at": updated_at,
            }));
        }
        Ok(out)
    }

    pub(super) async fn whitelist_v2_create(
        &self,
        cidr: &str,
        scope: &str,
        target_id: &str,
        reason: &str,
        expires_at: Option<&str>,
        created_by: &str,
    ) -> Result<Value, PanelApiError> {
        let Some(clean_cidr) = validate_cidr_or_ip(cidr) else {
            return Err(PanelApiError::new(StatusCode::BAD_REQUEST, "invalid_cidr"));
        };
        let clean_scope = scope.trim().to_ascii_lowercase();
        if !matches!(clean_scope.as_str(), "global" | "group" | "node") {
            return Err(PanelApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_whitelist_scope",
            ));
        }
        let clean_target = if clean_scope == "global" {
            String::new()
        } else {
            target_id.trim().to_string()
        };
        if clean_scope != "global" && clean_target.is_empty() {
            return Err(PanelApiError::new(
                StatusCode::BAD_REQUEST,
                "missing_scope_target",
            ));
        }
        let now = Utc::now().to_rfc3339();
        let id = Uuid::new_v4().to_string();
        let clean_reason: String = reason.trim().chars().take(240).collect();

        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        // Conflict preview against currently active bans (supports CIDR ranges as well as single IP)
        let mut blk_stmt = connection.prepare("SELECT ip FROM active_blocks WHERE expired = 0")?;
        let patterns = [clean_cidr.clone()];
        let mut conflict_count: i64 = 0;
        for row in blk_stmt.query_map([], |r| r.get::<_, String>(0))? {
            let ip_str = row?;
            if let Ok(ip) = ip_str.trim().parse::<IpAddr>() {
                if sentinel_core::control_plane::ip_matches_cidr_list(ip, &patterns) {
                    conflict_count += 1;
                }
            }
        }
        connection.execute(
            "INSERT INTO whitelist_entries (id, cidr, scope, target_id, reason, source, expires_at, created_by, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 'panel', ?6, ?7, ?8, ?8)",
            params![
                id,
                clean_cidr,
                clean_scope,
                clean_target,
                clean_reason,
                expires_at.map(str::trim).filter(|s| !s.is_empty()),
                created_by,
                now
            ],
        )?;
        Ok(json!({
            "entry": {
                "id": id,
                "cidr": clean_cidr,
                "scope": clean_scope,
                "target_id": clean_target,
                "reason": clean_reason,
                "source": "panel",
                "expires_at": expires_at,
                "created_by": created_by,
                "created_at": now,
                "updated_at": now,
            },
            "conflicting_active_bans": conflict_count,
        }))
    }

    pub(super) async fn whitelist_v2_delete(&self, id: &str) -> Result<bool, PanelApiError> {
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let affected =
            connection.execute("DELETE FROM whitelist_entries WHERE id = ?1", params![id])?;
        Ok(affected > 0)
    }

    pub(super) async fn host_v2_summary(
        &self,
        section: &str,
        node_filter: Option<&str>,
        allowed_nodes: Option<&[String]>,
        limit: usize,
        offset: usize,
    ) -> Result<Value, PanelApiError> {
        let section_norm = section.trim().to_ascii_lowercase();
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let node_names = Self::node_names_map(&connection)?;
        let review_states = Self::latest_review_state_map(&connection)?;

        let mut items = Vec::new();
        let mut stmt = connection.prepare(
            "SELECT id, node_id, rule_id, title, severity, confidence, category, subject, timestamp, evidence_json
             FROM findings ORDER BY timestamp DESC",
        )?;
        for row in stmt.query_map([], |r| {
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
        })? {
            let (id, node_id, rule_id, title, severity, confidence, category, subject, ts, ev_j) =
                row?;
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
            if !host_section_matches(&section_norm, &category, &rule_id) {
                continue;
            }
            let state = review_states
                .get(&("finding".to_string(), id.clone()))
                .cloned()
                .unwrap_or_else(|| "needs_review".to_string());
            let evidence: Value = serde_json::from_str(&ev_j).unwrap_or_else(|_| json!([]));
            items.push(json!({
                "id": id,
                "target_type": "finding",
                "node_id": node_id,
                "node_name": node_name,
                "rule_id": rule_id,
                "title": title,
                "severity": severity.to_ascii_lowercase(),
                "confidence": confidence,
                "category": category,
                "subject": subject,
                "timestamp": ts,
                "status": state,
                "evidence": evidence,
            }));
        }

        if matches!(section_norm.as_str(), "integrity" | "persistence") {
            let mut d_stmt = connection.prepare(
                "SELECT id, node_id, rule_id, category, severity, subject, timestamp, tier, reasons_json
                 FROM baseline_drifts ORDER BY timestamp DESC",
            )?;
            for row in d_stmt.query_map([], |r| {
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
            })? {
                let (id, node_id, rule_id, category, severity, subject, ts, tier, reasons_j) = row?;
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
                if !host_section_matches(&section_norm, &category, &rule_id) {
                    continue;
                }
                let state = review_states
                    .get(&("baseline_drift".to_string(), id.clone()))
                    .cloned()
                    .unwrap_or_else(|| "needs_review".to_string());
                let evidence: Value =
                    serde_json::from_str(&reasons_j).unwrap_or_else(|_| json!([]));
                items.push(json!({
                    "id": id,
                    "target_type": "baseline_drift",
                    "node_id": node_id,
                    "node_name": node_name,
                    "rule_id": rule_id,
                    "title": format!("基线漂移 [{tier}]: {subject}"),
                    "severity": severity.to_ascii_lowercase(),
                    "confidence": tier,
                    "category": category,
                    "subject": subject,
                    "timestamp": ts,
                    "status": state,
                    "evidence": evidence,
                }));
            }
        }

        items.sort_by(|a, b| {
            b["timestamp"]
                .as_str()
                .unwrap_or_default()
                .cmp(a["timestamp"].as_str().unwrap_or_default())
        });
        let total = items.len() as i64;
        let start = offset.min(items.len());
        let end = (start + limit).min(items.len());
        Ok(json!({
            "section": section_norm,
            "items": items[start..end],
            "total": total,
            "limit": limit,
            "offset": offset,
        }))
    }

    pub(super) async fn checks_v2_list(
        &self,
        node_filter: Option<&str>,
        status_filter: Option<&str>,
        severity_filter: Option<&str>,
        allowed_nodes: Option<&[String]>,
        limit: usize,
        offset: usize,
    ) -> Result<Value, PanelApiError> {
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let node_names = Self::node_names_map(&connection)?;
        let st_norm = status_filter
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let sev_norm = severity_filter
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();

        let mut stmt = connection.prepare(
            "SELECT id, node_id, check_id, title, category, severity, status,
                    evidence_summary, rationale, remediation, business_impact, verification,
                    rule_version, applicable_distros, checked_at
             FROM check_results",
        )?;

        let mut applicable = 0_i64;
        let mut determined = 0_i64;
        let mut pass_weight = 0_i64;
        let mut determined_weight = 0_i64;
        let mut counts = BTreeMap::from([
            ("pass", 0_i64),
            ("fail", 0_i64),
            ("unknown", 0_i64),
            ("not_applicable", 0_i64),
        ]);

        let mut items = Vec::new();
        for row in stmt.query_map([], |r| {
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
                r.get::<_, String>(10)?,
                r.get::<_, String>(11)?,
                r.get::<_, String>(12)?,
                r.get::<_, String>(13)?,
                r.get::<_, String>(14)?,
            ))
        })? {
            let (
                id,
                node_id,
                check_id,
                title,
                category,
                severity,
                status,
                evidence_summary,
                rationale,
                remediation,
                business_impact,
                verification,
                rule_version,
                applicable_distros,
                checked_at,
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
            if let Some(c) = counts.get_mut(status.as_str()) {
                *c += 1;
            }
            if status != "not_applicable" {
                applicable += 1;
                if status == "pass" || status == "fail" {
                    determined += 1;
                    let w = check_weight(&severity);
                    determined_weight += w;
                    if status == "pass" {
                        pass_weight += w;
                    }
                }
            }
            if !st_norm.is_empty() && st_norm != "all" && status != st_norm {
                continue;
            }
            if !sev_norm.is_empty()
                && sev_norm != "all"
                && severity.to_ascii_lowercase() != sev_norm
            {
                continue;
            }
            let fail_priority = if status == "fail" {
                2_u8
            } else if status == "unknown" {
                1
            } else {
                0
            };
            items.push((
                fail_priority,
                sev_rank(&severity),
                json!({
                    "id": id,
                    "node_id": node_id,
                    "node_name": node_name,
                    "check_id": check_id,
                    "title": title,
                    "category": category,
                    "severity": severity.to_ascii_lowercase(),
                    "status": status,
                    "evidence_summary": evidence_summary,
                    "rationale": rationale,
                    "remediation": remediation,
                    "business_impact": business_impact,
                    "verification": verification,
                    "rule_version": rule_version,
                    "applicable_distros": applicable_distros,
                    "checked_at": checked_at,
                }),
            ));
        }

        // High-risk failures pinned on top (never hidden by pass score).
        items.sort_by(|a, b| {
            b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)).then_with(|| {
                a.2["check_id"]
                    .as_str()
                    .unwrap_or_default()
                    .cmp(b.2["check_id"].as_str().unwrap_or_default())
            })
        });
        let total = items.len() as i64;
        let start = offset.min(items.len());
        let end = (start + limit).min(items.len());
        let page_items: Vec<Value> = items[start..end].iter().map(|i| i.2.clone()).collect();

        let weighted_score = if determined_weight > 0 {
            Some(((pass_weight as f64 / determined_weight as f64) * 100.0).round() as i64)
        } else {
            None
        };
        let coverage_percent = if applicable > 0 {
            Some(((determined as f64 / applicable as f64) * 100.0).round() as i64)
        } else {
            None
        };

        Ok(json!({
            "summary": {
                "score": weighted_score,
                "coverage_percent": coverage_percent,
                "applicable": applicable,
                "determined": determined,
                "counts": counts,
            },
            "items": page_items,
            "total": total,
            "limit": limit,
            "offset": offset,
        }))
    }

    pub(super) async fn system_health_v2(
        &self,
        https_required: bool,
        in_grace_window: bool,
    ) -> Result<Value, PanelApiError> {
        let now = Utc::now();
        let (db_bytes, wal_bytes) = self.db_size_bytes();
        let db_soft_cap_bytes: u64 = 512 * 1024 * 1024;
        let dir_hard_cap_bytes: u64 = 1024 * 1024 * 1024;

        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let count_of = |table: &str| -> i64 {
            connection
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
                .unwrap_or(0)
        };
        let liveness_policy = crate::liveness_v2::load_liveness_policy(&connection);
        let mut online = 0_i64;
        let mut stale = 0_i64;
        let mut offline = 0_i64;
        let mut n_stmt = connection.prepare(
            "SELECT n.node_name, n.agent_version, n.last_seen_at
             FROM nodes n
             LEFT JOIN node_meta m ON m.node_id = n.node_id
             WHERE COALESCE(m.status, 'active') NOT IN ('archived', 'revoked')",
        )?;
        for row in n_stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })? {
            let (name, ver, seen) = row?;
            match crate::liveness_v2::classify_node_liveness_status(
                &name,
                &ver,
                Some(&Value::String(seen)),
                now,
                &liveness_policy,
                in_grace_window,
            ) {
                "fresh" => online += 1,
                "stale" => stale += 1,
                _ => offline += 1,
            }
        }
        let active_sessions: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM sessions WHERE revoked_at IS NULL AND expires_at > ?1",
                params![now.to_rfc3339()],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let max_clock_skew: i64 = connection
            .query_row(
                "SELECT COALESCE(MAX(ABS(clock_skew_seconds)), 0) FROM node_meta",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);

        let total_storage_bytes = db_bytes + wal_bytes;
        let storage_alert = if total_storage_bytes >= dir_hard_cap_bytes {
            "critical"
        } else if total_storage_bytes >= db_soft_cap_bytes {
            "warning"
        } else {
            "healthy"
        };

        Ok(json!({
            "status": storage_alert,
            "version": env!("CARGO_PKG_VERSION"),
            "database": {
                "backend": "sqlite",
                "db_bytes": db_bytes,
                "wal_bytes": wal_bytes,
                "total_bytes": total_storage_bytes,
                "soft_limit_bytes": db_soft_cap_bytes,
                "hard_limit_bytes": dir_hard_cap_bytes,
            },
            "nodes": {
                "online": online,
                "stale": stale,
                "offline": offline,
                "total": online + stale + offline,
                "max_clock_skew_seconds": max_clock_skew,
            },
            "counts": {
                "findings": count_of("findings"),
                "incidents": count_of("incidents"),
                "baseline_drifts": count_of("baseline_drifts"),
                "active_blocks": count_of("active_blocks"),
                "check_results": count_of("check_results"),
                "audit_log": count_of("audit_log"),
                "active_sessions": active_sessions,
                "notification_jobs": count_of("notification_jobs"),
            },
            "security": {
                "https_required": https_required,
                "anonymous_access": false,
            },
            "server_time": now.to_rfc3339(),
        }))
    }
}

pub(super) fn query_params_nonempty(val: &Option<String>) -> Option<&str> {
    val.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

fn is_suspicious_pre_offline_event(
    rule_id: &str,
    sev_rank: u8,
    event_ts: &str,
    last_seen_ts: &str,
) -> bool {
    let high_signal_rule = rule_id == "CHAIN-001"
        || rule_id.starts_with("TAMPER-")
        || rule_id.starts_with("ROOTKIT-")
        || matches!(
            rule_id,
            "SSH-001"
                | "SSH-005"
                | "PROC-003"
                | "PROC-007"
                | "PROC-008"
                | "PROC-009"
                | "PROC-010"
                | "MESH-001"
                | "PERSIST-004"
        );
    if sev_rank >= 4 || high_signal_rule {
        if let (Ok(ev), Ok(last)) = (
            chrono::DateTime::parse_from_rfc3339(event_ts),
            chrono::DateTime::parse_from_rfc3339(last_seen_ts),
        ) {
            let delta = (last.timestamp() - ev.timestamp()).abs();
            if delta <= 15 * 60 {
                return true;
            }
        }
        return sev_rank >= 4 || rule_id == "CHAIN-001" || rule_id.starts_with("TAMPER-");
    }
    false
}

fn collect_cross_node_signals(
    node_id: &str,
    rule_id: &str,
    sev_rank: u8,
    timestamp: &str,
    evidence_json: &str,
    key_fps: &mut BTreeMap<String, (BTreeSet<String>, BTreeSet<String>, String)>,
    high_ips: &mut BTreeMap<String, (BTreeSet<String>, BTreeSet<String>, String)>,
) {
    let Ok(Value::Array(items)) = serde_json::from_str::<Value>(evidence_json) else {
        return;
    };
    for item in items {
        let Some(k) = item.get("key").and_then(Value::as_str) else {
            continue;
        };
        let Some(v) = item.get("value").and_then(Value::as_str).map(str::trim) else {
            continue;
        };
        if v.is_empty() {
            continue;
        }
        if k == "key_fingerprint" {
            let entry = key_fps
                .entry(v.to_string())
                .or_insert_with(|| (BTreeSet::new(), BTreeSet::new(), timestamp.to_string()));
            entry.0.insert(node_id.to_string());
            entry.1.insert(rule_id.to_string());
            if timestamp > entry.2.as_str() {
                entry.2 = timestamp.to_string();
            }
        } else if sev_rank >= 3 && matches!(k, "source_ip" | "ip" | "remote_addr") {
            record_cross_node_public_ip(node_id, rule_id, timestamp, v, high_ips);
        }
    }
}

fn record_cross_node_public_ip(
    node_id: &str,
    rule_id: &str,
    timestamp: &str,
    raw_ip: &str,
    high_ips: &mut BTreeMap<String, (BTreeSet<String>, BTreeSet<String>, String)>,
) {
    let Ok(ip) = raw_ip.trim().parse::<IpAddr>() else {
        return;
    };
    if !is_public_correlation_ip(ip) {
        return;
    }
    let entry = high_ips
        .entry(ip.to_string())
        .or_insert_with(|| (BTreeSet::new(), BTreeSet::new(), timestamp.to_string()));
    entry.0.insert(node_id.to_string());
    entry.1.insert(rule_id.to_string());
    if timestamp > entry.2.as_str() {
        entry.2 = timestamp.to_string();
    }
}

fn is_public_correlation_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || (a == 100 && (64..=127).contains(&b)))
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_unique_local = (seg0 & 0xfe00) == 0xfc00;
            let is_unicast_link_local = (seg0 & 0xffc0) == 0xfe80;
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_unique_local
                || is_unicast_link_local)
        }
    }
}

fn build_cross_node_correlations(
    key_fps: &BTreeMap<String, (BTreeSet<String>, BTreeSet<String>, String)>,
    high_ips: &BTreeMap<String, (BTreeSet<String>, BTreeSet<String>, String)>,
    node_labels: &BTreeMap<String, String>,
) -> Vec<Value> {
    let mut out = Vec::new();
    for (fp, (nodes, rules, latest_ts)) in key_fps {
        if nodes.len() < 2 {
            continue;
        }
        let names: Vec<String> = nodes
            .iter()
            .map(|id| node_labels.get(id).cloned().unwrap_or_else(|| id.clone()))
            .collect();
        out.push(json!({
            "kind": "ssh_key_reuse",
            "severity": "high",
            "indicator": fp,
            "node_count": nodes.len(),
            "nodes": names,
            "rules": rules.iter().cloned().collect::<Vec<_>>(),
            "latest_at": latest_ts,
            "summary": format!("同一 SSH 公钥指纹跨 {} 台节点出现，请核验是否存在私钥复用或横向扩散", nodes.len()),
        }));
    }
    for (ip, (nodes, rules, latest_ts)) in high_ips {
        if nodes.len() < 2 {
            continue;
        }
        let names: Vec<String> = nodes
            .iter()
            .map(|id| node_labels.get(id).cloned().unwrap_or_else(|| id.clone()))
            .collect();
        out.push(json!({
            "kind": "multi_node_attacker_ip",
            "severity": "critical",
            "indicator": ip,
            "node_count": nodes.len(),
            "nodes": names,
            "rules": rules.iter().cloned().collect::<Vec<_>>(),
            "latest_at": latest_ts,
            "summary": format!("同一高危来源/目标 IP 同时关联 {} 台节点告警，疑似批量扫描或跨机渗透", nodes.len()),
        }));
    }
    out.truncate(16);
    out
}

#[derive(Debug, Clone)]
pub(super) struct EventGroupsFilter {
    pub node_id: Option<String>,
    pub severity: Option<String>,
    pub category: Option<String>,
    pub hint: Option<String>,
    pub group_by: String,
    pub q: Option<String>,
}

pub(super) struct EventGroupTriageInput<'a> {
    pub node_id: Option<&'a str>,
    pub rule_id: &'a str,
    pub subject: Option<&'a str>,
    pub state: &'a str,
    pub reason: &'a str,
    pub remember_rule: bool,
    pub all_nodes: bool,
    pub match_all_subjects: bool,
    pub reviewer_user_id: Option<&'a str>,
    pub reviewer_name: &'a str,
}

pub(super) fn suppression_subject_matches(pattern: &str, subject: &str) -> bool {
    let pat = pattern.trim();
    if pat.is_empty() || pat == "*" {
        return true;
    }
    if let Some(prefix) = pat.strip_suffix('*') {
        return subject.starts_with(prefix);
    }
    subject == pat
}

pub(super) fn is_trusted_liteguard_self_subject(subject: &str) -> bool {
    let clean = subject
        .trim()
        .strip_suffix(" (deleted)")
        .unwrap_or(subject.trim())
        .to_ascii_lowercase();
    if clean.is_empty()
        || clean.contains("..")
        || clean.starts_with("/tmp/")
        || clean.starts_with("/var/tmp/")
        || clean.starts_with("/dev/shm/")
    {
        return false;
    }
    matches!(
        clean.as_str(),
        "/usr/local/bin/vps-sentinel"
            | "/usr/bin/vps-sentinel"
            | "/opt/liteguard-agent/vps-sentinel"
            | "/opt/liteguard-panel/vps-sentinel-panel"
            | "/etc/systemd/system/vps-sentinel.service"
            | "/etc/systemd/system/liteguard-agent.service"
            | "/etc/systemd/system/liteguard-panel.service"
            | "vps-sentinel.service"
            | "liteguard-agent.service"
            | "liteguard-panel.service"
            | "/etc/vps-sentinel/config.toml"
            | "/etc/liteguard-agent/config.toml"
            | "/etc/profile.d/99-liteguard-cmd-guard.sh"
            | "/etc/ssh/sshd_config.d/99-liteguard-hardening.conf"
    ) || clean.starts_with("/etc/liteguard-panel/")
        || clean.starts_with("/opt/liteguard-panel/web/")
}

fn is_trusted_container_runtime_subject(subject: &str) -> bool {
    let clean = subject
        .trim()
        .strip_suffix(" (deleted)")
        .unwrap_or(subject.trim())
        .to_ascii_lowercase();
    matches!(
        clean.as_str(),
        "/usr/bin/containerd-shim-runc-v2"
            | "/usr/local/bin/containerd-shim-runc-v2"
            | "/usr/bin/containerd-shim"
            | "/usr/local/bin/containerd-shim"
    )
}

fn is_high_confidence_intrusion_rule(rule_id: &str) -> bool {
    let r = rule_id.trim().to_ascii_uppercase();
    matches!(
        r.as_str(),
        "WEB-001"
            | "WEB-003"
            | "WEB-004"
            | "WEB-005"
            | "WEB-006"
            | "PROC-003"
            | "PROC-006"
            | "PROC-008"
            | "PROC-009"
            | "PROC-010"
            | "NET-003"
            | "SSH-003"
    ) || r.starts_with("ROOTKIT-")
        || r.starts_with("TAMPER-")
}

pub(super) fn apply_ingest_suppression_and_dedup(
    tx: &rusqlite::Transaction<'_>,
    target_type: &str,
    target_id: &str,
    node_id: &str,
    rule_id: &str,
    subject: &str,
    now_str: &str,
) -> rusqlite::Result<bool> {
    // 1. Check permanent suppression rules first (specific node wins over '*').
    let matched_sup: Option<(String, String, String)> = {
        let mut stmt = tx.prepare(
            "SELECT id, subject_pattern, action_state, reason
             FROM review_suppressions
             WHERE rule_id = ?1 AND (node_id = ?2 OR node_id = '*')
             ORDER BY CASE WHEN node_id = ?2 THEN 0 ELSE 1 END, created_at DESC",
        )?;
        let rows = stmt.query_map(params![rule_id, node_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?;
        let mut found = None;
        for row in rows {
            let (id, pat, action_state, reason) = row?;
            if suppression_subject_matches(&pat, subject) {
                found = Some((id, action_state, reason));
                break;
            }
        }
        found
    };

    if let Some((sup_id, action_state, sup_reason)) = matched_sup {
        let review_id = Uuid::new_v4().to_string();
        let note = if sup_reason.trim().is_empty() {
            format!("命中静默规则 ({rule_id})")
        } else {
            format!("命中静默规则：{}", sup_reason.trim())
        };
        tx.execute(
            "INSERT INTO event_reviews
             (id, target_type, target_id, node_id, state, reason, reviewer_user_id, reviewer_name, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, 'auto-rule', ?7)",
            params![review_id, target_type, target_id, node_id, action_state, note, now_str],
        )?;
        tx.execute(
            "UPDATE review_suppressions
             SET hit_count = hit_count + 1, last_hit_at = ?1
             WHERE id = ?2",
            params![now_str, sup_id],
        )?;
        return Ok(false);
    }

    // 1b. Self-operation & maintenance awareness:
    //     - Never spam alerts on LiteGuard's own binaries/services (vps-sentinel, liteguard-panel, liteguard-agent).
    //     - During an active user Maintenance Quiet Window OR within 10 minutes of a panel-signed command on this node,
    //       automatically archive routine admin-op drift (SSH-001, PERSIST-001, SERVICE-001/002, FILE-001, PROC-001).
    //     - Never suppress high-confidence attack rules (WEB-001/003, PROC-003/006, NET-003, SSH-003, ROOTKIT-*, TAMPER-*).
    let is_liteguard_self = is_trusted_liteguard_self_subject(subject);
    let is_admin_op_rule = matches!(
        rule_id,
        "SSH-001" | "PERSIST-001" | "SERVICE-001" | "SERVICE-002" | "FILE-001" | "PROC-001"
    );
    if is_liteguard_self && is_admin_op_rule {
        tx.execute(
            "INSERT INTO event_reviews
             (id, target_type, target_id, node_id, state, reason, reviewer_user_id, reviewer_name, created_at)
             VALUES (?1, ?2, ?3, ?4, 'accepted', 'LiteGuard 自身组件升级/维护自动识别，免误报归档', NULL, 'auto-self-op', ?5)",
            params![Uuid::new_v4().to_string(), target_type, target_id, node_id, now_str],
        )?;
        return Ok(false);
    }

    if is_admin_op_rule {
        let now_utc = Utc::now();
        let in_maintenance = tx
            .query_row(
                "SELECT value FROM panel_settings WHERE key = 'maintenance_quiet_until'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .and_then(|v| chrono::DateTime::parse_from_rfc3339(v.trim()).ok())
            .is_some_and(|until| until.with_timezone(&Utc) > now_utc);
        let recent_cmd_cutoff = (now_utc - Duration::minutes(10)).to_rfc3339();
        let has_recent_panel_cmd = tx
            .query_row(
                "SELECT 1 FROM commands WHERE node_id = ?1 AND created_at >= ?2 LIMIT 1",
                params![node_id, recent_cmd_cutoff],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .is_some();
        if in_maintenance || has_recent_panel_cmd {
            let reason = if in_maintenance {
                "处于「运维防误报模式」窗口内，本人操作自动识别归档"
            } else {
                "由控制面板下发托管运维指令触发，自动识别为本人操作"
            };
            tx.execute(
                "INSERT INTO event_reviews
                 (id, target_type, target_id, node_id, state, reason, reviewer_user_id, reviewer_name, created_at)
                 VALUES (?1, ?2, ?3, ?4, 'accepted', ?5, NULL, 'auto-self-op', ?6)",
                params![Uuid::new_v4().to_string(), target_type, target_id, node_id, reason, now_str],
            )?;
            return Ok(false);
        }
    }

    // 1c. For derived CHAIN-001 findings, check if ALL correlated subjects are already suppressed/benign
    //     or LiteGuard self-artifacts; if so, auto-archive the derived CHAIN-001 instead of crying wolf.
    if target_type == "finding" && rule_id == "CHAIN-001" {
        if let Ok(Some(ev_raw)) = tx
            .query_row(
                "SELECT evidence_json FROM findings WHERE id = ?1",
                params![target_id],
                |r| r.get::<_, String>(0),
            )
            .optional()
        {
            if let Ok(ev_arr) = serde_json::from_str::<Vec<Value>>(&ev_raw) {
                let mut corr_subjects: Vec<String> = Vec::new();
                let mut has_high_confidence_rule = false;
                for item in &ev_arr {
                    if item["key"].as_str() == Some("correlated_subjects") {
                        if let Some(val) = item["value"].as_str() {
                            for s in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                                corr_subjects.push(s.to_string());
                            }
                        }
                    } else if item["key"].as_str() == Some("correlated_rules") {
                        if let Some(val) = item["value"].as_str() {
                            if val.split(',').any(is_high_confidence_intrusion_rule) {
                                has_high_confidence_rule = true;
                            }
                        }
                    }
                }
                if !corr_subjects.is_empty() && !has_high_confidence_rule {
                    let pats: Vec<String> = {
                        let mut stmt = tx.prepare(
                            "SELECT subject_pattern FROM review_suppressions
                             WHERE (node_id = ?1 OR node_id = '*') AND action_state IN ('accepted', 'false_positive', 'closed')",
                        )?;
                        let collected: Vec<String> = stmt
                            .query_map(params![node_id], |r| r.get::<_, String>(0))?
                            .flatten()
                            .collect();
                        collected
                    };
                    let mut all_benign = true;
                    for sub in &corr_subjects {
                        if is_trusted_liteguard_self_subject(sub)
                            || is_trusted_container_runtime_subject(sub)
                        {
                            continue;
                        }
                        if !pats.iter().any(|p| suppression_subject_matches(p, sub)) {
                            all_benign = false;
                            break;
                        }
                    }
                    if all_benign {
                        tx.execute(
                            "INSERT INTO event_reviews
                             (id, target_type, target_id, node_id, state, reason, reviewer_user_id, reviewer_name, created_at)
                             VALUES (?1, 'finding', ?2, ?3, 'accepted', '关联子项均已在信任/静默规则中或为系统自身维护，自动归档', NULL, 'auto-rule', ?4)",
                            params![Uuid::new_v4().to_string(), target_id, node_id, now_str],
                        )?;
                        return Ok(false);
                    }
                }
            }
        }
    }

    // 2. Fold identical unresolved duplicates within the last 24 hours so periodic rescans
    //    (e.g. hourly CHAIN-001 or daily CONFIG-004/DOCKER-003) never accumulate N identical pending rows.
    let cutoff_24h = (Utc::now() - Duration::hours(24)).to_rfc3339();
    let cutoff_6h = (Utc::now() - Duration::hours(6)).to_rfc3339();
    let table_sql = if target_type == "baseline_drift" {
        "SELECT id, received_at FROM baseline_drifts
         WHERE node_id = ?1 AND rule_id = ?2 AND subject = ?3 AND id != ?4 AND received_at >= ?5"
    } else {
        "SELECT id, received_at FROM findings
         WHERE node_id = ?1 AND rule_id = ?2 AND subject = ?3 AND id != ?4 AND received_at >= ?5"
    };

    let prior_rows: Vec<(String, String)> = {
        let mut stmt = tx.prepare(table_sql)?;
        let rows = stmt.query_map(
            params![node_id, rule_id, subject, target_id, cutoff_24h],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )?;
        let mut list = Vec::new();
        for row in rows {
            list.push(row?);
        }
        list
    };

    let mut had_recent_6h_duplicate = false;
    for (old_id, old_received) in prior_rows {
        let latest_state: Option<String> = tx
            .query_row(
                "SELECT state FROM event_reviews
                 WHERE target_type = ?1 AND target_id = ?2
                 ORDER BY created_at DESC, id DESC LIMIT 1",
                params![target_type, old_id],
                |r| r.get(0),
            )
            .optional()?;
        let effective = latest_state.as_deref().unwrap_or("needs_review");
        if is_unresolved_state(effective) {
            if old_received >= cutoff_6h {
                had_recent_6h_duplicate = true;
            }
            let dedup_review_id = Uuid::new_v4().to_string();
            tx.execute(
                "INSERT INTO event_reviews
                 (id, target_type, target_id, node_id, state, reason, reviewer_user_id, reviewer_name, created_at)
                 VALUES (?1, ?2, ?3, ?4, 'closed', '同类重复告警已自动合并至最新记录', NULL, 'auto-dedup', ?5)",
                params![dedup_review_id, target_type, old_id, node_id, now_str],
            )?;
        }
    }

    Ok(!had_recent_6h_duplicate)
}

fn parse_trailing_port(subject: &str) -> Option<i64> {
    let trimmed = subject.trim();
    let (_, tail) = trimmed.rsplit_once(':')?;
    let port_str = tail.split('/').next().unwrap_or(tail).trim();
    port_str.parse::<i64>().ok().filter(|p| (1..=65535).contains(p))
}

/// Automatically recovers (closes) stateful posture findings when a node's live heartbeat
/// proves the underlying risk is no longer present (e.g. deleted container, closed/LAN-bound port,
/// disabled root SSH, or removed/encrypted SSH private key).
pub(super) fn reconcile_posture_auto_recovery(
    conn: &rusqlite::Connection,
    node_id: &str,
    caps: Option<&Value>,
    exposed_mesh_ports: Option<&BTreeSet<i64>>,
    now_str: &str,
) -> usize {
    let posture = caps.and_then(|c| c.get("posture_inventory"));
    let docker_available = posture
        .and_then(|p| p.get("docker_available"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let active_containers: BTreeSet<String> = if docker_available {
        posture
            .and_then(|p| p.get("active_containers"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    } else {
        BTreeSet::new()
    };

    let ssh_keys_checked = posture
        .and_then(|p| p.get("ssh_keys_checked"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let unencrypted_ssh_keys: BTreeSet<String> = if ssh_keys_checked {
        posture
            .and_then(|p| p.get("unencrypted_ssh_keys"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    } else {
        BTreeSet::new()
    };

    let root_ssh_disabled = caps
        .and_then(|c| c.get("host_control"))
        .and_then(|hc| hc.get("ssh"))
        .and_then(|ssh| ssh.get("permit_root_login"))
        .and_then(Value::as_str)
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("no"));

    if !docker_available
        && !ssh_keys_checked
        && !root_ssh_disabled
        && exposed_mesh_ports.is_none()
    {
        return 0;
    }

    let Ok(review_states) = Repository::latest_review_state_map(conn) else {
        return 0;
    };

    let mut to_recover: Vec<(&'static str, String, &'static str)> = Vec::new();
    let Ok(mut stmt) = conn.prepare(
        "SELECT id, rule_id, subject FROM findings
         WHERE node_id = ?1
           AND rule_id IN ('DOCKER-003', 'DOCKER-004', 'MESH-002', 'CONFIG-004', 'KEY-001')",
    ) else {
        return 0;
    };
    let Ok(rows) = stmt.query_map(params![node_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
        ))
    }) else {
        return 0;
    };

    for row in rows.flatten() {
        let (id, rule_id, subject) = row;
        let state = review_states
            .get(&("finding".to_string(), id.clone()))
            .map(|s| s.as_str())
            .unwrap_or("needs_review");
        if !is_unresolved_state(state) {
            continue;
        }
        let reason_opt: Option<&'static str> = match rule_id.as_str() {
            "DOCKER-003" | "DOCKER-004"
                if docker_available && !active_containers.contains(subject.trim()) =>
            {
                Some("容器已停止或删除，告警自动复归")
            }
            "MESH-002" => exposed_mesh_ports.and_then(|ports| {
                let port = parse_trailing_port(&subject)?;
                if !ports.contains(&port) {
                    Some("端口已不再暴露于公网或组网接口，告警自动复归")
                } else {
                    None
                }
            }),
            "CONFIG-004" if root_ssh_disabled => Some("SSH 已禁止 Root 直接登录，告警自动复归"),
            "KEY-001"
                if ssh_keys_checked
                    && subject.contains("/.ssh/")
                    && !unencrypted_ssh_keys.contains(subject.trim()) =>
            {
                Some("未加密 SSH 私钥已移除或已加密，告警自动复归")
            }
            _ => None,
        };
        if let Some(reason) = reason_opt {
            to_recover.push(("finding", id, reason));
        }
    }

    let mut recovered = 0_usize;
    for (ttype, tid, reason) in to_recover {
        let rid = Uuid::new_v4().to_string();
        if conn
            .execute(
                "INSERT INTO event_reviews
                 (id, target_type, target_id, node_id, state, reason, reviewer_user_id, reviewer_name, created_at)
                 VALUES (?1, ?2, ?3, ?4, 'closed', ?5, NULL, 'auto-recovery', ?6)",
                params![rid, ttype, tid, node_id, reason, now_str],
            )
            .is_ok()
        {
            recovered += 1;
        }
    }
    recovered
}

fn classify_triage_hint(rule_id: &str, subject: &str) -> (&'static str, &'static str, &'static str) {
    let r = rule_id.trim().to_ascii_uppercase();
    let s = subject.trim().to_ascii_lowercase();
    match r.as_str() {
        "CONFIG-004" => (
            "config_choice",
            "Root 仅密钥 SSH 登录属于常见运维习惯；若您已禁用密码登录且习惯直接 root 运维，可直接信任并静默。",
            "Key-only root SSH login is a common ops preference; trust & silence if intended.",
        ),
        "DOCKER-003" => {
            let known_mgmt = [
                "portainer",
                "watchtower",
                "dozzle",
                "traefik",
                "caddy",
                "dockge",
                "komodo",
                "beszel",
                "cadvisor",
                "netdata",
                "diun",
            ]
            .iter()
            .any(|kw| s.contains(kw));
            if known_mgmt {
                (
                    "config_choice",
                    "常见容器管理/自动更新组件需挂载 docker.sock；确认是您自建容器即可信任并静默。",
                    "Standard Docker management container requires docker.sock; trust if self-deployed.",
                )
            } else {
                (
                    "verify_risk",
                    "该容器挂载了宿主机 docker.sock（等同宿主机 root 权限），请确认仅限内网访问并已开启认证后再决定是否信任。",
                    "Container mounts host docker.sock (root-equivalent). Confirm internal-only access & auth.",
                )
            }
        }
        "DOCKER-004" => (
            "config_choice",
            "组网、内网穿透、反向代理或智能家居等容器常需使用 host 网络模式；确认为自用容器即可信任静默。",
            "Mesh/proxy/gateway containers commonly use host networking; trust if expected.",
        ),
        "PROC-005" => {
            let benign_runtime = [
                "unattended-upgr",
                "aliyun",
                "cloud-init",
                "systemd",
                "tat_agent",
                "qcloud",
                "/usr/bin/node",
                "/usr/bin/python",
                "/usr/bin/dash",
                "venv/bin/python",
                "uv/python",
            ]
            .iter()
            .any(|kw| s.contains(kw));
            if benign_runtime {
                (
                    "likely_noise",
                    "常见系统自动更新、云助手或常规解释器进程，误报概率高；确认非异常任务后可标为误报并静默。",
                    "Common system updater, cloud agent, or standard runtime; likely false positive.",
                )
            } else {
                (
                    "verify_risk",
                    "检测到可疑进程行为特征，请点开核实命令行与父进程后再处理。",
                    "Suspicious process behavior cluster; inspect command line and parent process.",
                )
            }
        }
        "PROC-001" => {
            if s.ends_with(".log") {
                (
                    "likely_noise",
                    "仅命中临时目录日志文件路径（如 cron 输出重定向），非恶意脚本执行，可直接标为误报。",
                    "Matched a temporary log file path rather than script execution; likely cron noise.",
                )
            } else if s.contains("/tmp/lg-") || s.contains("vps-sentinel") {
                (
                    "likely_noise",
                    "升级维护期间在 /tmp 下产生的临时部署包或脚本记录，确认无异常可直接关闭。",
                    "Temporary deployment artifact in /tmp from maintenance; safe to close.",
                )
            } else {
                (
                    "verify_risk",
                    "解释器从 /tmp 等临时目录执行脚本；若为您自建定时任务可信任关闭，否则请点开排查。",
                    "Interpreter ran a script from /tmp. Close if your own automation, else investigate.",
                )
            }
        }
        "SERVICE-001" | "SERVICE-002" => (
            "likely_noise",
            "服务端口或程序基线变动；若为您近期新部署或升级的正常服务，直接信任关闭即可。",
            "Service listener or binary drift from recent deployment/upgrade; accept if expected.",
        ),
        "MESH-001" => (
            "verify_risk",
            "进程向组网/内网多端口发起连接；若为自用运维工具、监控或 NAS 挂载可直接信任静默，否则请排查该进程。",
            "Lateral connections across mesh/LAN. Trust if your own ops/NAS tool, else investigate.",
        ),
        "MESH-002" => (
            "verify_risk",
            "敏感管理或存储端口监听在 0.0.0.0 / 组网接口；请确认防火墙已拦截公网访问，确认仅内网可达后可信任。",
            "Admin/storage port exposed on 0.0.0.0/mesh. Verify firewall blocks public access.",
        ),
        "KEY-001" => (
            "verify_risk",
            "宿主机存在未设密码短语的 SSH 私钥；如非自动化登录必需建议清理或加口令，确认为必需可信任。",
            "Unencrypted SSH private key on host. Protect with passphrase or remove if unused.",
        ),
        "CHAIN-001" => (
            "verify_risk",
            "系统按时间窗口聚合了多条不同阶段告警；若对应子告警均为正常维护/运维工具触发，可直接关闭本次。",
            "Time-window correlation across multiple alerts. Close once underlying changes are confirmed benign.",
        ),
        "SSH-001" | "SSH-005" => (
            "verify_risk",
            "SSH 公钥登录指纹或 authorized_keys 变动；确认为您本人或常用管理机操作后即可信任关闭。",
            "SSH key login or authorized_keys change; accept if initiated by your trusted machine.",
        ),
        "FILE-001" | "FILE-002" | "PERSIST-001" => (
            "verify_risk",
            "系统配置、Web 文件或 systemd 自启动项发生变更；如为近期系统更新或面板部署引起可直接关闭。",
            "System config, web file, or systemd unit changed; close if from planned maintenance.",
        ),
        _ => (
            "verify_risk",
            "请结合主机实际用途确认是否为正常业务行为，确认无害后可一键关闭或静默同类。",
            "Verify against expected host workload, then close or silence similar alerts.",
        ),
    }
}

impl Repository {
    pub(super) async fn events_v2_groups(
        &self,
        filter: &EventGroupsFilter,
        allowed_nodes: Option<&[String]>,
    ) -> Result<Value, PanelApiError> {
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let node_names = Self::node_names_map(&connection)?;
        let archived_nodes = Self::archived_node_ids(&connection)?;
        let review_states = Self::latest_review_state_map(&connection)?;

        let sev_filter = filter
            .severity
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty() && s != "all");
        let cat_filter = filter
            .category
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty() && s != "all");
        let hint_filter = filter
            .hint
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty() && s != "all");
        let q_filter = filter
            .q
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let merge_across_nodes = filter.group_by.eq_ignore_ascii_case("rule");

        #[allow(clippy::type_complexity)]
        struct GroupAcc {
            node_ids: BTreeSet<String>,
            node_names: BTreeSet<String>,
            rule_id: String,
            category: String,
            severity: String,
            title: String,
            subject: String,
            subjects: BTreeSet<String>,
            count: i64,
            latest_ts: String,
            first_ts: String,
            sample_target_type: String,
            sample_target_id: String,
        }

        let mut groups: BTreeMap<String, GroupAcc> = BTreeMap::new();
        let mut total_pending_events = 0_i64;

        let mut ingest_row = |target_type: &str,
                              id: String,
                              node_id: String,
                              rule_id: String,
                              category: String,
                              severity: String,
                              title: String,
                              subject: String,
                              timestamp: String| {
            if !scope_contains(allowed_nodes, &node_id) {
                return;
            }
            if let Some(nf) = filter.node_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                if node_id != nf {
                    return;
                }
            } else if archived_nodes.contains(&node_id) {
                return;
            }
            let state = review_states
                .get(&(target_type.to_string(), id.clone()))
                .cloned()
                .unwrap_or_else(|| "needs_review".to_string());
            if !is_unresolved_state(&state) {
                return;
            }
            let sev_lc = severity.trim().to_ascii_lowercase();
            let cat_lc = category.trim().to_ascii_lowercase();
            if let Some(sf) = sev_filter.as_deref() {
                if sev_lc != sf {
                    return;
                }
            }
            if let Some(cf) = cat_filter.as_deref() {
                if !cat_lc.contains(cf) {
                    return;
                }
            }
            let nname = node_names
                .get(&node_id)
                .cloned()
                .unwrap_or_else(|| node_id.clone());
            if let Some(qf) = q_filter.as_deref() {
                let hay = format!("{nname} {rule_id} {title} {subject}").to_ascii_lowercase();
                if !hay.contains(qf) {
                    return;
                }
            }

            total_pending_events += 1;
            let key = if merge_across_nodes {
                format!("*||{rule_id}")
            } else {
                format!("{node_id}||{rule_id}||{subject}")
            };

            let entry = groups.entry(key).or_insert_with(|| GroupAcc {
                node_ids: BTreeSet::new(),
                node_names: BTreeSet::new(),
                rule_id: rule_id.clone(),
                category: cat_lc.clone(),
                severity: sev_lc.clone(),
                title: title.clone(),
                subject: subject.clone(),
                subjects: BTreeSet::new(),
                count: 0,
                latest_ts: timestamp.clone(),
                first_ts: timestamp.clone(),
                sample_target_type: target_type.to_string(),
                sample_target_id: id.clone(),
            });
            entry.node_ids.insert(node_id);
            entry.node_names.insert(nname);
            entry.subjects.insert(subject);
            entry.count += 1;
            if sev_rank(&sev_lc) > sev_rank(&entry.severity) {
                entry.severity = sev_lc;
            }
            if timestamp > entry.latest_ts {
                entry.latest_ts = timestamp.clone();
                entry.sample_target_type = target_type.to_string();
                entry.sample_target_id = id;
                entry.title = title;
            }
            if timestamp < entry.first_ts {
                entry.first_ts = timestamp;
            }
        };

        // Findings
        {
            let mut stmt = connection.prepare(
                "SELECT id, node_id, rule_id, category, severity, title, subject, timestamp FROM findings",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                ))
            })?;
            for row in rows {
                let (id, node_id, rule_id, category, severity, title, subject, ts) = row?;
                ingest_row("finding", id, node_id, rule_id, category, severity, title, subject, ts);
            }
        }

        // Baseline drifts
        {
            let mut stmt = connection.prepare(
                "SELECT id, node_id, rule_id, category, severity, subject, timestamp FROM baseline_drifts",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                ))
            })?;
            for row in rows {
                let (id, node_id, rule_id, category, severity, subject, ts) = row?;
                let title = format!("基线变更 ({rule_id})");
                ingest_row(
                    "baseline_drift",
                    id,
                    node_id,
                    rule_id,
                    category,
                    severity,
                    title,
                    subject,
                    ts,
                );
            }
        }

        // Incidents
        {
            let mut stmt = connection.prepare(
                "SELECT id, node_id, severity, title, last_seen FROM incidents",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })?;
            for row in rows {
                let (id, node_id, severity, title, ts) = row?;
                ingest_row(
                    "incident",
                    id,
                    node_id,
                    "INCIDENT".to_string(),
                    "incident".to_string(),
                    severity,
                    title.clone(),
                    title,
                    ts,
                );
            }
        }

        let mut likely_noise_groups = 0_i64;
        let mut config_choice_groups = 0_i64;
        let mut verify_risk_groups = 0_i64;
        let mut items = Vec::new();

        for (group_key, acc) in groups {
            let (hint_kind, hint_zh, hint_en) = classify_triage_hint(&acc.rule_id, &acc.subject);
            match hint_kind {
                "likely_noise" => likely_noise_groups += 1,
                "config_choice" => config_choice_groups += 1,
                _ => verify_risk_groups += 1,
            }
            if let Some(hf) = hint_filter.as_deref() {
                if hint_kind != hf {
                    continue;
                }
            }
            let explicit_node = filter
                .node_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let single_node_id = if let Some(nf) = explicit_node {
                nf.to_string()
            } else if !merge_across_nodes && acc.node_ids.len() == 1 {
                acc.node_ids.iter().next().cloned().unwrap_or_default()
            } else {
                "*".to_string()
            };
            let node_names_vec: Vec<String> = acc.node_names.into_iter().collect();
            let display_node = if node_names_vec.len() == 1 {
                node_names_vec[0].clone()
            } else {
                format!("{} 台主机 ({})", node_names_vec.len(), node_names_vec.join(", "))
            };
            let display_subject = if merge_across_nodes && acc.subjects.len() > 1 {
                let preview: Vec<String> = acc.subjects.iter().take(3).cloned().collect();
                if acc.subjects.len() > 3 {
                    format!("{} 等 {} 项", preview.join(" / "), acc.subjects.len())
                } else {
                    preview.join(" / ")
                }
            } else {
                acc.subject.clone()
            };
            items.push((
                hint_kind == "verify_risk",
                sev_rank(&acc.severity),
                acc.count,
                acc.latest_ts.clone(),
                json!({
                    "group_key": group_key,
                    "node_id": single_node_id,
                    "node_name": display_node,
                    "node_count": acc.node_ids.len(),
                    "rule_id": acc.rule_id,
                    "category": acc.category,
                    "severity": acc.severity,
                    "title": acc.title,
                    "subject": acc.subject,
                    "display_subject": display_subject,
                    "match_all_subjects": merge_across_nodes,
                    "count": acc.count,
                    "latest_timestamp": acc.latest_ts,
                    "first_timestamp": acc.first_ts,
                    "sample_target_type": acc.sample_target_type,
                    "sample_target_id": acc.sample_target_id,
                    "hint_kind": hint_kind,
                    "hint_zh": hint_zh,
                    "hint_en": hint_en,
                }),
            ));
        }

        // Put verify_risk first, then highest severity, then highest duplicate count, then latest timestamp.
        items.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| b.2.cmp(&a.2))
                .then_with(|| b.3.cmp(&a.3))
        });

        let active_suppressions_count: i64 = connection
            .query_row("SELECT COUNT(*) FROM review_suppressions", [], |r| r.get(0))
            .unwrap_or(0);

        let serialized: Vec<Value> = items.into_iter().map(|(_, _, _, _, v)| v).collect();
        Ok(json!({
            "items": serialized,
            "summary": {
                "total_pending_events": total_pending_events,
                "total_groups": likely_noise_groups + config_choice_groups + verify_risk_groups,
                "verify_risk_groups": verify_risk_groups,
                "config_choice_groups": config_choice_groups,
                "likely_noise_groups": likely_noise_groups,
                "active_suppressions_count": active_suppressions_count,
            }
        }))
    }

    pub(super) async fn triage_event_group(
        &self,
        input: EventGroupTriageInput<'_>,
        allowed_nodes: Option<&[String]>,
    ) -> Result<Value, PanelApiError> {
        let normalized_state = normalize_v2_event_state(input.state)?;
        let rule_id_owned = input.rule_id.trim().to_ascii_uppercase();
        let rule_id = rule_id_owned.as_str();
        if rule_id.is_empty() || rule_id.len() > 128 {
            return Err(PanelApiError::detail(
                StatusCode::BAD_REQUEST,
                "invalid_rule_id",
                "缺少有效的规则编号",
            ));
        }
        let clean_reason: String = input.reason.trim().chars().take(500).collect();

        let target_node_scope = if input.all_nodes || input.node_id == Some("*") {
            if allowed_nodes.is_some() && input.remember_rule {
                return Err(PanelApiError::detail(
                    StatusCode::FORBIDDEN,
                    "forbidden_global_suppression",
                    "仅拥有全部节点权限的管理员可创建全局静默规则",
                ));
            }
            None
        } else {
            let nid = input.node_id.unwrap_or("").trim();
            if nid.is_empty() {
                return Err(PanelApiError::detail(
                    StatusCode::BAD_REQUEST,
                    "node_id_required",
                    "请指定目标服务器节点或勾选全服生效",
                ));
            }
            if !scope_contains(allowed_nodes, nid) {
                return Err(PanelApiError::new(
                    StatusCode::FORBIDDEN,
                    "forbidden_node_scope",
                ));
            }
            Some(nid.to_string())
        };

        let subject_pattern = if input.match_all_subjects {
            "*".to_string()
        } else {
            let clean_subj = input
                .subject
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            match clean_subj {
                Some(s) => s,
                None => {
                    return Err(PanelApiError::detail(
                        StatusCode::BAD_REQUEST,
                        "subject_required",
                        "未开启全部对象匹配时必须指定精确的对象 subject",
                    ));
                }
            }
        };
        let subject_matches = |subj: &str| -> bool {
            if input.match_all_subjects {
                suppression_subject_matches(&subject_pattern, subj)
            } else {
                subj == subject_pattern
            }
        };

        let now = Utc::now().to_rfc3339();
        let mut conn = self.connection.lock().map_err(sqlite_lock_error)?;
        let review_states = Self::latest_review_state_map(&conn)?;
        let tx = conn.transaction()?;

        let mut updated_count = 0_usize;

        // Collect & resolve matching unresolved findings
        let mut to_review: Vec<(&'static str, String, String)> = Vec::new();
        {
            let mut stmt = tx.prepare(
                "SELECT id, node_id, subject FROM findings WHERE UPPER(rule_id) = ?1",
            )?;
            let rows = stmt.query_map(params![rule_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            for row in rows {
                let (id, nid, subj) = row?;
                if !scope_contains(allowed_nodes, &nid) {
                    continue;
                }
                if let Some(ref scope_nid) = target_node_scope {
                    if &nid != scope_nid {
                        continue;
                    }
                }
                if !subject_matches(&subj) {
                    continue;
                }
                let st = review_states
                    .get(&("finding".to_string(), id.clone()))
                    .map(|s| s.as_str())
                    .unwrap_or("needs_review");
                if is_unresolved_state(st) {
                    to_review.push(("finding", id, nid));
                }
            }
        }

        // Collect & resolve matching unresolved baseline_drifts
        {
            let mut stmt = tx.prepare(
                "SELECT id, node_id, subject FROM baseline_drifts WHERE UPPER(rule_id) = ?1",
            )?;
            let rows = stmt.query_map(params![rule_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            for row in rows {
                let (id, nid, subj) = row?;
                if !scope_contains(allowed_nodes, &nid) {
                    continue;
                }
                if let Some(ref scope_nid) = target_node_scope {
                    if &nid != scope_nid {
                        continue;
                    }
                }
                if !subject_matches(&subj) {
                    continue;
                }
                let st = review_states
                    .get(&("baseline_drift".to_string(), id.clone()))
                    .map(|s| s.as_str())
                    .unwrap_or("needs_review");
                if is_unresolved_state(st) {
                    to_review.push(("baseline_drift", id, nid));
                }
            }
        }

        // Incidents if rule_id == "INCIDENT"
        if rule_id.eq_ignore_ascii_case("INCIDENT") {
            let mut stmt = tx.prepare("SELECT id, node_id, title FROM incidents")?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            for row in rows {
                let (id, nid, title) = row?;
                if !scope_contains(allowed_nodes, &nid) {
                    continue;
                }
                if let Some(ref scope_nid) = target_node_scope {
                    if &nid != scope_nid {
                        continue;
                    }
                }
                if !subject_matches(&title) {
                    continue;
                }
                let st = review_states
                    .get(&("incident".to_string(), id.clone()))
                    .map(|s| s.as_str())
                    .unwrap_or("needs_review");
                if is_unresolved_state(st) {
                    to_review.push(("incident", id, nid));
                }
            }
        }

        let effective_reason = if clean_reason.is_empty() {
            if input.remember_rule {
                format!("已按同类静默规则批量设为 {normalized_state}")
            } else {
                format!("已在事件归类页一键设为 {normalized_state}")
            }
        } else {
            clean_reason
        };

        for (ttype, tid, nid) in to_review {
            let rid = Uuid::new_v4().to_string();
            tx.execute(
                "INSERT INTO event_reviews
                 (id, target_type, target_id, node_id, state, reason, reviewer_user_id, reviewer_name, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    rid,
                    ttype,
                    tid,
                    nid,
                    normalized_state,
                    effective_reason,
                    input.reviewer_user_id,
                    input.reviewer_name,
                    now
                ],
            )?;
            updated_count += 1;
        }

        let mut suppression_id: Option<String> = None;
        if input.remember_rule && RESOLVED_STATES.contains(&normalized_state) {
            let sup_node = target_node_scope.as_deref().unwrap_or("*");
            let existing: Option<String> = tx
                .query_row(
                    "SELECT id FROM review_suppressions
                     WHERE node_id = ?1 AND rule_id = ?2 AND subject_pattern = ?3 LIMIT 1",
                    params![sup_node, rule_id, subject_pattern],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(eid) = existing {
                tx.execute(
                    "UPDATE review_suppressions
                     SET action_state = ?1, reason = ?2, created_by = ?3, created_at = ?4
                     WHERE id = ?5",
                    params![normalized_state, effective_reason, input.reviewer_name, now, eid],
                )?;
                suppression_id = Some(eid);
            } else {
                let sid = Uuid::new_v4().to_string();
                tx.execute(
                    "INSERT INTO review_suppressions
                     (id, node_id, rule_id, subject_pattern, action_state, reason, created_by, created_at, hit_count, last_hit_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, '')",
                    params![
                        sid,
                        sup_node,
                        rule_id,
                        subject_pattern,
                        normalized_state,
                        effective_reason,
                        input.reviewer_name,
                        now
                    ],
                )?;
                suppression_id = Some(sid);
            }
        }

        tx.commit()?;
        Ok(json!({
            "updated_count": updated_count,
            "state": normalized_state,
            "rule_id": rule_id,
            "node_id": target_node_scope.unwrap_or_else(|| "*".to_string()),
            "subject_pattern": subject_pattern,
            "suppression_id": suppression_id,
        }))
    }

    pub(super) async fn list_review_suppressions(
        &self,
        allowed_nodes: Option<&[String]>,
    ) -> Result<Vec<Value>, PanelApiError> {
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let node_names = Self::node_names_map(&connection)?;
        let mut stmt = connection.prepare(
            "SELECT id, node_id, rule_id, subject_pattern, action_state, reason, created_by, created_at, hit_count, last_hit_at
             FROM review_suppressions
             ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, i64>(8)?,
                r.get::<_, String>(9)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, node_id, rule_id, subject_pattern, action_state, reason, created_by, created_at, hit_count, last_hit_at) = row?;
            if node_id != "*" && !scope_contains(allowed_nodes, &node_id) {
                continue;
            }
            let node_name = if node_id == "*" {
                "全部服务器".to_string()
            } else {
                node_names.get(&node_id).cloned().unwrap_or_else(|| node_id.clone())
            };
            out.push(json!({
                "id": id,
                "node_id": node_id,
                "node_name": node_name,
                "rule_id": rule_id,
                "subject_pattern": subject_pattern,
                "action_state": action_state,
                "reason": reason,
                "created_by": created_by,
                "created_at": created_at,
                "hit_count": hit_count,
                "last_hit_at": last_hit_at,
            }));
        }
        Ok(out)
    }

    pub(super) async fn delete_review_suppression(
        &self,
        id: &str,
        allowed_nodes: Option<&[String]>,
    ) -> Result<Value, PanelApiError> {
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let row: Option<(String, String, String)> = connection
            .query_row(
                "SELECT node_id, rule_id, subject_pattern FROM review_suppressions WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((node_id, rule_id, subject_pattern)) = row else {
            return Err(PanelApiError::new(
                StatusCode::NOT_FOUND,
                "suppression_not_found",
            ));
        };
        if node_id == "*" && allowed_nodes.is_some() {
            return Err(PanelApiError::new(
                StatusCode::FORBIDDEN,
                "forbidden_global_suppression",
            ));
        }
        if node_id != "*" && !scope_contains(allowed_nodes, &node_id) {
            return Err(PanelApiError::new(
                StatusCode::FORBIDDEN,
                "forbidden_node_scope",
            ));
        }
        connection.execute("DELETE FROM review_suppressions WHERE id = ?1", params![id])?;
        Ok(json!({
            "ok": true,
            "id": id,
            "node_id": node_id,
            "rule_id": rule_id,
            "subject_pattern": subject_pattern,
        }))
    }
}

#[cfg(test)]
mod v4_correlation_tests {
    use super::{
        build_cross_node_correlations, collect_cross_node_signals, is_suspicious_pre_offline_event,
    };
    use std::collections::{BTreeMap, BTreeSet};

    #[test]
    fn flags_suspicious_offline_when_high_signal_precedes_silence() {
        assert!(is_suspicious_pre_offline_event(
            "PROC-007",
            4,
            "2026-12-05T10:00:00Z",
            "2026-12-05T10:08:00Z"
        ));
        assert!(is_suspicious_pre_offline_event(
            "TAMPER-002",
            3,
            "2026-12-05T09:55:00Z",
            "2026-12-05T10:05:00Z"
        ));
        assert!(!is_suspicious_pre_offline_event(
            "SSH-004",
            1,
            "2026-12-05T10:00:00Z",
            "2026-12-05T10:05:00Z"
        ));
    }

    #[test]
    fn correlates_reused_ssh_key_fingerprint_and_multi_node_attacker_ip() {
        let mut key_fps: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>, String)> =
            BTreeMap::new();
        let mut high_ips: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>, String)> =
            BTreeMap::new();
        let ev = r#"[{"key":"key_fingerprint","value":"SHA256:stolenKey123"},{"key":"source_ip","value":"60.177.42.227"}]"#;
        collect_cross_node_signals(
            "node-huawei",
            "SSH-001",
            4,
            "2026-12-05T10:00:00Z",
            ev,
            &mut key_fps,
            &mut high_ips,
        );
        collect_cross_node_signals(
            "node-dmit",
            "SSH-001",
            4,
            "2026-12-05T10:02:00Z",
            ev,
            &mut key_fps,
            &mut high_ips,
        );
        let mut labels = BTreeMap::new();
        labels.insert("node-huawei".to_string(), "huawei-vps".to_string());
        labels.insert("node-dmit".to_string(), "dmit-vps".to_string());

        let corrs = build_cross_node_correlations(&key_fps, &high_ips, &labels);
        assert!(corrs.iter().any(|c| c["kind"] == "ssh_key_reuse" && c["node_count"] == 2));
        assert!(corrs
            .iter()
            .any(|c| c["kind"] == "multi_node_attacker_ip"
                && c["indicator"] == "60.177.42.227"
                && c["node_count"] == 2));

        // Private / Tailscale / loopback IPs must never be exposed in cross-node correlations
        let mut private_ips = BTreeMap::new();
        for addr in ["10.0.0.5", "192.168.1.10", "100.64.0.12", "127.0.0.1"] {
            super::record_cross_node_public_ip("node-a", "SSH-001", "2026-12-05T10:00:00Z", addr, &mut private_ips);
            super::record_cross_node_public_ip("node-b", "SSH-001", "2026-12-05T10:01:00Z", addr, &mut private_ips);
        }
        assert!(private_ips.is_empty(), "private/tailscale/loopback IPs must be filtered out");
    }
}
