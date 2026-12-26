use super::auth_handlers::{
    json_with_request_id, request_id_from_headers, require_session, require_session_write,
    V2ApiError,
};
use super::auth_repo::AuditLogEntry;
use super::auth_v2::{effective_client_ip, UserRole};
use super::intel_v2::{build_pinned_http_client, validate_intel_or_ai_url_and_resolve};
use super::{invalidate_summary_cache, sqlite_lock_error, AppState};
use axum::extract::{ConnectInfo, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use chrono::{Duration, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use tracing::{info, warn};
use uuid::Uuid;

const CISA_KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const OSV_QUERYBATCH_URL: &str = "https://api.osv.dev/v1/querybatch";
const OSV_VULN_DETAIL_PREFIX: &str = "https://api.osv.dev/v1/vulns/";
const MAX_KEV_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_OSV_BODY_BYTES: usize = 6 * 1024 * 1024;
const SETTING_CVE_KEV_LAST_SYNC: &str = "cve_kev_last_sync_at";
const SETTING_CVE_KEV_COUNT: &str = "cve_kev_count";
const SETTING_CVE_KEV_CATALOG_VERSION: &str = "cve_kev_catalog_version";
const SETTING_CVE_LAST_SCAN_AT: &str = "cve_fleet_last_scan_at";
const SETTING_CVE_LAST_ERROR: &str = "cve_last_sync_error";

#[derive(Debug, Deserialize)]
pub(super) struct CveListQuery {
    pub node_id: Option<String>,
    pub kev_only: Option<bool>,
    pub severity: Option<String>,
    pub status: Option<String>,
    pub q: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct CisaKevCatalog {
    #[serde(default, rename = "catalogVersion")]
    catalog_version: String,
    #[serde(default)]
    vulnerabilities: Vec<CisaKevEntry>,
}

#[derive(Debug, Deserialize)]
struct CisaKevEntry {
    #[serde(default, rename = "cveID")]
    cve_id: String,
    #[serde(default, rename = "vendorProject")]
    vendor_project: String,
    #[serde(default)]
    product: String,
    #[serde(default, rename = "vulnerabilityName")]
    vulnerability_name: String,
    #[serde(default, rename = "dateAdded")]
    date_added: String,
    #[serde(default, rename = "dueDate")]
    due_date: String,
    #[serde(default, rename = "shortDescription")]
    short_description: String,
    #[serde(default, rename = "requiredAction")]
    required_action: String,
    #[serde(default, rename = "knownRansomwareCampaignUse")]
    known_ransomware: String,
}

#[derive(Debug, Clone)]
struct NodePackageEntry {
    name: String,
    version: String,
}

#[derive(Debug, Clone)]
struct NodePackagesSnapshot {
    node_id: String,
    node_name: String,
    ecosystem: String,
    packages: Vec<NodePackageEntry>,
}

fn read_setting(conn: &Connection, key: &str) -> String {
    conn.query_row(
        "SELECT value FROM panel_settings WHERE key = ?1",
        params![key],
        |r| r.get::<_, String>(0),
    )
    .optional()
    .ok()
    .flatten()
    .unwrap_or_default()
}

fn write_setting(conn: &Connection, key: &str, value: &str) {
    let now = Utc::now().to_rfc3339();
    let _ = conn.execute(
        "INSERT INTO panel_settings (key, value, updated_at) VALUES (?1, ?2, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        params![key, value, now],
    );
}

async fn read_bounded_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if let Some(len) = resp.content_length() {
        if len as usize > max_bytes {
            return Err(format!("响应体超过上限 ({len} > {max_bytes})"));
        }
    }
    let mut out = Vec::with_capacity(64 * 1024);
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("读取响应分片失败: {e}"))?
    {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!("响应体超过最大限制 ({max_bytes} 字节)"));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Extract canonical `CVE-YYYY-NNNN...` from OSV advisory IDs like `DEBIAN-CVE-2024-3094` or `UBUNTU-CVE-2024-6387`.
pub(super) fn extract_canonical_cve_id(osv_id: &str) -> Option<String> {
    let upper = osv_id.trim().to_ascii_uppercase();
    if let Some(idx) = upper.find("CVE-") {
        let rest = &upper[idx..];
        let token: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect();
        let parts: Vec<&str> = token.split('-').collect();
        if parts.len() == 3
            && parts[0] == "CVE"
            && parts[1].len() == 4
            && parts[1].chars().all(|c| c.is_ascii_digit())
            && parts[2].len() >= 4
            && parts[2].chars().all(|c| c.is_ascii_digit())
        {
            return Some(token);
        }
    }
    None
}

/// Sync CISA Known Exploited Vulnerabilities (KEV) official JSON catalog.
pub(super) async fn sync_cisa_kev_catalog(state: &AppState) -> Result<Value, String> {
    let (parsed_url, addrs) = validate_intel_or_ai_url_and_resolve(
        CISA_KEV_URL,
        false,
        "ssrf_blocked_cve_url",
        "cve_dns_failed",
    )
    .await
    .map_err(|e| format!("CISA KEV 地址校验失败: {}", e.code))?;

    let client = build_pinned_http_client(&parsed_url, &addrs, 25)
        .map_err(|e| format!("创建 HTTP 客户端失败: {}", e.code))?;
    let resp = client
        .get(parsed_url)
        .header(reqwest::header::USER_AGENT, "LiteGuard-Panel/0.11")
        .send()
        .await
        .map_err(|e| format!("拉取 CISA KEV 失败: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("CISA KEV 返回 HTTP {}", resp.status().as_u16()));
    }
    let bytes = read_bounded_bytes(resp, MAX_KEV_BODY_BYTES).await?;
    let catalog: CisaKevCatalog =
        serde_json::from_slice(&bytes).map_err(|e| format!("解析 CISA KEV JSON 失败: {e}"))?;

    let now = Utc::now().to_rfc3339();
    let count = catalog.vulnerabilities.len();
    {
        let mut conn = state
            .repo
            .connection
            .lock()
            .map_err(|e| format!("db lock: {e}"))?;
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        for item in &catalog.vulnerabilities {
            let cve = item.cve_id.trim().to_ascii_uppercase();
            if cve.is_empty() {
                continue;
            }
            tx.execute(
                "INSERT INTO cve_kev_catalog
                 (cve_id, vendor_project, product, vulnerability_name, date_added, due_date,
                  short_description, required_action, known_ransomware, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(cve_id) DO UPDATE SET
                   vendor_project = excluded.vendor_project,
                   product = excluded.product,
                   vulnerability_name = excluded.vulnerability_name,
                   date_added = excluded.date_added,
                   due_date = excluded.due_date,
                   short_description = excluded.short_description,
                   required_action = excluded.required_action,
                   known_ransomware = excluded.known_ransomware,
                   updated_at = excluded.updated_at",
                params![
                    cve,
                    item.vendor_project.trim(),
                    item.product.trim(),
                    item.vulnerability_name.trim(),
                    item.date_added.trim(),
                    item.due_date.trim(),
                    item.short_description.trim(),
                    item.required_action.trim(),
                    item.known_ransomware.trim(),
                    now,
                ],
            )
            .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        write_setting(&conn, SETTING_CVE_KEV_LAST_SYNC, &now);
        write_setting(&conn, SETTING_CVE_KEV_COUNT, &count.to_string());
        write_setting(
            &conn,
            SETTING_CVE_KEV_CATALOG_VERSION,
            catalog.catalog_version.trim(),
        );
        write_setting(&conn, SETTING_CVE_LAST_ERROR, "");
    }

    info!(
        kev_count = count,
        catalog_version = %catalog.catalog_version,
        "synced CISA KEV vulnerability catalog"
    );
    Ok(json!({
        "ok": true,
        "kev_count": count,
        "catalog_version": catalog.catalog_version,
        "synced_at": now,
    }))
}

fn load_active_nodes_packages(
    conn: &Connection,
    node_filter: Option<&str>,
) -> Vec<NodePackagesSnapshot> {
    let mut out = Vec::new();
    let Ok(mut stmt) = conn.prepare(
        "SELECT n.node_id, COALESCE(NULLIF(m.display_name, ''), n.node_name), COALESCE(m.capabilities_json, '{}')
         FROM nodes n
         LEFT JOIN node_meta m ON m.node_id = n.node_id
         WHERE COALESCE(m.status, 'active') NOT IN ('archived', 'revoked')
         ORDER BY n.node_name ASC",
    ) else {
        return out;
    };
    let Ok(rows) = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
        ))
    }) else {
        return out;
    };
    for (nid, name, caps_raw) in rows.flatten() {
        if let Some(filter) = node_filter.filter(|s| !s.trim().is_empty()) {
            if nid != filter && name != filter {
                continue;
            }
        }
        let Ok(caps) = serde_json::from_str::<Value>(&caps_raw) else {
            continue;
        };
        let Some(pkg_obj) = caps.get("os_packages") else {
            continue;
        };
        let ecosystem = pkg_obj["ecosystem"].as_str().unwrap_or("").trim().to_string();
        if ecosystem.is_empty() {
            continue;
        }
        let mut packages = Vec::new();
        if let Some(arr) = pkg_obj["packages"].as_array() {
            for item in arr.iter().take(400) {
                let pname = item["name"].as_str().unwrap_or("").trim();
                let pver = item["version"].as_str().unwrap_or("").trim();
                if !pname.is_empty() && !pver.is_empty() {
                    packages.push(NodePackageEntry {
                        name: pname.to_string(),
                        version: pver.to_string(),
                    });
                }
            }
        }
        if !packages.is_empty() {
            out.push(NodePackagesSnapshot {
                node_id: nid,
                node_name: name,
                ecosystem,
                packages,
            });
        }
    }
    out
}

async fn fetch_osv_vuln_detail(client: &reqwest::Client, osv_id: &str) -> Option<(String, String, String)> {
    let clean = osv_id.trim();
    if clean.is_empty()
        || !clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return None;
    }
    let url = format!("{OSV_VULN_DETAIL_PREFIX}{clean}");
    let resp = client
        .get(url)
        .header(reqwest::header::USER_AGENT, "LiteGuard-Panel/0.11")
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let bytes = read_bounded_bytes(resp, 512 * 1024).await.ok()?;
    let val: Value = serde_json::from_slice(&bytes).ok()?;
    let summary = val["summary"]
        .as_str()
        .or_else(|| val["details"].as_str())
        .unwrap_or("")
        .trim()
        .chars()
        .take(260)
        .collect::<String>();
    let mut fixed = String::new();
    if let Some(affected) = val["affected"].as_array() {
        'outer: for aff in affected {
            if let Some(ranges) = aff["ranges"].as_array() {
                for r in ranges {
                    if let Some(events) = r["events"].as_array() {
                        for ev in events {
                            if let Some(fx) = ev["fixed"].as_str().filter(|s| !s.trim().is_empty())
                            {
                                fixed = fx.trim().to_string();
                                break 'outer;
                            }
                        }
                    }
                }
            }
        }
    }
    let sev_raw = val["database_specific"]["urgency"]
        .as_str()
        .or_else(|| val["database_specific"]["severity"].as_str())
        .or_else(|| {
            val["severity"]
                .as_array()
                .and_then(|a| a.first())
                .and_then(|s| s["score"].as_str())
        })
        .unwrap_or("");
    let severity = classify_osv_severity(sev_raw);
    Some((summary, fixed, severity))
}

fn classify_osv_severity(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.contains("critical") {
        "critical".to_string()
    } else if lower.contains("high") || lower.contains("important") {
        "high".to_string()
    } else if lower.contains("low") || lower.contains("unimportant") || lower.contains("negligible") {
        "low".to_string()
    } else {
        "medium".to_string()
    }
}

/// Scan active nodes' reported OS packages against OSV.dev batch API & cross-reference with CISA KEV.
pub(super) async fn scan_fleet_vulnerabilities_osv(
    state: &AppState,
    node_filter: Option<&str>,
) -> Result<Value, String> {
    let (nodes, kev_map) = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(|e| format!("db lock: {e}"))?;
        let nodes = load_active_nodes_packages(&conn, node_filter);
        let mut kev_map: BTreeMap<String, (String, String, String)> = BTreeMap::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT cve_id, vulnerability_name, short_description, required_action FROM cve_kev_catalog",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ))
            }) {
                for (cve, name, desc, act) in rows.flatten() {
                    kev_map.insert(cve, (name, desc, act));
                }
            }
        }
        (nodes, kev_map)
    };

    if nodes.is_empty() {
        return Ok(json!({
            "ok": true,
            "scanned_nodes": 0,
            "total_open_vulns": 0,
            "kev_open_vulns": 0,
            "note": "暂无节点上报已装软件包清单（等待 Agent 升级至 v0.11.0 并完成首次心跳）"
        }));
    }

    let (parsed_url, addrs) = validate_intel_or_ai_url_and_resolve(
        OSV_QUERYBATCH_URL,
        false,
        "ssrf_blocked_osv_url",
        "osv_dns_failed",
    )
    .await
    .map_err(|e| format!("OSV API 地址校验失败: {}", e.code))?;
    let client = build_pinned_http_client(&parsed_url, &addrs, 25)
        .map_err(|e| format!("创建 OSV HTTP 客户端失败: {}", e.code))?;

    let now = Utc::now().to_rfc3339();
    let mut total_vulns_found = 0usize;
    let mut total_kev_found = 0usize;
    let mut detail_cache: BTreeMap<String, (String, String, String)> = BTreeMap::new();
    let mut detail_fetches_remaining = 40usize;

    for node in &nodes {
        let mut matched_keys: BTreeSet<(String, String)> = BTreeSet::new();
        #[allow(clippy::type_complexity)]
        let mut findings_for_node: Vec<(
            String,
            String,
            String,
            String,
            String,
            String,
            bool,
            String,
            String,
        )> = Vec::new();

        for chunk in node.packages.chunks(80) {
            let queries: Vec<Value> = chunk
                .iter()
                .map(|p| {
                    json!({
                        "package": {
                            "name": p.name,
                            "ecosystem": node.ecosystem,
                        },
                        "version": p.version,
                    })
                })
                .collect();
            let resp = match client
                .post(parsed_url.clone())
                .header(reqwest::header::USER_AGENT, "LiteGuard-Panel/0.11")
                .json(&json!({ "queries": queries }))
                .send()
                .await
            {
                Ok(r) if r.status().is_success() => r,
                Ok(r) => {
                    warn!(
                        node = %node.node_name,
                        status = r.status().as_u16(),
                        "OSV batch query returned non-success status"
                    );
                    continue;
                }
                Err(err) => {
                    warn!(node = %node.node_name, error = %err, "OSV batch query failed");
                    continue;
                }
            };
            let Ok(bytes) = read_bounded_bytes(resp, MAX_OSV_BODY_BYTES).await else {
                continue;
            };
            let Ok(val) = serde_json::from_slice::<Value>(&bytes) else {
                continue;
            };
            let Some(results) = val["results"].as_array() else {
                continue;
            };
            for (idx, res_item) in results.iter().enumerate() {
                let Some(pkg) = chunk.get(idx) else {
                    continue;
                };
                let Some(vulns) = res_item["vulns"].as_array() else {
                    continue;
                };
                for v in vulns.iter().take(15) {
                    let osv_id = v["id"].as_str().unwrap_or("").trim().to_string();
                    if osv_id.is_empty() {
                        continue;
                    }
                    let cve_id = extract_canonical_cve_id(&osv_id)
                        .unwrap_or_else(|| osv_id.clone());
                    if !matched_keys.insert((cve_id.clone(), pkg.name.clone())) {
                        continue;
                    }
                    let kev_info = kev_map.get(&cve_id);
                    let is_kev = kev_info.is_some();

                    let (summary, fixed_version, severity) = if let Some((kname, kdesc, kact)) =
                        kev_info
                    {
                        let mut fixed = String::new();
                        if detail_fetches_remaining > 0 {
                            if let Some(cached) = detail_cache.get(&osv_id) {
                                fixed = cached.1.clone();
                            } else {
                                detail_fetches_remaining -= 1;
                                if let Some(d) = fetch_osv_vuln_detail(&client, &osv_id).await {
                                    fixed = d.1.clone();
                                    detail_cache.insert(osv_id.clone(), d);
                                }
                            }
                        }
                        let sum = format!(
                            "[CISA KEV 在野利用] {kname} — {}（{}）",
                            kdesc.chars().take(180).collect::<String>(),
                            kact.chars().take(100).collect::<String>()
                        );
                        (sum, fixed, "critical".to_string())
                    } else if detail_fetches_remaining > 0
                        && is_high_exposure_package(&pkg.name)
                    {
                        if let Some(cached) = detail_cache.get(&osv_id) {
                            cached.clone()
                        } else {
                            detail_fetches_remaining -= 1;
                            let fetched = fetch_osv_vuln_detail(&client, &osv_id)
                                .await
                                .unwrap_or_else(|| {
                                    (
                                        format!("{} 软件包存在上游漏洞 {cve_id}", pkg.name),
                                        String::new(),
                                        "medium".to_string(),
                                    )
                                });
                            detail_cache.insert(osv_id.clone(), fetched.clone());
                            fetched
                        }
                    } else {
                        (
                            format!("{} ({}) 存在已知安全漏洞 {cve_id}", pkg.name, pkg.version),
                            String::new(),
                            if is_high_exposure_package(&pkg.name) {
                                "high".to_string()
                            } else {
                                "medium".to_string()
                            },
                        )
                    };

                    let ref_url = if cve_id.starts_with("CVE-") {
                        format!("https://nvd.nist.gov/vuln/detail/{cve_id}")
                    } else {
                        format!("https://osv.dev/vulnerability/{osv_id}")
                    };
                    findings_for_node.push((
                        cve_id,
                        osv_id,
                        pkg.name.clone(),
                        pkg.version.clone(),
                        fixed_version,
                        severity,
                        is_kev,
                        summary,
                        ref_url,
                    ));
                }
            }
        }

        // Persist node vulnerabilities & auto-resolve upgraded packages
        let mut conn = state
            .repo
            .connection
            .lock()
            .map_err(|e| format!("db lock: {e}"))?;
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        // Mark previously open items for this node as resolved if no longer matched
        tx.execute(
            "UPDATE node_vulnerabilities SET status = 'resolved', last_seen_at = ?1
             WHERE node_id = ?2 AND status = 'open'",
            params![now, node.node_id],
        )
        .map_err(|e| e.to_string())?;

        for (cve_id, osv_id, pkg_name, installed_ver, fixed_ver, sev, is_kev, summary, ref_url) in
            &findings_for_node
        {
            total_vulns_found += 1;
            if *is_kev {
                total_kev_found += 1;
            }
            tx.execute(
                "INSERT INTO node_vulnerabilities
                 (id, node_id, cve_id, osv_id, ecosystem, package_name, installed_version,
                  fixed_version, severity, is_kev, summary, reference_url, status, first_seen_at, last_seen_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 'open', ?13, ?13)
                 ON CONFLICT(node_id, cve_id, package_name) DO UPDATE SET
                   osv_id = excluded.osv_id,
                   ecosystem = excluded.ecosystem,
                   installed_version = excluded.installed_version,
                   fixed_version = CASE WHEN excluded.fixed_version != '' THEN excluded.fixed_version ELSE node_vulnerabilities.fixed_version END,
                   severity = excluded.severity,
                   is_kev = excluded.is_kev,
                   summary = excluded.summary,
                   reference_url = excluded.reference_url,
                   status = 'open',
                   last_seen_at = excluded.last_seen_at",
                params![
                    Uuid::new_v4().to_string(),
                    node.node_id,
                    cve_id,
                    osv_id,
                    node.ecosystem,
                    pkg_name,
                    installed_ver,
                    fixed_ver,
                    sev,
                    if *is_kev { 1 } else { 0 },
                    summary,
                    ref_url,
                    now,
                ],
            )
            .map_err(|e| e.to_string())?;

            // Emit a high-signal Panel finding ONLY for actively-exploited CISA KEV vulnerabilities (zero alert spam!)
            if *is_kev {
                let finding_id = format!("cve-kev-{}-{}-{}", node.node_id, cve_id, pkg_name);
                let subject = format!("{pkg_name}@{installed_ver} ({cve_id})");
                let dedup_key = format!("CVE-KEV-001:{}:{}:{}", node.node_id, pkg_name, cve_id);
                let title = format!("高危在野利用漏洞 {cve_id}（{pkg_name}）");
                let ev_json = serde_json::to_string(&json!([
                    { "key": "cve_id", "value": cve_id },
                    { "key": "package", "value": pkg_name },
                    { "key": "installed_version", "value": installed_ver },
                    { "key": "fixed_version", "value": if fixed_ver.is_empty() { "见系统最新安全更新" } else { fixed_ver.as_str() } },
                    { "key": "ecosystem", "value": node.ecosystem },
                    { "key": "kev_status", "value": "CISA KEV 全球在野利用中" },
                    { "key": "summary", "value": summary }
                ]))
                .unwrap_or_else(|_| "[]".to_string());
                let upgrade_cmd = if node.ecosystem.starts_with("Debian")
                    || node.ecosystem.starts_with("Ubuntu")
                {
                    format!("sudo apt-get update && sudo apt-get install --only-upgrade -y {pkg_name}")
                } else if node.ecosystem.starts_with("Alpine") {
                    format!("apk update && apk upgrade {pkg_name}")
                } else {
                    format!("sudo dnf upgrade -y {pkg_name} || sudo yum update -y {pkg_name}")
                };
                let rec_json = serde_json::to_string(&json!([
                    format!("该漏洞已列入美国 CISA KEV 在野利用清单，黑客正在全网扫描利用，请尽快升级软件包 {pkg_name}。"),
                    format!("升级命令：{upgrade_cmd}"),
                    format!("官方详情：{ref_url}")
                ]))
                .unwrap_or_else(|_| "[]".to_string());
                let _ = tx.execute(
                    "INSERT INTO findings
                     (id, node_id, rule_id, title, severity, confidence, category, subject, timestamp,
                      dedup_key, review_signature, evidence_json, impact_json, recommendations_json)
                     VALUES (?1, ?2, 'CVE-KEV-001', ?3, 'critical', 'high', 'vulnerability', ?4, ?5, ?6, ?6, ?7, ?8, ?9)
                     ON CONFLICT(id) DO UPDATE SET
                       timestamp = excluded.timestamp,
                       evidence_json = excluded.evidence_json,
                       recommendations_json = excluded.recommendations_json",
                    params![
                        finding_id,
                        node.node_id,
                        title,
                        subject,
                        now,
                        dedup_key,
                        ev_json,
                        json!(["存在被黑客利用已知高危漏洞远程入侵或提权的风险"]).to_string(),
                        rec_json,
                    ],
                );
            }
        }
        tx.commit().map_err(|e| e.to_string())?;
    }

    if let Ok(conn) = state.repo.connection.lock() {
        write_setting(&conn, SETTING_CVE_LAST_SCAN_AT, &now);
    }
    invalidate_summary_cache(state);
    info!(
        scanned_nodes = nodes.len(),
        total_open_vulns = total_vulns_found,
        kev_open_vulns = total_kev_found,
        "fleet OSV + CISA KEV vulnerability scan completed"
    );
    Ok(json!({
        "ok": true,
        "scanned_nodes": nodes.len(),
        "total_open_vulns": total_vulns_found,
        "kev_open_vulns": total_kev_found,
        "scanned_at": now,
    }))
}

fn is_high_exposure_package(pkg: &str) -> bool {
    let p = pkg.to_ascii_lowercase();
    [
        "openssh", "openssl", "nginx", "apache", "php", "mysql", "mariadb", "postgres", "redis",
        "docker", "containerd", "runc", "sudo", "curl", "libcurl", "glibc", "libc6", "linux-image",
        "systemd", "postfix", "dovecot", "exim", "bind9", "xz-utils", "liblzma", "gnutls", "zlib",
        "tailscale", "python3", "nodejs", "git",
    ]
    .iter()
    .any(|kw| p.starts_with(kw) || p.contains(kw))
}

pub(super) async fn cve_summary(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) = require_session(&state, &headers, &request_id).await?;
    let allowed = user.allowed_node_list();

    let payload = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;

        let kev_catalog_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM cve_kev_catalog", [], |r| r.get(0))
            .unwrap_or(0);
        let kev_last_sync_at = read_setting(&conn, SETTING_CVE_KEV_LAST_SYNC);
        let kev_catalog_version = read_setting(&conn, SETTING_CVE_KEV_CATALOG_VERSION);
        let last_scan_at = read_setting(&conn, SETTING_CVE_LAST_SCAN_AT);
        let last_error = read_setting(&conn, SETTING_CVE_LAST_ERROR);

        let mut open_total = 0i64;
        let mut open_kev = 0i64;
        let mut open_critical = 0i64;
        let mut open_high = 0i64;
        let mut open_medium = 0i64;
        let mut open_low = 0i64;
        let mut affected_nodes = BTreeSet::new();

        if let Ok(mut stmt) = conn.prepare(
            "SELECT v.node_id, v.severity, v.is_kev
             FROM node_vulnerabilities v
             LEFT JOIN node_meta m ON m.node_id = v.node_id
             WHERE v.status = 'open'
               AND COALESCE(m.status, 'active') NOT IN ('archived', 'revoked')",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)? != 0,
                ))
            }) {
                for (nid, sev, is_kev) in rows.flatten() {
                    if let Some(ref list) = allowed {
                        if !list.iter().any(|x| x == &nid) {
                            continue;
                        }
                    }
                    open_total += 1;
                    affected_nodes.insert(nid);
                    if is_kev {
                        open_kev += 1;
                    }
                    match sev.as_str() {
                        "critical" => open_critical += 1,
                        "high" => open_high += 1,
                        "low" => open_low += 1,
                        _ => open_medium += 1,
                    }
                }
            }
        }

        let nodes_with_pkg_inventory: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM node_meta
                 WHERE COALESCE(status, 'active') NOT IN ('archived', 'revoked')
                   AND capabilities_json LIKE '%\"os_packages\"%'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);

        json!({
            "kev_catalog_count": kev_catalog_count,
            "kev_catalog_version": kev_catalog_version,
            "kev_last_sync_at": if kev_last_sync_at.is_empty() { Value::Null } else { json!(kev_last_sync_at) },
            "last_scan_at": if last_scan_at.is_empty() { Value::Null } else { json!(last_scan_at) },
            "last_error": last_error,
            "nodes_with_inventory": nodes_with_pkg_inventory,
            "open_total": open_total,
            "open_kev": open_kev,
            "open_critical": open_critical,
            "open_high": open_high,
            "open_medium": open_medium,
            "open_low": open_low,
            "affected_nodes_count": affected_nodes.len(),
        })
    };

    Ok(json_with_request_id(&request_id, payload))
}

pub(super) async fn cve_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<CveListQuery>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) = require_session(&state, &headers, &request_id).await?;
    let allowed = user.allowed_node_list();

    let limit = query.limit.unwrap_or(100).clamp(1, 300);
    let node_filter = query.node_id.as_deref().unwrap_or("").trim().to_string();
    let sev_filter = query
        .severity
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let status_filter = query
        .status
        .as_deref()
        .unwrap_or("open")
        .trim()
        .to_ascii_lowercase();
    let kev_only = query.kev_only.unwrap_or(false);
    let q_lower = query
        .q
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    let items: Vec<Value> = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let mut stmt = conn
            .prepare(
                "SELECT v.id, v.node_id, COALESCE(NULLIF(m.display_name, ''), n.node_name, v.node_id),
                        v.cve_id, v.osv_id, v.ecosystem, v.package_name, v.installed_version,
                        v.fixed_version, v.severity, v.is_kev, v.summary, v.reference_url,
                        v.status, v.first_seen_at, v.last_seen_at
                 FROM node_vulnerabilities v
                 LEFT JOIN nodes n ON n.node_id = v.node_id
                 LEFT JOIN node_meta m ON m.node_id = v.node_id
                 WHERE COALESCE(m.status, 'active') NOT IN ('archived', 'revoked')
                 ORDER BY v.is_kev DESC,
                          CASE v.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END ASC,
                          v.last_seen_at DESC
                 LIMIT 1000",
            )
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;

        let mut out = Vec::new();
        let rows = stmt
            .query_map([], |r| {
                let ecosystem: String = r.get(5)?;
                let pkg: String = r.get(6)?;
                let upgrade_cmd = if ecosystem.starts_with("Debian") || ecosystem.starts_with("Ubuntu")
                {
                    format!("sudo apt-get update && sudo apt-get install --only-upgrade -y {pkg}")
                } else if ecosystem.starts_with("Alpine") {
                    format!("apk update && apk upgrade {pkg}")
                } else {
                    format!("sudo dnf upgrade -y {pkg}")
                };
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "node_id": r.get::<_, String>(1)?,
                    "node_name": r.get::<_, String>(2)?,
                    "cve_id": r.get::<_, String>(3)?,
                    "osv_id": r.get::<_, String>(4)?,
                    "ecosystem": ecosystem,
                    "package_name": pkg,
                    "installed_version": r.get::<_, String>(7)?,
                    "fixed_version": r.get::<_, String>(8)?,
                    "severity": r.get::<_, String>(9)?,
                    "is_kev": r.get::<_, i64>(10)? != 0,
                    "summary": r.get::<_, String>(11)?,
                    "reference_url": r.get::<_, String>(12)?,
                    "status": r.get::<_, String>(13)?,
                    "first_seen_at": r.get::<_, String>(14)?,
                    "last_seen_at": r.get::<_, String>(15)?,
                    "upgrade_command": upgrade_cmd,
                }))
            })
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;

        for row in rows.flatten() {
            let nid = row["node_id"].as_str().unwrap_or("");
            if let Some(ref list) = allowed {
                if !list.iter().any(|x| x == nid) {
                    continue;
                }
            }
            if !node_filter.is_empty() && nid != node_filter {
                continue;
            }
            if status_filter != "all" && row["status"].as_str().unwrap_or("") != status_filter {
                continue;
            }
            if kev_only && row["is_kev"].as_bool() != Some(true) {
                continue;
            }
            if !sev_filter.is_empty()
                && sev_filter != "all"
                && row["severity"].as_str().unwrap_or("") != sev_filter
            {
                continue;
            }
            if !q_lower.is_empty() {
                let hay = format!(
                    "{} {} {} {} {}",
                    row["cve_id"].as_str().unwrap_or(""),
                    row["package_name"].as_str().unwrap_or(""),
                    row["node_name"].as_str().unwrap_or(""),
                    row["summary"].as_str().unwrap_or(""),
                    row["osv_id"].as_str().unwrap_or("")
                )
                .to_ascii_lowercase();
                if !hay.contains(&q_lower) {
                    continue;
                }
            }
            out.push(row);
            if out.len() >= limit {
                break;
            }
        }
        out
    };

    Ok(json_with_request_id(
        &request_id,
        json!({ "items": items, "total": items.len() }),
    ))
}

pub(super) async fn cve_sync_trigger(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !matches!(actor.role, UserRole::Admin | UserRole::Operator) {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员或运维员可触发上游 CVE 漏洞库同步与扫描",
            &request_id,
        ));
    }

    let kev_res = match sync_cisa_kev_catalog(&state).await {
        Ok(v) => v,
        Err(err) => {
            if let Ok(conn) = state.repo.connection.lock() {
                write_setting(&conn, SETTING_CVE_LAST_ERROR, &err);
            }
            return Err(V2ApiError::new(
                StatusCode::BAD_GATEWAY,
                "kev_sync_failed",
                err,
                &request_id,
            ));
        }
    };
    let scan_res = match scan_fleet_vulnerabilities_osv(&state, None).await {
        Ok(v) => v,
        Err(err) => {
            if let Ok(conn) = state.repo.connection.lock() {
                write_setting(&conn, SETTING_CVE_LAST_ERROR, &err);
            }
            return Err(V2ApiError::new(
                StatusCode::BAD_GATEWAY,
                "osv_scan_failed",
                err,
                &request_id,
            ));
        }
    };

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&actor.id),
            actor: &actor.username,
            action: "cve_catalog_synced_and_scanned",
            target_type: "cve_engine",
            target_id: "cisa_kev_osv",
            result: "success",
            detail: json!({ "kev": kev_res, "scan": scan_res }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    Ok(json_with_request_id(
        &request_id,
        json!({
            "ok": true,
            "kev": kev_res,
            "scan": scan_res,
        }),
    ))
}

/// Unified background auto-sync scheduler for:
/// 1) Upstream Threat Intel & Malware Signature feeds (respecting per-feed `sync_interval_seconds`).
/// 2) CISA KEV + OSV.dev fleet vulnerability scanning (every 12 hours, plus initial sync 75s after boot).
pub(super) fn spawn_upstream_intel_and_cve_scheduler(state: AppState) {
    tokio::spawn(async move {
        // Wait 45s after Panel startup so ZeroGate KMS unseal and initial heartbeats settle
        tokio::time::sleep(std::time::Duration::from_secs(45)).await;
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(900)); // check every 15 min
        loop {
            ticker.tick().await;
            // Skip while ZeroGate KMS is sealed (Wait: threat intel feeds without api_key still work,
            // only encrypted feeds need master_key, so check sealed only for safety)
            if state.master_key.is_sealed() {
                continue;
            }

            // 1. Sync any due upstream Threat Intel / Malware Hash feeds
            let intel_res = super::intel_v2::sync_due_enabled_feeds_internal(&state).await;
            let synced_cnt = intel_res["feeds_synced"].as_u64().unwrap_or(0);
            if synced_cnt > 0 {
                info!(
                    feeds_synced = synced_cnt,
                    total_indicators = intel_res["total_indicators"].as_i64().unwrap_or(0),
                    "background upstream threat/virus feed sync completed"
                );
            }

            // 2. Check if CISA KEV + OSV vulnerability scan is due (every 12 hours)
            let cve_due = state
                .repo
                .connection
                .lock()
                .ok()
                .map(|conn| {
                    let last = read_setting(&conn, SETTING_CVE_KEV_LAST_SYNC);
                    if last.is_empty() {
                        return true;
                    }
                    chrono::DateTime::parse_from_rfc3339(&last)
                        .map(|dt| Utc::now() - dt.with_timezone(&Utc) >= Duration::hours(12))
                        .unwrap_or(true)
                })
                .unwrap_or(false);

            if cve_due {
                match sync_cisa_kev_catalog(&state).await {
                    Ok(_) => {
                        if let Err(err) = scan_fleet_vulnerabilities_osv(&state, None).await {
                            warn!(error = %err, "background OSV fleet vulnerability scan failed");
                        }
                    }
                    Err(err) => {
                        warn!(error = %err, "background CISA KEV sync failed");
                        if let Ok(conn) = state.repo.connection.lock() {
                            write_setting(&conn, SETTING_CVE_LAST_ERROR, &err);
                        }
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::extract_canonical_cve_id;

    #[test]
    fn extracts_cve_from_osv_debian_and_ubuntu_ids() {
        assert_eq!(
            extract_canonical_cve_id("DEBIAN-CVE-2024-3094").as_deref(),
            Some("CVE-2024-3094")
        );
        assert_eq!(
            extract_canonical_cve_id("UBUNTU-CVE-2024-6387").as_deref(),
            Some("CVE-2024-6387")
        );
        assert_eq!(
            extract_canonical_cve_id("CVE-2023-4863").as_deref(),
            Some("CVE-2023-4863")
        );
        assert_eq!(extract_canonical_cve_id("GHSA-abcd-1234-efgh"), None);
    }
}
