use super::auth_handlers::{
    json_with_request_id, request_id_from_headers, require_session, require_session_write,
    V2ApiError,
};
use super::auth_repo::AuditLogEntry;
use super::auth_v2::{effective_client_ip, UserRole};
use super::intel_v2::{build_pinned_http_client, validate_intel_or_ai_url_and_resolve};
use super::policy_v2::{
    dispatch_autonomous_l1_command, issue_signed_node_command, wait_for_signed_command_receipt,
    IssueSignedCommandInput,
};
use super::{invalidate_summary_cache, sqlite_lock_error, AppState};
use axum::extract::{ConnectInfo, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Json;
use chrono::{Duration, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use sentinel_core::control_plane::{is_high_impact_os_package, validate_os_package_name};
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
const SETTING_CVE_KEV_ETAG: &str = "cve_kev_etag";
const SETTING_CVE_LAST_SCAN_AT: &str = "cve_fleet_last_scan_at";
const SETTING_CVE_LAST_ERROR: &str = "cve_last_sync_error";
const SETTING_CVE_LAST_AUTO_PATCH_AT: &str = "cve_last_auto_patch_at";
const SETTING_CVE_LAST_AUTO_PATCH_SUMMARY: &str = "cve_last_auto_patch_summary";

#[derive(Debug, Deserialize)]
pub(super) struct CveListQuery {
    pub node_id: Option<String>,
    pub kev_only: Option<bool>,
    pub fixable_only: Option<bool>,
    pub severity: Option<String>,
    pub status: Option<String>,
    pub q: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub(super) struct CvePatchPackagesRequest {
    pub node_id: String,
    pub packages: Vec<String>,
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
    candidate_version: String,
}

#[derive(Debug, Clone)]
struct NodePackagesSnapshot {
    node_id: String,
    node_name: String,
    ecosystem: String,
    remote_control_enabled: bool,
    has_upgradable_inventory: bool,
    disk_percent: Option<f64>,
    disk_free_mb: Option<u64>,
    mem_avail_mb: Option<u64>,
    cpu_percent: Option<f64>,
    packages: Vec<NodePackageEntry>,
}

fn check_panel_node_upgrade_readiness(snap: &NodePackagesSnapshot) -> Option<String> {
    if let Some(pct) = snap.disk_percent {
        if pct >= 90.0 {
            return Some(format!(
                "磁盘使用率偏高（{pct:.1}% >= 90%），为防升级撑爆磁盘已自动暂缓"
            ));
        }
    }
    if let Some(free_mb) = snap.disk_free_mb {
        if free_mb < 512 {
            return Some(format!(
                "磁盘可用空间不足（{free_mb} MiB < 512 MiB），已自动暂缓升级"
            ));
        }
    }
    if let Some(mem_mb) = snap.mem_avail_mb {
        if mem_mb < 128 {
            return Some(format!(
                "可用内存偏低（{mem_mb} MiB < 128 MiB），为防 OOM 影响业务已自动暂缓"
            ));
        }
    }
    if let Some(cpu) = snap.cpu_percent {
        if cpu >= 90.0 {
            return Some(format!(
                "当前 CPU 负载偏高（{cpu:.1}% >= 90%），已自动延后升级保障业务流畅"
            ));
        }
    }
    None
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

    let cached_etag = state
        .repo
        .connection
        .lock()
        .ok()
        .map(|conn| {
            let existing_rows: i64 = conn
                .query_row("SELECT COUNT(1) FROM cve_kev_catalog", [], |r| r.get(0))
                .unwrap_or(0);
            if existing_rows > 0 {
                read_setting(&conn, SETTING_CVE_KEV_ETAG)
            } else {
                String::new()
            }
        })
        .unwrap_or_default();

    let client = build_pinned_http_client(&parsed_url, &addrs, 25)
        .map_err(|e| format!("创建 HTTP 客户端失败: {}", e.code))?;
    let mut req = client
        .get(parsed_url)
        .header(reqwest::header::USER_AGENT, "LiteGuard-Panel/0.14");
    if !cached_etag.is_empty() {
        req = req.header(reqwest::header::IF_NONE_MATCH, &cached_etag);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("拉取 CISA KEV 失败: {e}"))?;
    if resp.status() == StatusCode::NOT_MODIFIED {
        let now = Utc::now().to_rfc3339();
        let (count, version) = state
            .repo
            .connection
            .lock()
            .ok()
            .map(|conn| {
                write_setting(&conn, SETTING_CVE_KEV_LAST_SYNC, &now);
                write_setting(&conn, SETTING_CVE_LAST_ERROR, "");
                let cnt: usize = read_setting(&conn, SETTING_CVE_KEV_COUNT)
                    .parse()
                    .unwrap_or(0);
                let ver = read_setting(&conn, SETTING_CVE_KEV_CATALOG_VERSION);
                (cnt, ver)
            })
            .unwrap_or_default();
        return Ok(json!({
            "ok": true,
            "not_modified": true,
            "kev_count": count,
            "catalog_version": version,
            "synced_at": now,
        }));
    }
    if !resp.status().is_success() {
        return Err(format!("CISA KEV 返回 HTTP {}", resp.status().as_u16()));
    }
    let new_etag = resp
        .headers()
        .get(reqwest::header::ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("")
        .to_string();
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
        if !new_etag.is_empty() {
            write_setting(&conn, SETTING_CVE_KEV_ETAG, &new_etag);
        }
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
        "SELECT n.node_id,
                COALESCE(NULLIF(m.display_name, ''), n.node_name),
                COALESCE(m.capabilities_json, '{}'),
                COALESCE(m.remote_control_enabled, 0),
                COALESCE(n.metrics_json, '{}')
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
            r.get::<_, i64>(3)? != 0,
            r.get::<_, String>(4)?,
        ))
    }) else {
        return out;
    };
    for (nid, name, caps_raw, remote_control_enabled, metrics_raw) in rows.flatten() {
        if let Some(filter) = node_filter.filter(|s| !s.trim().is_empty()) {
            if nid != filter && name != filter {
                continue;
            }
        }
        let Ok(caps) = serde_json::from_str::<Value>(&caps_raw) else {
            continue;
        };
        let metrics: Value = serde_json::from_str(&metrics_raw).unwrap_or_else(|_| json!({}));
        let disk_percent = metrics["disk_used_percent"]
            .as_f64()
            .or_else(|| metrics["disk_percent"].as_f64())
            .or_else(|| metrics["disk"]["used_percent"].as_f64());
        let disk_free_mb = metrics["disk_free_bytes"]
            .as_u64()
            .or_else(|| metrics["disk"]["available_bytes"].as_u64())
            .or_else(|| {
                let total = metrics["disk_total_bytes"].as_u64()?;
                let used = metrics["disk_used_bytes"].as_u64()?;
                Some(total.saturating_sub(used))
            })
            .map(|b| b / (1024 * 1024));
        let mem_avail_mb = metrics["memory_available_bytes"]
            .as_u64()
            .or_else(|| {
                let total = metrics["memory_total_bytes"].as_u64()?;
                let used = metrics["memory_used_bytes"].as_u64()?;
                Some(total.saturating_sub(used))
            })
            .map(|b| b / (1024 * 1024));
        let cpu_percent = metrics["cpu_percent"].as_f64();
        let Some(pkg_obj) = caps.get("os_packages") else {
            continue;
        };
        let ecosystem = pkg_obj["ecosystem"].as_str().unwrap_or("").trim().to_string();
        if ecosystem.is_empty() {
            continue;
        }
        let has_upgradable_inventory = pkg_obj.get("upgradable").is_some();
        let mut upgradable = BTreeMap::new();
        if let Some(obj) = pkg_obj["upgradable"].as_object() {
            for (k, v) in obj {
                if let Some(cv) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    upgradable.insert(k.trim().to_string(), cv.to_string());
                }
            }
        }
        let mut packages = Vec::new();
        if let Some(arr) = pkg_obj["packages"].as_array() {
            for item in arr.iter().take(400) {
                let pname = item["name"].as_str().unwrap_or("").trim();
                let pver = item["version"].as_str().unwrap_or("").trim();
                let pcand = item["candidate_version"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .or_else(|| upgradable.get(pname).cloned())
                    .unwrap_or_default();
                if !pname.is_empty() && !pver.is_empty() {
                    packages.push(NodePackageEntry {
                        name: pname.to_string(),
                        version: pver.to_string(),
                        candidate_version: pcand,
                    });
                }
            }
        }
        if !packages.is_empty() {
            out.push(NodePackagesSnapshot {
                node_id: nid,
                node_name: name,
                ecosystem,
                remote_control_enabled,
                has_upgradable_inventory,
                disk_percent,
                disk_free_mb,
                mem_avail_mb,
                cpu_percent,
                packages,
            });
        }
    }
    out
}

async fn fetch_osv_vuln_json(client: &reqwest::Client, osv_id: &str) -> Option<Value> {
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
        .header(reqwest::header::USER_AGENT, "LiteGuard-Panel/0.13")
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let bytes = read_bounded_bytes(resp, 512 * 1024).await.ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Strictly extract `(summary, fixed_version, severity, urgency)` for ONE exact `(ecosystem, pkg_name)`
/// from an OSV vulnerability JSON document. Never mixes fixed versions from unrelated packages
/// (e.g. `brotli` vs `nodejs`) or other distro releases (e.g. `Debian:14` vs `Debian:12`).
fn extract_osv_package_detail(
    val: &Value,
    target_ecosystem: &str,
    target_pkg: &str,
) -> (String, String, String, String) {
    let summary = val["summary"]
        .as_str()
        .or_else(|| val["details"].as_str())
        .unwrap_or("")
        .trim()
        .chars()
        .take(260)
        .collect::<String>();

    let mut fixed = String::new();
    let mut urgency = String::new();
    if let Some(affected) = val["affected"].as_array() {
        for aff in affected {
            let aff_pkg = aff["package"]["name"].as_str().unwrap_or("").trim();
            let aff_eco = aff["package"]["ecosystem"].as_str().unwrap_or("").trim();
            if !aff_pkg.eq_ignore_ascii_case(target_pkg)
                || !aff_eco.eq_ignore_ascii_case(target_ecosystem)
            {
                continue;
            }
            if urgency.is_empty() {
                if let Some(u) = aff["ecosystem_specific"]["urgency"]
                    .as_str()
                    .or_else(|| aff["database_specific"]["urgency"].as_str())
                {
                    urgency = u.trim().to_ascii_lowercase();
                }
            }
            if fixed.is_empty() {
                if let Some(ranges) = aff["ranges"].as_array() {
                    'ranges_loop: for r in ranges {
                        if let Some(events) = r["events"].as_array() {
                            for ev in events {
                                if let Some(fx) =
                                    ev["fixed"].as_str().filter(|s| !s.trim().is_empty())
                                {
                                    fixed = fx.trim().to_string();
                                    break 'ranges_loop;
                                }
                            }
                        }
                    }
                }
            }
            break;
        }
    }

    let sev_raw = if !urgency.is_empty() && urgency != "not yet assigned" {
        urgency.as_str()
    } else {
        val["database_specific"]["urgency"]
            .as_str()
            .or_else(|| val["database_specific"]["severity"].as_str())
            .or_else(|| {
                val["severity"]
                    .as_array()
                    .and_then(|a| a.first())
                    .and_then(|s| s["score"].as_str())
            })
            .unwrap_or("")
    };
    let severity = classify_osv_severity(sev_raw);
    (summary, fixed, severity, urgency)
}

fn ecosystem_family(ecosystem: &str) -> String {
    ecosystem
        .trim()
        .split(':')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

fn ecosystem_release_order(ecosystem: &str) -> Option<Vec<u64>> {
    let rest = ecosystem.trim().split_once(':')?.1.trim();
    if rest.is_empty() {
        return None;
    }
    let lower = rest.to_ascii_lowercase();
    if matches!(lower.as_str(), "sid" | "unstable" | "rolling" | "rawhide") {
        return Some(vec![u64::MAX]);
    }
    let mut nums = Vec::new();
    for seg in rest.split(|c: char| !c.is_ascii_digit()) {
        if !seg.is_empty() {
            if let Ok(v) = seg.parse::<u64>() {
                nums.push(v);
            }
        }
    }
    if nums.is_empty() {
        None
    } else {
        Some(nums)
    }
}

/// Returns true if an OSV fixed version string represents a downstream distro backport patch
/// (e.g. `+deb12u1`, `~deb12u3`, `ubuntu1.4`, `+esm`) rather than a clean upstream release.
/// Downstream backports must NOT be treated as proving an upstream third-party version is fixed.
fn is_distro_backport_fixed_version(version: &str) -> bool {
    let lower = version.trim().to_ascii_lowercase();
    for marker in ["+deb", "~deb", "+esm", "~esm", "+rpt", ".el"] {
        if let Some(pos) = lower.find(marker) {
            let tail = &lower[pos + marker.len()..];
            if tail.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                return true;
            }
        }
    }
    if let Some(pos) = lower.find("ubuntu") {
        let tail = &lower[pos + "ubuntu".len()..];
        if tail.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UpstreamSemver {
    parts: Vec<u64>,
    is_prerelease: bool,
}

impl Ord for UpstreamSemver {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        let max_len = self.parts.len().max(other.parts.len());
        for i in 0..max_len {
            let a = self.parts.get(i).copied().unwrap_or(0);
            let b = other.parts.get(i).copied().unwrap_or(0);
            match a.cmp(&b) {
                std::cmp::Ordering::Equal => continue,
                ord => return ord,
            }
        }
        // Release (false) sorts strictly greater than prerelease (true)
        (!self.is_prerelease).cmp(&!other.is_prerelease)
    }
}

impl PartialOrd for UpstreamSemver {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Parse the leading numeric upstream version (stripping optional epoch `N:`) and detect
/// immediate pre-release markers (`~rc1`, `-rc1`, `-beta`, etc.), ignoring Debian repack
/// suffixes like `+dfsg+~cs24.19.2-1` and packaging revisions like `-1nodesource1`.
fn parse_upstream_semver(raw: &str) -> Option<UpstreamSemver> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Strip optional numeric epoch prefix like `5:` or `1:`
    let after_epoch = match trimmed.split_once(':') {
        Some((ep, rest)) if !ep.is_empty() && ep.bytes().all(|b| b.is_ascii_digit()) => rest,
        _ => trimmed,
    };
    let bytes = after_epoch.as_bytes();
    let mut i = 0usize;
    let mut parts = Vec::new();
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        let num = after_epoch[start..i].parse::<u64>().ok()?;
        parts.push(num);
        if i < bytes.len() && bytes[i] == b'.' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
            i += 1;
        } else {
            break;
        }
    }
    if parts.is_empty() {
        return None;
    }
    let tail = &after_epoch[i..];
    let is_prerelease = tail.starts_with('~')
        || (tail.starts_with('-')
            && tail
                .as_bytes()
                .get(1)
                .is_some_and(|b| b.is_ascii_alphabetic()));
    Some(UpstreamSemver {
        parts,
        is_prerelease,
    })
}

/// When a host runs a third-party high-version package (e.g. `nodejs 24.24.0-1nodesource1` on
/// `Debian:12`), OSV may report an unbounded `introduced: "0"` range for the older distro release
/// (`Debian:12`) even though a newer sibling release in the same distro family (`Debian:14`)
/// already records the clean upstream fix (`24.22.1+dfsg+~cs24.19.2-1`).
///
/// Returns `Some(fixed_version)` ONLY when ALL safety guards pass:
/// 1. Installed package is a third-party upstream build (`nodesource`, `~docker`, etc.).
/// 2. Target ecosystem entry has no explicit `fixed` version (open/unfixed distro track).
/// 3. Sibling entries in the same distro family & exact same package name have clean
///    non-backport upstream `fixed` version(s).
/// 4. Either:
///    - Same major branch (`installed.major == fixed.major`) and `installed >= max_same_major_fixed`, OR
///    - `installed >= max_clean_fixed` across all sibling releases AND no strictly newer sibling
///      release than the fixed release remains unfixed.
fn is_third_party_fixed_by_sibling_osv_release(
    val: &Value,
    target_ecosystem: &str,
    target_pkg: &str,
    installed_version: &str,
    target_fixed_version: &str,
) -> Option<String> {
    if !is_third_party_package_version(installed_version) || !target_fixed_version.trim().is_empty() {
        return None;
    }
    let installed = parse_upstream_semver(installed_version)?;
    let target_family = ecosystem_family(target_ecosystem);
    if target_family.is_empty() {
        return None;
    }
    let affected = val["affected"].as_array()?;

    let mut clean_fixes: Vec<(UpstreamSemver, Option<Vec<u64>>, String)> = Vec::new();
    let mut max_unfixed_eco_order: Option<Vec<u64>> = None;

    for aff in affected {
        let aff_pkg = aff["package"]["name"].as_str().unwrap_or("").trim();
        let aff_eco = aff["package"]["ecosystem"].as_str().unwrap_or("").trim();
        if !aff_pkg.eq_ignore_ascii_case(target_pkg) || ecosystem_family(aff_eco) != target_family {
            continue;
        }
        let eco_order = ecosystem_release_order(aff_eco);
        let mut entry_has_any_fixed = false;
        if let Some(ranges) = aff["ranges"].as_array() {
            for r in ranges {
                if let Some(events) = r["events"].as_array() {
                    for ev in events {
                        if let Some(fx) = ev["fixed"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
                            entry_has_any_fixed = true;
                            if !is_distro_backport_fixed_version(fx) {
                                if let Some(parsed) = parse_upstream_semver(fx) {
                                    clean_fixes.push((parsed, eco_order.clone(), fx.to_string()));
                                }
                            }
                        }
                    }
                }
            }
        }
        if !entry_has_any_fixed {
            if let Some(ord) = eco_order {
                if max_unfixed_eco_order.as_ref().map_or(true, |cur| &ord > cur) {
                    max_unfixed_eco_order = Some(ord);
                }
            }
        }
    }

    if clean_fixes.is_empty() {
        return None;
    }

    // Check same-major branch first (strongest guarantee, e.g. Node 24.24.0 >= 24.22.1)
    let installed_major = installed.parts[0];
    if let Some((same_major_ver, _, same_major_raw)) = clean_fixes
        .iter()
        .filter(|(v, _, _)| v.parts[0] == installed_major)
        .max_by(|a, b| a.0.cmp(&b.0))
    {
        if &installed >= same_major_ver {
            return Some(same_major_raw.clone());
        }
        // Same-major fix exists and installed is strictly below it -> definitely STILL vulnerable!
        return None;
    }

    // Cross-major fallback (e.g. installed 25.x while newest sibling release fixed 24.22.1):
    // require installed >= highest clean upstream fix AND no strictly newer sibling release unfixed.
    let (max_ver, max_eco_order, max_raw) = clean_fixes
        .iter()
        .max_by(|a, b| a.0.cmp(&b.0))?;
    if &installed < max_ver {
        return None;
    }
    if let (Some(unfixed_ord), Some(fixed_ord)) = (&max_unfixed_eco_order, max_eco_order) {
        if unfixed_ord > fixed_ord {
            return None;
        }
    }
    Some(max_raw.clone())
}

fn is_third_party_package_version(installed_version: &str) -> bool {
    let lower = installed_version.to_ascii_lowercase();
    [
        "nodesource",
        "~docker",
        "ondrej",
        "ppa",
        "sury",
        "pgdg",
        "mariadb",
        "nginx.org",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

fn classify_cve_fixability(
    pkg_name: &str,
    installed_version: &str,
    fixed_version: &str,
    candidate_version: &str,
    has_upgradable_inventory: bool,
    is_kev: bool,
    urgency: &str,
) -> (bool, &'static str, String) {
    let impact_tier = if is_high_impact_os_package(pkg_name) {
        "L2"
    } else {
        "L1"
    };
    if !candidate_version.is_empty() && candidate_version != installed_version {
        return (true, impact_tier, String::new());
    }
    if is_third_party_package_version(installed_version) {
        return (
            false,
            impact_tier,
            "第三方源软件包（当前主机 apt 源中无更新候选版本，需先配置对应上游源或手动升级）"
                .to_string(),
        );
    }
    if has_upgradable_inventory {
        // Host explicitly reported apt/apk/dnf upgradable inventory and this package is NOT in it.
        if !fixed_version.is_empty() && urgency != "unimportant" {
            return (
                false,
                impact_tier,
                format!("官方公告修复版本 {fixed_version}，但当前主机仓库未检出更新候选（请核查软件源或手动升级）"),
            );
        }
        return (
            false,
            impact_tier,
            if is_kev {
                "当前主机软件源暂未提供该包的更新版本，请按上游安全公告手动升级或缓解"
                    .to_string()
            } else {
                "发行版当前分支暂未发布补丁（上游暂缓/低影响，apt 升级无新版本）".to_string()
            },
        );
    }
    // Older Agent without `upgradable` map: rely strictly on exact-ecosystem fixed_version
    if !fixed_version.is_empty() && urgency != "unimportant" {
        (true, impact_tier, String::new())
    } else {
        (
            false,
            impact_tier,
            "发行版当前分支暂未发布补丁（上游暂缓/低影响）".to_string(),
        )
    }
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
    let mut total_fixable_found = 0usize;
    let mut total_kev_found = 0usize;
    let mut osv_raw_cache: BTreeMap<String, Value> = BTreeMap::new();
    let mut detail_fetches_remaining = 80usize;
    let mut priority_detail_fetches_remaining = 80usize;

    struct ScannedCveRecord {
        cve_id: String,
        osv_id: String,
        pkg_name: String,
        installed_ver: String,
        fixed_ver: String,
        candidate_ver: String,
        fixable_now: bool,
        impact_tier: String,
        patch_blocker: String,
        severity: String,
        is_kev: bool,
        summary: String,
        ref_url: String,
    }

    for node in &nodes {
        let mut matched_keys: BTreeSet<(String, String)> = BTreeSet::new();
        let mut findings_for_node: Vec<ScannedCveRecord> = Vec::new();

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
                .header(reqwest::header::USER_AGENT, "LiteGuard-Panel/0.13")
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
                // Prioritize CISA KEV entries before truncating long per-package lists
                let mut ordered_vulns: Vec<&Value> = vulns.iter().collect();
                ordered_vulns.sort_by_key(|v| {
                    let oid = v["id"].as_str().unwrap_or("").trim();
                    let cid = extract_canonical_cve_id(oid).unwrap_or_else(|| oid.to_string());
                    if kev_map.contains_key(&cid) {
                        0u8
                    } else {
                        1u8
                    }
                });
                for v in ordered_vulns.into_iter().take(15) {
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
                    let is_third_party = is_third_party_package_version(&pkg.version);

                    let should_fetch_detail = is_kev
                        || is_third_party
                        || !pkg.candidate_version.is_empty()
                        || is_high_exposure_package(&pkg.name);
                    if should_fetch_detail && !osv_raw_cache.contains_key(&osv_id) {
                        let budget_ok = if is_kev || is_third_party {
                            if priority_detail_fetches_remaining > 0 {
                                priority_detail_fetches_remaining -= 1;
                                true
                            } else {
                                false
                            }
                        } else if detail_fetches_remaining > 0 {
                            detail_fetches_remaining -= 1;
                            true
                        } else {
                            false
                        };
                        if budget_ok {
                            if let Some(doc) = fetch_osv_vuln_json(&client, &osv_id).await {
                                osv_raw_cache.insert(osv_id.clone(), doc);
                            }
                        }
                    }

                    let (raw_sum, fixed_version, raw_sev, urgency) = osv_raw_cache
                        .get(&osv_id)
                        .map(|doc| extract_osv_package_detail(doc, &node.ecosystem, &pkg.name))
                        .unwrap_or_else(|| {
                            (
                                format!("{} ({}) 存在上游漏洞记录 {cve_id}", pkg.name, pkg.version),
                                String::new(),
                                if is_high_exposure_package(&pkg.name) {
                                    "high".to_string()
                                } else {
                                    "medium".to_string()
                                },
                                String::new(),
                            )
                        });

                    if let Some(sibling_fixed) = osv_raw_cache.get(&osv_id).and_then(|doc| {
                        is_third_party_fixed_by_sibling_osv_release(
                            doc,
                            &node.ecosystem,
                            &pkg.name,
                            &pkg.version,
                            &fixed_version,
                        )
                    }) {
                        info!(
                            node = %node.node_name,
                            package = %pkg.name,
                            installed = %pkg.version,
                            cve_id = %cve_id,
                            sibling_fixed = %sibling_fixed,
                            "skipping CVE already fixed in third-party upstream package version"
                        );
                        continue;
                    }

                    let (summary, severity) = if let Some((kname, kdesc, kact)) = kev_info {
                        let sum = format!(
                            "[CISA KEV 在野利用] {kname} — {}（{}）",
                            kdesc.chars().take(180).collect::<String>(),
                            kact.chars().take(100).collect::<String>()
                        );
                        (sum, "critical".to_string())
                    } else {
                        let s = if raw_sum.trim().is_empty() {
                            format!("{} ({}) 存在已知安全漏洞 {cve_id}", pkg.name, pkg.version)
                        } else {
                            raw_sum
                        };
                        (s, raw_sev)
                    };

                    let (fixable_now, impact_tier, patch_blocker) = classify_cve_fixability(
                        &pkg.name,
                        &pkg.version,
                        &fixed_version,
                        &pkg.candidate_version,
                        node.has_upgradable_inventory,
                        is_kev,
                        &urgency,
                    );

                    let ref_url = if cve_id.starts_with("CVE-") {
                        format!("https://nvd.nist.gov/vuln/detail/{cve_id}")
                    } else {
                        format!("https://osv.dev/vulnerability/{osv_id}")
                    };
                    findings_for_node.push(ScannedCveRecord {
                        cve_id,
                        osv_id,
                        pkg_name: pkg.name.clone(),
                        installed_ver: pkg.version.clone(),
                        fixed_ver: fixed_version,
                        candidate_ver: pkg.candidate_version.clone(),
                        fixable_now,
                        impact_tier: impact_tier.to_string(),
                        patch_blocker,
                        severity,
                        is_kev,
                        summary,
                        ref_url,
                    });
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

        let mut open_kev_finding_ids = BTreeSet::new();
        for rec in &findings_for_node {
            total_vulns_found += 1;
            if rec.fixable_now {
                total_fixable_found += 1;
            }
            if rec.is_kev {
                total_kev_found += 1;
            }
            tx.execute(
                "INSERT INTO node_vulnerabilities
                 (id, node_id, cve_id, osv_id, ecosystem, package_name, installed_version,
                  fixed_version, candidate_version, fixable_now, impact_tier, patch_blocker,
                  severity, is_kev, summary, reference_url, status, first_seen_at, last_seen_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, 'open', ?17, ?17)
                 ON CONFLICT(node_id, cve_id, package_name) DO UPDATE SET
                   osv_id = excluded.osv_id,
                   ecosystem = excluded.ecosystem,
                   installed_version = excluded.installed_version,
                   fixed_version = excluded.fixed_version,
                   candidate_version = excluded.candidate_version,
                   fixable_now = excluded.fixable_now,
                   impact_tier = excluded.impact_tier,
                   patch_blocker = excluded.patch_blocker,
                   severity = excluded.severity,
                   is_kev = excluded.is_kev,
                   summary = excluded.summary,
                   reference_url = excluded.reference_url,
                   status = 'open',
                   last_seen_at = excluded.last_seen_at",
                params![
                    Uuid::new_v4().to_string(),
                    node.node_id,
                    rec.cve_id,
                    rec.osv_id,
                    node.ecosystem,
                    rec.pkg_name,
                    rec.installed_ver,
                    rec.fixed_ver,
                    rec.candidate_ver,
                    if rec.fixable_now { 1 } else { 0 },
                    rec.impact_tier,
                    rec.patch_blocker,
                    rec.severity,
                    if rec.is_kev { 1 } else { 0 },
                    rec.summary,
                    rec.ref_url,
                    now,
                ],
            )
            .map_err(|e| e.to_string())?;

            // Emit a high-signal Panel finding ONLY for actively-exploited CISA KEV vulnerabilities (zero alert spam!)
            if rec.is_kev {
                let finding_id = format!("cve-kev-{}-{}-{}", node.node_id, rec.cve_id, rec.pkg_name);
                open_kev_finding_ids.insert(finding_id.clone());
                let subject = format!("{}@{} ({})", rec.pkg_name, rec.installed_ver, rec.cve_id);
                let dedup_key = format!("CVE-KEV-001:{}:{}:{}", node.node_id, rec.pkg_name, rec.cve_id);
                let title = format!("高危在野利用漏洞 {}（{}）", rec.cve_id, rec.pkg_name);
                let fix_hint = if !rec.candidate_ver.is_empty() {
                    format!("可立即升级至 {}", rec.candidate_ver)
                } else if !rec.fixed_ver.is_empty() {
                    rec.fixed_ver.clone()
                } else if !rec.patch_blocker.is_empty() {
                    rec.patch_blocker.clone()
                } else {
                    "见系统最新安全更新".to_string()
                };
                let ev_json = serde_json::to_string(&json!([
                    { "key": "cve_id", "value": rec.cve_id },
                    { "key": "package", "value": rec.pkg_name },
                    { "key": "installed_version", "value": rec.installed_ver },
                    { "key": "fixed_version", "value": fix_hint },
                    { "key": "ecosystem", "value": node.ecosystem },
                    { "key": "kev_status", "value": "CISA KEV 全球在野利用中" },
                    { "key": "summary", "value": rec.summary }
                ]))
                .unwrap_or_else(|_| "[]".to_string());
                let upgrade_cmd = if node.ecosystem.starts_with("Debian")
                    || node.ecosystem.starts_with("Ubuntu")
                {
                    format!("sudo apt-get update && sudo apt-get install --only-upgrade -y {}", rec.pkg_name)
                } else if node.ecosystem.starts_with("Alpine") {
                    format!("apk update && apk upgrade {}", rec.pkg_name)
                } else {
                    format!("sudo dnf upgrade -y {} || sudo yum update -y {}", rec.pkg_name, rec.pkg_name)
                };
                let rec_json = serde_json::to_string(&json!([
                    format!("该漏洞已列入美国 CISA KEV 在野利用清单，黑客正在全网扫描利用，请尽快升级软件包 {}。", rec.pkg_name),
                    if !rec.patch_blocker.is_empty() {
                        format!("升级提醒：{}", rec.patch_blocker)
                    } else {
                        format!("升级命令：{upgrade_cmd}")
                    },
                    format!("官方详情：{}", rec.ref_url)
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

        // Auto-close any previously open CVE-KEV-001 findings on this node that have now been patched!
        let stale_kev_ids: Vec<String> = tx
            .prepare("SELECT id FROM findings WHERE node_id = ?1 AND rule_id = 'CVE-KEV-001'")
            .and_then(|mut s| {
                let iter = s.query_map(params![node.node_id], |r| r.get::<_, String>(0))?;
                Ok(iter.flatten().collect())
            })
            .unwrap_or_default();
        for fid in stale_kev_ids {
            if !open_kev_finding_ids.contains(&fid) {
                let _ = tx.execute(
                    "INSERT INTO event_reviews (id, target_type, target_id, state, note, reviewer, created_at)
                     VALUES (?1, 'finding', ?2, 'closed', '软件包已升级，CISA KEV 漏洞已自动复归关闭', 'cve-auto-scanner', ?3)",
                    params![Uuid::new_v4().to_string(), fid, now],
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
        fixable_open_vulns = total_fixable_found,
        kev_open_vulns = total_kev_found,
        "fleet OSV + CISA KEV vulnerability scan completed"
    );
    Ok(json!({
        "ok": true,
        "scanned_nodes": nodes.len(),
        "total_open_vulns": total_vulns_found,
        "fixable_open_vulns": total_fixable_found,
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
        let last_auto_patch_at = read_setting(&conn, SETTING_CVE_LAST_AUTO_PATCH_AT);
        let last_auto_patch_summary = read_setting(&conn, SETTING_CVE_LAST_AUTO_PATCH_SUMMARY);
        let autonomy_mode = read_setting(&conn, "ai_bot_autonomy_mode");
        let auto_patch_l1_enabled = autonomy_mode.is_empty() || autonomy_mode == "autonomous_l1";

        let mut open_total = 0i64;
        let mut open_kev = 0i64;
        let mut open_fixable = 0i64;
        let mut open_unfixable = 0i64;
        let mut open_critical = 0i64;
        let mut open_high = 0i64;
        let mut open_medium = 0i64;
        let mut open_low = 0i64;
        let mut affected_nodes = BTreeSet::new();
        let mut cve_by_node_pkg: BTreeMap<(String, String), (usize, bool)> = BTreeMap::new();

        if let Ok(mut stmt) = conn.prepare(
            "SELECT v.node_id, v.package_name, v.severity, v.is_kev, COALESCE(v.fixable_now, 0)
             FROM node_vulnerabilities v
             LEFT JOIN node_meta m ON m.node_id = v.node_id
             WHERE v.status = 'open'
               AND COALESCE(m.status, 'active') NOT IN ('archived', 'revoked')",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)? != 0,
                    r.get::<_, i64>(4)? != 0,
                ))
            }) {
                for (nid, pkg, sev, is_kev, fixable_now) in rows.flatten() {
                    if let Some(ref list) = allowed {
                        if !list.iter().any(|x| x == &nid) {
                            continue;
                        }
                    }
                    open_total += 1;
                    affected_nodes.insert(nid.clone());
                    if is_kev {
                        open_kev += 1;
                    }
                    if fixable_now {
                        open_fixable += 1;
                    } else {
                        open_unfixable += 1;
                    }
                    let entry = cve_by_node_pkg.entry((nid, pkg)).or_insert((0, false));
                    entry.0 += 1;
                    if is_kev {
                        entry.1 = true;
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

        // Collect real upgradable packages across all active nodes so admins see actionable OS updates too
        let node_snaps = load_active_nodes_packages(&conn, None);
        let mut upgradable_packages: Vec<Value> = Vec::new();
        let mut fixable_l1_pkg_count = 0usize;
        let mut fixable_l2_pkg_count = 0usize;
        for snap in &node_snaps {
            if let Some(ref list) = allowed {
                if !list.iter().any(|x| x == &snap.node_id) {
                    continue;
                }
            }
            for pkg in &snap.packages {
                if pkg.candidate_version.is_empty() || pkg.candidate_version == pkg.version {
                    continue;
                }
                let tier = if is_high_impact_os_package(&pkg.name) {
                    fixable_l2_pkg_count += 1;
                    "L2"
                } else {
                    fixable_l1_pkg_count += 1;
                    "L1"
                };
                let (cve_cnt, has_kev) = cve_by_node_pkg
                    .get(&(snap.node_id.clone(), pkg.name.clone()))
                    .copied()
                    .unwrap_or((0, false));
                upgradable_packages.push(json!({
                    "node_id": snap.node_id,
                    "node_name": snap.node_name,
                    "ecosystem": snap.ecosystem,
                    "package_name": pkg.name,
                    "installed_version": pkg.version,
                    "candidate_version": pkg.candidate_version,
                    "impact_tier": tier,
                    "cve_count": cve_cnt,
                    "has_kev": has_kev,
                    "remote_control_enabled": snap.remote_control_enabled,
                }));
            }
        }
        upgradable_packages.sort_by(|a, b| {
            let ak = a["has_kev"].as_bool().unwrap_or(false);
            let bk = b["has_kev"].as_bool().unwrap_or(false);
            let ac = a["cve_count"].as_u64().unwrap_or(0);
            let bc = b["cve_count"].as_u64().unwrap_or(0);
            bk.cmp(&ak).then_with(|| bc.cmp(&ac))
        });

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
            "last_auto_patch_at": if last_auto_patch_at.is_empty() { Value::Null } else { json!(last_auto_patch_at) },
            "last_auto_patch_summary": last_auto_patch_summary,
            "auto_patch_l1_enabled": auto_patch_l1_enabled,
            "nodes_with_inventory": nodes_with_pkg_inventory,
            "open_total": open_total,
            "open_kev": open_kev,
            "open_fixable": open_fixable,
            "open_unfixable": open_unfixable,
            "fixable_l1_packages": fixable_l1_pkg_count,
            "fixable_l2_packages": fixable_l2_pkg_count,
            "upgradable_packages": upgradable_packages,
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
    let fixable_only = query.fixable_only.unwrap_or(false);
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
                        v.status, v.first_seen_at, v.last_seen_at,
                        COALESCE(v.candidate_version, ''), COALESCE(v.fixable_now, 0),
                        COALESCE(v.impact_tier, 'L1'), COALESCE(v.patch_blocker, ''),
                        COALESCE(m.remote_control_enabled, 0)
                 FROM node_vulnerabilities v
                 LEFT JOIN nodes n ON n.node_id = v.node_id
                 LEFT JOIN node_meta m ON m.node_id = v.node_id
                 WHERE COALESCE(m.status, 'active') NOT IN ('archived', 'revoked')
                 ORDER BY v.is_kev DESC,
                          COALESCE(v.fixable_now, 0) DESC,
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
                    "candidate_version": r.get::<_, String>(16)?,
                    "fixable_now": r.get::<_, i64>(17)? != 0,
                    "impact_tier": r.get::<_, String>(18)?,
                    "patch_blocker": r.get::<_, String>(19)?,
                    "remote_control_enabled": r.get::<_, i64>(20)? != 0,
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
            if fixable_only
                && row["fixable_now"].as_bool() != Some(true)
                && row["is_kev"].as_bool() != Some(true)
            {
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

    let auto_patch_res = auto_patch_fixable_l1_vulnerabilities(
        &state,
        &format!("cve-sync:{}", actor.username),
        actor.allowed_node_list().as_deref(),
        false,
    )
    .await;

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
            detail: json!({ "kev": kev_res, "scan": scan_res, "auto_patch": auto_patch_res }),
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
            "auto_patch": auto_patch_res,
        }),
    ))
}

/// Autonomous Security Butler CVE Auto-Patcher:
/// 1. For online remote-control-enabled nodes, automatically upgrades L1 safe userland packages
///    that have verified upgradable candidates (zero kernel/SSH/Docker/DB/runtime disruption).
/// 2. For L2 high-impact upgradable packages (e.g., docker-ce, containerd.io, tailscale, nodejs, nginx),
///    creates deduplicated one-click approval proposals in `ai_bot_proposals`.
pub(super) async fn auto_patch_fixable_l1_vulnerabilities(
    state: &AppState,
    actor_name: &str,
    allowed_nodes: Option<&[String]>,
    force_run: bool,
) -> Value {
    let (autonomy_enabled, node_snaps, cve_pkgs_by_node) = {
        let Ok(conn) = state.repo.connection.lock() else {
            return json!({ "ok": false, "error": "db_lock" });
        };
        let mode = read_setting(&conn, "ai_bot_autonomy_mode");
        let enabled = force_run || mode.is_empty() || mode == "autonomous_l1";
        let snaps = load_active_nodes_packages(&conn, None);
        let mut cve_pkgs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT node_id, package_name FROM node_vulnerabilities WHERE status = 'open'",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            }) {
                for (nid, pkg) in rows.flatten() {
                    cve_pkgs.entry(nid).or_default().insert(pkg);
                }
            }
        }
        (enabled, snaps, cve_pkgs)
    };

    if !autonomy_enabled {
        return json!({
            "ok": true,
            "skipped": true,
            "reason": "当前处于人工确认模式，未自动执行 L1 软件包升级",
            "patched_nodes": 0,
            "patched_packages": 0,
            "l2_proposals_created": 0,
        });
    }

    let mut patched_nodes = 0usize;
    let mut patched_packages = 0usize;
    let mut l2_proposals_created = 0usize;
    let mut deferred_nodes: Vec<Value> = Vec::new();
    let mut node_results: Vec<Value> = Vec::new();
    let mut nodes_to_rescan: Vec<String> = Vec::new();

    for snap in &node_snaps {
        if let Some(allowed) = allowed_nodes {
            if !allowed.iter().any(|x| x == &snap.node_id) {
                continue;
            }
        }
        if !snap.remote_control_enabled {
            continue;
        }
        let open_cve_set = cve_pkgs_by_node.get(&snap.node_id);
        let mut l1_pkgs: Vec<String> = Vec::new();
        let mut l2_pkgs: Vec<(String, String, String, bool)> = Vec::new();
        for pkg in &snap.packages {
            if pkg.candidate_version.is_empty() || pkg.candidate_version == pkg.version {
                continue;
            }
            let has_cve = open_cve_set.is_some_and(|s| s.contains(&pkg.name));
            if is_high_impact_os_package(&pkg.name) {
                l2_pkgs.push((
                    pkg.name.clone(),
                    pkg.version.clone(),
                    pkg.candidate_version.clone(),
                    has_cve,
                ));
            } else if l1_pkgs.len() < 10 {
                // Safe userland tool / library with a real candidate update -> L1 autonomous patch!
                l1_pkgs.push(pkg.name.clone());
            }
        }

        if !l1_pkgs.is_empty() {
            if let Some(defer_reason) = check_panel_node_upgrade_readiness(snap) {
                deferred_nodes.push(json!({
                    "node_id": snap.node_id,
                    "node_name": snap.node_name,
                    "packages": l1_pkgs,
                    "reason": defer_reason,
                }));
                l1_pkgs.clear();
            }
        }

        if !l1_pkgs.is_empty() {
            let args = json!({
                "action": "upgrade_os_packages",
                "packages": l1_pkgs,
            });
            let res = dispatch_autonomous_l1_command(
                state,
                &snap.node_id,
                "remediate_risk",
                args.clone(),
                actor_name,
                allowed_nodes,
                75,
            )
            .await;
            let ok = res["ok"].as_bool() == Some(true);
            let st = res["state"].as_str().unwrap_or("queued");
            let detail = res["detail"].as_str().unwrap_or("");
            if ok {
                patched_nodes += 1;
                patched_packages += l1_pkgs.len();
                if st == "succeeded" {
                    nodes_to_rescan.push(snap.node_id.clone());
                }
                if let Ok(conn) = state.repo.connection.lock() {
                    let now = Utc::now().to_rfc3339();
                    let prop_st = if st == "succeeded" { "succeeded" } else { "executing" };
                    let _ = conn.execute(
                        "INSERT INTO ai_bot_proposals
                         (id, session_id, message_id, source, node_id, node_name, title, plain_reason,
                          impact_summary, rollback_hint, risk_tier, action_kind, command_type, args_json,
                          status, command_id, result_detail, decided_by, decided_at, created_at, updated_at)
                         VALUES (?1, 'butler-patrol-feed', '', 'auto_l1', ?2, ?3, ?4, ?5,
                                 'L1 纯用户态软件包安全更新（通过磁盘/内存/负载/0卸载体检，--only-upgrade 保留原配置），已由 AI 管家自主修补',
                                 '如遇业务兼容问题可通过包管理器降级恢复', 'L1', 'node_command', 'remediate_risk', ?6,
                                 ?7, ?8, ?9, 'ai-butler-auto', ?10, ?10, ?10)",
                        params![
                            Uuid::new_v4().to_string(),
                            snap.node_id,
                            snap.node_name,
                            format!("[AI 自主修补漏洞] {} · 升级 {} 个安全软件包", snap.node_name, l1_pkgs.len()),
                            format!("AI 安全管家完成磁盘/内存/负载安全体检后，自动升级用户态安全包（{}）。", l1_pkgs.join(", ")),
                            args.to_string(),
                            prop_st,
                            res["command_id"].as_str().unwrap_or(""),
                            detail.chars().take(260).collect::<String>(),
                            now,
                        ],
                    );
                }
            }
            node_results.push(json!({
                "node_id": snap.node_id,
                "node_name": snap.node_name,
                "packages": l1_pkgs,
                "ok": ok,
                "state": st,
                "detail": detail,
            }));
        }

        // For L2 high-impact upgradable packages (Docker/containerd/Tailscale/Nginx/Node/SSH/Kernel),
        // create ONE deduplicated approval proposal per node and auto-supersede older stale/failed ones!
        if l2_pkgs.is_empty() {
            if let Ok(conn) = state.repo.connection.lock() {
                let now = Utc::now().to_rfc3339();
                let _ = conn.execute(
                    "UPDATE ai_bot_proposals
                     SET status = 'rejected',
                         result_detail = '软件包均已为最新，自动归档旧提案',
                         decided_by = 'ai-butler-auto',
                         decided_at = ?1,
                         updated_at = ?1
                     WHERE node_id = ?2
                       AND command_type = 'remediate_risk'
                       AND args_json LIKE '%\"upgrade_os_packages\"%'
                       AND status IN ('pending', 'failed')",
                    params![now, snap.node_id],
                );
            }
        } else {
            let pkg_names: Vec<String> = l2_pkgs.iter().take(10).map(|p| p.0.clone()).collect();
            let ver_summary: Vec<String> = l2_pkgs
                .iter()
                .take(10)
                .map(|(n, old_v, new_v, _)| format!("{n} ({old_v} → {new_v})"))
                .collect();
            let args_str = json!({
                "action": "upgrade_os_packages",
                "packages": pkg_names,
            })
            .to_string();
            if let Ok(conn) = state.repo.connection.lock() {
                let now = Utc::now().to_rfc3339();
                // Supersede older stale/failed upgrade proposals with outdated package lists for the same node
                let _ = conn.execute(
                    "UPDATE ai_bot_proposals
                     SET status = 'rejected',
                         result_detail = '已由最新软件包清单替代',
                         decided_by = 'ai-butler-auto',
                         decided_at = ?1,
                         updated_at = ?1
                     WHERE node_id = ?2
                       AND command_type = 'remediate_risk'
                       AND args_json LIKE '%\"upgrade_os_packages\"%'
                       AND args_json != ?3
                       AND status IN ('pending', 'failed')",
                    params![now, snap.node_id, args_str],
                );
                let exists: i64 = conn
                    .query_row(
                        "SELECT COUNT(*) FROM ai_bot_proposals
                         WHERE node_id = ?1 AND command_type = 'remediate_risk' AND args_json = ?2 AND status = 'pending'",
                        params![snap.node_id, args_str],
                        |r| r.get(0),
                    )
                    .unwrap_or(0);
                if exists == 0 {
                    let _ = conn.execute(
                        "INSERT INTO ai_bot_proposals
                         (id, session_id, message_id, source, node_id, node_name, title, plain_reason,
                          impact_summary, rollback_hint, risk_tier, action_kind, command_type, args_json,
                          status, command_id, result_detail, decided_by, decided_at, created_at, updated_at)
                         VALUES (?1, 'butler-patrol-feed', '', 'cve_patrol', ?2, ?3, ?4, ?5,
                                 '涉及容器/网络/运行时等核心组件，升级前会自动体检磁盘与内存，但可能触发对应服务短暂重启，需您点一下确认后执行',
                                 '仅执行 --only-upgrade 并保留原配置文件（--force-confold），预演 0 卸载校验通过才执行', 'L2', 'node_command', 'remediate_risk', ?6,
                                 'pending', '', '', '', '', ?7, ?7)",
                        params![
                            Uuid::new_v4().to_string(),
                            snap.node_id,
                            snap.node_name,
                            format!("升级 {} 上 {} 个核心组件安全更新（{}）", snap.node_name, pkg_names.len(), pkg_names.join(", ")),
                            format!("检测到主机仓库存在官方新版本：{}。为避免影响正在运行的服务，请您一键确认后自动升级。", ver_summary.join("；")),
                            args_str,
                            now,
                        ],
                    );
                    l2_proposals_created += 1;
                }
            }
        }
    }

    // Re-scan nodes that finished L1 upgrades so their fixed CVEs auto-resolve immediately
    if !nodes_to_rescan.is_empty() {
        tokio::time::sleep(std::time::Duration::from_secs(4)).await;
        for nid in &nodes_to_rescan {
            let _ = scan_fleet_vulnerabilities_osv(state, Some(nid)).await;
        }
    }

    let now = Utc::now().to_rfc3339();
    let defer_note = if deferred_nodes.is_empty() {
        String::new()
    } else {
        format!(
            "；{} 台主机因磁盘/内存/负载接近红线已自动暂缓保障可用性",
            deferred_nodes.len()
        )
    };
    let summary_text = if patched_packages > 0 {
        format!(
            "已通过资源体检并自主安全升级 {patched_nodes} 台主机共 {patched_packages} 个 L1 软件包{}{defer_note}",
            if l2_proposals_created > 0 {
                format!("；另有 {l2_proposals_created} 组核心组件更新待您一键确认")
            } else {
                String::new()
            }
        )
    } else if l2_proposals_created > 0 {
        format!("当前无可自动升级的 L1 漏洞包；已为 {l2_proposals_created} 组核心组件更新生成一键确认提案{defer_note}")
    } else if !deferred_nodes.is_empty() {
        format!("检测到可修 L1 软件包，但{}台主机资源紧张已自动暂缓（可用性优先）", deferred_nodes.len())
    } else {
        "全网各主机可自动修补的 L1 用户态软件包均已是最新状态".to_string()
    };
    if let Ok(conn) = state.repo.connection.lock() {
        write_setting(&conn, SETTING_CVE_LAST_AUTO_PATCH_AT, &now);
        write_setting(&conn, SETTING_CVE_LAST_AUTO_PATCH_SUMMARY, &summary_text);
    }

    json!({
        "ok": true,
        "patched_nodes": patched_nodes,
        "patched_packages": patched_packages,
        "l2_proposals_created": l2_proposals_created,
        "deferred_nodes": deferred_nodes,
        "summary": summary_text,
        "results": node_results,
        "ran_at": now,
    })
}

/// One-click remote OS package upgrade directly from the CVE Intelligence page.
/// L1 safe userland packages execute immediately; L2 core service/kernel/SSH/Docker packages
/// automatically require ZeroGate Passkey / MFA re-authentication via `issue_signed_node_command`.
pub(super) async fn cve_patch_packages(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<CvePatchPackagesRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, session) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !actor.role.can_manage_users() && !actor.can_block {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "无权发起远程软件包安全升级",
            &request_id,
        ));
    }
    if req.packages.is_empty() || req.packages.len() > 20 {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_packages",
            "单次仅允许升级 1..=20 个软件包",
            &request_id,
        ));
    }
    let mut clean_pkgs = Vec::with_capacity(req.packages.len());
    let mut seen = BTreeSet::new();
    for raw in &req.packages {
        let clean = validate_os_package_name(raw).map_err(|e| {
            V2ApiError::new(StatusCode::BAD_REQUEST, "invalid_package_name", e, &request_id)
        })?;
        if seen.insert(clean.clone()) {
            clean_pkgs.push(clean);
        }
    }

    let args = json!({
        "action": "upgrade_os_packages",
        "packages": clean_pkgs,
    });
    let command = issue_signed_node_command(IssueSignedCommandInput {
        state: &state,
        actor: &actor,
        session: &session,
        remote_ip: remote_addr.ip(),
        headers: &headers,
        node_id: &req.node_id,
        command_type: "remediate_risk",
        args,
        expires_in_seconds: Some(900),
        idempotency_key: "",
        audit_action: "cve_package_upgrade",
        request_id: &request_id,
    })
    .await?;

    let cmd_id = command["id"].as_str().unwrap_or("");
    let (final_state, final_detail) = wait_for_signed_command_receipt(
        &state,
        cmd_id,
        60,
        "已签名下发软件包安全升级指令，节点正在后台执行并回报新版本…",
    )
    .await;

    if final_state == "succeeded" {
        let state_bg = state.clone();
        let nid_bg = req.node_id.trim().to_string();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            let _ = scan_fleet_vulnerabilities_osv(&state_bg, Some(&nid_bg)).await;
        });
    }

    let ok = matches!(
        final_state.as_str(),
        "succeeded" | "queued" | "delivered" | "accepted" | "running"
    );
    Ok(json_with_request_id(
        &request_id,
        json!({
            "ok": ok,
            "node_id": req.node_id,
            "packages": clean_pkgs,
            "command": command,
            "state": final_state,
            "detail": final_detail,
        }),
    ))
}

/// On-demand trigger for AI Butler's autonomous L1 safe package patcher across all online nodes.
pub(super) async fn cve_auto_patch_l1_trigger(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !actor.role.can_manage_users() && !actor.can_block {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员或具备远控权限的运维员可触发 L1 自主漏洞修补",
            &request_id,
        ));
    }

    let res = auto_patch_fixable_l1_vulnerabilities(
        &state,
        &format!("manual-l1-autopatch:{}", actor.username),
        actor.allowed_node_list().as_deref(),
        true,
    )
    .await;

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&actor.id),
            actor: &actor.username,
            action: "cve_auto_patch_l1_triggered",
            target_type: "cve_engine",
            target_id: "l1_auto_patch",
            result: "success",
            detail: res.clone(),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    Ok(json_with_request_id(&request_id, res))
}

/// Unified background auto-sync scheduler for:
/// 1) Upstream Threat Intel & Malware Signature feeds (respecting per-feed `sync_interval_seconds`).
/// 2) CISA KEV + OSV.dev fleet vulnerability scanning (every 2 hours with ETag conditional caching).
pub(super) fn spawn_upstream_intel_and_cve_scheduler(state: AppState) {
    tokio::spawn(async move {
        // Wait 45s after Panel startup so ZeroGate KMS unseal and initial heartbeats settle
        tokio::time::sleep(std::time::Duration::from_secs(45)).await;
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(600)); // check every 10 min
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

            // 2. Check if CISA KEV + OSV vulnerability scan is due (every 2 hours for timely 0-day/KEV tracking)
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
                        .map(|dt| Utc::now() - dt.with_timezone(&Utc) >= Duration::hours(2))
                        .unwrap_or(true)
                })
                .unwrap_or(false);

            if cve_due {
                match sync_cisa_kev_catalog(&state).await {
                    Ok(_) => {
                        match scan_fleet_vulnerabilities_osv(&state, None).await {
                            Ok(_) => {
                                let patch_res = auto_patch_fixable_l1_vulnerabilities(
                                    &state,
                                    "cve-scheduler-auto",
                                    None,
                                    false,
                                )
                                .await;
                                info!(
                                    patched_packages = patch_res["patched_packages"].as_u64().unwrap_or(0),
                                    l2_proposals = patch_res["l2_proposals_created"].as_u64().unwrap_or(0),
                                    "background autonomous L1 CVE patch check finished"
                                );
                            }
                            Err(err) => {
                                warn!(error = %err, "background OSV fleet vulnerability scan failed");
                            }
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
    use super::{
        classify_cve_fixability, extract_canonical_cve_id, extract_osv_package_detail,
        is_third_party_fixed_by_sibling_osv_release, parse_upstream_semver,
    };
    use serde_json::json;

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

    #[test]
    fn osv_package_detail_matches_exact_ecosystem_and_package_without_cross_contamination() {
        // Real structure of DEBIAN-CVE-2026-111497 containing brotli (Debian:12/13/14) and nodejs (Debian:12 unfixed)
        let osv_doc = json!({
            "id": "DEBIAN-CVE-2026-111497",
            "details": "Google Brotli buffer overflow",
            "affected": [
                {
                    "package": { "name": "brotli", "ecosystem": "Debian:12" },
                    "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }, { "fixed": "1.0.9-2+deb12u1" }] }],
                    "ecosystem_specific": { "urgency": "not yet assigned" }
                },
                {
                    "package": { "name": "nodejs", "ecosystem": "Debian:12" },
                    "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }] }],
                    "ecosystem_specific": { "urgency": "not yet assigned" }
                },
                {
                    "package": { "name": "nodejs", "ecosystem": "Debian:14" },
                    "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }, { "fixed": "24.22.1+dfsg-1" }] }]
                }
            ]
        });

        // Querying nodejs on Debian:12 MUST NOT grab brotli's 1.0.9-2+deb12u1 OR Debian:14's 24.22.1!
        let (_, fixed_node12, _, _) =
            extract_osv_package_detail(&osv_doc, "Debian:12", "nodejs");
        assert_eq!(fixed_node12, "");

        // Querying brotli on Debian:12 gets brotli's exact fix version
        let (_, fixed_brotli12, _, _) =
            extract_osv_package_detail(&osv_doc, "Debian:12", "brotli");
        assert_eq!(fixed_brotli12, "1.0.9-2+deb12u1");

        // Classify third-party nodesource package without candidate -> NOT auto-fixable, clear blocker!
        let (fixable, tier, blocker) = classify_cve_fixability(
            "nodejs",
            "24.19.0-1nodesource1",
            "",
            "",
            true,
            true,
            "",
        );
        assert!(!fixable);
        assert_eq!(tier, "L2");
        assert!(blocker.contains("第三方源"));

        // Classify real upgradable L1 userland package -> fixable_now=true, L1!
        let (fixable_curl, tier_curl, blocker_curl) = classify_cve_fixability(
            "curl",
            "7.88.1-10+deb12u14",
            "7.88.1-10+deb12u15",
            "7.88.1-10+deb12u15",
            true,
            false,
            "high",
        );
        assert!(fixable_curl);
        assert_eq!(tier_curl, "L1");
        assert!(blocker_curl.is_empty());
    }

    #[test]
    fn panel_preflight_defers_upgrade_on_low_disk_ram_or_high_cpu() {
        use super::{check_panel_node_upgrade_readiness, NodePackagesSnapshot};

        let mut healthy = NodePackagesSnapshot {
            node_id: "n1".to_string(),
            node_name: "dmit.io".to_string(),
            ecosystem: "Debian:13".to_string(),
            remote_control_enabled: true,
            has_upgradable_inventory: true,
            disk_percent: Some(50.0),
            disk_free_mb: Some(4600),
            mem_avail_mb: Some(420),
            cpu_percent: Some(12.0),
            packages: Vec::new(),
        };
        assert!(check_panel_node_upgrade_readiness(&healthy).is_none());

        healthy.disk_percent = Some(92.5);
        assert!(check_panel_node_upgrade_readiness(&healthy)
            .unwrap()
            .contains("磁盘使用率"));

        healthy.disk_percent = Some(60.0);
        healthy.disk_free_mb = Some(300);
        assert!(check_panel_node_upgrade_readiness(&healthy)
            .unwrap()
            .contains("磁盘可用空间"));

        healthy.disk_free_mb = Some(2000);
        healthy.mem_avail_mb = Some(90);
        assert!(check_panel_node_upgrade_readiness(&healthy)
            .unwrap()
            .contains("可用内存"));

        healthy.mem_avail_mb = Some(512);
        healthy.cpu_percent = Some(95.0);
        assert!(check_panel_node_upgrade_readiness(&healthy)
            .unwrap()
            .contains("CPU"));
    }

    #[test]
    fn third_party_upstream_version_reconciles_against_sibling_release_fix_safely() {
        let osv_doc = json!({
            "id": "DEBIAN-CVE-2026-111497",
            "affected": [
                {
                    "package": { "name": "brotli", "ecosystem": "Debian:12" },
                    "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }, { "fixed": "1.0.9-2+deb12u1" }] }]
                },
                {
                    "package": { "name": "nodejs", "ecosystem": "Debian:12" },
                    "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }] }]
                },
                {
                    "package": { "name": "nodejs", "ecosystem": "Debian:13" },
                    "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }] }]
                },
                {
                    "package": { "name": "nodejs", "ecosystem": "Debian:14" },
                    "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }, { "fixed": "24.22.1+dfsg+~cs24.19.2-1" }] }]
                }
            ]
        });

        // Vulnerable third-party version (24.19.0 < 24.22.1) MUST remain flagged
        assert_eq!(
            is_third_party_fixed_by_sibling_osv_release(
                &osv_doc,
                "Debian:12",
                "nodejs",
                "24.19.0-1nodesource1",
                ""
            ),
            None
        );

        // Pre-release of fixed version (24.22.1~rc1 < 24.22.1) MUST remain flagged
        assert_eq!(
            is_third_party_fixed_by_sibling_osv_release(
                &osv_doc,
                "Debian:12",
                "nodejs",
                "24.22.1~rc1-1nodesource1",
                ""
            ),
            None
        );

        // Upgraded third-party version (24.24.0 >= 24.22.1) is recognized as fixed!
        assert_eq!(
            is_third_party_fixed_by_sibling_osv_release(
                &osv_doc,
                "Debian:12",
                "nodejs",
                "24.24.0-1nodesource1",
                ""
            )
            .as_deref(),
            Some("24.22.1+dfsg+~cs24.19.2-1")
        );

        // Exact fixed version (24.22.1 >= 24.22.1) is recognized as fixed!
        assert_eq!(
            is_third_party_fixed_by_sibling_osv_release(
                &osv_doc,
                "Debian:12",
                "nodejs",
                "24.22.1-1nodesource1",
                ""
            )
            .as_deref(),
            Some("24.22.1+dfsg+~cs24.19.2-1")
        );

        // Official Debian package (not third-party) MUST NOT be suppressed
        assert_eq!(
            is_third_party_fixed_by_sibling_osv_release(
                &osv_doc,
                "Debian:12",
                "nodejs",
                "24.24.0+dfsg-1~deb12u1",
                ""
            ),
            None
        );

        // Downstream backport fix (+deb13u1) MUST NOT suppress upstream third-party builds
        let backport_only = json!({
            "id": "DEBIAN-CVE-2026-99999",
            "affected": [
                {
                    "package": { "name": "nodejs", "ecosystem": "Debian:12" },
                    "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }] }]
                },
                {
                    "package": { "name": "nodejs", "ecosystem": "Debian:13" },
                    "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }, { "fixed": "20.19.0+dfsg-1+deb13u1" }] }]
                }
            ]
        });
        assert_eq!(
            is_third_party_fixed_by_sibling_osv_release(
                &backport_only,
                "Debian:12",
                "nodejs",
                "24.24.0-1nodesource1",
                ""
            ),
            None
        );

        // Older sibling branch fixed (Debian:13 = 20.20.1) while newer release (Debian:14) is STILL unfixed:
        // 22.5.0 (different major) MUST remain flagged, whereas 20.21.0 (same major >= 20.20.1) is fixed.
        let split_branch = json!({
            "id": "DEBIAN-CVE-2026-88888",
            "affected": [
                {
                    "package": { "name": "nodejs", "ecosystem": "Debian:12" },
                    "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }] }]
                },
                {
                    "package": { "name": "nodejs", "ecosystem": "Debian:13" },
                    "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }, { "fixed": "20.20.1+dfsg-1" }] }]
                },
                {
                    "package": { "name": "nodejs", "ecosystem": "Debian:14" },
                    "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }] }]
                }
            ]
        });
        assert_eq!(
            is_third_party_fixed_by_sibling_osv_release(
                &split_branch,
                "Debian:12",
                "nodejs",
                "22.5.0-1nodesource1",
                ""
            ),
            None
        );
        assert_eq!(
            is_third_party_fixed_by_sibling_osv_release(
                &split_branch,
                "Debian:12",
                "nodejs",
                "20.21.0-1nodesource1",
                ""
            )
            .as_deref(),
            Some("20.20.1+dfsg-1")
        );

        // Sanity check UpstreamSemver ordering (epoch, repack, prerelease)
        assert!(
            parse_upstream_semver("24.24.0-1nodesource1")
                > parse_upstream_semver("24.22.1+dfsg+~cs24.19.2-1")
        );
        assert!(
            parse_upstream_semver("24.22.1~rc1-1nodesource1")
                < parse_upstream_semver("24.22.1+dfsg+~cs24.19.2-1")
        );
        assert_eq!(
            parse_upstream_semver("5:29.10.2-1~debian.12~bookworm"),
            parse_upstream_semver("29.10.2-1")
        );
    }
}
