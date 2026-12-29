use super::auth_handlers::{
    json_with_request_id, request_id_from_headers, require_session, require_session_write,
    V2ApiError,
};
use super::auth_repo::AuditLogEntry;
use super::auth_v2::{effective_client_ip, UserRole};
use super::fleet_v2::verify_v2_agent_request;
use super::notify_v2::is_non_public_ip;
use super::{sqlite_lock_error, AppState, PanelApiError};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::Response;
use axum::Json;
use chrono::{Duration, Utc};
use reqwest::redirect::Policy;
use rusqlite::{params, Connection, OptionalExtension};
use sentinel_core::control_plane::unwrap_mapped_ip;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration as StdDuration;
use uuid::Uuid;

const MAX_FEED_BODY_BYTES: usize = 6 * 1024 * 1024;
const MAX_INDICATORS_PER_FEED: usize = 25_000;
const SETTING_INTEL_BUNDLE_VERSION: &str = "threat_intel_bundle_version";
const SETTING_INTEL_LAST_AUTO_SYNC: &str = "threat_intel_last_auto_sync_at";
const SETTING_UPSTREAM_FEEDS_SEEDED: &str = "upstream_feeds_seeded_v1";
const SETTING_UPSTREAM_FEEDS_SEEDED_V2: &str = "upstream_feeds_seeded_v2";

#[derive(Debug, Clone)]
pub(super) struct ParsedIndicator {
    pub indicator_type: String, // "ip" | "cidr"
    pub value: String,
    pub network_cidr: String,
    pub scenario: String,
    pub reason: String,
    pub confidence: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct CreateFeedRequest {
    pub name: String,
    #[serde(default = "default_crowdsec_kind")]
    pub provider_kind: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub api_key: String,
    #[serde(default)]
    pub allow_private_network: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_sync_interval")]
    pub sync_interval_seconds: i64,
    #[serde(default)]
    pub inline_content: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct SyncFeedRequest {
    #[serde(default)]
    pub inline_content: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct IntelLookupQuery {
    pub ip: String,
}

#[derive(Debug, Deserialize)]
struct CrowdSecLapiDecision {
    #[serde(default)]
    value: String,
    #[serde(default)]
    scope: String,
    #[serde(default)]
    scenario: String,
    #[serde(default)]
    origin: String,
    #[serde(default, rename = "type")]
    decision_type: String,
}

fn default_crowdsec_kind() -> String {
    "crowdsec_lapi".to_string()
}

fn default_true() -> bool {
    true
}

fn default_sync_interval() -> i64 {
    3600
}

pub(super) fn is_cloud_metadata_ip(ip: IpAddr) -> bool {
    match unwrap_mapped_ip(ip) {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            (a == 169 && b == 254) || (a == 100 && b == 100 && c == 100 && d == 200)
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            (segs[0] & 0xffc0) == 0xfe80
                || (segs[0] == 0xfd00 && segs[1] == 0x0ec2 && segs[7] == 0x0254)
        }
    }
}

pub(super) fn is_forbidden_metadata_host(host: &str) -> bool {
    let lower = host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    lower.is_empty()
        || lower == "metadata"
        || lower == "metadata.google.internal"
        || lower == "metadata.tencentyun.com"
        || lower == "instance-data"
        || lower == "169.254.169.254"
        || lower == "100.100.100.200"
        || lower == "fd00:ec2::254"
}

/// Validate target HTTP(S) URL syntax and resolve DNS safely against SSRF.
/// Even when `allow_private_network` is true (e.g. local CrowdSec LAPI or LAN LLM gateway),
/// cloud metadata endpoints (`169.254.0.0/16`, `100.100.100.200`, `fe80::/10`, `metadata.*`) are ALWAYS rejected.
pub(super) async fn validate_intel_or_ai_url_and_resolve(
    raw_url: &str,
    allow_private_network: bool,
    block_code: &'static str,
    dns_code: &'static str,
) -> Result<(reqwest::Url, Vec<SocketAddr>), PanelApiError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 || trimmed.chars().any(char::is_control) {
        return Err(PanelApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_target_url",
        ));
    }
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|_| PanelApiError::new(StatusCode::BAD_REQUEST, "invalid_target_url"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(PanelApiError::new(
            StatusCode::BAD_REQUEST,
            "url_userinfo_forbidden",
        ));
    }
    match parsed.scheme() {
        "https" => {}
        "http" if allow_private_network => {}
        _ => {
            return Err(PanelApiError::new(
                StatusCode::BAD_REQUEST,
                "https_required_unless_private_opt_in",
            ))
        }
    }

    let host = parsed
        .host_str()
        .ok_or_else(|| PanelApiError::new(StatusCode::BAD_REQUEST, "missing_target_host"))?;
    let host_clean = host.trim_matches(['[', ']']);
    if is_forbidden_metadata_host(host_clean) {
        return Err(PanelApiError::new(
            StatusCode::BAD_REQUEST,
            "ssrf_blocked_metadata_host",
        ));
    }
    if !allow_private_network {
        let lower = host_clean.to_ascii_lowercase();
        if lower == "localhost"
            || lower.ends_with(".localhost")
            || lower.ends_with(".local")
            || lower.ends_with(".internal")
        {
            return Err(PanelApiError::new(StatusCode::BAD_REQUEST, block_code));
        }
    }

    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| PanelApiError::new(StatusCode::BAD_REQUEST, "invalid_target_port"))?;
    if let Ok(ip) = host_clean.parse::<IpAddr>() {
        let norm = unwrap_mapped_ip(ip);
        if is_cloud_metadata_ip(norm) || norm.is_unspecified() || norm.is_multicast() {
            return Err(PanelApiError::new(StatusCode::BAD_REQUEST, block_code));
        }
        if !allow_private_network && is_non_public_ip(norm) {
            return Err(PanelApiError::new(StatusCode::BAD_REQUEST, block_code));
        }
        return Ok((parsed, vec![SocketAddr::new(norm, port)]));
    }

    let addrs = tokio::net::lookup_host((host_clean, port))
        .await
        .map_err(|_| PanelApiError::new(StatusCode::BAD_GATEWAY, dns_code))?
        .collect::<Vec<_>>();
    if addrs.is_empty() {
        return Err(PanelApiError::new(StatusCode::BAD_GATEWAY, dns_code));
    }
    for addr in &addrs {
        let ip = unwrap_mapped_ip(addr.ip());
        if is_cloud_metadata_ip(ip) || ip.is_unspecified() || ip.is_multicast() {
            return Err(PanelApiError::new(StatusCode::BAD_REQUEST, block_code));
        }
        if !allow_private_network && is_non_public_ip(ip) {
            return Err(PanelApiError::new(StatusCode::BAD_REQUEST, block_code));
        }
    }
    Ok((parsed, addrs))
}

pub(super) fn build_pinned_http_client(
    parsed: &reqwest::Url,
    addrs: &[SocketAddr],
    timeout_secs: u64,
) -> Result<reqwest::Client, PanelApiError> {
    let mut builder = reqwest::Client::builder()
        .redirect(Policy::none())
        .connect_timeout(StdDuration::from_secs(timeout_secs.clamp(3, 15)))
        .timeout(StdDuration::from_secs(timeout_secs.clamp(3, 600)));
    if let (Some(host), Some(first_addr)) = (parsed.host_str(), addrs.first()) {
        let clean = host.trim_matches(['[', ']']);
        if clean.parse::<IpAddr>().is_err() {
            builder = builder.resolve(clean, *first_addr);
        }
    }
    builder.build().map_err(|err| {
        PanelApiError::new(StatusCode::BAD_GATEWAY, format!("http_client_err:{err}"))
    })
}

pub(super) fn safe_cidr_network_and_prefix(raw: &str) -> Option<(String, IpAddr, u8)> {
    let trimmed = raw.trim();
    let (addr_str, prefix_str) = trimmed.split_once('/')?;
    let ip: IpAddr = addr_str.trim().parse().ok()?;
    let norm = unwrap_mapped_ip(ip);
    let prefix: u8 = prefix_str.trim().parse().ok()?;
    match norm {
        IpAddr::V4(v4) if (16..=32).contains(&prefix) => {
            let mask = if prefix == 0 {
                0
            } else {
                !0u32 << (32 - prefix)
            };
            let masked = Ipv4Addr::from(u32::from(v4) & mask);
            Some((format!("{masked}/{prefix}"), IpAddr::V4(masked), prefix))
        }
        IpAddr::V6(v6) if (48..=128).contains(&prefix) => {
            let mask = if prefix == 0 {
                0
            } else {
                !0u128 << (128 - prefix)
            };
            let masked = Ipv6Addr::from(u128::from(v6) & mask);
            Some((format!("{masked}/{prefix}"), IpAddr::V6(masked), prefix))
        }
        _ => None,
    }
}

fn ip_matches_cidr_parts(ip: IpAddr, network: IpAddr, prefix: u8) -> bool {
    match (unwrap_mapped_ip(ip), unwrap_mapped_ip(network)) {
        (IpAddr::V4(a), IpAddr::V4(b)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                !0u32 << (32 - prefix)
            };
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0
            } else {
                !0u128 << (128 - prefix)
            };
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

pub(super) fn humanize_crowdsec_scenario(scenario: &str) -> &'static str {
    let lower = scenario.trim().to_ascii_lowercase();
    if lower.contains("ssh-bf") || lower.contains("ssh-slow-bf") {
        "SSH 暴力破解惯犯（CrowdSec 社区确认高危）"
    } else if lower.contains("http-probing") || lower.contains("http-sensitive") {
        "Web 敏感路径探测 / 目录爆破扫描源"
    } else if lower.contains("http-bad-user-agent") || lower.contains("crawl") {
        "自动化恶意爬虫或漏洞扫描器"
    } else if lower.contains("sqli")
        || lower.contains("xss")
        || lower.contains("path-traversal")
        || lower.contains("cve")
    {
        "已知 Web 漏洞利用攻击源"
    } else if lower.contains("scan") || lower.contains("multi_ports") {
        "全端口横向扫描探测源"
    } else if lower.contains("sbl") || lower.contains("spamhaus") {
        "Spamhaus DROP 恶意僵尸网络/黑产网段"
    } else if lower.contains("firehol_webserver") {
        "FireHOL Web/WAF 实时攻击源 IP"
    } else if lower.contains("firehol_abusers") {
        "FireHOL 24h 活跃恶意入侵源"
    } else if lower.contains("firehol") {
        "FireHOL Level 1 综合高危威胁网段"
    } else if lower.contains("cins") {
        "CINS Army 实时高危威胁 IP"
    } else if lower.contains("feodo") {
        "Abuse.ch Feodo 僵尸网络 C2 控制服务器"
    } else if lower.contains("ipsum") {
        "IPsum 多引擎确认恶意攻击源 IP"
    } else if lower.contains("malware_hash") || lower.contains("signature-base") || lower.contains("loki") {
        "恶意软件/木马/挖矿病毒 SHA256 特征"
    } else if lower.contains("c2_ioc") || lower.contains("c2-") {
        "恶意远控 C2 域名/服务器指标"
    } else if lower.contains("emerging") || lower.contains("compromised") {
        "EmergingThreats 已被攻陷的恶意跳板 IP"
    } else if lower.is_empty() {
        "威胁情报命中（已知恶意来源）"
    } else {
        "社区联合威胁情报封禁目标"
    }
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_ioc_domain(s: &str) -> bool {
    let trimmed = s.trim().trim_end_matches('.');
    if trimmed.len() < 4 || trimmed.len() > 253 || !trimmed.contains('.') {
        return false;
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return false;
    }
    trimmed.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

pub(super) fn parse_feed_indicators(text: &str, provider_kind: &str) -> Vec<ParsedIndicator> {
    let mut out = Vec::new();
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return out;
    }

    if trimmed.starts_with('[') {
        if let Ok(decisions) = serde_json::from_str::<Vec<CrowdSecLapiDecision>>(trimmed) {
            for d in decisions {
                push_crowdsec_decision(&mut out, &d);
                if out.len() >= MAX_INDICATORS_PER_FEED {
                    break;
                }
            }
            return out;
        }
    } else if trimmed.starts_with('{') {
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            if let Some(arr) = val.get("decisions").and_then(|v| v.as_array()) {
                for item in arr {
                    if let Ok(d) = serde_json::from_value::<CrowdSecLapiDecision>(item.clone()) {
                        push_crowdsec_decision(&mut out, &d);
                    }
                    if out.len() >= MAX_INDICATORS_PER_FEED {
                        break;
                    }
                }
                return out;
            }
        }
    }

    for raw_line in text.lines() {
        if out.len() >= MAX_INDICATORS_PER_FEED {
            break;
        }
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Ok(d) = serde_json::from_str::<CrowdSecLapiDecision>(line) {
            push_crowdsec_decision(&mut out, &d);
            continue;
        }
        let (left, comment) = if let Some((l, r)) = line.split_once(';') {
            (l.trim(), r.trim())
        } else if let Some((l, r)) = line.split_once('#') {
            (l.trim(), r.trim())
        } else {
            (line, "")
        };
        let mut parts = left.split_whitespace();
        let token = parts.next().unwrap_or("");
        if token.is_empty() {
            continue;
        }

        // Malware SHA256 virus hash feed (e.g. Neo23x0/signature-base hash-iocs.txt: `<sha256>;<comment>`)
        if provider_kind == "malware_hash_feed" {
            let lower_tok = token.to_ascii_lowercase();
            if is_valid_sha256_hex(&lower_tok) {
                let reason = if comment.is_empty() {
                    "已知恶意软件/木马病毒 SHA256 特征".to_string()
                } else {
                    comment.chars().take(160).collect()
                };
                out.push(ParsedIndicator {
                    indicator_type: "sha256".to_string(),
                    value: lower_tok,
                    network_cidr: String::new(),
                    scenario: "malware_hash_feed".to_string(),
                    reason,
                    confidence: "high".to_string(),
                });
            }
            continue;
        }

        // IPsum `ip\tscore` or bare IP/CIDR
        if token.contains('/') {
            if let Some((norm_cidr, _, _)) = safe_cidr_network_and_prefix(token) {
                let scenario = if comment.is_empty() {
                    provider_kind.to_string()
                } else {
                    comment.chars().take(120).collect()
                };
                out.push(ParsedIndicator {
                    indicator_type: "cidr".to_string(),
                    value: norm_cidr.clone(),
                    network_cidr: norm_cidr,
                    reason: humanize_crowdsec_scenario(&scenario).to_string(),
                    scenario,
                    confidence: "high".to_string(),
                });
            }
        } else if let Ok(ip) = token.parse::<IpAddr>() {
            let norm = unwrap_mapped_ip(ip).to_string();
            let extra_score = parts.next().unwrap_or("");
            let scenario = if !comment.is_empty() {
                comment.chars().take(120).collect()
            } else if provider_kind == "ipsum_l3" && !extra_score.is_empty() {
                format!("ipsum/lists-{extra_score}")
            } else {
                provider_kind.to_string()
            };
            let reason = if provider_kind == "ipsum_l3" && !extra_score.is_empty() {
                format!("IPsum 被 {extra_score} 家国际威胁黑名单同时标记的恶意攻击源")
            } else {
                humanize_crowdsec_scenario(&scenario).to_string()
            };
            out.push(ParsedIndicator {
                indicator_type: "ip".to_string(),
                value: norm,
                network_cidr: String::new(),
                reason,
                scenario,
                confidence: "high".to_string(),
            });
        } else if provider_kind == "c2_ioc_feed" {
            let lower_tok = token.to_ascii_lowercase();
            if is_valid_ioc_domain(&lower_tok) {
                let reason = if comment.is_empty() {
                    "已知远控 C2 恶意域名".to_string()
                } else {
                    comment.chars().take(160).collect()
                };
                out.push(ParsedIndicator {
                    indicator_type: "domain".to_string(),
                    value: lower_tok,
                    network_cidr: String::new(),
                    scenario: "c2_ioc_feed".to_string(),
                    reason,
                    confidence: "high".to_string(),
                });
            }
        }
    }
    out
}

fn push_crowdsec_decision(out: &mut Vec<ParsedIndicator>, d: &CrowdSecLapiDecision) {
    let val = d.value.trim();
    if val.is_empty() {
        return;
    }
    if !d.decision_type.is_empty()
        && !d.decision_type.eq_ignore_ascii_case("ban")
        && !d.decision_type.eq_ignore_ascii_case("captcha")
    {
        return;
    }
    let scenario = if d.scenario.trim().is_empty() {
        d.origin.trim().to_string()
    } else {
        d.scenario.trim().chars().take(120).collect()
    };
    let reason = humanize_crowdsec_scenario(&scenario).to_string();
    if val.contains('/') || d.scope.eq_ignore_ascii_case("range") {
        if let Some((norm_cidr, _, _)) = safe_cidr_network_and_prefix(val) {
            out.push(ParsedIndicator {
                indicator_type: "cidr".to_string(),
                value: norm_cidr.clone(),
                network_cidr: norm_cidr,
                scenario,
                reason,
                confidence: "high".to_string(),
            });
        }
        return;
    }
    if let Ok(ip) = val.parse::<IpAddr>() {
        out.push(ParsedIndicator {
            indicator_type: "ip".to_string(),
            value: unwrap_mapped_ip(ip).to_string(),
            network_cidr: String::new(),
            scenario,
            reason,
            confidence: "high".to_string(),
        });
    }
}

pub(super) fn lookup_ip_intel(conn: &Connection, raw_ip: &str) -> Vec<Value> {
    let Ok(parsed) = raw_ip.trim().parse::<IpAddr>() else {
        return Vec::new();
    };
    let ip = unwrap_mapped_ip(parsed);
    let ip_str = ip.to_string();
    let mut hits = Vec::new();

    if let Ok(mut stmt) = conn.prepare(
        "SELECT f.name, f.provider_kind, i.indicator_type, i.value, i.network_cidr, i.scenario, i.reason, i.confidence, i.updated_at
         FROM threat_intel_indicators i
         JOIN threat_intel_feeds f ON f.id = i.feed_id
         WHERE i.value = ?1 AND f.enabled = 1
         LIMIT 20",
    ) {
        if let Ok(rows) = stmt.query_map(params![ip_str], |r| {
            Ok(json!({
                "feed_name": r.get::<_, String>(0)?,
                "provider_kind": r.get::<_, String>(1)?,
                "match_type": r.get::<_, String>(2)?,
                "matched_value": r.get::<_, String>(3)?,
                "network_cidr": r.get::<_, String>(4)?,
                "scenario": r.get::<_, String>(5)?,
                "reason": r.get::<_, String>(6)?,
                "confidence": r.get::<_, String>(7)?,
                "updated_at": r.get::<_, String>(8)?,
            }))
        }) {
            for row in rows.flatten() {
                hits.push(row);
            }
        }
    }

    if let Ok(mut stmt) = conn.prepare(
        "SELECT f.name, f.provider_kind, i.network_cidr, i.scenario, i.reason, i.confidence, i.updated_at
         FROM threat_intel_indicators i
         JOIN threat_intel_feeds f ON f.id = i.feed_id
         WHERE i.indicator_type = 'cidr' AND f.enabled = 1
         LIMIT 5000",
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
            ))
        }) {
            for row in rows.flatten() {
                let (feed_name, provider_kind, cidr, scenario, reason, confidence, updated_at) = row;
                if let Some((_, net_ip, prefix)) = safe_cidr_network_and_prefix(&cidr) {
                    if ip_matches_cidr_parts(ip, net_ip, prefix) {
                        hits.push(json!({
                            "feed_name": feed_name,
                            "provider_kind": provider_kind,
                            "match_type": "cidr",
                            "matched_value": ip_str,
                            "network_cidr": cidr,
                            "scenario": scenario,
                            "reason": reason,
                            "confidence": confidence,
                            "updated_at": updated_at,
                        }));
                    }
                }
            }
        }
    }
    hits
}

fn preset_feed_catalog() -> Vec<Value> {
    vec![
        json!({
            "key": "spamhaus_drop",
            "name": "Spamhaus DROP 高危黑产网段",
            "provider_kind": "spamhaus_drop",
            "url": "https://www.spamhaus.org/drop/drop.txt",
            "allow_private_network": false,
            "description": "权威公开恶意网络列表，自动识别并拦截已知僵尸网络/控制节点 CIDR，内置 /16 安全前缀上限防误伤。"
        }),
        json!({
            "key": "firehol_level1",
            "name": "FireHOL Level 1 综合威胁网段",
            "provider_kind": "firehol_level1",
            "url": "https://cdn.jsdelivr.net/gh/firehol/blocklist-ipsets@master/firehol_level1.netset",
            "allow_private_network": false,
            "description": "汇聚 Spamhaus、Feodo、DShield、勒索软件与高危扫描源的精选高置信度网段列表（极低误报）。"
        }),
        json!({
            "key": "emerging_threats",
            "name": "EmergingThreats 已失陷攻击源 IP",
            "provider_kind": "emerging_threats",
            "url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
            "allow_private_network": false,
            "description": "追踪全球公开扫描与入侵跳板 IP，自动丰富面板告警背景并推送至各节点。"
        }),
        json!({
            "key": "feodo_tracker",
            "name": "Abuse.ch Feodo 僵尸网络 C2",
            "provider_kind": "feodo_tracker",
            "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
            "allow_private_network": false,
            "description": "Abuse.ch 实时追踪的僵尸网络控制服务器（C2）IP 黑名单。"
        }),
        json!({
            "key": "ipsum_l3",
            "name": "IPsum L3 多引擎确认攻击 IP",
            "provider_kind": "ipsum_l3",
            "url": "https://cdn.jsdelivr.net/gh/stamparm/ipsum@master/levels/3.txt",
            "allow_private_network": false,
            "description": "每日自动汇总全球 30+ 情报源，仅收录被 3 家以上独立黑名单共同确认的恶意公网 IP。"
        }),
        json!({
            "key": "signature_base_hashes",
            "name": "Signature-Base 恶意软件/木马病毒库 (SHA256)",
            "provider_kind": "malware_hash_feed",
            "url": "https://cdn.jsdelivr.net/gh/Neo23x0/signature-base@master/iocs/hash-iocs.txt",
            "allow_private_network": false,
            "description": "Florian Roth (LOKI/Thor) 开源恶意软件与 APT/WebShell/挖矿哈希病毒库，自动下发至 Agent 本地秒级查杀隔离。"
        }),
        json!({
            "key": "signature_base_c2",
            "name": "Signature-Base 远控 C2 指标库",
            "provider_kind": "c2_ioc_feed",
            "url": "https://cdn.jsdelivr.net/gh/Neo23x0/signature-base@master/iocs/c2-iocs.txt",
            "allow_private_network": false,
            "description": "追踪恶意远控服务器 IP 与 C2 域名，用于识别服务器异常外联回连。"
        }),
        json!({
            "key": "firehol_webserver",
            "name": "FireHOL Web/WAF 实时攻击源",
            "provider_kind": "firehol_webserver",
            "url": "https://cdn.jsdelivr.net/gh/firehol/blocklist-ipsets@master/firehol_webserver.netset",
            "allow_private_network": false,
            "description": "实时汇总针对 Web 站点、PHP/API 漏洞与扫描器的高置信度攻击 IP，强化应用层 WAF 防护。"
        }),
        json!({
            "key": "firehol_abusers_1d",
            "name": "FireHOL 24h 活跃恶意源",
            "provider_kind": "firehol_abusers",
            "url": "https://cdn.jsdelivr.net/gh/firehol/blocklist-ipsets@master/firehol_abusers_1d.netset",
            "allow_private_network": false,
            "description": "过去 24 小时全球活跃的暴力破解、扫描与入侵源（高频 2 小时同步，及时捕获新型团伙 IP）。"
        }),
        json!({
            "key": "cins_army",
            "name": "CINS Army 实时高危威胁 IP",
            "provider_kind": "cins_army",
            "url": "https://cinsscore.com/list/ci-badguys.txt",
            "allow_private_network": false,
            "description": "CINS Active Threat Intelligence 持续更新的高危扫描与恶意攻击节点列表。"
        }),
        json!({
            "key": "crowdsec_lapi",
            "name": "CrowdSec 本地决策引擎 (LAPI)",
            "provider_kind": "crowdsec_lapi",
            "url": "http://127.0.0.1:8080/v1/decisions",
            "allow_private_network": true,
            "description": "直接同步本机或内网 CrowdSec LAPI /v1/decisions 决策列表，获取 SSH 暴力破解、Web 漏洞扫描等社区实时情报（需填写 Bouncer X-Api-Key）。"
        }),
        json!({
            "key": "manual_crowdsec_sample",
            "name": "离线/自定义情报包 (支持 CrowdSec JSON / IP / CIDR 粘贴)",
            "provider_kind": "manual",
            "url": "",
            "allow_private_network": false,
            "description": "无公网或新手测试环境可直接粘贴 CrowdSec JSON、Spamhaus 行或恶意 IP 列表导入并立即生效。"
        }),
    ]
}

fn normalize_provider_kind(raw: &str, request_id: &str) -> Result<String, V2ApiError> {
    let k = raw.trim().to_ascii_lowercase();
    if matches!(
        k.as_str(),
        "crowdsec_lapi"
            | "crowdsec_blocklist"
            | "spamhaus_drop"
            | "firehol_level1"
            | "firehol_webserver"
            | "firehol_abusers"
            | "cins_army"
            | "emerging_threats"
            | "feodo_tracker"
            | "ipsum_l3"
            | "malware_hash_feed"
            | "c2_ioc_feed"
            | "ai_butler_kb"
            | "manual"
            | "custom_cidr_list"
    ) {
        Ok(k)
    } else {
        Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_provider_kind",
            "不支持的情报源类型",
            request_id,
        ))
    }
}

pub(super) fn read_intel_bundle_version(conn: &Connection) -> u64 {
    conn.query_row(
        "SELECT value FROM panel_settings WHERE key = ?1",
        params![SETTING_INTEL_BUNDLE_VERSION],
        |r| r.get::<_, String>(0),
    )
    .optional()
    .ok()
    .flatten()
    .and_then(|s| s.trim().parse::<u64>().ok())
    .unwrap_or(0)
}

pub(super) fn bump_intel_bundle_version(conn: &Connection) -> u64 {
    let next = read_intel_bundle_version(conn).saturating_add(1).max(1);
    let now = Utc::now().to_rfc3339();
    let _ = conn.execute(
        "INSERT INTO panel_settings (key, value, updated_at) VALUES (?1, ?2, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        params![SETTING_INTEL_BUNDLE_VERSION, next.to_string(), now],
    );
    next
}

/// Idempotently pre-seed verified, zero-API-key authoritative upstream Threat Intel & Virus Hash feeds.
/// v1 seeds the 7 base feeds; v2 adds FireHOL Web/24h Abusers + CINS Army and tightens sync intervals to 2h/4h.
pub(super) fn ensure_default_upstream_feeds_seeded(conn: &Connection) -> Result<usize, rusqlite::Error> {
    let now = Utc::now().to_rfc3339();
    let mut inserted = 0usize;

    let already_seeded_v1: bool = conn
        .query_row(
            "SELECT COUNT(1) FROM panel_settings WHERE key = ?1",
            params![SETTING_UPSTREAM_FEEDS_SEEDED],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0)
        > 0;

    if !already_seeded_v1 {
        let defaults: &[(&str, &str, &str, &str, i64)] = &[
            (
                "builtin-spamhaus-drop",
                "Spamhaus DROP 高危黑产网段",
                "spamhaus_drop",
                "https://www.spamhaus.org/drop/drop.txt",
                14_400,
            ),
            (
                "builtin-firehol-level1",
                "FireHOL Level 1 综合威胁网段",
                "firehol_level1",
                "https://cdn.jsdelivr.net/gh/firehol/blocklist-ipsets@master/firehol_level1.netset",
                14_400,
            ),
            (
                "builtin-emerging-threats",
                "EmergingThreats 已失陷攻击源 IP",
                "emerging_threats",
                "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
                7_200,
            ),
            (
                "builtin-feodo-tracker",
                "Abuse.ch Feodo 僵尸网络 C2",
                "feodo_tracker",
                "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
                7_200,
            ),
            (
                "builtin-ipsum-l3",
                "IPsum L3 多引擎确认攻击 IP",
                "ipsum_l3",
                "https://cdn.jsdelivr.net/gh/stamparm/ipsum@master/levels/3.txt",
                14_400,
            ),
            (
                "builtin-signature-base-hashes",
                "Signature-Base 恶意软件/木马病毒库 (SHA256)",
                "malware_hash_feed",
                "https://cdn.jsdelivr.net/gh/Neo23x0/signature-base@master/iocs/hash-iocs.txt",
                7_200,
            ),
            (
                "builtin-signature-base-c2",
                "Signature-Base 远控 C2 指标库",
                "c2_ioc_feed",
                "https://cdn.jsdelivr.net/gh/Neo23x0/signature-base@master/iocs/c2-iocs.txt",
                7_200,
            ),
        ];

        for (id, name, kind, url, interval) in defaults {
            let rows = conn.execute(
                "INSERT OR IGNORE INTO threat_intel_feeds
                 (id, name, provider_kind, url, api_key_cipher, allow_private_network, enabled, sync_interval_seconds,
                  last_sync_at, last_status, last_error, indicator_count, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, '', 0, 1, ?5, NULL, 'pending', '', 0, ?6, ?6)",
                params![id, name, kind, url, interval, now],
            )?;
            inserted += rows;
        }

        conn.execute(
            "INSERT OR REPLACE INTO panel_settings (key, value, updated_at) VALUES (?1, 'true', ?2)",
            params![SETTING_UPSTREAM_FEEDS_SEEDED, now],
        )?;
    }

    let already_seeded_v2: bool = conn
        .query_row(
            "SELECT COUNT(1) FROM panel_settings WHERE key = ?1",
            params![SETTING_UPSTREAM_FEEDS_SEEDED_V2],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0)
        > 0;

    if !already_seeded_v2 {
        let v2_feeds: &[(&str, &str, &str, &str, i64)] = &[
            (
                "builtin-firehol-webserver",
                "FireHOL Web/WAF 实时攻击源",
                "firehol_webserver",
                "https://cdn.jsdelivr.net/gh/firehol/blocklist-ipsets@master/firehol_webserver.netset",
                7_200,
            ),
            (
                "builtin-firehol-abusers-1d",
                "FireHOL 24h 活跃恶意源",
                "firehol_abusers",
                "https://cdn.jsdelivr.net/gh/firehol/blocklist-ipsets@master/firehol_abusers_1d.netset",
                7_200,
            ),
            (
                "builtin-cins-badguys",
                "CINS Army 实时高危威胁 IP",
                "cins_army",
                "https://cinsscore.com/list/ci-badguys.txt",
                14_400,
            ),
        ];
        for (id, name, kind, url, interval) in v2_feeds {
            let rows = conn.execute(
                "INSERT OR IGNORE INTO threat_intel_feeds
                 (id, name, provider_kind, url, api_key_cipher, allow_private_network, enabled, sync_interval_seconds,
                  last_sync_at, last_status, last_error, indicator_count, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, '', 0, 1, ?5, NULL, 'pending', '', 0, ?6, ?6)",
                params![id, name, kind, url, interval, now],
            )?;
            inserted += rows;
        }
        // Tighten existing builtin feed intervals from 6h/12h down to 2h/4h for faster threat tracking
        for (id, new_interval) in [
            ("builtin-feodo-tracker", 7_200i64),
            ("builtin-emerging-threats", 7_200i64),
            ("builtin-signature-base-hashes", 7_200i64),
            ("builtin-signature-base-c2", 7_200i64),
            ("builtin-spamhaus-drop", 14_400i64),
            ("builtin-firehol-level1", 14_400i64),
            ("builtin-ipsum-l3", 14_400i64),
        ] {
            let _ = conn.execute(
                "UPDATE threat_intel_feeds
                 SET sync_interval_seconds = ?1, updated_at = ?2
                 WHERE id = ?3 AND sync_interval_seconds > ?1",
                params![new_interval, now, id],
            );
        }
        conn.execute(
            "INSERT OR REPLACE INTO panel_settings (key, value, updated_at) VALUES (?1, 'true', ?2)",
            params![SETTING_UPSTREAM_FEEDS_SEEDED_V2, now],
        )?;
    }

    Ok(inserted)
}

pub(super) async fn intel_summary(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let _ = require_session(&state, &headers, &request_id).await?;

    let (
        feed_count,
        enabled_feeds,
        indicator_count,
        ip_count,
        cidr_count,
        hash_count,
        domain_count,
        bundle_version,
        last_auto_sync_at,
        top_scenarios,
        recent_hits,
        kb_entries,
    ) = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let feed_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM threat_intel_feeds", [], |r| r.get(0))
            .unwrap_or(0);
        let enabled_feeds: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM threat_intel_feeds WHERE enabled = 1",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let indicator_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM threat_intel_indicators", [], |r| {
                r.get(0)
            })
            .unwrap_or(0);
        let ip_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM threat_intel_indicators WHERE indicator_type = 'ip'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let cidr_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM threat_intel_indicators WHERE indicator_type = 'cidr'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let hash_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM threat_intel_indicators WHERE indicator_type = 'sha256'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let domain_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM threat_intel_indicators WHERE indicator_type = 'domain'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let bundle_version = read_intel_bundle_version(&conn);
        let last_auto_sync_at: Option<String> = conn
            .query_row(
                "SELECT value FROM panel_settings WHERE key = ?1",
                params![SETTING_INTEL_LAST_AUTO_SYNC],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .ok()
            .flatten()
            .filter(|s| !s.trim().is_empty());

        let mut scen_stmt = conn
            .prepare(
                "SELECT CASE WHEN scenario = '' THEN 'general' ELSE scenario END AS s, COUNT(*) AS c
                 FROM threat_intel_indicators
                 GROUP BY s
                 ORDER BY c DESC
                 LIMIT 10",
            )
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let top_scenarios: Vec<Value> = scen_stmt
            .query_map([], |r| {
                let scenario: String = r.get(0)?;
                let count: i64 = r.get(1)?;
                Ok(json!({
                    "scenario": scenario,
                    "label_zh": humanize_crowdsec_scenario(&scenario),
                    "count": count,
                }))
            })
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?
            .flatten()
            .collect();

        let mut hit_ips = BTreeSet::new();
        let mut recent_hits = Vec::new();
        if let Ok(mut ev_stmt) =
            conn.prepare("SELECT DISTINCT ip FROM active_blocks WHERE expired = 0 LIMIT 50")
        {
            if let Ok(rows) = ev_stmt.query_map([], |r| r.get::<_, String>(0)) {
                for ip in rows.flatten() {
                    if hit_ips.insert(ip.clone()) {
                        let matches = lookup_ip_intel(&conn, &ip);
                        if !matches.is_empty() {
                            recent_hits.push(json!({
                                "ip": ip,
                                "source": "active_block",
                                "matches": matches,
                            }));
                        }
                    }
                }
            }
        }
        if let Ok(mut f_stmt) = conn.prepare(
            "SELECT subject FROM findings WHERE rule_id IN ('SSH-003','SSH-007','WEB-001','MESH-003') ORDER BY timestamp DESC LIMIT 50",
        ) {
            if let Ok(rows) = f_stmt.query_map([], |r| r.get::<_, String>(0)) {
                for subj in rows.flatten() {
                    if subj.trim().parse::<IpAddr>().is_ok() && hit_ips.insert(subj.clone()) {
                        let matches = lookup_ip_intel(&conn, &subj);
                        if !matches.is_empty() {
                            recent_hits.push(json!({
                                "ip": subj,
                                "source": "finding",
                                "matches": matches,
                            }));
                        }
                    }
                }
            }
        }

        let kb_entries = list_ai_threat_kb_entries(&conn, 30);
        (
            feed_count,
            enabled_feeds,
            indicator_count,
            ip_count,
            cidr_count,
            hash_count,
            domain_count,
            bundle_version,
            last_auto_sync_at,
            top_scenarios,
            recent_hits,
            kb_entries,
        )
    };

    Ok(json_with_request_id(
        &request_id,
        json!({
            "feed_count": feed_count,
            "enabled_feeds": enabled_feeds,
            "indicator_count": indicator_count,
            "ip_count": ip_count,
            "cidr_count": cidr_count,
            "hash_count": hash_count,
            "domain_count": domain_count,
            "bundle_version": bundle_version,
            "auto_sync_enabled": true,
            "last_auto_sync_at": last_auto_sync_at,
            "top_scenarios": top_scenarios,
            "recent_hits": recent_hits,
            "kb_entries": kb_entries,
            "presets": preset_feed_catalog(),
        }),
    ))
}

pub(super) async fn intel_feeds_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let _ = require_session(&state, &headers, &request_id).await?;

    let items: Vec<Value> = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let mut stmt = conn
            .prepare(
                "SELECT id, name, provider_kind, url, (api_key_cipher != '') AS has_key,
                        allow_private_network, enabled, sync_interval_seconds, last_sync_at,
                        last_status, last_error, indicator_count, created_at, updated_at
                 FROM threat_intel_feeds
                 ORDER BY updated_at DESC",
            )
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let items: Vec<Value> = stmt
            .query_map([], |r| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "name": r.get::<_, String>(1)?,
                    "provider_kind": r.get::<_, String>(2)?,
                    "url": r.get::<_, String>(3)?,
                    "api_key_configured": r.get::<_, bool>(4)?,
                    "allow_private_network": r.get::<_, i64>(5)? != 0,
                    "enabled": r.get::<_, i64>(6)? != 0,
                    "sync_interval_seconds": r.get::<_, i64>(7)?,
                    "last_sync_at": r.get::<_, Option<String>>(8)?,
                    "last_status": r.get::<_, String>(9)?,
                    "last_error": r.get::<_, String>(10)?,
                    "indicator_count": r.get::<_, i64>(11)?,
                    "created_at": r.get::<_, String>(12)?,
                    "updated_at": r.get::<_, String>(13)?,
                }))
            })
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?
            .flatten()
            .collect();
        items
    };

    Ok(json_with_request_id(&request_id, json!({ "items": items })))
}

pub(super) async fn intel_feeds_create(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<CreateFeedRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !matches!(actor.role, UserRole::Admin) {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可添加或管理威胁情报源",
            &request_id,
        ));
    }

    let name: String = req.name.trim().chars().take(80).collect();
    if name.is_empty() {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "missing_feed_name",
            "请填写威胁情报源名称",
            &request_id,
        ));
    }
    let kind = normalize_provider_kind(&req.provider_kind, &request_id)?;
    let url = req.url.trim().to_string();
    if kind != "manual" {
        validate_intel_or_ai_url_and_resolve(
            &url,
            req.allow_private_network,
            "ssrf_blocked_intel_url",
            "intel_dns_failed",
        )
        .await
        .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
    }

    let feed_id = Uuid::new_v4().to_string();
    let api_key_cipher = if req.api_key.trim().is_empty() {
        String::new()
    } else {
        state
            .master_key
            .encrypt_with_aad(
                &format!("intel-feed:{feed_id}"),
                req.api_key.trim().as_bytes(),
            )
            .map_err(|e| {
                V2ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "encrypt_failed",
                    e.to_string(),
                    &request_id,
                )
            })?
    };

    let inline_parsed = if !req.inline_content.trim().is_empty() {
        parse_feed_indicators(&req.inline_content, &kind)
    } else {
        Vec::new()
    };
    let now = Utc::now().to_rfc3339();
    let interval = req.sync_interval_seconds.clamp(300, 86_400);
    let seeded_count = inline_parsed.len() as i64;
    let initial_status = if seeded_count > 0 {
        "synced"
    } else {
        "pending"
    };
    let initial_sync_at: Option<String> = if seeded_count > 0 {
        Some(now.clone())
    } else {
        None
    };

    {
        let mut conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let tx = conn
            .transaction()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        tx.execute(
            "INSERT INTO threat_intel_feeds
             (id, name, provider_kind, url, api_key_cipher, allow_private_network, enabled, sync_interval_seconds,
              last_sync_at, last_status, last_error, indicator_count, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, '', ?11, ?12, ?12)",
            params![
                feed_id,
                name,
                kind,
                url,
                api_key_cipher,
                i64::from(req.allow_private_network),
                i64::from(req.enabled),
                interval,
                initial_sync_at,
                initial_status,
                seeded_count,
                now
            ],
        )
        .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;

        for item in &inline_parsed {
            tx.execute(
                "INSERT INTO threat_intel_indicators
                 (id, feed_id, indicator_type, value, network_cidr, scenario, reason, confidence, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    Uuid::new_v4().to_string(),
                    feed_id,
                    item.indicator_type,
                    item.value,
                    item.network_cidr,
                    item.scenario,
                    item.reason,
                    item.confidence,
                    now
                ],
            )
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        }
        tx.commit()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
    }

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&actor.id),
            actor: &actor.username,
            action: "intel_feed_created",
            target_type: "threat_intel_feed",
            target_id: &feed_id,
            result: "success",
            detail: json!({ "name": name, "kind": kind, "seeded": seeded_count }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    Ok(json_with_request_id(
        &request_id,
        json!({
            "feed": {
                "id": feed_id,
                "name": name,
                "provider_kind": kind,
                "indicator_count": seeded_count,
                "last_status": initial_status,
            }
        }),
    ))
}

pub(super) async fn intel_feeds_delete(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(feed_id): Path<String>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !matches!(actor.role, UserRole::Admin) {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可删除威胁情报源",
            &request_id,
        ));
    }

    let deleted: usize = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        conn.execute(
            "DELETE FROM threat_intel_feeds WHERE id = ?1",
            params![feed_id],
        )
        .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?
    };
    if deleted == 0 {
        return Err(V2ApiError::new(
            StatusCode::NOT_FOUND,
            "feed_not_found",
            "情报源不存在",
            &request_id,
        ));
    }
    Ok(json_with_request_id(
        &request_id,
        json!({ "deleted": true }),
    ))
}

pub(super) async fn intel_feeds_sync(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(feed_id): Path<String>,
    body: Option<Json<SyncFeedRequest>>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !matches!(actor.role, UserRole::Admin) {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可同步威胁情报",
            &request_id,
        ));
    }

    let (kind, url, cipher, allow_private): (String, String, String, bool) = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        conn.query_row(
            "SELECT provider_kind, url, api_key_cipher, allow_private_network
             FROM threat_intel_feeds WHERE id = ?1",
            params![feed_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)? != 0,
                ))
            },
        )
        .optional()
        .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?
        .ok_or_else(|| {
            V2ApiError::new(
                StatusCode::NOT_FOUND,
                "feed_not_found",
                "未找到对应情报源",
                &request_id,
            )
        })?
    };

    let inline_text = body
        .map(|b| b.0.inline_content)
        .unwrap_or_default()
        .trim()
        .to_string();

    let raw_payload = if !inline_text.is_empty() {
        inline_text
    } else if kind == "manual" || url.trim().is_empty() {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "empty_manual_feed",
            "手工/离线情报源请在请求中粘贴 IP/CIDR 或 CrowdSec JSON 内容后再导入",
            &request_id,
        ));
    } else {
        let api_key = if cipher.is_empty() {
            None
        } else {
            let bytes = state
                .master_key
                .decrypt_with_aad(&format!("intel-feed:{feed_id}"), &cipher)
                .map_err(|e| {
                    V2ApiError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "decrypt_failed",
                        e.to_string(),
                        &request_id,
                    )
                })?;
            Some(String::from_utf8_lossy(&bytes).to_string())
        };

        let (parsed_url, addrs) = validate_intel_or_ai_url_and_resolve(
            &url,
            allow_private,
            "ssrf_blocked_intel_url",
            "intel_dns_failed",
        )
        .await
        .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;

        let client = build_pinned_http_client(&parsed_url, &addrs, 15)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let mut req = client.get(parsed_url);
        if let Some(key) = api_key {
            if kind == "crowdsec_lapi" || url.contains("/v1/decisions") {
                req = req.header("X-Api-Key", key);
            } else {
                req = req.bearer_auth(key);
            }
        }
        let resp = match req.send().await {
            Ok(r) => r,
            Err(err) => {
                let msg = format!("拉取失败: {err}");
                let _ = record_feed_sync_error(&state, &feed_id, &msg);
                return Err(V2ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    "intel_fetch_failed",
                    msg,
                    &request_id,
                ));
            }
        };
        if !resp.status().is_success() {
            let msg = format!("上游情报返回 HTTP {}", resp.status().as_u16());
            let _ = record_feed_sync_error(&state, &feed_id, &msg);
            return Err(V2ApiError::new(
                StatusCode::BAD_GATEWAY,
                "intel_upstream_status",
                msg,
                &request_id,
            ));
        }
        let bytes = resp.bytes().await.map_err(|e| {
            V2ApiError::new(
                StatusCode::BAD_GATEWAY,
                "intel_read_failed",
                e.to_string(),
                &request_id,
            )
        })?;
        if bytes.len() > MAX_FEED_BODY_BYTES {
            let msg = "情报响应体积超过 4 MiB 安全上限".to_string();
            let _ = record_feed_sync_error(&state, &feed_id, &msg);
            return Err(V2ApiError::new(
                StatusCode::BAD_GATEWAY,
                "intel_payload_too_large",
                msg,
                &request_id,
            ));
        }
        String::from_utf8_lossy(&bytes).to_string()
    };

    let parsed = parse_feed_indicators(&raw_payload, &kind);
    let now = Utc::now().to_rfc3339();
    let count = parsed.len() as i64;
    let preview: Vec<Value> = parsed
        .iter()
        .take(5)
        .map(|p| {
            json!({
                "type": p.indicator_type,
                "value": p.value,
                "scenario": p.scenario,
                "reason": p.reason,
            })
        })
        .collect();

    {
        let mut conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let tx = conn
            .transaction()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        tx.execute(
            "DELETE FROM threat_intel_indicators WHERE feed_id = ?1",
            params![feed_id],
        )
        .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        for item in &parsed {
            tx.execute(
                "INSERT INTO threat_intel_indicators
                 (id, feed_id, indicator_type, value, network_cidr, scenario, reason, confidence, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    Uuid::new_v4().to_string(),
                    feed_id,
                    item.indicator_type,
                    item.value,
                    item.network_cidr,
                    item.scenario,
                    item.reason,
                    item.confidence,
                    now
                ],
            )
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        }
        tx.execute(
            "UPDATE threat_intel_feeds
             SET last_sync_at = ?1, last_status = 'synced', last_error = '', indicator_count = ?2, updated_at = ?1
             WHERE id = ?3",
            params![now, count, feed_id],
        )
        .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        tx.commit()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let _ = bump_intel_bundle_version(&conn);
    }

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&actor.id),
            actor: &actor.username,
            action: "intel_feed_synced",
            target_type: "threat_intel_feed",
            target_id: &feed_id,
            result: "success",
            detail: json!({ "indicator_count": count }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    Ok(json_with_request_id(
        &request_id,
        json!({
            "feed_id": feed_id,
            "indicator_count": count,
            "synced_at": now,
            "preview": preview,
        }),
    ))
}

fn record_feed_sync_error(state: &AppState, feed_id: &str, msg: &str) -> Result<(), String> {
    let conn = state.repo.connection.lock().map_err(|e| e.to_string())?;
    let now = Utc::now().to_rfc3339();
    conn.execute(
        "UPDATE threat_intel_feeds SET last_status = 'error', last_error = ?1, updated_at = ?2 WHERE id = ?3",
        params![msg.chars().take(240).collect::<String>(), now, feed_id],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub(super) async fn intel_lookup(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<IntelLookupQuery>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let _ = require_session(&state, &headers, &request_id).await?;
    let ip: IpAddr = query.ip.trim().parse().map_err(|_| {
        V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_ip",
            "请输入合法的 IPv4 或 IPv6 地址进行查询",
            &request_id,
        )
    })?;
    let norm = unwrap_mapped_ip(ip);
    let ip_str = norm.to_string();
    let is_mesh = sentinel_core::control_plane::is_tailscale_or_mesh_ip(norm);

    let (intel_hits, active_blocks_count, recent_findings_count, whitelist_hits, mut geo_opt) = {
        let geo_guard = state.geoip.read().ok();
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let intel_hits = lookup_ip_intel(&conn, &ip_str);
        let geo_cache = super::geoip::load_ip_geo_cache_map(&conn);
        let geo_opt =
            super::geoip::resolve_ip_geo_offline(&ip_str, geo_guard.as_deref(), &geo_cache);
        let active_blocks_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM active_blocks WHERE ip = ?1 AND expired = 0",
                params![ip_str],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let recent_findings_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM findings WHERE subject = ?1",
                params![ip_str],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let mut wl_stmt = conn
            .prepare("SELECT cidr, scope, reason FROM whitelist_entries LIMIT 500")
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let whitelist_hits: Vec<Value> = wl_stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?
            .flatten()
            .filter(|(cidr, _, _)| {
                if cidr == &ip_str {
                    return true;
                }
                safe_cidr_network_and_prefix(cidr)
                    .is_some_and(|(_, net, pref)| ip_matches_cidr_parts(norm, net, pref))
            })
            .map(|(cidr, scope, reason)| json!({ "cidr": cidr, "scope": scope, "reason": reason }))
            .collect();
        (
            intel_hits,
            active_blocks_count,
            recent_findings_count,
            whitelist_hits,
            geo_opt,
        )
    };

    if super::geoip::geoip_candidate(norm) && !geo_opt.as_ref().is_some_and(|g| g.has_detail()) {
        if let Ok(fetched) = super::geoip::fetch_remote_ip_geo_batch(&[norm]).await {
            if !fetched.is_empty() {
                if let Ok(conn) = state.repo.connection.lock() {
                    let _ = super::geoip::upsert_ip_geo_cache(&conn, &fetched);
                }
                if let Some((_, remote_loc)) = fetched.into_iter().next() {
                    let mut merged = geo_opt.clone().unwrap_or_default();
                    merged.merge_with(&remote_loc);
                    if merged.has_location() {
                        geo_opt = Some(merged);
                    }
                }
            }
        }
    }
    let geo_label = geo_opt
        .as_ref()
        .map(|g| g.format_label())
        .unwrap_or_default();

    let base_advice = if !whitelist_hits.is_empty() {
        "该 IP 当前处于面板白名单豁免范围，不会被自动封禁。".to_string()
    } else if is_mesh {
        "该 IP 属于 Tailscale / Mesh 私有组网网段。若非预期设备发起异常探测，请优先在 Tailscale ACL 隔离而非直接放任联网。".to_string()
    } else if !intel_hits.is_empty() {
        format!(
            "命中 {} 条威胁情报记录，建议封禁并核查该 IP 是否已尝试成功登录或探测敏感路径。",
            intel_hits.len()
        )
    } else {
        "当前已订阅情报库中未命中该 IP，可结合行为告警详情进一步研判。".to_string()
    };
    let plain_advice = if geo_label.is_empty() {
        base_advice
    } else {
        format!("来源地：{geo_label}。{base_advice}")
    };

    Ok(json_with_request_id(
        &request_id,
        json!({
            "ip": ip_str,
            "is_mesh_ip": is_mesh,
            "matched": !intel_hits.is_empty(),
            "intel_hits": intel_hits,
            "active_blocks_count": active_blocks_count,
            "recent_findings_count": recent_findings_count,
            "whitelist_hits": whitelist_hits,
            "geo_label": geo_label,
            "geo": geo_opt,
            "plain_advice": plain_advice,
        }),
    ))
}

pub(super) const AI_BUTLER_KB_FEED_ID: &str = "ai-butler-threat-kb";

pub(super) fn list_ai_threat_kb_entries(conn: &Connection, limit: i64) -> Vec<Value> {
    let mut out = Vec::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT id, pattern_key, category, scenario, risk_level, title, summary_plain,
                indicators_json, countermeasure, confidence, source, hit_count, updated_at
         FROM ai_threat_kb_entries
         ORDER BY updated_at DESC
         LIMIT ?1",
    ) {
        if let Ok(rows) = stmt.query_map(params![limit.clamp(1, 100)], |r| {
            let ind_raw: String = r.get(7)?;
            Ok(json!({
                "id": r.get::<_, String>(0)?,
                "pattern_key": r.get::<_, String>(1)?,
                "category": r.get::<_, String>(2)?,
                "scenario": r.get::<_, String>(3)?,
                "risk_level": r.get::<_, String>(4)?,
                "title": r.get::<_, String>(5)?,
                "summary_plain": r.get::<_, String>(6)?,
                "indicators": serde_json::from_str::<Value>(&ind_raw).unwrap_or_else(|_| json!([])),
                "countermeasure": r.get::<_, String>(8)?,
                "confidence": r.get::<_, String>(9)?,
                "source": r.get::<_, String>(10)?,
                "hit_count": r.get::<_, i64>(11)?,
                "updated_at": r.get::<_, String>(12)?,
            }))
        }) {
            out.extend(rows.flatten());
        }
    }
    out
}

fn collect_protected_ips_for_kb(conn: &Connection) -> BTreeSet<String> {
    let mut protected = BTreeSet::new();
    if let Ok(mut stmt) = conn.prepare("SELECT cidr FROM whitelist_entries LIMIT 500") {
        if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
            for c in rows.flatten() {
                protected.insert(c.trim().to_string());
            }
        }
    }
    if let Ok(mut stmt) = conn.prepare(
        "SELECT COALESCE(rescue_ips_json, '[]'), COALESCE(capabilities_json, '{}') FROM node_meta",
    ) {
        if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        {
            for (rj, cj) in rows.flatten() {
                if let Ok(arr) = serde_json::from_str::<Vec<String>>(&rj) {
                    for ip in arr {
                        protected.insert(ip.trim().to_string());
                    }
                }
                if let Ok(caps) = serde_json::from_str::<Value>(&cj) {
                    if let Some(peers) = caps["anti_lockout"]["active_ssh_peers"].as_array() {
                        for p in peers {
                            if let Some(s) = p.as_str() {
                                protected.insert(s.trim().to_string());
                            }
                        }
                    }
                    if let Some(gw) = caps["anti_lockout"]["default_gateway"].as_str() {
                        protected.insert(gw.trim().to_string());
                    }
                    if let Some(panel_ip) = caps["anti_lockout"]["panel_control_ip"].as_str() {
                        protected.insert(panel_ip.trim().to_string());
                    }
                }
            }
        }
    }
    protected
}

fn parse_any_cidr_parts(raw: &str) -> Option<(IpAddr, u8)> {
    let (ip_str, pref_str) = raw.trim().split_once('/')?;
    let ip: IpAddr = ip_str.trim().parse().ok()?;
    let norm = unwrap_mapped_ip(ip);
    let prefix: u8 = pref_str.trim().parse().ok()?;
    let max_bits = match norm {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix > max_bits {
        return None;
    }
    let net = match norm {
        IpAddr::V4(v4) => {
            let mask = if prefix == 0 {
                0u32
            } else {
                u32::MAX.checked_shl((32 - prefix) as u32).unwrap_or(0)
            };
            IpAddr::V4(std::net::Ipv4Addr::from(u32::from(v4) & mask))
        }
        IpAddr::V6(v6) => {
            let mask = if prefix == 0 {
                0u128
            } else {
                u128::MAX.checked_shl((128 - prefix) as u32).unwrap_or(0)
            };
            IpAddr::V6(std::net::Ipv6Addr::from(u128::from(v6) & mask))
        }
    };
    Some((net, prefix))
}

fn cidrs_overlap(net_a: IpAddr, pref_a: u8, net_b: IpAddr, pref_b: u8) -> bool {
    let min_pref = pref_a.min(pref_b);
    ip_matches_cidr_parts(net_a, net_b, min_pref)
}

fn is_protected_against_kb(ip: IpAddr, protected_entries: &BTreeSet<String>) -> bool {
    let norm = unwrap_mapped_ip(ip);
    if is_non_public_ip(norm)
        || is_cloud_metadata_ip(norm)
        || sentinel_core::control_plane::is_tailscale_or_mesh_ip(norm)
        || norm.is_unspecified()
        || norm.is_multicast()
    {
        return true;
    }
    let ip_str = norm.to_string();
    if protected_entries.contains(&ip_str) {
        return true;
    }
    protected_entries.iter().any(|entry| {
        parse_any_cidr_parts(entry)
            .is_some_and(|(net, pref)| ip_matches_cidr_parts(norm, net, pref))
    })
}

fn is_cidr_protected_against_kb(
    net_ip: IpAddr,
    prefix: u8,
    protected_entries: &BTreeSet<String>,
) -> bool {
    if is_protected_against_kb(net_ip, protected_entries) {
        return true;
    }
    // Check if any protected single IP falls inside the candidate CIDR, or any protected CIDR overlaps it.
    protected_entries.iter().any(|entry| {
        let trimmed = entry.trim();
        if let Some((p_net, p_pref)) = parse_any_cidr_parts(trimmed) {
            cidrs_overlap(net_ip, prefix, p_net, p_pref)
        } else if let Ok(p_ip) = trimmed.parse::<IpAddr>() {
            ip_matches_cidr_parts(unwrap_mapped_ip(p_ip), net_ip, prefix)
        } else {
            false
        }
    })
}

/// Upsert AI-verified public attacker indicators & threat knowledge cards into the built-in
/// `AI 安全管家危险知识库` feed. Strictly vetoes private/Tailscale/SSH/gateway/rescue/whitelist IPs.
pub(super) fn upsert_ai_threat_kb_internal(
    state: &AppState,
    indicators: &[Value],
    kb_entries: &[Value],
) -> Result<Value, String> {
    let mut conn = state
        .repo
        .connection
        .lock()
        .map_err(|e| format!("db lock error: {e}"))?;
    let protected = collect_protected_ips_for_kb(&conn);
    let now = Utc::now().to_rfc3339();

    let tx = conn.transaction().map_err(|e| e.to_string())?;
    tx.execute(
        "INSERT INTO threat_intel_feeds
         (id, name, provider_kind, url, api_key_cipher, allow_private_network, enabled, sync_interval_seconds,
          last_sync_at, last_status, last_error, indicator_count, created_at, updated_at)
         VALUES (?1, 'AI 安全管家危险知识库', 'ai_butler_kb', '', '', 0, 1, 3600, ?2, 'synced', '', 0, ?2, ?2)
         ON CONFLICT(id) DO UPDATE SET
           enabled = 1,
           last_sync_at = excluded.last_sync_at,
           last_status = 'synced',
           last_error = '',
           updated_at = excluded.updated_at",
        params![AI_BUTLER_KB_FEED_ID, now],
    )
    .map_err(|e| e.to_string())?;

    let mut added_indicators = 0usize;
    let mut skipped_protected: Vec<String> = Vec::new();
    for item in indicators.iter().take(100) {
        let raw_val = item["value"]
            .as_str()
            .or_else(|| item["ip"].as_str())
            .or_else(|| item.as_str())
            .unwrap_or("")
            .trim();
        if raw_val.is_empty() {
            continue;
        }
        let scenario: String = item["scenario"]
            .as_str()
            .unwrap_or("ai-butler/verified-threat")
            .trim()
            .chars()
            .take(120)
            .collect();
        let reason: String = item["reason"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().chars().take(240).collect())
            .unwrap_or_else(|| humanize_crowdsec_scenario(&scenario).to_string());
        let confidence = match item["confidence"].as_str().unwrap_or("high") {
            "medium" => "medium",
            "low" => "low",
            _ => "high",
        };

        if raw_val.contains('/') {
            if let Some((norm_cidr, net_ip, prefix)) = safe_cidr_network_and_prefix(raw_val) {
                if is_cidr_protected_against_kb(net_ip, prefix, &protected) {
                    skipped_protected.push(raw_val.to_string());
                    continue;
                }
                let _ = tx.execute(
                    "DELETE FROM threat_intel_indicators WHERE feed_id = ?1 AND value = ?2",
                    params![AI_BUTLER_KB_FEED_ID, norm_cidr],
                );
                tx.execute(
                    "INSERT INTO threat_intel_indicators
                     (id, feed_id, indicator_type, value, network_cidr, scenario, reason, confidence, updated_at)
                     VALUES (?1, ?2, 'cidr', ?3, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        Uuid::new_v4().to_string(),
                        AI_BUTLER_KB_FEED_ID,
                        norm_cidr,
                        scenario,
                        reason,
                        confidence,
                        now
                    ],
                )
                .map_err(|e| e.to_string())?;
                added_indicators += 1;
            }
        } else if let Ok(ip) = raw_val.parse::<IpAddr>() {
            let norm = unwrap_mapped_ip(ip);
            if is_protected_against_kb(norm, &protected) {
                skipped_protected.push(raw_val.to_string());
                continue;
            }
            let ip_str = norm.to_string();
            let _ = tx.execute(
                "DELETE FROM threat_intel_indicators WHERE feed_id = ?1 AND value = ?2",
                params![AI_BUTLER_KB_FEED_ID, ip_str],
            );
            tx.execute(
                "INSERT INTO threat_intel_indicators
                 (id, feed_id, indicator_type, value, network_cidr, scenario, reason, confidence, updated_at)
                 VALUES (?1, ?2, 'ip', ?3, '', ?4, ?5, ?6, ?7)",
                params![
                    Uuid::new_v4().to_string(),
                    AI_BUTLER_KB_FEED_ID,
                    ip_str,
                    scenario,
                    reason,
                    confidence,
                    now
                ],
            )
            .map_err(|e| e.to_string())?;
            added_indicators += 1;
        }
    }

    let mut upserted_entries = 0usize;
    for entry in kb_entries.iter().take(25) {
        let title: String = entry["title"]
            .as_str()
            .unwrap_or("")
            .trim()
            .chars()
            .take(120)
            .collect();
        if title.is_empty() {
            continue;
        }
        let pattern_key: String = entry["pattern_key"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().chars().take(96).collect())
            .unwrap_or_else(|| {
                let slug: String = title
                    .chars()
                    .filter(|c| c.is_alphanumeric() || *c == '-' || *c == '_')
                    .take(48)
                    .collect();
                if slug.is_empty() {
                    format!("kb-{}", Uuid::new_v4())
                } else {
                    format!("kb-{}", slug.to_ascii_lowercase())
                }
            });
        let category: String = entry["category"]
            .as_str()
            .unwrap_or("threat")
            .trim()
            .chars()
            .take(40)
            .collect();
        let scenario: String = entry["scenario"]
            .as_str()
            .unwrap_or("ai-butler/knowledge")
            .trim()
            .chars()
            .take(120)
            .collect();
        let risk_level = match entry["risk_level"].as_str().unwrap_or("high") {
            "critical" => "critical",
            "medium" => "medium",
            "low" => "low",
            _ => "high",
        };
        let summary_plain: String = entry["summary_plain"]
            .as_str()
            .unwrap_or("")
            .trim()
            .chars()
            .take(500)
            .collect();
        let countermeasure: String = entry["countermeasure"]
            .as_str()
            .unwrap_or("")
            .trim()
            .chars()
            .take(400)
            .collect();
        let confidence = match entry["confidence"].as_str().unwrap_or("high") {
            "medium" => "medium",
            "low" => "low",
            _ => "high",
        };
        let source: String = entry["source"]
            .as_str()
            .unwrap_or("ai_butler")
            .trim()
            .chars()
            .take(48)
            .collect();
        let ind_json = serde_json::to_string(
            entry
                .get("indicators")
                .filter(|v| v.is_array())
                .unwrap_or(&json!([])),
        )
        .unwrap_or_else(|_| "[]".to_string());
        let hit_count = entry["hit_count"].as_i64().unwrap_or(1).max(0);

        tx.execute(
            "INSERT INTO ai_threat_kb_entries
             (id, pattern_key, category, scenario, risk_level, title, summary_plain,
              indicators_json, countermeasure, confidence, source, hit_count, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(pattern_key) DO UPDATE SET
               category = excluded.category,
               scenario = excluded.scenario,
               risk_level = excluded.risk_level,
               title = excluded.title,
               summary_plain = excluded.summary_plain,
               indicators_json = excluded.indicators_json,
               countermeasure = excluded.countermeasure,
               confidence = excluded.confidence,
               source = excluded.source,
               hit_count = MAX(ai_threat_kb_entries.hit_count, excluded.hit_count),
               updated_at = excluded.updated_at",
            params![
                Uuid::new_v4().to_string(),
                pattern_key,
                category,
                scenario,
                risk_level,
                title,
                summary_plain,
                ind_json,
                countermeasure,
                confidence,
                source,
                hit_count,
                now
            ],
        )
        .map_err(|e| e.to_string())?;
        upserted_entries += 1;
    }

    let total_kb_indicators: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM threat_intel_indicators WHERE feed_id = ?1",
            params![AI_BUTLER_KB_FEED_ID],
            |r| r.get(0),
        )
        .unwrap_or(0);
    tx.execute(
        "UPDATE threat_intel_feeds SET indicator_count = ?1, updated_at = ?2 WHERE id = ?3",
        params![total_kb_indicators, now, AI_BUTLER_KB_FEED_ID],
    )
    .map_err(|e| e.to_string())?;
    tx.commit().map_err(|e| e.to_string())?;
    if added_indicators > 0 {
        let _ = bump_intel_bundle_version(&conn);
    }

    Ok(json!({
        "ok": true,
        "added_indicators": added_indicators,
        "total_kb_indicators": total_kb_indicators,
        "upserted_kb_entries": upserted_entries,
        "skipped_protected_ips": skipped_protected,
        "updated_at": now,
    }))
}

/// Sync all enabled remote threat intelligence feeds (or only those due by `sync_interval_seconds`).
pub(super) async fn sync_all_enabled_feeds_internal(state: &AppState) -> Value {
    sync_enabled_feeds_internal(state, false).await
}

pub(super) async fn sync_due_enabled_feeds_internal(state: &AppState) -> Value {
    sync_enabled_feeds_internal(state, true).await
}

async fn sync_enabled_feeds_internal(state: &AppState, due_only: bool) -> Value {
    type FeedRow = (String, String, String, String, String, bool, i64, Option<String>);
    let feeds: Vec<FeedRow> = {
        let Ok(conn) = state.repo.connection.lock() else {
            return json!({ "ok": false, "error": "db_lock" });
        };
        let mut out = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT id, name, provider_kind, url, api_key_cipher, allow_private_network,
                    sync_interval_seconds, last_sync_at
             FROM threat_intel_feeds
             WHERE enabled = 1 AND provider_kind NOT IN ('manual', 'ai_butler_kb') AND url != ''",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)? != 0,
                    r.get::<_, i64>(6)?,
                    r.get::<_, Option<String>>(7)?,
                ))
            }) {
                let now_utc = Utc::now();
                for row in rows.flatten() {
                    if due_only {
                        let interval = row.6.clamp(300, 86_400);
                        let is_due = row
                            .7
                            .as_deref()
                            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                            .map(|dt| now_utc - dt.with_timezone(&Utc) >= Duration::seconds(interval))
                            .unwrap_or(true);
                        if !is_due {
                            continue;
                        }
                    }
                    out.push(row);
                }
            }
        }
        out
    };

    if feeds.is_empty() {
        return json!({
            "ok": true,
            "feeds_synced": 0,
            "total_indicators": 0,
            "results": [],
        });
    }

    let mut results = Vec::new();
    let mut synced_total = 0i64;
    let mut any_ok = false;
    for (feed_id, name, kind, url, cipher, allow_private, _, _) in feeds {
        let api_key = if cipher.is_empty() {
            None
        } else {
            state
                .master_key
                .decrypt_with_aad(&format!("intel-feed:{feed_id}"), &cipher)
                .ok()
                .map(|b| String::from_utf8_lossy(&b).to_string())
        };
        let validated = validate_intel_or_ai_url_and_resolve(
            &url,
            allow_private,
            "ssrf_blocked_intel_url",
            "intel_dns_failed",
        )
        .await;
        let Ok((parsed_url, addrs)) = validated else {
            let msg = "URL 校验或 DNS 解析失败".to_string();
            let _ = record_feed_sync_error(state, &feed_id, &msg);
            results.push(json!({ "feed_id": feed_id, "name": name, "ok": false, "error": msg }));
            continue;
        };
        let Ok(client) = build_pinned_http_client(&parsed_url, &addrs, 20) else {
            continue;
        };
        let mut req = client
            .get(parsed_url)
            .header(reqwest::header::USER_AGENT, "LiteGuard-Panel/0.11");
        if let Some(key) = api_key {
            if kind == "crowdsec_lapi" || url.contains("/v1/decisions") {
                req = req.header("X-Api-Key", key);
            } else {
                req = req.bearer_auth(key);
            }
        }
        let resp = match req.send().await {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                let msg = format!("HTTP {}", r.status().as_u16());
                let _ = record_feed_sync_error(state, &feed_id, &msg);
                results.push(json!({ "feed_id": feed_id, "name": name, "ok": false, "error": msg }));
                continue;
            }
            Err(err) => {
                let msg = format!("拉取失败: {err}");
                let _ = record_feed_sync_error(state, &feed_id, &msg);
                results.push(json!({ "feed_id": feed_id, "name": name, "ok": false, "error": msg }));
                continue;
            }
        };
        if resp
            .content_length()
            .is_some_and(|len| len as usize > MAX_FEED_BODY_BYTES)
        {
            let msg = "响应超过 6 MiB 上限";
            let _ = record_feed_sync_error(state, &feed_id, msg);
            results.push(json!({ "feed_id": feed_id, "name": name, "ok": false, "error": msg }));
            continue;
        }
        let mut resp = resp;
        let mut bytes: Vec<u8> = Vec::new();
        let mut body_err: Option<String> = None;
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    if bytes.len().saturating_add(chunk.len()) > MAX_FEED_BODY_BYTES {
                        body_err = Some("响应超过 6 MiB 上限".to_string());
                        break;
                    }
                    bytes.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(err) => {
                    body_err = Some(format!("读取响应失败: {err}"));
                    break;
                }
            }
        }
        if let Some(msg) = body_err {
            let _ = record_feed_sync_error(state, &feed_id, &msg);
            results.push(json!({ "feed_id": feed_id, "name": name, "ok": false, "error": msg }));
            continue;
        }
        let raw = String::from_utf8_lossy(&bytes).to_string();
        let parsed = parse_feed_indicators(&raw, &kind);
        let count = parsed.len() as i64;
        let now = Utc::now().to_rfc3339();
        if let Ok(mut conn) = state.repo.connection.lock() {
            if let Ok(tx) = conn.transaction() {
                let _ = tx.execute(
                    "DELETE FROM threat_intel_indicators WHERE feed_id = ?1",
                    params![feed_id],
                );
                for item in &parsed {
                    let _ = tx.execute(
                        "INSERT INTO threat_intel_indicators
                         (id, feed_id, indicator_type, value, network_cidr, scenario, reason, confidence, updated_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                        params![
                            Uuid::new_v4().to_string(),
                            feed_id,
                            item.indicator_type,
                            item.value,
                            item.network_cidr,
                            item.scenario,
                            item.reason,
                            item.confidence,
                            now
                        ],
                    );
                }
                let _ = tx.execute(
                    "UPDATE threat_intel_feeds
                     SET last_sync_at = ?1, last_status = 'synced', last_error = '', indicator_count = ?2, updated_at = ?1
                     WHERE id = ?3",
                    params![now, count, feed_id],
                );
                let _ = tx.commit();
            }
        }
        synced_total += count;
        any_ok = true;
        results.push(json!({ "feed_id": feed_id, "name": name, "ok": true, "indicator_count": count }));
    }

    let mut bundle_version = 0u64;
    if any_ok {
        if let Ok(conn) = state.repo.connection.lock() {
            bundle_version = bump_intel_bundle_version(&conn);
            let now = Utc::now().to_rfc3339();
            let _ = conn.execute(
                "INSERT INTO panel_settings (key, value, updated_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                params![SETTING_INTEL_LAST_AUTO_SYNC, now, now],
            );
        }
    }

    json!({
        "ok": true,
        "feeds_synced": results.len(),
        "total_indicators": synced_total,
        "bundle_version": bundle_version,
        "results": results,
    })
}

pub(super) async fn intel_feeds_sync_all(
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
            "仅管理员或运维员可批量同步上游威胁情报源",
            &request_id,
        ));
    }

    let result = sync_all_enabled_feeds_internal(&state).await;
    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&actor.id),
            actor: &actor.username,
            action: "intel_feeds_sync_all",
            target_type: "threat_intel_feed",
            target_id: "all",
            result: "success",
            detail: result.clone(),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    Ok(json_with_request_id(&request_id, result))
}

#[derive(Debug, Deserialize)]
pub(super) struct AgentThreatIntelSyncRequest {
    #[serde(default)]
    current_version: u64,
}

/// Authenticated Agent sync endpoint delivering a compact, anti-lockout-filtered bundle of:
/// - Malware SHA256 virus signatures (`malicious_sha256`)
/// - Malicious public attacker IPs & CIDRs (`malicious_ips`, `malicious_cidrs`)
/// - Known C2 domains (`malicious_domains`)
pub(super) async fn agent_threat_intel_sync(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let path = "/api/v2/agent/threat-intel";
    let _auth = verify_v2_agent_request(
        &state,
        remote_addr.ip(),
        &headers,
        path,
        method.as_str(),
        &body,
        &request_id,
    )
    .await?;
    let req: AgentThreatIntelSyncRequest = if body.is_empty() {
        AgentThreatIntelSyncRequest { current_version: 0 }
    } else {
        serde_json::from_slice(&body).unwrap_or(AgentThreatIntelSyncRequest { current_version: 0 })
    };

    let payload = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let version = read_intel_bundle_version(&conn);
        if version == 0 {
            return Ok(json_with_request_id(
                &request_id,
                json!({ "unchanged": true, "version": 0 }),
            ));
        }
        if req.current_version >= version {
            return Ok(json_with_request_id(
                &request_id,
                json!({ "unchanged": true, "version": version }),
            ));
        }

        let protected = collect_protected_ips_for_kb(&conn);

        // 1. Malware SHA256 virus hashes (up to 6,000 compact entries)
        let mut hashes: Vec<Value> = Vec::new();
        let mut seen_hashes = BTreeSet::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT i.value, i.reason
             FROM threat_intel_indicators i
             JOIN threat_intel_feeds f ON f.id = i.feed_id
             WHERE f.enabled = 1 AND i.indicator_type = 'sha256'
             LIMIT 6500",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            }) {
                for (h, reason) in rows.flatten() {
                    let clean = h.trim().to_ascii_lowercase();
                    if is_valid_sha256_hex(&clean) && seen_hashes.insert(clean.clone()) {
                        hashes.push(json!({
                            "sha256": clean,
                            "label": reason.chars().take(100).collect::<String>(),
                        }));
                        if hashes.len() >= 6000 {
                            break;
                        }
                    }
                }
            }
        }

        // 2. Malicious public IPs (prioritizing ai_butler_kb, feodo_tracker, emerging_threats, c2_ioc_feed, crowdsec, then ipsum_l3)
        let mut ips: Vec<Value> = Vec::new();
        let mut seen_ips = BTreeSet::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT i.value, f.provider_kind, i.scenario, i.reason
             FROM threat_intel_indicators i
             JOIN threat_intel_feeds f ON f.id = i.feed_id
             WHERE f.enabled = 1 AND i.indicator_type = 'ip'
             ORDER BY CASE f.provider_kind
               WHEN 'ai_butler_kb' THEN 0
               WHEN 'feodo_tracker' THEN 1
               WHEN 'c2_ioc_feed' THEN 2
               WHEN 'crowdsec_lapi' THEN 3
               WHEN 'emerging_threats' THEN 4
               ELSE 5
             END ASC
             LIMIT 8000",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ))
            }) {
                for (val, kind, scen, reason) in rows.flatten() {
                    let Ok(parsed_ip) = val.trim().parse::<IpAddr>() else {
                        continue;
                    };
                    if is_protected_against_kb(parsed_ip, &protected) {
                        continue;
                    }
                    let norm = unwrap_mapped_ip(parsed_ip).to_string();
                    if seen_ips.insert(norm.clone()) {
                        ips.push(json!({
                            "ip": norm,
                            "provider": kind,
                            "scenario": scen.chars().take(80).collect::<String>(),
                            "reason": reason.chars().take(120).collect::<String>(),
                        }));
                        if ips.len() >= 6000 {
                            break;
                        }
                    }
                }
            }
        }

        // 3. Malicious CIDRs (Spamhaus DROP + FireHOL Level 1, anti-lockout filtered)
        let mut cidrs: Vec<Value> = Vec::new();
        let mut seen_cidrs = BTreeSet::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT i.network_cidr, f.provider_kind, i.scenario, i.reason
             FROM threat_intel_indicators i
             JOIN threat_intel_feeds f ON f.id = i.feed_id
             WHERE f.enabled = 1 AND i.indicator_type = 'cidr'
             LIMIT 3500",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ))
            }) {
                for (cidr_raw, kind, scen, reason) in rows.flatten() {
                    let Some((norm_cidr, net_ip, prefix)) = safe_cidr_network_and_prefix(&cidr_raw)
                    else {
                        continue;
                    };
                    if is_cidr_protected_against_kb(net_ip, prefix, &protected) {
                        continue;
                    }
                    if seen_cidrs.insert(norm_cidr.clone()) {
                        cidrs.push(json!({
                            "cidr": norm_cidr,
                            "provider": kind,
                            "scenario": scen.chars().take(80).collect::<String>(),
                            "reason": reason.chars().take(120).collect::<String>(),
                        }));
                        if cidrs.len() >= 2500 {
                            break;
                        }
                    }
                }
            }
        }

        // 4. Malicious C2 domains
        let mut domains: Vec<String> = Vec::new();
        let mut seen_domains = BTreeSet::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT i.value
             FROM threat_intel_indicators i
             JOIN threat_intel_feeds f ON f.id = i.feed_id
             WHERE f.enabled = 1 AND i.indicator_type = 'domain'
             LIMIT 2500",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
                for dom in rows.flatten() {
                    let clean = dom.trim().to_ascii_lowercase();
                    if is_valid_ioc_domain(&clean) && seen_domains.insert(clean.clone()) {
                        domains.push(clean);
                        if domains.len() >= 2000 {
                            break;
                        }
                    }
                }
            }
        }

        json!({
            "unchanged": false,
            "version": version,
            "updated_at": Utc::now().to_rfc3339(),
            "malicious_sha256": hashes,
            "malicious_ips": ips,
            "malicious_cidrs": cidrs,
            "malicious_domains": domains,
        })
    };

    Ok(json_with_request_id(&request_id, payload))
}
