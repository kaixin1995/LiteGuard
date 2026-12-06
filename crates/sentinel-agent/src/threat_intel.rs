use crate::utils::ip::ip_in_cidr;
use sentinel_core::control_plane::unwrap_mapped_ip;
use sentinel_core::{Evidence, Finding, SentinelConfig};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::IpAddr;
use std::time::Duration;
use tracing::warn;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IntelIndicatorMeta {
    pub provider: String,
    pub scenario: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntelCidrEntry {
    pub cidr: String,
    pub network: IpAddr,
    pub prefix: u8,
    pub meta: IntelIndicatorMeta,
}

#[derive(Debug, Clone, Default)]
pub struct ThreatIntelSet {
    ips: BTreeSet<String>,
    ip_meta: BTreeMap<String, IntelIndicatorMeta>,
    cidrs: Vec<IntelCidrEntry>,
    paths: BTreeSet<String>,
    hashes: BTreeSet<String>,
    domains: BTreeSet<String>,
}

#[derive(Debug, Deserialize)]
struct JsonIndicator {
    #[serde(default)]
    r#type: String,
    value: String,
}

#[derive(Debug, Deserialize)]
struct CrowdSecDecision {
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

pub async fn load_threat_intel(config: &SentinelConfig) -> ThreatIntelSet {
    if !config.threat_intel.enabled {
        return ThreatIntelSet::default();
    }
    let mut set = ThreatIntelSet::default();
    for path in &config.threat_intel.indicator_paths {
        match fs::read_to_string(path) {
            Ok(text) => set.extend(parse_indicators(&text)),
            Err(err) => {
                warn!(path = %path.display(), error = %err, "failed to read threat intel indicator file")
            }
        }
    }
    if !config.threat_intel.url.trim().is_empty() {
        match fetch_remote_indicators(config).await {
            Some(text) => set.extend(parse_indicators(&text)),
            None => warn!("failed to fetch remote threat intel indicators"),
        }
    }
    set
}

pub fn annotate_network_events(events: &mut [sentinel_core::RawEvent], intel: &ThreatIntelSet) {
    if intel.is_empty() {
        return;
    }
    for event in events {
        if !matches!(event.kind.as_str(), "outbound_connection" | "tcp_connection") {
            continue;
        }
        let Some(remote_addr) = event.field("remote_addr").map(str::trim) else {
            continue;
        };
        if remote_addr.is_empty() {
            continue;
        }
        let details = intel.match_ip_details(remote_addr);
        if details.matches.is_empty() {
            continue;
        }
        event
            .fields
            .insert("threat_intel_match".to_string(), "true".to_string());
        event.fields.insert(
            "threat_intel_matches".to_string(),
            details.matches.join(", "),
        );
        if !details.providers.is_empty() {
            event.fields.insert(
                "threat_intel_provider".to_string(),
                details.providers.join(", "),
            );
        }
        if !details.scenarios.is_empty() {
            event.fields.insert(
                "threat_intel_scenario".to_string(),
                details.scenarios.join(", "),
            );
        }
        if !details.summary.is_empty() {
            event
                .fields
                .insert("threat_intel_summary".to_string(), details.summary);
        }
    }
}

pub fn enrich_findings(findings: &mut [Finding], intel: &ThreatIntelSet) {
    if intel.is_empty() {
        return;
    }
    for finding in findings {
        let details = intel.match_details(finding);
        if details.matches.is_empty() {
            continue;
        }
        upsert_evidence(&mut finding.evidence, "threat_intel_match", "true");
        upsert_evidence(
            &mut finding.evidence,
            "threat_intel_matches",
            details.matches.join(", "),
        );
        if !details.providers.is_empty() {
            upsert_evidence(
                &mut finding.evidence,
                "threat_intel_provider",
                details.providers.join(", "),
            );
        }
        if !details.scenarios.is_empty() {
            upsert_evidence(
                &mut finding.evidence,
                "threat_intel_scenario",
                details.scenarios.join(", "),
            );
        }
        if !details.summary.is_empty() {
            upsert_evidence(
                &mut finding.evidence,
                "threat_intel_summary",
                details.summary,
            );
        }
    }
}

#[derive(Debug, Default)]
struct IntelMatchDetails {
    matches: Vec<String>,
    providers: Vec<String>,
    scenarios: Vec<String>,
    summary: String,
}

impl ThreatIntelSet {
    fn extend(&mut self, other: ThreatIntelSet) {
        self.ips.extend(other.ips);
        self.ip_meta.extend(other.ip_meta);
        self.cidrs.extend(other.cidrs);
        self.paths.extend(other.paths);
        self.hashes.extend(other.hashes);
        self.domains.extend(other.domains);
    }

    fn is_empty(&self) -> bool {
        self.ips.is_empty()
            && self.cidrs.is_empty()
            && self.paths.is_empty()
            && self.hashes.is_empty()
            && self.domains.is_empty()
    }

    #[cfg(test)]
    fn matches_finding(&self, finding: &Finding) -> Vec<String> {
        self.match_details(finding).matches
    }

    fn match_ip_details(&self, raw_ip: &str) -> IntelMatchDetails {
        let Ok(ip) = raw_ip.trim().parse::<IpAddr>() else {
            return IntelMatchDetails::default();
        };
        let norm_ip = unwrap_mapped_ip(ip);
        let norm = norm_ip.to_string();
        let mut matches = BTreeSet::new();
        let mut providers = BTreeSet::new();
        let mut scenarios = BTreeSet::new();
        let mut reasons = BTreeSet::new();
        if self.ips.contains(&norm) {
            matches.insert(format!("ip:{norm}"));
            if let Some(meta) = self.ip_meta.get(&norm) {
                if !meta.provider.is_empty() {
                    providers.insert(meta.provider.clone());
                }
                if !meta.scenario.is_empty() {
                    scenarios.insert(meta.scenario.clone());
                }
                if !meta.reason.is_empty() {
                    reasons.insert(meta.reason.clone());
                }
            }
        }
        for entry in &self.cidrs {
            if ip_in_cidr(norm_ip, entry.network, entry.prefix) {
                matches.insert(format!("cidr:{}", entry.cidr));
                if !entry.meta.provider.is_empty() {
                    providers.insert(entry.meta.provider.clone());
                }
                if !entry.meta.scenario.is_empty() {
                    scenarios.insert(entry.meta.scenario.clone());
                }
                if !entry.meta.reason.is_empty() {
                    reasons.insert(entry.meta.reason.clone());
                }
            }
        }
        let prov_vec: Vec<String> = providers.into_iter().collect();
        let scen_vec: Vec<String> = scenarios.into_iter().collect();
        let reason_vec: Vec<String> = reasons.into_iter().collect();
        let summary = if matches.is_empty() {
            String::new()
        } else {
            let src = if prov_vec.is_empty() {
                "威胁情报库".to_string()
            } else {
                prov_vec.join("/")
            };
            if !reason_vec.is_empty() {
                format!("{src} 命中: {}", reason_vec.join("; "))
            } else if !scen_vec.is_empty() {
                format!("{src} 命中 ({})", scen_vec.join(", "))
            } else {
                format!("{src} 命中 ({})", matches.iter().cloned().collect::<Vec<_>>().join(", "))
            }
        };
        IntelMatchDetails {
            matches: matches.into_iter().collect(),
            providers: prov_vec,
            scenarios: scen_vec,
            summary,
        }
    }

    fn match_details(&self, finding: &Finding) -> IntelMatchDetails {
        let mut matches = BTreeSet::new();
        let mut providers = BTreeSet::new();
        let mut scenarios = BTreeSet::new();
        let mut reasons = BTreeSet::new();
        for evidence in &finding.evidence {
            let value = evidence.value.trim();
            if value.is_empty() {
                continue;
            }
            if let Ok(ip) = value.parse::<IpAddr>() {
                let norm = unwrap_mapped_ip(ip).to_string();
                if self.ips.contains(&norm) {
                    matches.insert(format!("ip:{norm}"));
                    if let Some(meta) = self.ip_meta.get(&norm) {
                        if !meta.provider.is_empty() {
                            providers.insert(meta.provider.clone());
                        }
                        if !meta.scenario.is_empty() {
                            scenarios.insert(meta.scenario.clone());
                        }
                        if !meta.reason.is_empty() {
                            reasons.insert(meta.reason.clone());
                        }
                    }
                }
                for entry in &self.cidrs {
                    if ip_in_cidr(unwrap_mapped_ip(ip), entry.network, entry.prefix) {
                        matches.insert(format!("cidr:{}", entry.cidr));
                        if !entry.meta.provider.is_empty() {
                            providers.insert(entry.meta.provider.clone());
                        }
                        if !entry.meta.scenario.is_empty() {
                            scenarios.insert(entry.meta.scenario.clone());
                        }
                        if !entry.meta.reason.is_empty() {
                            reasons.insert(entry.meta.reason.clone());
                        }
                    }
                }
            }
            if self.paths.contains(value) {
                matches.insert(format!("path:{value}"));
            }
            if self.hashes.contains(value) {
                matches.insert(format!("hash:{value}"));
            }
            let lowered = value.to_ascii_lowercase();
            if self.hashes.contains(&lowered) {
                matches.insert(format!("hash:{value}"));
            }
            if self.domains.contains(&lowered) {
                matches.insert(format!("domain:{value}"));
            }
        }
        let prov_vec: Vec<String> = providers.into_iter().collect();
        let scen_vec: Vec<String> = scenarios.into_iter().collect();
        let reason_vec: Vec<String> = reasons.into_iter().collect();
        let summary = if matches.is_empty() {
            String::new()
        } else {
            let src = if prov_vec.is_empty() {
                "威胁情报库".to_string()
            } else {
                prov_vec.join("/")
            };
            let detail = if !reason_vec.is_empty() {
                reason_vec.join("；")
            } else if !scen_vec.is_empty() {
                scen_vec.join(", ")
            } else {
                "已知恶意指标".to_string()
            };
            format!("命中 {src} 威胁情报（{detail}）")
        };
        IntelMatchDetails {
            matches: matches.into_iter().collect(),
            providers: prov_vec,
            scenarios: scen_vec,
            summary,
        }
    }
}

pub fn humanize_crowdsec_scenario(scenario: &str) -> &'static str {
    let lower = scenario.trim().to_ascii_lowercase();
    if lower.contains("ssh-bf") || lower.contains("ssh-slow-bf") {
        "SSH 暴力破解惯犯"
    } else if lower.contains("http-probing") || lower.contains("http-sensitive") {
        "Web 敏感路径探测/漏洞扫描"
    } else if lower.contains("http-bad-user-agent") || lower.contains("http-crawl") {
        "自动化恶意爬虫/扫描器"
    } else if lower.contains("sqli")
        || lower.contains("xss")
        || lower.contains("path-traversal")
        || lower.contains("cve")
    {
        "高危 Web 漏洞利用攻击源"
    } else if lower.contains("scan") || lower.contains("multi_ports") {
        "全端口扫描探测源"
    } else if lower.contains("sbl") || lower.contains("spamhaus") {
        "Spamhaus DROP 高危恶意网段"
    } else if lower.is_empty() {
        "威胁情报命中"
    } else {
        "社区联合封禁恶意节点"
    }
}

pub fn parse_safe_cidr(raw: &str) -> Option<(String, IpAddr, u8)> {
    let trimmed = raw.trim();
    let (addr_str, prefix_str) = trimmed.split_once('/')?;
    let ip: IpAddr = addr_str.trim().parse().ok()?;
    let norm = unwrap_mapped_ip(ip);
    let prefix: u8 = prefix_str.trim().parse().ok()?;
    match norm {
        IpAddr::V4(v4) if (16..=32).contains(&prefix) => {
            Some((format!("{v4}/{prefix}"), IpAddr::V4(v4), prefix))
        }
        IpAddr::V6(v6) if (48..=128).contains(&prefix) => {
            Some((format!("{v6}/{prefix}"), IpAddr::V6(v6), prefix))
        }
        _ => None,
    }
}

pub fn parse_indicators(text: &str) -> ThreatIntelSet {
    let mut set = ThreatIntelSet::default();
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return set;
    }

    // CrowdSec LAPI `/v1/decisions` JSON array or wrapped object
    if trimmed.starts_with('[') {
        if let Ok(decisions) = serde_json::from_str::<Vec<CrowdSecDecision>>(trimmed) {
            for d in decisions {
                insert_crowdsec_decision(&mut set, &d);
            }
            return set;
        }
    } else if trimmed.starts_with('{') {
        if let Ok(decisions) = serde_json::from_str::<Vec<CrowdSecDecision>>(
            &serde_json::from_str::<serde_json::Value>(trimmed)
                .ok()
                .and_then(|v| v.get("decisions").cloned())
                .map(|v| v.to_string())
                .unwrap_or_default(),
        ) {
            for d in decisions {
                insert_crowdsec_decision(&mut set, &d);
            }
            return set;
        }
    }

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Ok(indicator) = serde_json::from_str::<JsonIndicator>(line) {
            insert_indicator(&mut set, &indicator.r#type, &indicator.value);
            continue;
        }
        if let Ok(decision) = serde_json::from_str::<CrowdSecDecision>(line) {
            insert_crowdsec_decision(&mut set, &decision);
            continue;
        }

        // Handle Spamhaus DROP / inline comments: "203.0.113.0/24 ; SBL12345" or "1.2.3.4 # note"
        let (candidate_raw, comment_raw) = if let Some((left, right)) = line.split_once(';') {
            (left.trim(), right.trim())
        } else if let Some((left, right)) = line.split_once('#') {
            (left.trim(), right.trim())
        } else {
            (line, "")
        };
        if candidate_raw.is_empty() {
            continue;
        }
        if candidate_raw.contains('/') {
            if let Some((safe_cidr, network, prefix)) = parse_safe_cidr(candidate_raw) {
                let provider = if comment_raw.to_ascii_uppercase().contains("SBL") {
                    "spamhaus".to_string()
                } else {
                    "cidr_feed".to_string()
                };
                set.cidrs.push(IntelCidrEntry {
                    cidr: safe_cidr,
                    network,
                    prefix,
                    meta: IntelIndicatorMeta {
                        provider,
                        scenario: comment_raw.to_string(),
                        reason: if comment_raw.to_ascii_uppercase().contains("SBL") {
                            "Spamhaus DROP 高危恶意网段".to_string()
                        } else {
                            comment_raw.to_string()
                        },
                    },
                });
            }
            continue;
        }
        insert_indicator_with_meta(
            &mut set,
            "",
            candidate_raw,
            if comment_raw.is_empty() {
                None
            } else {
                Some(IntelIndicatorMeta {
                    provider: "blocklist".to_string(),
                    scenario: comment_raw.to_string(),
                    reason: comment_raw.to_string(),
                })
            },
        );
    }
    set
}

fn insert_crowdsec_decision(set: &mut ThreatIntelSet, d: &CrowdSecDecision) {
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
    let meta = IntelIndicatorMeta {
        provider: if d.origin.trim().is_empty() {
            "crowdsec".to_string()
        } else {
            d.origin.trim().to_string()
        },
        scenario: d.scenario.trim().to_string(),
        reason: humanize_crowdsec_scenario(&d.scenario).to_string(),
    };
    if val.contains('/') || d.scope.eq_ignore_ascii_case("range") {
        if let Some((safe_cidr, network, prefix)) = parse_safe_cidr(val) {
            set.cidrs.push(IntelCidrEntry {
                cidr: safe_cidr,
                network,
                prefix,
                meta,
            });
        }
        return;
    }
    insert_indicator_with_meta(set, "ip", val, Some(meta));
}

fn insert_indicator(set: &mut ThreatIntelSet, kind: &str, value: &str) {
    insert_indicator_with_meta(set, kind, value, None);
}

fn insert_indicator_with_meta(
    set: &mut ThreatIntelSet,
    kind: &str,
    value: &str,
    meta: Option<IntelIndicatorMeta>,
) {
    let value = value.trim();
    if value.is_empty() {
        return;
    }
    match normalized_indicator_kind(kind, value) {
        "ip" => {
            let norm = value
                .parse::<IpAddr>()
                .map(unwrap_mapped_ip)
                .map(|ip| ip.to_string())
                .unwrap_or_else(|_| value.to_string());
            set.ips.insert(norm.clone());
            if let Some(m) = meta {
                set.ip_meta.insert(norm, m);
            }
        }
        "path" => {
            set.paths.insert(value.to_string());
        }
        "hash" => {
            set.hashes.insert(value.to_ascii_lowercase());
        }
        "domain" => {
            set.domains.insert(value.to_ascii_lowercase());
        }
        _ => {}
    }
}

fn normalized_indicator_kind(kind: &str, value: &str) -> &'static str {
    let kind = kind.trim().to_ascii_lowercase();
    if kind == "ip" || kind == "path" || kind == "hash" || kind == "domain" {
        return match kind.as_str() {
            "ip" => "ip",
            "path" => "path",
            "hash" => "hash",
            "domain" => "domain",
            _ => "",
        };
    }
    if value.parse::<std::net::IpAddr>().is_ok() {
        return "ip";
    }
    if value.starts_with('/') {
        return "path";
    }
    if value.len() >= 32 && value.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return "hash";
    }
    if value.contains('.') && !value.contains('/') {
        return "domain";
    }
    ""
}

async fn fetch_remote_indicators(config: &SentinelConfig) -> Option<String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(
            config.threat_intel.request_timeout_seconds,
        ))
        .build()
        .ok()?;
    let mut request = client.get(config.threat_intel.url.trim());
    if !config.threat_intel.api_key_env.trim().is_empty() {
        if let Ok(token) = std::env::var(config.threat_intel.api_key_env.trim()) {
            if config.threat_intel.url.contains("/v1/decisions") {
                request = request.header("X-Api-Key", token);
            } else {
                request = request.bearer_auth(token);
            }
        }
    }
    let response = request.send().await.ok()?;
    if !response.status().is_success() {
        return None;
    }
    response.text().await.ok()
}

fn upsert_evidence(evidence: &mut Vec<Evidence>, key: &str, value: impl Into<String>) {
    let value = value.into();
    if let Some(existing) = evidence.iter_mut().find(|item| item.key == key) {
        existing.value = value;
        return;
    }
    evidence.push(Evidence::new(key, value));
}

#[cfg(test)]
mod tests {
    use super::{enrich_findings, parse_indicators};
    use sentinel_core::{Category, Evidence, Finding, Severity};

    #[test]
    fn enriches_finding_when_indicator_matches_evidence() {
        let intel = parse_indicators("8.8.8.8\n{\"type\":\"path\",\"value\":\"/tmp/a\"}\n");
        let mut findings = vec![Finding::new(
            "host",
            "test",
            "test",
            Severity::High,
            Category::Ssh,
            "SSH-003",
            "8.8.8.8",
        )
        .with_evidence(vec![Evidence::new("source_ip", "8.8.8.8")])];

        enrich_findings(&mut findings, &intel);

        assert!(findings[0]
            .evidence
            .iter()
            .any(|item| item.key == "threat_intel_match" && item.value == "true"));
    }

    #[test]
    fn parses_crowdsec_lapi_json_and_spamhaus_cidr_with_prefix_cap() {
        let raw = r#"[
            {"value":"198.51.100.77","scope":"Ip","scenario":"crowdsecurity/ssh-bf","origin":"crowdsec","type":"ban"},
            {"value":"203.0.113.0/24","scope":"Range","scenario":"crowdsecurity/http-probing","origin":"cscli","type":"ban"},
            {"value":"10.0.0.0/8","scope":"Range","scenario":"bad-broad-cidr","origin":"crowdsec","type":"ban"}
        ]"#;
        let intel = parse_indicators(raw);
        assert_eq!(intel.cidrs.len(), 1);
        assert_eq!(intel.cidrs[0].cidr, "203.0.113.0/24");

        let mut f = Finding::new(
            "host",
            "t",
            "t",
            Severity::High,
            Category::Ssh,
            "SSH-003",
            "198.51.100.77",
        )
        .with_evidence(vec![Evidence::new("source_ip", "198.51.100.77")]);
        enrich_findings(std::slice::from_mut(&mut f), &intel);
        assert!(f
            .evidence
            .iter()
            .any(|e| e.key == "threat_intel_scenario" && e.value.contains("crowdsecurity/ssh-bf")));
        assert!(f
            .evidence
            .iter()
            .any(|e| e.key == "threat_intel_provider" && e.value == "crowdsec"));

        let spamhaus =
            parse_indicators("; Spamhaus header\n192.0.2.0/24 ; SBL99999\n0.0.0.0/0 ; SBL0\n");
        assert_eq!(spamhaus.cidrs.len(), 1);
        assert!(spamhaus
            .matches_finding(
                &Finding::new(
                    "h",
                    "t",
                    "d",
                    Severity::High,
                    Category::Web,
                    "WEB-001",
                    "192.0.2.55"
                )
                .with_evidence(vec![Evidence::new("ip", "192.0.2.55")])
            )
            .iter()
            .any(|m| m == "cidr:192.0.2.0/24"));
    }
}
