use crate::rules::model::RuleAttackStage;
use crate::storage::SqliteStore;
use chrono::{DateTime, Duration, Utc};
use sentinel_core::{Category, Evidence, Finding, SentinelConfig, SentinelResult, Severity};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

const STATE_RULE_ID: &str = "incident_index";
const MAX_STORED_INCIDENTS: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Incident {
    pub id: String,
    pub host_id: String,
    pub title: String,
    pub severity: Severity,
    pub score: u16,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub correlation_key: String,
    pub subjects: Vec<String>,
    pub categories: Vec<String>,
    pub rules: Vec<String>,
    pub finding_ids: Vec<String>,
    pub summary: String,
    pub timeline: Vec<IncidentTimelineItem>,
    #[serde(default)]
    pub attack_chain: Vec<IncidentAttackStage>,
    #[serde(default)]
    pub correlation: IncidentCorrelation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentTimelineItem {
    pub timestamp: DateTime<Utc>,
    pub finding_id: String,
    pub rule_id: String,
    pub severity: Severity,
    pub title: String,
    pub subject: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentAttackStage {
    pub stage: String,
    pub label: String,
    pub severity: Severity,
    pub finding_count: usize,
    pub rule_ids: Vec<String>,
    pub subjects: Vec<String>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentCorrelation {
    pub key: String,
    pub method: String,
    pub window_seconds: u64,
    pub finding_count: usize,
    pub subject_count: usize,
    pub category_count: usize,
    pub rule_count: usize,
    pub stage_count: usize,
}

impl Default for IncidentCorrelation {
    fn default() -> Self {
        Self {
            key: String::new(),
            method: "unknown".to_string(),
            window_seconds: 0,
            finding_count: 0,
            subject_count: 0,
            category_count: 0,
            rule_count: 0,
            stage_count: 0,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct IncidentIndex {
    incidents: Vec<Incident>,
}

pub const HOST_KILLCHAIN_RULE_ID: &str = "CHAIN-001";

/// Evaluate whether high-signal findings on the host span multiple kill-chain stages
/// within the configured correlation window and synthesize a host-level Critical finding.
pub fn correlate_host_killchain(findings: &[Finding], config: &SentinelConfig) -> Option<Finding> {
    if !config.incidents.enabled || !config.incidents.host_killchain_enabled || findings.is_empty()
    {
        return None;
    }
    let min_stages = config.incidents.host_killchain_min_stages.max(2);
    let active: Vec<&Finding> = findings
        .iter()
        .filter(|finding| is_active_killchain_signal(finding))
        .collect();
    if active.len() < 2 {
        return None;
    }

    let window = config.incidents.correlation_window_seconds.max(60) as i64;
    let latest_ts = active.iter().map(|f| f.timestamp).max()?;
    let in_window: Vec<&Finding> = active
        .into_iter()
        .filter(|f| (latest_ts - f.timestamp).num_seconds().abs() <= window)
        .collect();
    if in_window.len() < 2 {
        return None;
    }

    let mut stage_set = BTreeSet::new();
    let mut rules = BTreeSet::new();
    let mut subjects = BTreeSet::new();
    let mut associated_ips = BTreeSet::new();
    let mut has_critical = false;

    for finding in &in_window {
        stage_set.insert(killchain_stage_for_finding(finding));
        rules.insert(finding.rule_id.clone());
        subjects.insert(finding.subject.clone());
        if finding.severity == Severity::Critical {
            has_critical = true;
        }
        collect_finding_ips(finding, &mut associated_ips);
    }

    if stage_set.len() < min_stages {
        return None;
    }
    if !has_critical && stage_set.len() < 2 {
        return None;
    }

    let mut ordered_stages: Vec<RuleAttackStage> = stage_set.into_iter().collect();
    ordered_stages.sort_by_key(|stage| stage.rank());
    let chain_str = ordered_stages
        .iter()
        .map(|s| s.key())
        .collect::<Vec<_>>()
        .join(" -> ");
    let rules_csv = rules.into_iter().collect::<Vec<_>>().join(", ");
    let subjects_csv = subjects
        .into_iter()
        .take(12)
        .collect::<Vec<_>>()
        .join(", ");
    let ips_csv = associated_ips.into_iter().collect::<Vec<_>>().join(", ");

    let mut ev = vec![
        Evidence::new("killchain_stages", chain_str.clone()),
        Evidence::new("stage_count", ordered_stages.len().to_string()),
        Evidence::new("finding_count", in_window.len().to_string()),
        Evidence::new("correlated_rules", rules_csv.clone()),
        Evidence::new("correlated_subjects", subjects_csv),
        Evidence::new("host_killchain", "true"),
    ];
    if !ips_csv.is_empty() {
        ev.push(Evidence::new("associated_ips", ips_csv));
    }

    Some(
        Finding::new(
            config.host_id(),
            format!(
                "Suspected multi-stage host intrusion ({} stages: {})",
                ordered_stages.len(),
                chain_str
            ),
            format!(
                "Correlated {} high-risk security signals across {} attack stages ({}) within {}s on {}.",
                in_window.len(),
                ordered_stages.len(),
                rules_csv,
                config.incidents.correlation_window_seconds,
                config.display_name()
            ),
            Severity::Critical,
            Category::System,
            HOST_KILLCHAIN_RULE_ID,
            format!("host:{}", config.host_id()),
        )
        .with_confidence(sentinel_core::Confidence::High)
        .with_evidence_deduped_by(ev, &["killchain_stages", "correlated_rules"])
        .with_impact(vec![
            "Multiple independent attack stages fired on this host in the same time window, strongly indicating an active compromise rather than isolated background noise.".to_string(),
        ])
        .with_recommendations(vec![
            "Preserve the generated forensic evidence snapshot and review every correlated rule/IP before cleanup.".to_string(),
            "Isolate Tailscale/Mesh lateral ports (`vps-sentinel remediate isolate_mesh_ports`) and contain associated C2/attacker IPs.".to_string(),
            "Rotate SSH keys, database passwords, and panel credentials after confirming root cause.".to_string(),
        ]),
    )
}

fn is_liteguard_self_artifact(subject: &str) -> bool {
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

fn is_active_killchain_signal(finding: &Finding) -> bool {
    if !finding.severity.meets(Severity::High) {
        return false;
    }
    if is_liteguard_self_artifact(&finding.subject) {
        return false;
    }
    if matches!(
        finding.rule_id.as_str(),
        "CHAIN-001"
            | "TIMELINE-001"
            | "ACTIVE-001"
            | "REPORT-001"
            | "KEY-001"
            | "MESH-002"
            | "SSH-003"
            | "WEB-002"
    ) {
        return false;
    }
    if finding.rule_id.starts_with("CONFIG-")
        || finding.rule_id.starts_with("SERVICE-")
        || finding.rule_id.starts_with("DOCKER-")
    {
        return false;
    }
    true
}

fn killchain_stage_for_finding(finding: &Finding) -> RuleAttackStage {
    match finding.rule_id.as_str() {
        "SSH-005" | "SSH-006" => RuleAttackStage::Persistence,
        "MESH-001" | "MESH-003" => RuleAttackStage::LateralMovement,
        "FILE-002" | "FILE-003" | "SSH-001" | "SSH-002" | "SSH-003" | "SSH-007" | "WEB-001"
        | "WEB-003" => RuleAttackStage::InitialAccess,
        "PROC-003" | "NET-003" | "NET-004" => RuleAttackStage::CommandAndControl,
        "PROC-001" | "PROC-002" | "PROC-004" | "PROC-005" | "PROC-006" | "PROC-007"
        | "AUDIT-001" => RuleAttackStage::Execution,
        "AUDIT-003" => {
            let features = evidence_value(&finding.evidence, "risk_features").unwrap_or_default();
            if features.contains("pve_guest_exec") {
                RuleAttackStage::LateralMovement
            } else if features.contains("db_dump")
                || features.contains("credential_archive")
                || features.contains("vm_disk_snapshot_exfil")
                || features.contains("offline_credential_read")
            {
                RuleAttackStage::Impact
            } else {
                RuleAttackStage::Execution
            }
        }
        "AUDIT-002" | "USER-002" => RuleAttackStage::PrivilegeEscalation,
        id if id.starts_with("PERSIST-") => RuleAttackStage::Persistence,
        id if id.starts_with("TAMPER-") => RuleAttackStage::Impact,
        id if id.starts_with("ROOTKIT-") || id.starts_with("PRIV-") => {
            RuleAttackStage::PrivilegeEscalation
        }
        _ => RuleAttackStage::from_signal(&finding.rule_id, &finding.title),
    }
}

fn collect_finding_ips(finding: &Finding, out: &mut BTreeSet<String>) {
    for key in [
        "source_ip",
        "ip",
        "remote_addr",
        "public_outbound_remote_addrs",
        "mesh_targets",
    ] {
        if let Some(raw) = evidence_value(&finding.evidence, key) {
            for part in raw.split(',').map(str::trim) {
                if let Ok(ip) = part.parse::<std::net::IpAddr>() {
                    if !ip.is_loopback() && !ip.is_unspecified() {
                        out.insert(ip.to_string());
                    }
                }
            }
        }
    }
}

pub fn correlate_findings(findings: &[Finding], config: &SentinelConfig) -> Vec<Incident> {
    if !config.incidents.enabled || findings.is_empty() {
        return Vec::new();
    }
    let mut groups = BTreeMap::<String, Vec<&Finding>>::new();
    let window = config.incidents.correlation_window_seconds.max(1);
    for finding in findings {
        let bucket = finding.timestamp.timestamp().max(0) as u64 / window;
        let key = correlation_key(finding);
        groups
            .entry(format!("{bucket}:{key}"))
            .or_default()
            .push(finding);
    }

    let mut incidents: Vec<Incident> = groups
        .into_values()
        .filter(|items| !items.is_empty())
        .map(|mut items| {
            items.sort_by_key(|finding| finding.timestamp);
            build_incident(&items, config)
        })
        .collect();

    if config.incidents.host_killchain_enabled {
        let active: Vec<&Finding> = findings
            .iter()
            .filter(|f| is_active_killchain_signal(f) || f.rule_id == HOST_KILLCHAIN_RULE_ID)
            .collect();
        let distinct_keys: BTreeSet<String> = active
            .iter()
            .filter(|f| f.rule_id != HOST_KILLCHAIN_RULE_ID)
            .map(|f| correlation_key(f))
            .collect();
        let distinct_stages: BTreeSet<RuleAttackStage> = active
            .iter()
            .filter(|f| f.rule_id != HOST_KILLCHAIN_RULE_ID)
            .map(|f| killchain_stage_for_finding(f))
            .collect();
        if distinct_keys.len() >= 2
            && distinct_stages.len() >= config.incidents.host_killchain_min_stages.max(2)
        {
            let mut chain_items = active;
            chain_items.sort_by_key(|f| f.timestamp);
            let mut host_incident = build_incident(&chain_items, config);
            let hc_key = format!("host_killchain:{}", config.host_id());
            host_incident.id = incident_id(
                &config.host_id(),
                &hc_key,
                host_incident.first_seen,
            );
            host_incident.correlation_key = hc_key.clone();
            host_incident.correlation.key = hc_key;
            host_incident.correlation.method = "host_killchain".to_string();
            host_incident.severity = Severity::Critical;
            host_incident.title = format!(
                "Critical multi-stage host intrusion chain on {}",
                config.display_name()
            );
            incidents.push(host_incident);
        }
    }

    incidents
}

pub fn save_incidents(store: &SqliteStore, incidents: &[Incident]) -> SentinelResult<()> {
    if incidents.is_empty() {
        return Ok(());
    }
    let mut index = store
        .load_rule_state::<IncidentIndex>(STATE_RULE_ID)?
        .unwrap_or_default();
    let mut by_id = index
        .incidents
        .into_iter()
        .map(|incident| (incident.id.clone(), incident))
        .collect::<BTreeMap<_, _>>();
    for incident in incidents {
        by_id.insert(incident.id.clone(), incident.clone());
    }
    let mut incidents = by_id.into_values().collect::<Vec<_>>();
    incidents.sort_by_key(|incident| Reverse(incident.last_seen));
    incidents.truncate(MAX_STORED_INCIDENTS);
    index = IncidentIndex { incidents };
    store.save_rule_state(STATE_RULE_ID, &index)
}

pub fn list_incidents(store: &SqliteStore, limit: usize) -> SentinelResult<Vec<Incident>> {
    let mut incidents = store
        .load_rule_state::<IncidentIndex>(STATE_RULE_ID)?
        .unwrap_or_default()
        .incidents;
    incidents.sort_by_key(|incident| Reverse(incident.last_seen));
    incidents.truncate(limit);
    Ok(incidents)
}

pub fn get_incident(store: &SqliteStore, id: &str) -> SentinelResult<Option<Incident>> {
    Ok(store
        .load_rule_state::<IncidentIndex>(STATE_RULE_ID)?
        .unwrap_or_default()
        .incidents
        .into_iter()
        .find(|incident| incident.id == id))
}

pub fn prune_incidents(store: &SqliteStore, retention_days: u32) -> SentinelResult<usize> {
    let Some(mut index) = store.load_rule_state::<IncidentIndex>(STATE_RULE_ID)? else {
        return Ok(0);
    };
    let before = index.incidents.len();
    let cutoff = Utc::now() - Duration::days(retention_days.max(1) as i64);
    index
        .incidents
        .retain(|incident| incident.last_seen >= cutoff);
    let deleted = before.saturating_sub(index.incidents.len());
    if deleted > 0 {
        store.save_rule_state(STATE_RULE_ID, &index)?;
    }
    Ok(deleted)
}

fn build_incident(findings: &[&Finding], config: &SentinelConfig) -> Incident {
    let first = findings.first().expect("incident group is non-empty");
    let last = findings.last().expect("incident group is non-empty");
    let included_findings = findings
        .iter()
        .take(config.incidents.max_findings_per_incident)
        .copied()
        .collect::<Vec<_>>();
    let mut subjects = BTreeSet::new();
    let mut categories = BTreeSet::new();
    let mut rules = BTreeSet::new();
    let mut finding_ids = Vec::new();
    let mut timeline = Vec::new();
    let mut severity = Severity::Info;
    let mut score = 0u16;

    for finding in &included_findings {
        subjects.insert(finding.subject.clone());
        categories.insert(finding.category.to_string());
        rules.insert(finding.rule_id.clone());
        finding_ids.push(finding.id.clone());
        severity = severity.max(finding.severity);
        score = score.max(unified_score_from_evidence(finding));
        timeline.push(IncidentTimelineItem {
            timestamp: finding.timestamp,
            finding_id: finding.id.clone(),
            rule_id: finding.rule_id.clone(),
            severity: finding.severity,
            title: finding.title.clone(),
            subject: finding.subject.clone(),
        });
    }

    let correlation_key = correlation_key(first);
    let id = incident_id(&first.host_id, &correlation_key, first.timestamp);
    let categories = categories.into_iter().collect::<Vec<_>>();
    let subjects = subjects.into_iter().collect::<Vec<_>>();
    let rules = rules.into_iter().collect::<Vec<_>>();
    let title = incident_title(severity, &categories, &subjects);
    let attack_chain = build_attack_chain(&included_findings);
    let correlation = IncidentCorrelation {
        key: correlation_key.clone(),
        method: correlation_method(&correlation_key),
        window_seconds: config.incidents.correlation_window_seconds,
        finding_count: finding_ids.len(),
        subject_count: subjects.len(),
        category_count: categories.len(),
        rule_count: rules.len(),
        stage_count: attack_chain.len(),
    };
    Incident {
        id,
        host_id: first.host_id.clone(),
        title,
        severity,
        score,
        first_seen: first.timestamp,
        last_seen: last.timestamp,
        correlation_key,
        subjects,
        categories,
        rules,
        finding_ids,
        summary: format!(
            "{} related finding(s) correlated across {} stage(s) within {} seconds on {}.",
            findings.len(),
            attack_chain.len().max(1),
            config.incidents.correlation_window_seconds,
            config.display_name()
        ),
        timeline,
        attack_chain,
        correlation,
    }
}

fn correlation_key(finding: &Finding) -> String {
    for key in ["source_ip", "ip", "remote_addr"] {
        if let Some(value) =
            evidence_value(&finding.evidence, key).filter(|value| !value.is_empty())
        {
            return format!("ip:{value}");
        }
    }
    for key in ["path", "file_path", "exe_path", "process_name"] {
        if let Some(value) =
            evidence_value(&finding.evidence, key).filter(|value| !value.is_empty())
        {
            return format!("{key}:{value}");
        }
    }
    match finding.category {
        Category::Ssh | Category::Web | Category::Network => {
            format!("{}:{}", finding.category, finding.subject)
        }
        _ => format!("{}:{}", finding.rule_id, finding.subject),
    }
}

fn evidence_value(evidence: &[Evidence], key: &str) -> Option<String> {
    evidence
        .iter()
        .find(|item| item.key == key)
        .map(|item| item.value.trim().to_string())
}

fn unified_score_from_evidence(finding: &Finding) -> u16 {
    evidence_value(&finding.evidence, "unified_risk_score")
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(match finding.severity {
            Severity::Info => 10,
            Severity::Low => 30,
            Severity::Medium => 55,
            Severity::High => 75,
            Severity::Critical => 90,
        })
}

fn incident_title(severity: Severity, categories: &[String], subjects: &[String]) -> String {
    let category = categories
        .first()
        .cloned()
        .unwrap_or_else(|| "system".to_string());
    let subject = subjects
        .first()
        .cloned()
        .unwrap_or_else(|| "host".to_string());
    format!("{severity} correlated {category} activity on {subject}")
}

#[derive(Clone)]
struct AttackStageItem {
    timestamp: DateTime<Utc>,
    rule_id: String,
    severity: Severity,
    subject: String,
}

fn build_attack_chain(findings: &[&Finding]) -> Vec<IncidentAttackStage> {
    let mut stages = BTreeMap::<String, Vec<AttackStageItem>>::new();
    for finding in findings {
        let stage_keys = expanded_attack_stage_keys(finding);
        let item = AttackStageItem {
            timestamp: finding.timestamp,
            rule_id: finding.rule_id.clone(),
            severity: finding.severity,
            subject: finding.subject.clone(),
        };
        for stage_key in stage_keys {
            stages.entry(stage_key).or_default().push(item.clone());
        }
    }
    let mut result = Vec::new();
    for (stage, mut items) in stages {
        items.sort_by_key(|item| item.timestamp);
        let first = items.first().expect("stage group is non-empty");
        let last = items.last().expect("stage group is non-empty");
        let severity = items
            .iter()
            .map(|item| item.severity)
            .max()
            .unwrap_or(Severity::Info);
        let rule_ids = items
            .iter()
            .map(|item| item.rule_id.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let subjects = items
            .iter()
            .map(|item| item.subject.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        result.push(IncidentAttackStage {
            label: RuleAttackStage::from_key(&stage).label().to_string(),
            stage,
            severity,
            finding_count: items.len(),
            rule_ids,
            subjects,
            first_seen: first.timestamp,
            last_seen: last.timestamp,
        });
    }
    result.sort_by_key(|stage| RuleAttackStage::from_key(&stage.stage).rank());
    result
}

fn expanded_attack_stage_keys(finding: &Finding) -> Vec<String> {
    let mut stages = BTreeSet::new();
    if finding.rule_id == HOST_KILLCHAIN_RULE_ID {
        if let Some(raw) = evidence_value(&finding.evidence, "killchain_stages") {
            for part in raw.split("->").map(str::trim).filter(|s| !s.is_empty()) {
                stages.insert(part.to_string());
            }
        }
    }
    for phase in timeline_phases(finding) {
        stages.insert(timeline_phase_attack_stage(phase).key().to_string());
    }
    if stages.is_empty() {
        stages.insert(killchain_stage_for_finding(finding).key().to_string());
    }
    stages.into_iter().collect()
}

fn timeline_phases(finding: &Finding) -> Vec<String> {
    if finding.rule_id != "TIMELINE-001" {
        return Vec::new();
    }
    let Some(raw) = evidence_value(&finding.evidence, "timeline_chain")
        .or_else(|| evidence_value(&finding.evidence, "timeline_phases"))
    else {
        return Vec::new();
    };
    raw.split([',', '>'])
        .map(|part| part.trim().trim_matches('-').trim())
        .filter(|part| !part.is_empty())
        .map(|part| part.to_ascii_lowercase())
        .collect()
}

fn timeline_phase_attack_stage(phase: String) -> RuleAttackStage {
    match phase.as_str() {
        "web_probe" | "ssh_access" => RuleAttackStage::InitialAccess,
        "process_execution" => RuleAttackStage::Execution,
        "persistence" => RuleAttackStage::Persistence,
        "file_change" => RuleAttackStage::Discovery,
        "network_exposure" => RuleAttackStage::CommandAndControl,
        "anti_forensics" => RuleAttackStage::Impact,
        "rootkit_signal" => RuleAttackStage::PrivilegeEscalation,
        _ => RuleAttackStage::from_text(&phase.replace('_', " ")),
    }
}

fn correlation_method(key: &str) -> String {
    key.split_once(':')
        .map(|(method, _)| method.to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

fn incident_id(host_id: &str, correlation_key: &str, timestamp: DateTime<Utc>) -> String {
    let bucket = timestamp.timestamp().div_euclid(900);
    let hash = blake3::hash(format!("{host_id}\n{correlation_key}\n{bucket}").as_bytes());
    hash.to_hex()[..16].to_string()
}

#[cfg(test)]
mod tests {
    use super::correlate_findings;
    use sentinel_core::{Category, Evidence, Finding, SentinelConfig, Severity};

    #[test]
    fn correlates_findings_by_source_ip() {
        let config = SentinelConfig::default();
        let findings = vec![
            Finding::new(
                "host",
                "ssh",
                "ssh",
                Severity::High,
                Category::Ssh,
                "SSH-003",
                "1.1.1.1",
            )
            .with_evidence(vec![Evidence::new("source_ip", "1.1.1.1")]),
            Finding::new(
                "host",
                "web",
                "web",
                Severity::Low,
                Category::Web,
                "WEB-001",
                "1.1.1.1",
            )
            .with_evidence(vec![Evidence::new("ip", "1.1.1.1")]),
        ];

        let incidents = correlate_findings(&findings, &config);

        assert_eq!(incidents.len(), 1);
        assert_eq!(incidents[0].finding_ids.len(), 2);
        assert_eq!(incidents[0].severity, Severity::High);
    }

    #[test]
    fn expands_timeline_finding_into_attack_chain_stages() {
        let config = SentinelConfig::default();
        let findings = vec![Finding::new(
            "host",
            "Correlated intrusion timeline detected",
            "Multiple related signals form an intrusion-style timeline.",
            Severity::High,
            Category::System,
            "TIMELINE-001",
            "source_ip:198.51.100.10",
        )
        .with_evidence(vec![Evidence::new(
            "timeline_chain",
            "ssh_access -> process_execution -> persistence -> network_exposure",
        )])];

        let incidents = correlate_findings(&findings, &config);

        assert_eq!(incidents.len(), 1);
        let stages = incidents[0]
            .attack_chain
            .iter()
            .map(|stage| stage.stage.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            stages,
            vec![
                "initial_access",
                "execution",
                "persistence",
                "command_and_control"
            ]
        );
        assert_eq!(incidents[0].correlation.stage_count, 4);
    }
}
