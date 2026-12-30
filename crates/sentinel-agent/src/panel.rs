use crate::active_response::{list_active_blocks, BlockEntry};
use crate::baseline::assess_baseline_event;
use crate::incident::{list_incidents, Incident};
use crate::node_metrics::{collect_node_metrics, NodeMetrics};
use crate::scanner::ScanReport;
use crate::storage::{SqliteStore, StorageStats};
use crate::utils::ip::{ip_in_cidr, is_public_remote_ip};
use crate::utils::redact::{mask_command_args, remove_ip, remove_ips_in_text};
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use sentinel_core::panel_auth::{
    panel_body_sha256_hex, panel_header_nonce, panel_signature_hex, panel_v2_signature_hex,
    PANEL_INGEST_PATH,
};
use sentinel_core::{
    evidence_value, Evidence, Finding, RawEvent, SentinelConfig, SentinelError, SentinelResult,
    Severity,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;
use tracing::{debug, warn};
use uuid::Uuid;

const PANEL_OUTBOX_RULE_ID: &str = "panel_outbox";
const PANEL_V2_CREDS_RULE_ID: &str = "panel_v2_credentials";
const PANEL_V2_CREDENTIALS_FILENAME: &str = "panel-credentials.json";
const PANEL_V2_HEARTBEAT_PATH: &str = "/api/v2/agent/heartbeat";
const PANEL_V2_EVENTS_PATH: &str = "/api/v2/agent/events";
const PANEL_V2_ENROLL_PATH: &str = "/api/v2/agent/enroll";
const PANEL_V2_EVENT_BATCH_LIMIT: usize = 100;
const PANEL_SCHEMA_VERSION: u16 = 2;
const MAX_RETRY_PER_SCAN: usize = 10;
const MAX_AGENT_SIGNED_DOWNLOAD_BYTES: u64 = 128 * 1024 * 1024;

pub(crate) fn build_panel_http_client(
    timeout_seconds: u64,
    base_url: &str,
) -> SentinelResult<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_seconds.max(5)))
        .redirect(reqwest::redirect::Policy::none());
    if base_url.trim().to_ascii_lowercase().starts_with("https://") {
        builder = builder.https_only(true);
    }
    builder
        .build()
        .map_err(|err| SentinelError::Notify(err.to_string()))
}
const MAX_PANEL_EVIDENCE_ITEMS: usize = 32;
const MAX_PANEL_EVIDENCE_VALUE_BYTES: usize = 512;
const PANEL_TRANSPORT_ENCODING: &str = "json-base64";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PanelEnvelope {
    pub schema_version: u16,
    pub message_id: String,
    pub sent_at: DateTime<Utc>,
    pub node: PanelNodeSnapshot,
    pub scan: PanelScanSummary,
    pub findings: Vec<PanelFinding>,
    pub incidents: Vec<PanelIncident>,
    pub baseline_drifts: Vec<PanelBaselineDrift>,
    pub active_blocks: Vec<PanelActiveBlock>,
    #[serde(default)]
    pub probe_sources: Vec<PanelProbeSource>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checks: Vec<crate::sca::ScaCheckResult>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub live_network: Vec<LiveNetworkItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_processes: Option<crate::live_processes::LiveProcessSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LiveNetworkItem {
    pub direction: String,
    pub protocol: String,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub socket_state: String,
    pub process_name: String,
    pub executable: String,
    pub pid: String,
    pub scope: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PanelNodeSnapshot {
    #[serde(default, skip_serializing)]
    pub node_id: String,
    pub node_name: String,
    #[serde(default, skip_serializing)]
    pub host_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hostname: String,
    pub agent_version: String,
    pub privacy_mode: String,
    pub enabled_features: Vec<String>,
    pub storage: Option<StorageStats>,
    pub metrics: Option<NodeMetrics>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PanelScanSummary {
    pub finished_at: DateTime<Utc>,
    pub raw_events: usize,
    pub diff_events: usize,
    pub findings: usize,
    pub incidents: usize,
    pub suppressed_duplicates: usize,
    pub maintenance_suppressed: usize,
    pub active_response_applied: usize,
    pub active_response_failed: usize,
    pub collector_errors: usize,
    pub stage_durations_ms: BTreeMap<String, u64>,
    pub event_count_by_source: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PanelFinding {
    pub id: String,
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub confidence: String,
    pub category: String,
    pub subject: String,
    pub timestamp: DateTime<Utc>,
    pub dedup_key: String,
    pub evidence: Vec<Evidence>,
    pub impact: Vec<String>,
    pub recommendations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PanelIncident {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub score: u16,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub summary: String,
    #[serde(default)]
    pub correlation_key: String,
    #[serde(default)]
    pub subjects: Vec<String>,
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(default)]
    pub rules: Vec<String>,
    #[serde(default)]
    pub finding_ids: Vec<String>,
    #[serde(default)]
    pub timeline: Vec<crate::incident::IncidentTimelineItem>,
    #[serde(default)]
    pub attack_chain: Vec<crate::incident::IncidentAttackStage>,
    #[serde(default)]
    pub correlation: crate::incident::IncidentCorrelation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PanelBaselineDrift {
    pub finding_id: String,
    pub rule_id: String,
    pub category: String,
    pub severity: Severity,
    pub subject: String,
    pub timestamp: DateTime<Utc>,
    pub tier: String,
    pub score: Option<u16>,
    pub review_action: String,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PanelActiveBlock {
    pub ip: String,
    pub rule_id: String,
    pub finding_id: String,
    pub reason: String,
    pub backend: String,
    pub blocked_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub expired: bool,
    pub firewall_present: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PanelProbeSource {
    pub source_ip: String,
    pub ip_version: String,
    pub network_prefix: String,
    pub country: String,
    pub asn: String,
    pub organization: String,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub seen_count: usize,
    pub categories: Vec<String>,
    pub rule_ids: Vec<String>,
    pub latest_reason: String,
    pub block_status: String,
    pub block_reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PanelOutboxSummary {
    pub pending: usize,
    pub oldest_created_at: Option<DateTime<Utc>>,
    pub newest_created_at: Option<DateTime<Utc>>,
    pub last_success_at: Option<DateTime<Utc>>,
    pub last_attempt_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PanelOutboxState {
    items: Vec<PanelOutboxItem>,
    last_success_at: Option<DateTime<Utc>>,
    last_attempt_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PanelOutboxItem {
    id: String,
    created_at: DateTime<Utc>,
    attempts: u32,
    last_error: String,
    payload_json: String,
}

struct PanelEnvelopeParts {
    scan: PanelScanSummary,
    findings: Vec<PanelFinding>,
    incidents: Vec<PanelIncident>,
    baseline_drifts: Vec<PanelBaselineDrift>,
    active_blocks: Vec<PanelActiveBlock>,
    probe_sources: Vec<PanelProbeSource>,
}

#[derive(Debug, Clone)]
struct SignedRequest {
    timestamp: i64,
    nonce: String,
    body_hash: String,
    signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct NodeLocationState {
    fetched_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    country_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    city: Option<String>,
}

#[derive(Serialize)]
struct PanelTransportBody {
    encoding: &'static str,
    payload: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PanelV2Credentials {
    pub panel_base_url: String,
    pub node_id: String,
    pub key_id: String,
    pub node_secret: String,
    pub enrolled_at: DateTime<Utc>,
}

pub struct EnrollNodeRequest<'a> {
    pub panel_base_url: &'a str,
    pub enrollment_token: &'a str,
    pub display_name: Option<&'a str>,
    pub allow_insecure_http: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct EnrollNodeResult {
    pub panel_base_url: String,
    pub node_id: String,
    pub key_id: String,
    pub enrolled_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
struct EnrollApiResponse {
    node_id: String,
    key_id: String,
    node_secret: String,
    #[serde(default)]
    control_public_key_hex: String,
}

pub fn canonical_host_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" | "amd64" => "x86_64",
        "aarch64" | "arm64" => "aarch64",
        other => other,
    }
}

fn detect_osv_ecosystem() -> String {
    let Ok(raw) = fs::read_to_string("/etc/os-release") else {
        return String::new();
    };
    let mut id = String::new();
    let mut ver_id = String::new();
    for line in raw.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("ID=") {
            id = v.trim_matches(['"', '\'']).to_ascii_lowercase();
        } else if let Some(v) = line.strip_prefix("VERSION_ID=") {
            ver_id = v.trim_matches(['"', '\'']).to_string();
        }
    }
    let major = ver_id.split('.').next().unwrap_or("").trim();
    match id.as_str() {
        "debian" if !major.is_empty() => format!("Debian:{major}"),
        "ubuntu" if !ver_id.is_empty() => format!("Ubuntu:{ver_id}"),
        "alpine" if !ver_id.is_empty() => {
            let mm: Vec<&str> = ver_id.split('.').take(2).collect();
            format!("Alpine:v{}", mm.join("."))
        }
        "almalinux" if !major.is_empty() => format!("AlmaLinux:{major}"),
        "rocky" if !major.is_empty() => format!("Rocky Linux:{major}"),
        _ => String::new(),
    }
}

fn is_priority_security_package(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "openssh", "openssl", "nginx", "apache", "php", "mysql", "mariadb", "postgres", "redis",
        "docker", "containerd", "runc", "sudo", "curl", "libcurl", "libc6", "glibc", "linux-image",
        "systemd", "postfix", "dovecot", "exim", "bind9", "xz-utils", "liblzma", "gnutls", "zlib",
        "tailscale", "python3", "nodejs", "git", "bash", "tar", "rsync", "nftables", "iptables",
        "ufw", "fail2ban", "ca-certificates", "libxml2", "libssl", "sqlite",
    ]
    .iter()
    .any(|kw| lower.starts_with(kw) || lower.contains(kw))
}

static OS_PKG_CACHE: OnceLock<std::sync::Mutex<(Option<DateTime<Utc>>, serde_json::Value)>> =
    OnceLock::new();

/// Clear the cached OS package inventory so the very next heartbeat reports newly upgraded versions.
pub(crate) fn invalidate_os_packages_cache() {
    if let Some(lock) = OS_PKG_CACHE.get() {
        if let Ok(mut guard) = lock.lock() {
            guard.0 = None;
        }
    }
}

fn parse_apt_upgradable_lines(stdout: &str) -> std::collections::BTreeMap<String, String> {
    let mut map = std::collections::BTreeMap::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("Listing")
            || trimmed.starts_with("WARNING:")
            || !trimmed.contains('/')
        {
            continue;
        }
        let mut ws = trimmed.split_whitespace();
        let Some(pkg_part) = ws.next() else {
            continue;
        };
        let Some(candidate) = ws.next() else {
            continue;
        };
        let Some(pkg_name) = pkg_part.split('/').next().map(str::trim) else {
            continue;
        };
        if !pkg_name.is_empty()
            && !candidate.is_empty()
            && sentinel_core::control_plane::validate_os_package_name(pkg_name).is_ok()
        {
            map.insert(pkg_name.to_string(), candidate.to_string());
        }
    }
    map
}

fn collect_upgradable_packages(ecosystem: &str) -> std::collections::BTreeMap<String, String> {
    let mut map = std::collections::BTreeMap::new();
    if ecosystem.starts_with("Debian:") || ecosystem.starts_with("Ubuntu:") {
        // Refresh apt package index at most once every 6h (only touches /var/lib/apt/lists, writable under ProtectSystem=yes)
        let lists_stale = std::fs::metadata("/var/lib/apt/lists")
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .map(|e| e.as_secs() >= 6 * 3600)
            .unwrap_or(true);
        if lists_stale {
            let _ = crate::utils::command::command_output(
                "apt-get",
                &["-qq", "-o", "DPkg::Lock::Timeout=15", "update"],
                std::time::Duration::from_secs(30),
            );
        }
        if let Some(out) = crate::utils::command::command_output(
            "env",
            &["LC_ALL=C", "apt", "list", "--upgradable"],
            std::time::Duration::from_secs(15),
        ) {
            if out.status_success {
                map = parse_apt_upgradable_lines(&out.stdout);
            }
        }
    } else if ecosystem.starts_with("Alpine:") {
        if let Some(out) = crate::utils::command::command_output(
            "apk",
            &["version", "-l", "<"],
            std::time::Duration::from_secs(15),
        ) {
            if out.status_success {
                for line in out.stdout.lines().skip(1) {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    if parts.len() >= 3 {
                        if let Some((name, _)) = parts[0].rsplit_once('-') {
                            let clean = name.rsplit_once('-').map(|(n, _)| n).unwrap_or(name);
                            if sentinel_core::control_plane::validate_os_package_name(clean).is_ok()
                            {
                                map.insert(clean.to_string(), parts[2].to_string());
                            }
                        }
                    }
                }
            }
        }
    } else if ecosystem.starts_with("AlmaLinux:") || ecosystem.starts_with("Rocky Linux:") {
        if let Some(out) = crate::utils::command::command_output(
            "dnf",
            &["check-update", "-q"],
            std::time::Duration::from_secs(25),
        ) {
            for line in out.stdout.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 && parts[0].contains('.') {
                    let pkg = parts[0].split('.').next().unwrap_or("");
                    if sentinel_core::control_plane::validate_os_package_name(pkg).is_ok() {
                        map.insert(pkg.to_string(), parts[1].to_string());
                    }
                }
            }
        }
    }
    map
}

fn collect_os_packages_snapshot_cached() -> serde_json::Value {
    let lock = OS_PKG_CACHE.get_or_init(|| std::sync::Mutex::new((None, serde_json::json!({}))));
    if let Ok(guard) = lock.lock() {
        if let Some(ts) = guard.0 {
            if Utc::now().signed_duration_since(ts).num_seconds() < 6 * 3600 {
                return guard.1.clone();
            }
        }
    }

    let ecosystem = detect_osv_ecosystem();
    let upgradable = collect_upgradable_packages(&ecosystem);
    let mut priority_pkgs: Vec<(String, String)> = Vec::new();
    let mut other_pkgs: Vec<(String, String)> = Vec::new();

    if ecosystem.starts_with("Debian:") || ecosystem.starts_with("Ubuntu:") {
        if let Ok(output) = std::process::Command::new("dpkg-query")
            .args(["-W", "-f=${Package}\t${Version}\t${Status}\n"])
            .output()
        {
            if output.status.success() {
                for line in String::from_utf8_lossy(&output.stdout).lines() {
                    let mut parts = line.split('\t');
                    let name = parts.next().unwrap_or("").trim();
                    let ver = parts.next().unwrap_or("").trim();
                    let status = parts.next().unwrap_or("");
                    if name.is_empty()
                        || ver.is_empty()
                        || !status.contains("install ok installed")
                    {
                        continue;
                    }
                    if upgradable.contains_key(name) || is_priority_security_package(name) {
                        priority_pkgs.push((name.to_string(), ver.to_string()));
                    } else if other_pkgs.len() < 300 {
                        other_pkgs.push((name.to_string(), ver.to_string()));
                    }
                }
            }
        }
    } else if ecosystem.starts_with("AlmaLinux:") || ecosystem.starts_with("Rocky Linux:") {
        if let Ok(output) = std::process::Command::new("rpm")
            .args(["-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"])
            .output()
        {
            if output.status.success() {
                for line in String::from_utf8_lossy(&output.stdout).lines() {
                    let Some((name, ver)) = line.split_once('\t') else {
                        continue;
                    };
                    let name = name.trim();
                    let ver = ver.trim();
                    if name.is_empty() || ver.is_empty() {
                        continue;
                    }
                    if upgradable.contains_key(name) || is_priority_security_package(name) {
                        priority_pkgs.push((name.to_string(), ver.to_string()));
                    } else if other_pkgs.len() < 300 {
                        other_pkgs.push((name.to_string(), ver.to_string()));
                    }
                }
            }
        }
    }

    let mut combined = priority_pkgs;
    for item in other_pkgs {
        if combined.len() >= 340 {
            break;
        }
        combined.push(item);
    }
    let pkg_json: Vec<serde_json::Value> = combined
        .into_iter()
        .take(340)
        .map(|(n, v)| {
            if let Some(cand) = upgradable.get(&n) {
                serde_json::json!({ "name": n, "version": v, "candidate_version": cand })
            } else {
                serde_json::json!({ "name": n, "version": v })
            }
        })
        .collect();

    let snapshot = serde_json::json!({
        "ecosystem": ecosystem,
        "count": pkg_json.len(),
        "upgradable_count": upgradable.len(),
        "upgradable": upgradable,
        "collected_at": Utc::now().to_rfc3339(),
        "packages": pkg_json,
    });

    if let Ok(mut guard) = lock.lock() {
        *guard = (Some(Utc::now()), snapshot.clone());
    }
    snapshot
}

fn collect_posture_inventory() -> serde_json::Value {
    let mut docker_available = false;
    let mut active_containers = std::collections::BTreeSet::new();
    if let Ok(output) = std::process::Command::new("docker")
        .args(["ps", "--format", "{{.Names}}"])
        .output()
    {
        if output.status.success() {
            docker_available = true;
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines() {
                let name = line.trim();
                if !name.is_empty() && active_containers.len() < 256 {
                    active_containers.insert(name.to_string());
                }
            }
        }
    }

    let ssh_keys_checked = cfg!(unix);
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut unencrypted_ssh_keys: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::new();
    #[cfg(unix)]
    {
        let mut ssh_dirs = vec![std::path::PathBuf::from("/root/.ssh")];
        if let Ok(entries) = std::fs::read_dir("/home") {
            for entry in entries.flatten() {
                let candidate = entry.path().join(".ssh");
                if candidate.is_dir() {
                    ssh_dirs.push(candidate);
                }
            }
        }
        for dir in ssh_dirs {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let fname = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default();
                if fname.ends_with(".pub")
                    || fname.starts_with("known_hosts")
                    || fname.starts_with("authorized_keys")
                    || fname == "config"
                {
                    continue;
                }
                if crate::collectors::file_integrity::is_unencrypted_ssh_private_key(&path)
                    && unencrypted_ssh_keys.len() < 128
                {
                    unencrypted_ssh_keys.insert(path.to_string_lossy().to_string());
                }
            }
        }
    }

    serde_json::json!({
        "docker_available": docker_available,
        "active_containers": active_containers.into_iter().collect::<Vec<_>>(),
        "ssh_keys_checked": ssh_keys_checked,
        "unencrypted_ssh_keys": unencrypted_ssh_keys.into_iter().collect::<Vec<_>>(),
    })
}

pub fn current_binary_sha256() -> String {
    CURRENT_BINARY_SHA256
        .get_or_init(|| {
            let Ok(exe) = std::env::current_exe() else {
                return String::new();
            };
            let Ok(mut file) = fs::File::open(exe) else {
                return String::new();
            };
            let mut hasher = Sha256::new();
            let mut buf = [0u8; 64 * 1024];
            loop {
                match file.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => hasher.update(&buf[..n]),
                    Err(_) => return String::new(),
                }
            }
            hasher
                .finalize()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        })
        .clone()
}

pub fn current_exe_dir_writable() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let exe = fs::canonicalize(&exe).unwrap_or(exe);
    let Some(dir) = exe.parent() else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let Ok(c_path) = CString::new(dir.as_os_str().as_bytes()) else {
            return false;
        };
        unsafe { libc::access(c_path.as_ptr(), libc::W_OK | libc::X_OK) == 0 }
    }
    #[cfg(not(unix))]
    {
        fs::metadata(dir)
            .map(|m| !m.permissions().readonly())
            .unwrap_or(false)
    }
}

static CURRENT_BINARY_SHA256: OnceLock<String> = OnceLock::new();

pub fn load_enrolled_node_summary(
    config: &SentinelConfig,
    store: &SqliteStore,
) -> SentinelResult<Option<(String, String, String)>> {
    Ok(load_v2_credentials(config, store)?
        .map(|creds| (creds.node_id, creds.key_id, creds.panel_base_url)))
}

pub async fn enroll_node(
    config: &SentinelConfig,
    store: &SqliteStore,
    req: EnrollNodeRequest<'_>,
) -> SentinelResult<EnrollNodeResult> {
    let base_url = normalize_panel_base_url(req.panel_base_url, req.allow_insecure_http)?;
    let token = req.enrollment_token.trim();
    if token.is_empty() {
        return Err(SentinelError::Config(
            "enrollment token cannot be empty".to_string(),
        ));
    }

    let hostname = effective_enroll_hostname(config);
    let display_name = req
        .display_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| {
            let fallback = panel_node_name(config);
            if fallback == "unnamed-node" {
                hostname.clone()
            } else {
                fallback
            }
        });

    let ctl = crate::control::load_control_auth(config, store).unwrap_or_default();
    let capabilities = serde_json::json!({
        "active_response_enabled": config.active_response.enabled,
        "defense_level": config.active_response.effective_defense_level().as_str(),
        "resource_profile": config.agent.resource_profile,
        "firewall_backend": config.active_response.firewall_backend,
        "ebpf_bridge_enabled": config.advanced_collectors.ebpf_bridge_enabled,
        "auditd_enabled": config.advanced_collectors.auditd_enabled,
        "sca": true,
        "host_killchain_enabled": config.incidents.host_killchain_enabled,
        "agent_binary_blake3": crate::forensics::current_agent_binary_blake3(),
        "remote_control_enabled": ctl.enabled,
        "remote_control_max_ban_seconds": ctl.max_ban_seconds,
        "remote_control_rescue_ips": ctl.rescue_ips,
    });
    let os_info = serde_json::json!({
        "os": std::env::consts::OS,
        "arch": canonical_host_arch(),
        "binary_sha256": current_binary_sha256(),
        "self_upgrade_writable": current_exe_dir_writable(),
    });
    let body = serde_json::json!({
        "enrollment_token": token,
        "hostname": hostname,
        "display_name": display_name,
        "agent_version": env!("CARGO_PKG_VERSION"),
        "privacy_mode": config.panel.privacy_mode,
        "capabilities": capabilities,
        "os_info": os_info,
    });

    let client = build_panel_http_client(config.panel.request_timeout_seconds, &base_url)?;
    let endpoint = format!("{base_url}{PANEL_V2_ENROLL_PATH}");
    let response = client
        .post(&endpoint)
        .header(
            reqwest::header::USER_AGENT,
            format!("liteguard-agent/{}", env!("CARGO_PKG_VERSION")),
        )
        .json(&body)
        .send()
        .await
        .map_err(|err| SentinelError::Notify(err.to_string()))?;
    let status = response.status();
    let resp_text = response.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(SentinelError::Notify(format!(
            "panel enroll returned HTTP {}{}",
            status,
            panel_error_detail(&resp_text)
        )));
    }
    let parsed: EnrollApiResponse = serde_json::from_str(&resp_text)
        .map_err(|err| SentinelError::Notify(format!("invalid panel enroll response: {err}")))?;
    let creds = PanelV2Credentials {
        panel_base_url: base_url.clone(),
        node_id: parsed.node_id.clone(),
        key_id: parsed.key_id.clone(),
        node_secret: parsed.node_secret,
        enrolled_at: Utc::now(),
    };
    save_v2_credentials(config, store, &creds)?;
    let pub_hex = parsed.control_public_key_hex.trim().to_ascii_lowercase();
    if pub_hex.len() == 64 && pub_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        let current_ctl = crate::control::load_control_auth(config, store).unwrap_or_default();
        if current_ctl.updated_at.is_none() {
            let mut next_ctl = current_ctl;
            next_ctl.enabled = true;
            next_ctl.panel_public_key_hex = pub_hex;
            let _ = crate::control::save_control_auth(config, store, &next_ctl);
        }
    }

    Ok(EnrollNodeResult {
        panel_base_url: base_url,
        node_id: creds.node_id,
        key_id: creds.key_id,
        enrolled_at: creds.enrolled_at,
    })
}

pub async fn publish_scan(
    config: &SentinelConfig,
    store: &SqliteStore,
    report: &ScanReport,
    incidents: &[Incident],
) -> SentinelResult<PanelOutboxSummary> {
    let v2_creds = load_v2_credentials(config, store)?;
    if !config.panel.enabled && v2_creds.is_none() {
        return outbox_summary(store);
    }

    let mut state = load_outbox(store)?;
    retry_outbox(
        config,
        v2_creds.as_ref(),
        &mut state,
        Some(MAX_RETRY_PER_SCAN),
    )
    .await;

    if should_send_scan_payload(config, &state, report) {
        let payload = build_scan_payload(config, store, report, incidents)?;
        match send_envelope(config, v2_creds.as_ref(), &payload).await {
            Ok(()) => {
                state.last_success_at = Some(Utc::now());
            }
            Err(err) => {
                warn!(error = %err, "panel scan payload push failed; queued in outbox");
                enqueue_payload(config, &mut state, payload, err.to_string())?;
            }
        }
        state.last_attempt_at = Some(Utc::now());
    }

    save_outbox(store, &state)?;
    Ok(summary_from_state(&state))
}

pub async fn push_snapshot(
    config: &SentinelConfig,
    store: &SqliteStore,
) -> SentinelResult<PanelOutboxSummary> {
    let v2_creds = load_v2_credentials(config, store)?;
    if !config.panel.enabled && v2_creds.is_none() {
        return Err(SentinelError::Config(
            "panel.enabled must be true or node must be enrolled before pushing to a panel"
                .to_string(),
        ));
    }
    let mut state = load_outbox(store)?;
    retry_outbox(config, v2_creds.as_ref(), &mut state, None).await;
    let payload = build_snapshot_payload(config, store)?;
    match send_envelope(config, v2_creds.as_ref(), &payload).await {
        Ok(()) => {
            state.last_success_at = Some(Utc::now());
        }
        Err(err) => enqueue_payload(config, &mut state, payload, err.to_string())?,
    }
    state.last_attempt_at = Some(Utc::now());
    save_outbox(store, &state)?;
    Ok(summary_from_state(&state))
}

pub async fn flush_outbox(
    config: &SentinelConfig,
    store: &SqliteStore,
) -> SentinelResult<PanelOutboxSummary> {
    let v2_creds = load_v2_credentials(config, store)?;
    if !config.panel.enabled && v2_creds.is_none() {
        return Err(SentinelError::Config(
            "panel.enabled must be true or node must be enrolled before flushing panel outbox"
                .to_string(),
        ));
    }
    let mut state = load_outbox(store)?;
    retry_outbox(config, v2_creds.as_ref(), &mut state, None).await;
    save_outbox(store, &state)?;
    Ok(summary_from_state(&state))
}

pub fn outbox_summary(store: &SqliteStore) -> SentinelResult<PanelOutboxSummary> {
    let state = load_outbox(store)?;
    Ok(summary_from_state(&state))
}

fn build_scan_payload(
    config: &SentinelConfig,
    store: &SqliteStore,
    report: &ScanReport,
    incidents: &[Incident],
) -> SentinelResult<PanelEnvelope> {
    let block_entries = active_blocks(config, store)?;
    let probe_sources = panel_probe_sources(config, &report.findings, &block_entries);
    let findings = report
        .findings
        .iter()
        .filter(|finding| finding.severity.meets(config.panel.min_severity))
        .take(config.panel.batch_size)
        .map(|finding| panel_finding(config, finding))
        .collect::<Vec<_>>();
    let incidents = incidents
        .iter()
        .filter(|incident| incident.severity.meets(config.panel.min_severity))
        .take(config.panel.batch_size)
        .map(|incident| panel_incident(config, incident))
        .collect::<Vec<_>>();
    let baseline_drifts = baseline_drifts_from_findings(config, &report.findings);
    let active_blocks = block_entries
        .into_iter()
        .map(|block| panel_active_block(config, block))
        .collect::<Vec<_>>();
    let scan = PanelScanSummary {
        finished_at: Utc::now(),
        raw_events: report.raw_event_count,
        diff_events: report.diff_event_count,
        findings: report.finding_count,
        incidents: report.incident_count,
        suppressed_duplicates: report.suppressed_duplicate_count,
        maintenance_suppressed: report.maintenance_suppressed_count,
        active_response_applied: report.active_response_applied_count,
        active_response_failed: report.active_response_failed_count,
        collector_errors: report.collector_errors.len(),
        stage_durations_ms: report.stage_durations_ms.clone(),
        event_count_by_source: report.event_count_by_source.clone(),
    };
    limited_payload(
        config,
        panel_envelope(
            config,
            store,
            PanelEnvelopeParts {
                scan,
                findings,
                incidents,
                baseline_drifts,
                active_blocks,
                probe_sources,
            },
        )?,
    )
}

fn build_snapshot_payload(
    config: &SentinelConfig,
    store: &SqliteStore,
) -> SentinelResult<PanelEnvelope> {
    let stored_findings = store.list_findings(config.panel.batch_size)?;
    let block_entries = active_blocks(config, store)?;
    let probe_sources = panel_probe_sources(config, &stored_findings, &block_entries);
    let findings = stored_findings
        .into_iter()
        .filter(|finding| finding.severity.meets(config.panel.min_severity))
        .map(|finding| panel_finding(config, &finding))
        .collect::<Vec<_>>();
    let incidents = list_incidents(store, config.panel.batch_size)?
        .into_iter()
        .filter(|incident| incident.severity.meets(config.panel.min_severity))
        .map(|incident| panel_incident(config, &incident))
        .collect::<Vec<_>>();
    let baseline_drifts = baseline_drifts_from_panel_findings(&findings);
    let active_blocks = block_entries
        .into_iter()
        .map(|block| panel_active_block(config, block))
        .collect::<Vec<_>>();
    let scan = PanelScanSummary {
        finished_at: Utc::now(),
        raw_events: 0,
        diff_events: 0,
        findings: findings.len(),
        incidents: incidents.len(),
        suppressed_duplicates: 0,
        maintenance_suppressed: 0,
        active_response_applied: 0,
        active_response_failed: 0,
        collector_errors: 0,
        stage_durations_ms: BTreeMap::new(),
        event_count_by_source: BTreeMap::new(),
    };
    limited_payload(
        config,
        panel_envelope(
            config,
            store,
            PanelEnvelopeParts {
                scan,
                findings,
                incidents,
                baseline_drifts,
                active_blocks,
                probe_sources,
            },
        )?,
    )
}

fn panel_envelope(
    config: &SentinelConfig,
    store: &SqliteStore,
    parts: PanelEnvelopeParts,
) -> SentinelResult<PanelEnvelope> {
    Ok(PanelEnvelope {
        schema_version: PANEL_SCHEMA_VERSION,
        message_id: Uuid::new_v4().to_string(),
        sent_at: Utc::now(),
        node: node_snapshot(config, store)?,
        scan: parts.scan,
        findings: parts.findings,
        incidents: parts.incidents,
        baseline_drifts: parts.baseline_drifts,
        active_blocks: parts.active_blocks,
        probe_sources: parts.probe_sources,
        checks: crate::sca::load_latest_sca_checks(store).unwrap_or_default(),
        live_network: load_latest_live_network(store).unwrap_or_default(),
        live_processes: crate::live_processes::load_latest_live_processes(store)
            .ok()
            .flatten(),
    })
}

const LIVE_NETWORK_RULE_ID: &str = "live_network_latest";
const MAX_LIVE_NETWORK_ITEMS: usize = 160;

/// Extract a bounded, privacy-aware inventory of live listeners and outbound TCP connections.
pub fn build_live_network_items(
    config: &SentinelConfig,
    events: &[RawEvent],
) -> Vec<LiveNetworkItem> {
    let mask_ips = config.privacy.mask_ip;
    let mut seen = BTreeSet::new();
    let mut items = Vec::new();

    for event in events {
        let direction = match event.kind.as_str() {
            "listening_socket" => "listening",
            "outbound_connection" => "outbound",
            _ => continue,
        };
        let protocol = event
            .field("protocol")
            .unwrap_or("tcp")
            .trim()
            .to_ascii_lowercase();
        let raw_local = event.field("local_addr").unwrap_or("").trim();
        let local_port = event
            .field("local_port")
            .and_then(|v| v.trim().parse::<u16>().ok())
            .unwrap_or(0);
        let raw_remote = event.field("remote_addr").unwrap_or("").trim();
        let remote_port = event
            .field("remote_port")
            .and_then(|v| v.trim().parse::<u16>().ok())
            .unwrap_or(0);
        let socket_state = event
            .field("socket_state")
            .unwrap_or(if direction == "listening" {
                "listen"
            } else {
                "established"
            })
            .trim()
            .to_ascii_lowercase();
        let process_name = event
            .field("process_name")
            .unwrap_or("unknown")
            .trim()
            .to_string();
        let executable = event.field("executable").unwrap_or("").trim().to_string();
        let pid = event.field("pid").unwrap_or("").trim().to_string();

        let scope = if direction == "outbound" {
            let parsed_remote = raw_remote.parse::<IpAddr>().ok();
            if event.field("remote_mesh") == Some("true")
                || parsed_remote.is_some_and(sentinel_core::control_plane::is_tailscale_or_mesh_ip)
            {
                "mesh"
            } else if event.field("remote_public") == Some("true")
                || parsed_remote.is_some_and(is_public_remote_ip)
            {
                "public"
            } else if parsed_remote.is_some_and(|ip| ip.is_loopback()) {
                "loopback"
            } else {
                "internal"
            }
        } else {
            let parsed_local = raw_local.parse::<IpAddr>().ok();
            if parsed_local.is_some_and(sentinel_core::control_plane::is_tailscale_or_mesh_ip) {
                "mesh"
            } else if matches!(raw_local, "0.0.0.0" | "::" | "[::]" | "::ffff:0.0.0.0")
                || parsed_local.is_some_and(is_public_remote_ip)
            {
                "public"
            } else if parsed_local.is_some_and(|ip| ip.is_loopback()) {
                "loopback"
            } else {
                "internal"
            }
        }
        .to_string();

        let local_addr = if mask_ips && !raw_local.is_empty() && !is_generic_bind_addr(raw_local) {
            remove_ip(raw_local)
        } else {
            raw_local.to_string()
        };
        let remote_addr = if mask_ips && !raw_remote.is_empty() && !is_generic_bind_addr(raw_remote)
        {
            remove_ip(raw_remote)
        } else {
            raw_remote.to_string()
        };

        let key = (
            direction.to_string(),
            protocol.clone(),
            local_addr.clone(),
            local_port,
            remote_addr.clone(),
            remote_port,
            process_name.clone(),
        );
        if !seen.insert(key) {
            continue;
        }
        items.push(LiveNetworkItem {
            direction: direction.to_string(),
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
        });
    }

    items.sort_by_key(|item| {
        let priority = match (
            item.direction.as_str(),
            item.socket_state.as_str(),
            item.scope.as_str(),
        ) {
            ("outbound", "syn_sent", "public" | "mesh") => 0_u8,
            ("outbound", _, "mesh") => 1,
            ("outbound", _, "public") => 2,
            ("listening", _, "mesh") => 3,
            ("listening", _, "public") => 4,
            ("outbound", _, _) => 5,
            _ => 6,
        };
        (
            priority,
            item.local_port,
            item.remote_port,
            item.process_name.clone(),
        )
    });
    items.truncate(MAX_LIVE_NETWORK_ITEMS);
    items
}

fn live_network_mem_cache()
-> &'static std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, Vec<LiveNetworkItem>>> {
    use std::sync::{Mutex, OnceLock};
    static CACHE: OnceLock<Mutex<std::collections::HashMap<std::path::PathBuf, Vec<LiveNetworkItem>>>> =
        OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

pub fn save_latest_live_network(
    store: &SqliteStore,
    config: &SentinelConfig,
    events: &[RawEvent],
) -> SentinelResult<()> {
    let items = build_live_network_items(config, events);
    if let Ok(mut map) = live_network_mem_cache().lock() {
        map.insert(store.path().to_path_buf(), items);
    }
    Ok(())
}

fn is_generic_bind_addr(addr: &str) -> bool {
    matches!(
        addr.trim(),
        "0.0.0.0" | "::" | "[::]" | "::ffff:0.0.0.0" | "127.0.0.1" | "::1" | "[::1]"
    )
}

pub fn load_latest_live_network(store: &SqliteStore) -> SentinelResult<Vec<LiveNetworkItem>> {
    if let Ok(map) = live_network_mem_cache().lock() {
        if let Some(items) = map.get(store.path()) {
            return Ok(items.clone());
        }
    }
    store
        .load_rule_state::<Vec<LiveNetworkItem>>(LIVE_NETWORK_RULE_ID)
        .map(|opt| opt.unwrap_or_default())
}

fn node_snapshot(
    config: &SentinelConfig,
    store: &SqliteStore,
) -> SentinelResult<PanelNodeSnapshot> {
    let node_name = panel_node_name(config);
    let mut metrics = collect_node_metrics(store).ok();
    if let Some(metrics) = metrics.as_mut() {
        enrich_node_metrics(config, store, metrics);
    }
    Ok(PanelNodeSnapshot {
        node_id: node_name.clone(),
        node_name,
        host_id: String::new(),
        hostname: panel_hostname(config).unwrap_or_default(),
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        privacy_mode: config.panel.privacy_mode.clone(),
        enabled_features: enabled_features(config),
        storage: store.stats().ok(),
        metrics,
    })
}

fn should_send_scan_payload(
    config: &SentinelConfig,
    state: &PanelOutboxState,
    report: &ScanReport,
) -> bool {
    let has_security_items = report
        .findings
        .iter()
        .any(|finding| finding.severity.meets(config.panel.min_severity))
        || report.active_response_applied_count > 0
        || report.active_response_failed_count > 0
        || report.incident_count > 0;
    if has_security_items {
        return true;
    }
    let Some(last_success_at) = state.last_success_at else {
        return true;
    };
    let elapsed = Utc::now().signed_duration_since(last_success_at);
    elapsed >= ChronoDuration::seconds(duration_seconds(config.panel.push_interval_seconds))
}

async fn retry_outbox(
    config: &SentinelConfig,
    v2_creds: Option<&PanelV2Credentials>,
    state: &mut PanelOutboxState,
    max_successful_retries: Option<usize>,
) {
    let mut retained = Vec::new();
    let mut sent = 0usize;
    for mut item in state.items.drain(..) {
        if max_successful_retries.map_or(true, |limit| sent < limit) {
            match serde_json::from_str::<PanelEnvelope>(&item.payload_json)
                .map_err(|err| SentinelError::Notify(err.to_string()))
                .map(|payload| sanitize_panel_envelope(config, payload))
                .and_then(|payload| validate_payload_size(config, &payload).map(|_| payload))
            {
                Ok(payload) => match send_envelope(config, v2_creds, &payload).await {
                    Ok(_) => {
                        sent += 1;
                        state.last_success_at = Some(Utc::now());
                        continue;
                    }
                    Err(err) => {
                        item.attempts = item.attempts.saturating_add(1);
                        item.last_error = err.to_string();
                    }
                },
                Err(err) => {
                    item.attempts = item.attempts.saturating_add(1);
                    item.last_error = err.to_string();
                }
            }
        }
        retained.push(item);
    }
    state.items = retained;
}

async fn send_envelope(
    config: &SentinelConfig,
    v2_creds: Option<&PanelV2Credentials>,
    payload: &PanelEnvelope,
) -> SentinelResult<()> {
    if let Some(creds) = v2_creds {
        return send_v2_envelope(config, creds, payload).await;
    }
    send_v1_envelope(config, payload).await
}

async fn send_v2_envelope(
    config: &SentinelConfig,
    creds: &PanelV2Credentials,
    payload: &PanelEnvelope,
) -> SentinelResult<()> {
    let base_url = if creds.panel_base_url.trim().is_empty() {
        normalize_panel_base_url(config.panel.url.trim(), false)?
    } else {
        creds.panel_base_url.trim_end_matches('/').to_string()
    };
    let client = build_panel_http_client(config.panel.request_timeout_seconds, &base_url)?;

    let ctl = crate::control::load_control_auth_snapshot(config);
    let anti_lockout = crate::anti_lockout::collect_protected_entries_for_config(config);
    let heartbeat = serde_json::json!({
        "node_id": creds.node_id,
        "agent_version": payload.node.agent_version,
        "privacy_mode": payload.node.privacy_mode,
        "sent_at": payload.sent_at,
        "enabled_features": payload.node.enabled_features,
        "capabilities": {
            "active_response_enabled": config.active_response.enabled,
            "defense_level": config.active_response.effective_defense_level().as_str(),
            "resource_profile": config.agent.resource_profile,
            "firewall_backend": config.active_response.firewall_backend,
            "sca": true,
            "host_killchain_enabled": config.incidents.host_killchain_enabled,
            "agent_binary_blake3": crate::forensics::current_agent_binary_blake3(),
            "remote_control_enabled": ctl.enabled,
            "remote_control_max_ban_seconds": ctl.max_ban_seconds,
            "remote_control_rescue_ips": ctl.rescue_ips,
            "anti_lockout": anti_lockout.summary_json(),
            "host_control": crate::remediate::collect_host_control_snapshot(config, std::path::Path::new("/")),
            "posture_inventory": collect_posture_inventory(),
            "os_packages": collect_os_packages_snapshot_cached(),
            "local_brain": crate::local_brain::collect_local_brain_status_json(config),
            "threat_intel_bundle": crate::threat_intel::collect_threat_intel_status_json(config),
            "quarantine": crate::local_brain::collect_quarantine_summary_json(config),
        },
        "os_info": {
            "os": std::env::consts::OS,
            "arch": canonical_host_arch(),
            "hostname": payload.node.hostname,
            "os_pretty_name": payload.node.metrics.as_ref().and_then(|m| m.os_pretty_name.clone()),
            "binary_sha256": current_binary_sha256(),
            "self_upgrade_writable": current_exe_dir_writable(),
        },
        "metrics": payload.node.metrics,
        "storage": payload.node.storage,
        "scan": payload.scan,
        "live_network": payload.live_network,
        "live_processes": payload.live_processes,
    });
    let hb_bytes =
        serde_json::to_vec(&heartbeat).map_err(|err| SentinelError::Notify(err.to_string()))?;
    send_v2_signed(&client, &base_url, PANEL_V2_HEARTBEAT_PATH, creds, hb_bytes).await?;

    let events = build_v2_events(payload);
    let checks = build_v2_checks(payload);
    let blocks = build_v2_blocks(payload);
    if !events.is_empty() || !blocks.is_empty() || !checks.is_empty() {
        let chunks: Vec<&[serde_json::Value]> = if events.is_empty() {
            vec![&[]]
        } else {
            events.chunks(PANEL_V2_EVENT_BATCH_LIMIT).collect()
        };
        for (idx, chunk) in chunks.into_iter().enumerate() {
            let batch = serde_json::json!({
                "node_id": creds.node_id,
                "events": chunk,
                "checks": if idx == 0 { &checks[..] } else { &[] },
                "blocks": if idx == 0 { &blocks[..] } else { &[] },
            });
            let batch_bytes =
                serde_json::to_vec(&batch).map_err(|err| SentinelError::Notify(err.to_string()))?;
            if batch_bytes.len() > config.panel.max_payload_bytes {
                return Err(SentinelError::Notify(format!(
                    "v2 panel event batch exceeds panel.max_payload_bytes: {} > {}",
                    batch_bytes.len(),
                    config.panel.max_payload_bytes
                )));
            }
            send_v2_signed(&client, &base_url, PANEL_V2_EVENTS_PATH, creds, batch_bytes).await?;
        }
    }
    debug!("panel v2 heartbeat and events delivered");
    Ok(())
}

fn build_v2_events(payload: &PanelEnvelope) -> Vec<serde_json::Value> {
    let mut items = Vec::with_capacity(payload.findings.len() + payload.baseline_drifts.len());
    for finding in &payload.findings {
        items.push(serde_json::json!({
            "event_id": finding.id,
            "kind": "finding",
            "observed_at": finding.timestamp,
            "rule_id": finding.rule_id,
            "title": finding.title,
            "severity": finding.severity.to_string(),
            "confidence": finding.confidence,
            "category": finding.category,
            "summary": finding.subject,
            "evidence": finding.evidence,
            "impact": finding.impact,
            "recommendations": finding.recommendations,
            "dedup_key": finding.dedup_key,
        }));
    }
    for drift in &payload.baseline_drifts {
        let reasons_joined = drift.reasons.join("; ");
        items.push(serde_json::json!({
            "event_id": drift.finding_id,
            "kind": "baseline_drift",
            "observed_at": drift.timestamp,
            "rule_id": drift.rule_id,
            "title": drift.rule_id,
            "severity": drift.severity.to_string(),
            "confidence": "medium",
            "category": drift.category,
            "summary": drift.subject,
            "tier": drift.tier,
            "evidence": if reasons_joined.is_empty() {
                Vec::<serde_json::Value>::new()
            } else {
                vec![serde_json::json!({ "key": "reasons", "value": reasons_joined })]
            },
        }));
    }
    items
}

fn build_v2_checks(payload: &PanelEnvelope) -> Vec<serde_json::Value> {
    payload
        .checks
        .iter()
        .map(|chk| {
            serde_json::json!({
                "check_id": chk.check_id,
                "title": chk.title,
                "category": chk.category,
                "severity": chk.severity,
                "status": chk.status.as_str(),
                "evidence_summary": chk.evidence_summary,
                "rationale": chk.rationale,
                "remediation": chk.remediation,
                "business_impact": chk.business_impact,
                "verification": chk.verification,
                "rule_version": chk.rule_version,
                "applicable_distros": chk.applicable_distros,
                "checked_at": chk.checked_at,
            })
        })
        .collect()
}

fn build_v2_blocks(payload: &PanelEnvelope) -> Vec<serde_json::Value> {
    payload
        .active_blocks
        .iter()
        .map(|blk| {
            serde_json::json!({
                "id": format!("{}:{}", blk.ip, blk.rule_id),
                "ip": blk.ip,
                "rule_id": blk.rule_id,
                "finding_id": blk.finding_id,
                "reason": blk.reason,
                "backend": blk.backend,
                "blocked_at": blk.blocked_at,
                "expires_at": blk.expires_at,
                "expired": blk.expired,
                "firewall_present": blk.firewall_present,
            })
        })
        .collect()
}

async fn send_v2_signed_response(
    client: &reqwest::Client,
    base_url: &str,
    method: &str,
    path: &str,
    creds: &PanelV2Credentials,
    body_bytes: Vec<u8>,
    accept: &str,
) -> SentinelResult<reqwest::Response> {
    let ts = Utc::now().timestamp();
    let nonce = panel_header_nonce(&creds.node_id, &Uuid::new_v4().to_string());
    let body_hash = panel_body_sha256_hex(&body_bytes);
    let sig = panel_v2_signature_hex(
        &creds.node_secret,
        method,
        path,
        ts,
        &nonce,
        &body_hash,
        &creds.node_id,
    );
    let url = format!("{base_url}{path}");
    let builder = match method {
        "GET" => client.get(&url),
        _ => client.post(&url),
    };
    builder
        .header("content-type", "application/json")
        .header(
            reqwest::header::USER_AGENT,
            format!("liteguard-agent/{}", env!("CARGO_PKG_VERSION")),
        )
        .header(reqwest::header::ACCEPT, accept)
        .header("x-liteguard-node-id", creds.node_id.as_str())
        .header("x-liteguard-key-id", creds.key_id.as_str())
        .header("x-liteguard-timestamp", ts.to_string())
        .header("x-liteguard-nonce", nonce)
        .header("x-liteguard-body-sha256", body_hash)
        .header("x-liteguard-signature", sig)
        .body(body_bytes)
        .send()
        .await
        .map_err(|err| SentinelError::Notify(err.to_string()))
}

pub(crate) async fn send_v2_signed_request(
    client: &reqwest::Client,
    base_url: &str,
    method: &str,
    path: &str,
    creds: &PanelV2Credentials,
    body_bytes: Vec<u8>,
) -> SentinelResult<(reqwest::StatusCode, String)> {
    let response = send_v2_signed_response(
        client,
        base_url,
        method,
        path,
        creds,
        body_bytes,
        "application/json",
    )
    .await?;
    let status = response.status();
    let text = response.text().await.unwrap_or_default();
    Ok((status, text))
}

pub(crate) async fn send_v2_signed_bytes(
    client: &reqwest::Client,
    base_url: &str,
    method: &str,
    path: &str,
    creds: &PanelV2Credentials,
    body_bytes: Vec<u8>,
) -> SentinelResult<(reqwest::StatusCode, Vec<u8>)> {
    let response = send_v2_signed_response(
        client,
        base_url,
        method,
        path,
        creds,
        body_bytes,
        "application/octet-stream, application/json",
    )
    .await?;
    let status = response.status();
    if status.is_redirection() {
        return Err(SentinelError::Notify(format!(
            "refused unexpected HTTP redirect ({status}) from panel binary download"
        )));
    }
    if let Some(len) = response.content_length() {
        if len > MAX_AGENT_SIGNED_DOWNLOAD_BYTES {
            return Err(SentinelError::Config(format!(
                "panel binary download content-length {len} exceeds {} byte safety cap",
                MAX_AGENT_SIGNED_DOWNLOAD_BYTES
            )));
        }
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|err| SentinelError::Notify(err.to_string()))?
        .to_vec();
    Ok((status, bytes))
}

async fn send_v2_signed(
    client: &reqwest::Client,
    base_url: &str,
    path: &str,
    creds: &PanelV2Credentials,
    body_bytes: Vec<u8>,
) -> SentinelResult<()> {
    let mut last_err = None;
    for attempt in 0..2 {
        match send_v2_signed_request(client, base_url, "POST", path, creds, body_bytes.clone())
            .await
        {
            Ok((status, _body)) if status.is_success() => return Ok(()),
            Ok((status, body)) => {
                let transient = status.is_server_error()
                    || status == reqwest::StatusCode::REQUEST_TIMEOUT
                    || status == reqwest::StatusCode::TOO_MANY_REQUESTS;
                let err = SentinelError::Notify(format!(
                    "panel v2 {} returned HTTP {}{}",
                    path,
                    status,
                    panel_error_detail(&body)
                ));
                if !transient || attempt == 1 {
                    return Err(err);
                }
                last_err = Some(err);
            }
            Err(err) => {
                if attempt == 1 {
                    return Err(err);
                }
                last_err = Some(err);
            }
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
    Err(last_err.unwrap_or_else(|| SentinelError::Notify("panel v2 request failed".to_string())))
}

/// Send an ultra-lightweight (~200 bytes) keepalive heartbeat decoupled from heavy security scans.
/// Retries twice quickly (3s, 6s) on transient packet loss / timeouts to prevent false offline alerts.
pub async fn send_lightweight_keepalive(
    config: &SentinelConfig,
    store: &SqliteStore,
) -> SentinelResult<bool> {
    let Some(creds) = load_v2_credentials(config, store)? else {
        return Ok(false);
    };
    let base_url = if creds.panel_base_url.trim().is_empty() {
        normalize_panel_base_url(config.panel.url.trim(), false)?
    } else {
        creds.panel_base_url.trim_end_matches('/').to_string()
    };
    let client = build_panel_http_client(
        config.panel.request_timeout_seconds.clamp(5, 12),
        &base_url,
    )?;

    let retry_delays_secs = [3_u64, 6_u64];
    for attempt in 0..=retry_delays_secs.len() {
        let keepalive_body = serde_json::json!({
            "node_id": creds.node_id,
            "agent_version": env!("CARGO_PKG_VERSION"),
            "privacy_mode": config.panel.privacy_mode,
            "keepalive": true,
            "sent_at": Utc::now(),
        });
        let hb_bytes = serde_json::to_vec(&keepalive_body)
            .map_err(|err| SentinelError::Notify(err.to_string()))?;
        match send_v2_signed_request(
            &client,
            &base_url,
            "POST",
            PANEL_V2_HEARTBEAT_PATH,
            &creds,
            hb_bytes,
        )
        .await
        {
            Ok((status, _)) if status.is_success() => {
                debug!("lightweight keepalive heartbeat delivered");
                return Ok(true);
            }
            Ok((status, body)) => {
                let transient = status.is_server_error()
                    || status == reqwest::StatusCode::REQUEST_TIMEOUT
                    || status == reqwest::StatusCode::TOO_MANY_REQUESTS;
                if !transient || attempt >= retry_delays_secs.len() {
                    return Err(SentinelError::Notify(format!(
                        "keepalive heartbeat returned HTTP {}{}",
                        status,
                        panel_error_detail(&body)
                    )));
                }
            }
            Err(err) => {
                if attempt >= retry_delays_secs.len() {
                    return Err(err);
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(retry_delays_secs[attempt])).await;
    }
    Ok(false)
}

async fn send_v1_envelope(config: &SentinelConfig, payload: &PanelEnvelope) -> SentinelResult<()> {
    let body = panel_transport_body(payload)?;
    if body.len() > config.panel.max_payload_bytes {
        return Err(SentinelError::Notify(format!(
            "panel payload exceeds panel.max_payload_bytes: {} > {}",
            body.len(),
            config.panel.max_payload_bytes
        )));
    }
    let node_name = payload.node.node_name.trim();
    if node_name.is_empty() {
        return Err(SentinelError::Notify(
            "panel node_name cannot be empty".to_string(),
        ));
    }
    let signed = sign_request(
        "POST",
        PANEL_INGEST_PATH,
        &body,
        &config.panel.secret,
        node_name,
    )?;
    let client = build_panel_http_client(
        config.panel.request_timeout_seconds,
        config.panel.url.trim(),
    )?;
    let response = client
        .post(config.panel.url.trim())
        .header("content-type", "application/json")
        .header(
            reqwest::header::USER_AGENT,
            format!("vps-sentinel-agent/{}", env!("CARGO_PKG_VERSION")),
        )
        .header(reqwest::header::ACCEPT, "application/json")
        .header("x-vps-sentinel-payload-encoding", PANEL_TRANSPORT_ENCODING)
        .header("x-vps-sentinel-node-name", node_name)
        .header("x-vps-sentinel-timestamp", signed.timestamp.to_string())
        .header("x-vps-sentinel-nonce", signed.nonce)
        .header("x-vps-sentinel-body-sha256", signed.body_hash)
        .header("x-vps-sentinel-signature", signed.signature)
        .body(body)
        .send()
        .await
        .map_err(|err| SentinelError::Notify(err.to_string()))?;
    let status = response.status();
    if !status.is_success() {
        let body = response.text().await.unwrap_or_default();
        let detail = panel_error_detail(&body);
        return Err(SentinelError::Notify(format!(
            "panel returned HTTP {}{}",
            status, detail
        )));
    }
    debug!("panel payload delivered");
    Ok(())
}

fn credentials_file_path(config: &SentinelConfig) -> PathBuf {
    config
        .storage
        .path
        .parent()
        .map(|parent| parent.join(PANEL_V2_CREDENTIALS_FILENAME))
        .unwrap_or_else(|| PathBuf::from(PANEL_V2_CREDENTIALS_FILENAME))
}

pub(crate) fn load_v2_credentials(
    config: &SentinelConfig,
    store: &SqliteStore,
) -> SentinelResult<Option<PanelV2Credentials>> {
    if let Some(creds) = store.load_rule_state::<PanelV2Credentials>(PANEL_V2_CREDS_RULE_ID)? {
        if !creds.node_id.trim().is_empty() && !creds.node_secret.trim().is_empty() {
            return Ok(Some(creds));
        }
    }
    let path = credentials_file_path(config);
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&path).map_err(|err| {
        SentinelError::Config(format!(
            "failed to read panel credentials {}: {err}",
            path.display()
        ))
    })?;
    let creds: PanelV2Credentials = serde_json::from_str(&raw).map_err(|err| {
        SentinelError::Config(format!(
            "invalid panel credentials JSON {}: {err}",
            path.display()
        ))
    })?;
    if creds.node_id.trim().is_empty() || creds.node_secret.trim().is_empty() {
        return Ok(None);
    }
    let _ = store.save_rule_state(PANEL_V2_CREDS_RULE_ID, &creds);
    Ok(Some(creds))
}

fn save_v2_credentials(
    config: &SentinelConfig,
    store: &SqliteStore,
    creds: &PanelV2Credentials,
) -> SentinelResult<()> {
    store.save_rule_state(PANEL_V2_CREDS_RULE_ID, creds)?;
    let path = credentials_file_path(config);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| {
            SentinelError::Config(format!(
                "failed to create panel credentials directory {}: {err}",
                parent.display()
            ))
        })?;
    }
    let json = serde_json::to_string_pretty(creds)
        .map_err(|err| SentinelError::Config(err.to_string()))?;
    fs::write(&path, json).map_err(|err| {
        SentinelError::Config(format!(
            "failed to write panel credentials {}: {err}",
            path.display()
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub(crate) fn normalize_panel_base_url(
    raw: &str,
    allow_insecure_http: bool,
) -> SentinelResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SentinelError::Config(
            "panel URL cannot be empty".to_string(),
        ));
    }
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|err| SentinelError::Config(format!("invalid panel URL {trimmed}: {err}")))?;
    let host = parsed.host_str().unwrap_or("");
    let is_loopback_host =
        host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]";
    match parsed.scheme() {
        "https" => {}
        "http" if allow_insecure_http || is_loopback_host => {}
        "http" => {
            return Err(SentinelError::Config(
                "remote panel URL must use https:// (pass --allow-insecure-http only for isolated testing)"
                    .to_string(),
            ));
        }
        other => {
            return Err(SentinelError::Config(format!(
                "unsupported panel URL scheme: {other}"
            )));
        }
    }
    let mut normalized = format!(
        "{}://{}{}",
        parsed.scheme(),
        parsed.host_str().unwrap_or(""),
        parsed.port().map(|p| format!(":{p}")).unwrap_or_default()
    );
    let path = parsed.path().trim_end_matches('/');
    let stripped = path
        .strip_suffix("/api/v1/ingest")
        .or_else(|| path.strip_suffix("/api/v2/agent/enroll"))
        .or_else(|| path.strip_suffix("/api/v2/agent/heartbeat"))
        .or_else(|| path.strip_suffix("/api/v2/agent/events"))
        .unwrap_or(path)
        .trim_end_matches('/');
    if !stripped.is_empty() && stripped != "/" {
        normalized.push_str(stripped);
    }
    Ok(normalized)
}

fn effective_enroll_hostname(config: &SentinelConfig) -> String {
    if let Some(name) = panel_hostname(config) {
        return name;
    }
    if let Ok(env_host) = std::env::var("HOSTNAME").or_else(|_| std::env::var("COMPUTERNAME")) {
        if let Some(clean) = safe_hostname(&env_host) {
            return clean;
        }
    }
    "liteguard-node".to_string()
}

fn panel_error_detail(body: &str) -> String {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(body) else {
        return String::new();
    };
    let detail = value
        .get("detail")
        .and_then(|item| item.as_str())
        .or_else(|| value.get("error").and_then(|item| item.as_str()))
        .unwrap_or("")
        .trim();
    if detail.is_empty() {
        String::new()
    } else {
        format!(" ({detail})")
    }
}

fn sign_request(
    method: &str,
    path: &str,
    body: &[u8],
    secret: &str,
    node_name: &str,
) -> SentinelResult<SignedRequest> {
    let timestamp = Utc::now().timestamp();
    let nonce = panel_header_nonce(node_name, &Uuid::new_v4().to_string());
    let body_hash = panel_body_sha256_hex(body);
    let signature = panel_signature_hex(secret, method, path, timestamp, &nonce, &body_hash);
    Ok(SignedRequest {
        timestamp,
        nonce,
        body_hash,
        signature,
    })
}

fn enqueue_payload(
    config: &SentinelConfig,
    state: &mut PanelOutboxState,
    payload: PanelEnvelope,
    error: String,
) -> SentinelResult<()> {
    let payload = sanitize_panel_envelope(config, payload);
    let payload_json =
        serde_json::to_string(&payload).map_err(|err| SentinelError::Notify(err.to_string()))?;
    state.items.push(PanelOutboxItem {
        id: payload.message_id,
        created_at: Utc::now(),
        attempts: 1,
        last_error: error,
        payload_json,
    });
    if state.items.len() > config.panel.outbox_max_items {
        let remove_count = state.items.len() - config.panel.outbox_max_items;
        state.items.drain(0..remove_count);
    }
    Ok(())
}

fn load_outbox(store: &SqliteStore) -> SentinelResult<PanelOutboxState> {
    store
        .load_rule_state::<PanelOutboxState>(PANEL_OUTBOX_RULE_ID)
        .map(|state| state.unwrap_or_default())
}

fn save_outbox(store: &SqliteStore, state: &PanelOutboxState) -> SentinelResult<()> {
    store.save_rule_state(PANEL_OUTBOX_RULE_ID, state)
}

fn summary_from_state(state: &PanelOutboxState) -> PanelOutboxSummary {
    PanelOutboxSummary {
        pending: state.items.len(),
        oldest_created_at: state.items.first().map(|item| item.created_at),
        newest_created_at: state.items.last().map(|item| item.created_at),
        last_success_at: state.last_success_at,
        last_attempt_at: state.last_attempt_at,
    }
}

fn active_blocks(config: &SentinelConfig, store: &SqliteStore) -> SentinelResult<Vec<BlockEntry>> {
    let mut blocks = list_active_blocks(config, store, false)?;
    sort_panel_active_blocks(&mut blocks);
    blocks.truncate(config.panel.batch_size);
    Ok(blocks)
}

fn sort_panel_active_blocks(blocks: &mut [BlockEntry]) {
    blocks.sort_by(|left, right| {
        panel_active_block_weight(right)
            .cmp(&panel_active_block_weight(left))
            .then_with(|| right.blocked_at.cmp(&left.blocked_at))
            .then_with(|| left.ip.cmp(&right.ip))
    });
}

fn panel_active_block_weight(block: &BlockEntry) -> u8 {
    if block.expires_at.is_none() {
        3
    } else if !block.expired {
        2
    } else {
        1
    }
}

fn panel_active_block(config: &SentinelConfig, block: BlockEntry) -> PanelActiveBlock {
    PanelActiveBlock {
        ip: block.ip,
        rule_id: block.rule_id,
        finding_id: block.finding_id,
        reason: redact_text(config, &block.reason),
        backend: block.backend,
        blocked_at: block.blocked_at,
        expires_at: block.expires_at,
        expired: block.expired,
        firewall_present: block.firewall_present,
    }
}

#[derive(Debug)]
struct ProbeSourceAggregate {
    ip: IpAddr,
    first_seen: DateTime<Utc>,
    last_seen: DateTime<Utc>,
    seen_count: usize,
    categories: BTreeSet<String>,
    rule_ids: BTreeSet<String>,
    latest_reason: String,
    block_status: String,
    block_reason: String,
}

fn panel_probe_sources(
    config: &SentinelConfig,
    findings: &[Finding],
    blocks: &[BlockEntry],
) -> Vec<PanelProbeSource> {
    let mut sources = BTreeMap::<IpAddr, ProbeSourceAggregate>::new();
    for finding in findings {
        let Some(ip) = finding_source_ip(finding) else {
            continue;
        };
        if !is_public_remote_ip(ip) {
            continue;
        }
        let request_count = evidence_value(&finding.evidence, "request_count")
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(1)
            .max(1);
        let source = sources.entry(ip).or_insert_with(|| ProbeSourceAggregate {
            ip,
            first_seen: finding.timestamp,
            last_seen: finding.timestamp,
            seen_count: 0,
            categories: BTreeSet::new(),
            rule_ids: BTreeSet::new(),
            latest_reason: String::new(),
            block_status: "observed".to_string(),
            block_reason: String::new(),
        });
        if finding.timestamp < source.first_seen {
            source.first_seen = finding.timestamp;
        }
        if finding.timestamp >= source.last_seen {
            source.last_seen = finding.timestamp;
            source.latest_reason = probe_source_reason(finding);
        }
        source.seen_count = source.seen_count.saturating_add(request_count);
        source.categories.insert(finding.category.to_string());
        source.rule_ids.insert(finding.rule_id.clone());
    }

    for block in blocks {
        let Ok(ip) = block.ip.parse::<IpAddr>() else {
            continue;
        };
        if !is_public_remote_ip(ip) {
            continue;
        }
        let source = sources.entry(ip).or_insert_with(|| ProbeSourceAggregate {
            ip,
            first_seen: block.blocked_at,
            last_seen: block.blocked_at,
            seen_count: 1,
            categories: BTreeSet::new(),
            rule_ids: BTreeSet::new(),
            latest_reason: redact_text(config, &block.reason),
            block_status: String::new(),
            block_reason: String::new(),
        });
        source.rule_ids.insert(block.rule_id.clone());
        if let Some(category) = probe_source_category_from_rule(&block.rule_id) {
            source.categories.insert(category.to_string());
        }
        if block.blocked_at < source.first_seen {
            source.first_seen = block.blocked_at;
        }
        if block.blocked_at > source.last_seen {
            source.last_seen = block.blocked_at;
        }
        source.block_status = if block.expires_at.is_none() {
            "permanent_block".to_string()
        } else if block.expired {
            "expired".to_string()
        } else {
            "blocked".to_string()
        };
        source.block_reason = redact_text(config, &block.reason);
    }

    let mut ip_intel_catalog = IpIntelCatalog::load(config);
    let mut lookup_sources = sources.values().collect::<Vec<_>>();
    lookup_sources.sort_by(|left, right| {
        probe_source_lookup_weight(right)
            .cmp(&probe_source_lookup_weight(left))
            .then_with(|| right.last_seen.cmp(&left.last_seen))
            .then_with(|| right.seen_count.cmp(&left.seen_count))
            .then_with(|| left.ip.cmp(&right.ip))
    });
    ip_intel_catalog.extend_remote(config, lookup_sources.into_iter().map(|source| source.ip));

    let mut items = sources
        .into_values()
        .map(|source| {
            let intel = ip_intel(source.ip, &ip_intel_catalog);
            PanelProbeSource {
                source_ip: source.ip.to_string(),
                ip_version: intel.ip_version,
                network_prefix: intel.network_prefix,
                country: intel.country,
                asn: intel.asn,
                organization: intel.organization,
                first_seen: source.first_seen,
                last_seen: source.last_seen,
                seen_count: source.seen_count,
                categories: source.categories.into_iter().collect(),
                rule_ids: source.rule_ids.into_iter().collect(),
                latest_reason: redact_text(config, &source.latest_reason),
                block_status: if source.block_status.is_empty() {
                    "observed".to_string()
                } else {
                    source.block_status
                },
                block_reason: redact_text(config, &source.block_reason),
            }
        })
        .collect::<Vec<_>>();
    items.sort_by(|left, right| {
        right
            .last_seen
            .cmp(&left.last_seen)
            .then_with(|| right.seen_count.cmp(&left.seen_count))
    });
    items.truncate(config.panel.batch_size);
    items
}

fn probe_source_category_from_rule(rule_id: &str) -> Option<&'static str> {
    let prefix = rule_id.split('-').next()?.to_ascii_uppercase();
    match prefix.as_str() {
        "AUTH" | "SSH" => Some("ssh"),
        "USER" => Some("user"),
        "PRIV" => Some("privilege"),
        "PERSIST" => Some("persistence"),
        "PROC" => Some("process"),
        "NET" | "SERVICE" => Some("network"),
        "FILE" => Some("file_integrity"),
        "WEB" => Some("web"),
        "DOCKER" => Some("docker"),
        "ROOTKIT" => Some("rootkit"),
        "CONFIG" => Some("config_risk"),
        "SYS" | "SYSTEM" => Some("system"),
        _ => None,
    }
}

fn probe_source_lookup_weight(source: &ProbeSourceAggregate) -> u8 {
    let status = source.block_status.to_ascii_lowercase();
    if status.contains("permanent") {
        4
    } else if status.contains("block") || status == "temporary" || status == "blocked" {
        3
    } else if source.seen_count >= 5 {
        2
    } else if !status.is_empty() && status != "observed" && status != "expired" {
        1
    } else {
        0
    }
}

struct ProbeIpIntel {
    ip_version: String,
    network_prefix: String,
    country: String,
    asn: String,
    organization: String,
}

fn ip_intel(ip: IpAddr, catalog: &IpIntelCatalog) -> ProbeIpIntel {
    let mut intel = ProbeIpIntel {
        ip_version: match ip {
            IpAddr::V4(_) => "ipv4".to_string(),
            IpAddr::V6(_) => "ipv6".to_string(),
        },
        network_prefix: network_prefix(ip),
        country: "unknown".to_string(),
        asn: "unknown".to_string(),
        organization: "unknown".to_string(),
    };
    if let Some(match_result) = catalog.lookup(ip) {
        intel.country = match_result.country.clone();
        intel.asn = match_result.asn.clone();
        intel.organization = match_result.organization.clone();
    }
    intel
}

#[derive(Debug, Default)]
struct IpIntelCatalog {
    entries: Vec<IpIntelEntry>,
}

impl IpIntelCatalog {
    fn load(config: &SentinelConfig) -> Self {
        let mut entries = Vec::new();
        for path in &config.panel.ip_intel_paths {
            let Ok(content) = fs::read_to_string(path) else {
                continue;
            };
            for line in content.lines() {
                if entries.len() >= config.panel.ip_intel_max_entries {
                    return Self::new(entries);
                }
                if let Some(entry) = parse_ip_intel_line(line) {
                    entries.push(entry);
                }
            }
        }
        Self::new(entries)
    }

    fn new(mut entries: Vec<IpIntelEntry>) -> Self {
        entries.sort_by_key(|entry| std::cmp::Reverse(entry.prefix));
        Self { entries }
    }

    fn extend_remote(&mut self, config: &SentinelConfig, ips: impl Iterator<Item = IpAddr>) {
        if !config.panel.ip_intel_remote_enabled {
            return;
        }
        let mut seen = BTreeSet::new();
        let lookup_ips = ips
            .filter(|ip| seen.insert(*ip))
            .filter(|ip| self.lookup(*ip).is_none())
            .take(effective_remote_ip_intel_limit(config))
            .collect::<Vec<_>>();
        if lookup_ips.is_empty() {
            return;
        }
        match query_cymru_ip_intel(config, &lookup_ips) {
            Ok(mut remote_entries) => {
                if remote_entries.is_empty() {
                    return;
                }
                let remaining = config
                    .panel
                    .ip_intel_max_entries
                    .saturating_sub(self.entries.len());
                remote_entries.truncate(remaining);
                self.entries.extend(remote_entries);
                self.entries
                    .sort_by_key(|entry| std::cmp::Reverse(entry.prefix));
            }
            Err(err) => {
                debug!(error = %err, "remote IP intelligence lookup failed");
            }
        }
    }

    fn lookup(&self, ip: IpAddr) -> Option<&IpIntelEntry> {
        self.entries
            .iter()
            .find(|entry| ip_in_cidr(ip, entry.network, entry.prefix))
    }
}

fn effective_remote_ip_intel_limit(config: &SentinelConfig) -> usize {
    config
        .panel
        .ip_intel_remote_max_lookups
        .max(config.panel.batch_size)
        .min(config.panel.ip_intel_max_entries)
}

#[derive(Debug)]
struct IpIntelEntry {
    network: IpAddr,
    prefix: u8,
    country: String,
    asn: String,
    organization: String,
}

fn query_cymru_ip_intel(
    config: &SentinelConfig,
    ips: &[IpAddr],
) -> SentinelResult<Vec<IpIntelEntry>> {
    let timeout = Duration::from_millis(config.panel.ip_intel_remote_timeout_ms);
    let endpoint = config.panel.ip_intel_remote_endpoint.trim();
    let mut addrs = endpoint
        .to_socket_addrs()
        .map_err(|err| SentinelError::Command(format!("resolve {endpoint}: {err}")))?;
    let addr = addrs
        .next()
        .ok_or_else(|| SentinelError::Command(format!("resolve {endpoint}: no address")))?;
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|err| SentinelError::Command(format!("connect {endpoint}: {err}")))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|err| SentinelError::Command(format!("set read timeout: {err}")))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|err| SentinelError::Command(format!("set write timeout: {err}")))?;
    let mut request = String::from("begin\nverbose\n");
    for ip in ips {
        request.push_str(&ip.to_string());
        request.push('\n');
    }
    request.push_str("end\n");
    stream
        .write_all(request.as_bytes())
        .map_err(|err| SentinelError::Command(format!("write whois request: {err}")))?;
    let mut response = String::new();
    let mut buffer = [0u8; 8192];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => response.push_str(&String::from_utf8_lossy(&buffer[..n])),
            Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if response.is_empty() {
                    return Err(SentinelError::Command(format!(
                        "read whois response: {err}"
                    )));
                }
                debug!(
                    bytes = response.len(),
                    "remote IP intelligence lookup ended after partial timeout"
                );
                break;
            }
            Err(err) => {
                return Err(SentinelError::Command(format!(
                    "read whois response: {err}"
                )));
            }
        }
    }
    Ok(response
        .lines()
        .filter_map(parse_cymru_ip_intel_line)
        .collect())
}

fn parse_cymru_ip_intel_line(line: &str) -> Option<IpIntelEntry> {
    let fields = line.split('|').map(str::trim).collect::<Vec<_>>();
    if fields.len() < 7 || fields[0].eq_ignore_ascii_case("as") {
        return None;
    }
    let asn = clean_cymru_asn(fields[0]);
    let country = clean_ip_intel_field(fields[3]);
    let organization = clean_ip_intel_field(fields[6]);
    let (network, prefix) = parse_cidr(fields[2]).or_else(|| {
        fields[1]
            .parse::<IpAddr>()
            .ok()
            .map(|ip| (ip, if ip.is_ipv4() { 32 } else { 128 }))
    })?;
    Some(IpIntelEntry {
        network,
        prefix,
        country,
        asn,
        organization,
    })
}

fn clean_cymru_asn(value: &str) -> String {
    let value = value.trim();
    if value.is_empty() || value.eq_ignore_ascii_case("na") {
        return "unknown".to_string();
    }
    if value.to_ascii_uppercase().starts_with("AS") {
        clean_ip_intel_field(value)
    } else {
        format!("AS{}", clean_ip_intel_field(value))
    }
}

fn parse_ip_intel_line(line: &str) -> Option<IpIntelEntry> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let fields = split_csv_line(line);
    if fields.len() < 4 || fields[0].eq_ignore_ascii_case("cidr") {
        return None;
    }
    let (network, prefix) = parse_cidr(fields.first()?)?;
    Some(IpIntelEntry {
        network,
        prefix,
        country: clean_ip_intel_field(fields.get(1)?),
        asn: clean_ip_intel_field(fields.get(2)?),
        organization: clean_ip_intel_field(fields.get(3)?),
    })
}

fn parse_cidr(value: &str) -> Option<(IpAddr, u8)> {
    let (network, prefix) = value.trim().split_once('/')?;
    let network = network.trim().parse::<IpAddr>().ok()?;
    let prefix = prefix.trim().parse::<u8>().ok()?;
    let max_prefix = match network {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    (prefix <= max_prefix).then_some((network, prefix))
}

fn split_csv_line(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' if quoted && chars.peek() == Some(&'"') => {
                current.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => {
                fields.push(current.trim().to_string());
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    fields.push(current.trim().to_string());
    fields
}

fn clean_ip_intel_field(value: &str) -> String {
    let value = value.trim();
    if value.is_empty() {
        "unknown".to_string()
    } else {
        truncate_panel_value(&remove_ips_in_text(value))
    }
}

fn network_prefix(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(value) => ipv4_network_prefix(value),
        IpAddr::V6(value) => ipv6_network_prefix(value),
    }
}

fn ipv4_network_prefix(value: Ipv4Addr) -> String {
    let octets = value.octets();
    format!("{}.{}.{}.0/24", octets[0], octets[1], octets[2])
}

fn ipv6_network_prefix(value: Ipv6Addr) -> String {
    let segments = value.segments();
    format!("{:x}:{:x}:{:x}::/48", segments[0], segments[1], segments[2])
}

fn finding_source_ip(finding: &Finding) -> Option<IpAddr> {
    for key in [
        "source_ip",
        "ip",
        "remote_ip",
        "remote_addr",
        "active_response_ip",
    ] {
        let Some(value) = evidence_value(&finding.evidence, key) else {
            continue;
        };
        if let Ok(ip) = value.parse::<IpAddr>() {
            return Some(ip);
        }
    }
    finding.subject.parse::<IpAddr>().ok()
}

fn probe_source_reason(finding: &Finding) -> String {
    let family = evidence_value(&finding.evidence, "probe_family");
    let response = evidence_value(&finding.evidence, "response_profile");
    let failures = evidence_value(&finding.evidence, "failure_count");
    if let Some(family) = family {
        return format!(
            "web_probe family={} response={} count={}",
            family,
            response.unwrap_or("unknown"),
            evidence_value(&finding.evidence, "request_count").unwrap_or("1")
        );
    }
    if let Some(failures) = failures {
        return format!("ssh_bruteforce failure_count={failures}");
    }
    if let Some(id) = evidence_value(&finding.evidence, "attack_fingerprint_id") {
        return format!("attack_fingerprint id={id}");
    }
    finding.rule_id.clone()
}

fn panel_finding(config: &SentinelConfig, finding: &Finding) -> PanelFinding {
    PanelFinding {
        id: finding.id.clone(),
        rule_id: finding.rule_id.clone(),
        title: redact_text(config, &finding.title),
        severity: finding.severity,
        confidence: finding.confidence.to_string(),
        category: finding.category.to_string(),
        subject: redact_subject(config, &finding.subject),
        timestamp: finding.timestamp,
        dedup_key: finding.dedup_key.clone(),
        evidence: panel_evidence(config, &finding.evidence),
        impact: finding
            .impact
            .iter()
            .map(|item| redact_text(config, item))
            .collect(),
        recommendations: finding
            .recommendations
            .iter()
            .map(|item| redact_text(config, item))
            .collect(),
    }
}

fn panel_incident(config: &SentinelConfig, incident: &Incident) -> PanelIncident {
    PanelIncident {
        id: incident.id.clone(),
        title: redact_text(config, &incident.title),
        severity: incident.severity,
        score: incident.score,
        first_seen: incident.first_seen,
        last_seen: incident.last_seen,
        summary: redact_text(config, &incident.summary),
        correlation_key: redact_text(config, &incident.correlation_key),
        subjects: incident
            .subjects
            .iter()
            .map(|item| redact_subject(config, item))
            .collect(),
        categories: incident.categories.clone(),
        rules: incident.rules.clone(),
        finding_ids: incident.finding_ids.clone(),
        timeline: incident
            .timeline
            .iter()
            .map(|item| crate::incident::IncidentTimelineItem {
                timestamp: item.timestamp,
                finding_id: item.finding_id.clone(),
                rule_id: item.rule_id.clone(),
                severity: item.severity,
                title: redact_text(config, &item.title),
                subject: redact_subject(config, &item.subject),
            })
            .collect(),
        attack_chain: incident
            .attack_chain
            .iter()
            .map(|stage| crate::incident::IncidentAttackStage {
                stage: stage.stage.clone(),
                label: stage.label.clone(),
                severity: stage.severity,
                finding_count: stage.finding_count,
                rule_ids: stage.rule_ids.clone(),
                subjects: stage
                    .subjects
                    .iter()
                    .map(|item| redact_subject(config, item))
                    .collect(),
                first_seen: stage.first_seen,
                last_seen: stage.last_seen,
            })
            .collect(),
        correlation: incident.correlation.clone(),
    }
}

fn panel_evidence_priority(key: &str) -> u8 {
    if key.starts_with("quarantine_") {
        100
    } else if key.starts_with("local_brain_") {
        99
    } else if key.starts_with("script_dna_") {
        98
    } else if key.starts_with("active_response_") {
        97
    } else if key.starts_with("attack_fingerprint_") {
        95
    } else {
        50
    }
}

fn panel_evidence(config: &SentinelConfig, evidence: &[Evidence]) -> Vec<Evidence> {
    let mut ranked: Vec<&Evidence> = evidence.iter().collect();
    if ranked.len() > MAX_PANEL_EVIDENCE_ITEMS {
        ranked.sort_by_key(|item| std::cmp::Reverse(panel_evidence_priority(&item.key)));
        ranked.truncate(MAX_PANEL_EVIDENCE_ITEMS);
    }
    ranked
        .into_iter()
        .map(|item| Evidence {
            key: item.key.clone(),
            value: truncate_panel_value(&redact_evidence_value(config, &item.key, &item.value)),
        })
        .collect()
}

fn baseline_drifts_from_findings(
    config: &SentinelConfig,
    findings: &[Finding],
) -> Vec<PanelBaselineDrift> {
    findings
        .iter()
        .filter(|finding| finding.severity.meets(config.panel.min_severity))
        .filter_map(|finding| baseline_drift_from_finding(config, finding))
        .take(config.panel.batch_size)
        .collect()
}

fn baseline_drifts_from_panel_findings(findings: &[PanelFinding]) -> Vec<PanelBaselineDrift> {
    findings
        .iter()
        .filter_map(|finding| {
            let tier = evidence_value(&finding.evidence, "baseline_drift_tier")?;
            Some(PanelBaselineDrift {
                finding_id: finding.id.clone(),
                rule_id: finding.rule_id.clone(),
                category: finding.category.clone(),
                severity: finding.severity,
                subject: finding.subject.clone(),
                timestamp: finding.timestamp,
                tier: tier.to_string(),
                score: evidence_value(&finding.evidence, "baseline_drift_score")
                    .and_then(|value| value.parse::<u16>().ok()),
                review_action: evidence_value(&finding.evidence, "baseline_review_action")
                    .unwrap_or("review_change_before_refresh")
                    .to_string(),
                reasons: evidence_value(&finding.evidence, "baseline_drift_reasons")
                    .map(split_panel_reasons)
                    .unwrap_or_default(),
            })
        })
        .collect()
}

fn baseline_drift_from_finding(
    config: &SentinelConfig,
    finding: &Finding,
) -> Option<PanelBaselineDrift> {
    let tier = evidence_value(&finding.evidence, "baseline_drift_tier")?.to_string();
    Some(PanelBaselineDrift {
        finding_id: finding.id.clone(),
        rule_id: finding.rule_id.clone(),
        category: finding.category.to_string(),
        severity: finding.severity,
        subject: redact_subject(config, &finding.subject),
        timestamp: finding.timestamp,
        tier,
        score: evidence_value(&finding.evidence, "baseline_drift_score")
            .and_then(|value| value.parse::<u16>().ok()),
        review_action: evidence_value(&finding.evidence, "baseline_review_action")
            .unwrap_or("review_change_before_refresh")
            .to_string(),
        reasons: evidence_value(&finding.evidence, "baseline_drift_reasons")
            .map(split_panel_reasons)
            .unwrap_or_default(),
    })
}

pub fn baseline_drift_from_event(event: &RawEvent) -> Option<PanelBaselineDrift> {
    let assessment = assess_baseline_event(event)?;
    Some(PanelBaselineDrift {
        finding_id: String::new(),
        rule_id: "BASELINE".to_string(),
        category: event.field("category").unwrap_or("system").to_string(),
        severity: Severity::Low,
        subject: event
            .field("path")
            .or_else(|| event.field("name"))
            .or_else(|| event.field("local_port"))
            .unwrap_or("baseline")
            .to_string(),
        timestamp: event.timestamp,
        tier: assessment.tier.to_string(),
        score: Some(assessment.score),
        review_action: assessment.review_action.to_string(),
        reasons: assessment.reasons,
    })
}

fn split_panel_reasons(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect()
}

fn limited_payload(
    config: &SentinelConfig,
    mut payload: PanelEnvelope,
) -> SentinelResult<PanelEnvelope> {
    loop {
        if validate_payload_size(config, &payload).is_ok() {
            return Ok(payload);
        }
        if payload.findings.len() > 1 {
            payload.findings.truncate(payload.findings.len() / 2);
            continue;
        }
        if payload.incidents.len() > 1 {
            payload.incidents.truncate(payload.incidents.len() / 2);
            continue;
        }
        if payload.baseline_drifts.len() > 1 {
            payload
                .baseline_drifts
                .truncate(payload.baseline_drifts.len() / 2);
            continue;
        }
        if payload.active_blocks.len() > 1 {
            payload
                .active_blocks
                .truncate(payload.active_blocks.len() / 2);
            continue;
        }
        if payload.probe_sources.len() > 1 {
            payload
                .probe_sources
                .truncate(payload.probe_sources.len() / 2);
            continue;
        }
        validate_payload_size(config, &payload)?;
    }
}

fn validate_payload_size(config: &SentinelConfig, payload: &PanelEnvelope) -> SentinelResult<()> {
    let size = panel_transport_body_len(payload)?;
    if size > config.panel.max_payload_bytes {
        return Err(SentinelError::Notify(format!(
            "panel payload is too large: {size} > {} bytes",
            config.panel.max_payload_bytes
        )));
    }
    Ok(())
}

fn panel_transport_body(payload: &PanelEnvelope) -> SentinelResult<Vec<u8>> {
    let raw = serde_json::to_vec(payload).map_err(|err| SentinelError::Notify(err.to_string()))?;
    let body = PanelTransportBody {
        encoding: PANEL_TRANSPORT_ENCODING,
        payload: BASE64_STANDARD.encode(raw),
    };
    serde_json::to_vec(&body).map_err(|err| SentinelError::Notify(err.to_string()))
}

fn panel_transport_body_len(payload: &PanelEnvelope) -> SentinelResult<usize> {
    panel_transport_body(payload).map(|body| body.len())
}

fn sanitize_panel_envelope(config: &SentinelConfig, mut payload: PanelEnvelope) -> PanelEnvelope {
    let node_name = panel_node_name(config);
    payload.schema_version = PANEL_SCHEMA_VERSION;
    payload.node.node_id = node_name.clone();
    payload.node.node_name = node_name;
    payload.node.host_id.clear();
    payload.node.hostname = panel_hostname(config).unwrap_or_default();
    payload.node.agent_version = env!("CARGO_PKG_VERSION").to_string();
    payload.node.privacy_mode = config.panel.privacy_mode.clone();
    payload.node.enabled_features = enabled_features(config);
    if let Some(metrics) = payload.node.metrics.as_mut() {
        sanitize_node_metrics(metrics);
    }
    for finding in &mut payload.findings {
        sanitize_panel_finding(config, finding);
    }
    for incident in &mut payload.incidents {
        sanitize_panel_incident(config, incident);
    }
    for drift in &mut payload.baseline_drifts {
        sanitize_panel_baseline_drift(config, drift);
    }
    for block in &mut payload.active_blocks {
        sanitize_panel_active_block(config, block);
    }
    for source in &mut payload.probe_sources {
        sanitize_panel_probe_source(config, source);
    }
    for check in &mut payload.checks {
        check.evidence_summary = redact_text(config, &check.evidence_summary);
    }
    if config.privacy.mask_ip {
        for item in &mut payload.live_network {
            if !item.local_addr.is_empty() && !is_generic_bind_addr(&item.local_addr) {
                item.local_addr = remove_ip(&item.local_addr);
            }
            if !item.remote_addr.is_empty() && !is_generic_bind_addr(&item.remote_addr) {
                item.remote_addr = remove_ip(&item.remote_addr);
            }
        }
    }

    payload
}

fn sanitize_panel_finding(config: &SentinelConfig, finding: &mut PanelFinding) {
    finding.title = redact_text(config, &finding.title);
    finding.subject = redact_subject(config, &finding.subject);
    finding.dedup_key = redact_text(config, &finding.dedup_key);
    finding.evidence = panel_evidence(config, &finding.evidence);
    finding.impact = finding
        .impact
        .iter()
        .map(|item| redact_text(config, item))
        .collect();
    finding.recommendations = finding
        .recommendations
        .iter()
        .map(|item| redact_text(config, item))
        .collect();
}

fn sanitize_panel_incident(config: &SentinelConfig, incident: &mut PanelIncident) {
    incident.title = redact_text(config, &incident.title);
    incident.summary = redact_text(config, &incident.summary);
    incident.correlation_key = redact_text(config, &incident.correlation_key);
    incident.subjects = incident
        .subjects
        .iter()
        .map(|item| redact_subject(config, item))
        .collect();
    for item in &mut incident.timeline {
        item.title = redact_text(config, &item.title);
        item.subject = redact_subject(config, &item.subject);
    }
    for stage in &mut incident.attack_chain {
        stage.subjects = stage
            .subjects
            .iter()
            .map(|item| redact_subject(config, item))
            .collect();
    }
}

fn sanitize_panel_baseline_drift(config: &SentinelConfig, drift: &mut PanelBaselineDrift) {
    drift.subject = redact_subject(config, &drift.subject);
    drift.review_action = redact_text(config, &drift.review_action);
    drift.reasons = drift
        .reasons
        .iter()
        .map(|item| redact_text(config, item))
        .collect();
}

fn sanitize_panel_active_block(config: &SentinelConfig, block: &mut PanelActiveBlock) {
    block.reason = redact_text(config, &block.reason);
    block.backend = redact_text(config, &block.backend);
}

fn sanitize_panel_probe_source(config: &SentinelConfig, source: &mut PanelProbeSource) {
    source.latest_reason = redact_text(config, &source.latest_reason);
    source.block_reason = redact_text(config, &source.block_reason);
    source.organization = truncate_panel_value(&redact_text(config, &source.organization));
}

fn panel_node_name(config: &SentinelConfig) -> String {
    for candidate in [
        config.panel.node_name.trim(),
        config.agent.display_name.trim(),
        config.fleet.node_name.trim(),
    ] {
        if let Some(name) = safe_node_name(candidate) {
            return name;
        }
    }
    "unnamed-node".to_string()
}

fn safe_node_name(value: &str) -> Option<String> {
    let sanitized = remove_ips_in_text(value).trim().to_string();
    if sanitized.is_empty() || sanitized == "redacted" || sanitized.contains("redacted") {
        return None;
    }
    Some(truncate_node_name(&sanitized))
}

fn panel_hostname(config: &SentinelConfig) -> Option<String> {
    if !config.panel.upload_hostname {
        return None;
    }
    safe_hostname(&config.agent.hostname)
}

fn safe_hostname(value: &str) -> Option<String> {
    let sanitized = remove_ips_in_text(value).trim().to_string();
    if sanitized.is_empty()
        || sanitized == "redacted"
        || sanitized.contains("redacted")
        || sanitized.chars().any(|ch| {
            ch.is_control() || matches!(ch, '/' | '\\' | '<' | '>' | '"' | '\'' | '`' | '$' | '|')
        })
    {
        return None;
    }
    Some(truncate_node_name(&sanitized))
}

fn truncate_node_name(value: &str) -> String {
    const MAX_NODE_NAME_BYTES: usize = 96;
    if value.len() <= MAX_NODE_NAME_BYTES {
        return value.to_string();
    }
    let mut end = MAX_NODE_NAME_BYTES;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

fn enrich_node_metrics(config: &SentinelConfig, store: &SqliteStore, metrics: &mut NodeMetrics) {
    if !config.panel.node_location_enabled {
        sanitize_node_metrics(metrics);
        return;
    }
    if let Some(location) = cached_or_fetch_node_location(config, store) {
        if metrics.country_code.is_none() {
            metrics.country_code = location.country_code;
        }
        if metrics.country.is_none() {
            metrics.country = location.country;
        }
        if metrics.region.is_none() {
            metrics.region = location.region;
        }
        if metrics.city.is_none() {
            metrics.city = location.city;
        }
    }
    sanitize_node_metrics(metrics);
}

fn cached_or_fetch_node_location(
    config: &SentinelConfig,
    store: &SqliteStore,
) -> Option<NodeLocationState> {
    const STATE_RULE_ID: &str = "panel_node_location";
    let now = Utc::now();
    let refresh_seconds = config.panel.node_location_refresh_seconds as i64;
    if let Ok(Some(cached)) = store.load_rule_state::<NodeLocationState>(STATE_RULE_ID) {
        if now.signed_duration_since(cached.fetched_at).num_seconds() < refresh_seconds
            && node_location_has_value(&cached)
        {
            return Some(cached);
        }
    }
    let fetched = fetch_node_location(config)?;
    let _ = store.save_rule_state(STATE_RULE_ID, &fetched);
    Some(fetched)
}

fn node_location_has_value(location: &NodeLocationState) -> bool {
    location.country_code.is_some()
        || location.country.is_some()
        || location.region.is_some()
        || location.city.is_some()
}

fn fetch_node_location(config: &SentinelConfig) -> Option<NodeLocationState> {
    let timeout = Duration::from_millis(config.panel.node_location_timeout_ms);
    let client = reqwest::blocking::Client::builder()
        .timeout(timeout)
        .build()
        .ok()?;
    let response = client
        .get(config.panel.node_location_url.trim())
        .header(
            reqwest::header::USER_AGENT,
            format!("vps-sentinel-agent/{}", env!("CARGO_PKG_VERSION")),
        )
        .send()
        .ok()?
        .error_for_status()
        .ok()?;
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let body = response.text().ok()?;
    let mut location = if content_type.contains("json") || body.trim_start().starts_with('{') {
        parse_node_location_json(&body)
    } else {
        parse_node_location_trace(&body)
    }?;
    location.fetched_at = Utc::now();
    Some(location)
}

fn parse_node_location_json(body: &str) -> Option<NodeLocationState> {
    let value = serde_json::from_str::<serde_json::Value>(body).ok()?;
    let country_code = first_json_string(
        &value,
        &["country_code", "countryCode", "country_code2", "country"],
    )
    .and_then(|value| normalize_node_country_code(&value));
    let country = first_json_string(
        &value,
        &["country_name", "countryName", "country_name_en", "country"],
    )
    .and_then(|value| safe_node_location_value(&value));
    let region = first_json_string(&value, &["region", "regionName", "region_name"])
        .and_then(|value| safe_node_location_value(&value));
    let city =
        first_json_string(&value, &["city"]).and_then(|value| safe_node_location_value(&value));
    let location = NodeLocationState {
        fetched_at: Utc::now(),
        country_code,
        country,
        region,
        city,
    };
    node_location_has_value(&location).then_some(location)
}

fn first_json_string(value: &serde_json::Value, keys: &[&str]) -> Option<String> {
    keys.iter()
        .filter_map(|key| value.get(*key))
        .filter_map(|item| item.as_str())
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .next()
}

fn parse_node_location_trace(body: &str) -> Option<NodeLocationState> {
    let mut values = BTreeMap::new();
    for line in body.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        values.insert(key.trim().to_ascii_lowercase(), value.trim().to_string());
    }
    let country_code = values
        .get("loc")
        .or_else(|| values.get("country"))
        .and_then(|value| normalize_node_country_code(value));
    let location = NodeLocationState {
        fetched_at: Utc::now(),
        country_code,
        country: None,
        region: None,
        city: None,
    };
    node_location_has_value(&location).then_some(location)
}

fn enabled_features(config: &SentinelConfig) -> Vec<String> {
    [
        ("ssh", config.ssh.enabled),
        ("web", config.web.enabled),
        ("process", config.process.enabled),
        ("gpu", config.gpu.enabled),
        ("network", config.network.enabled),
        ("persistence", config.persistence.enabled),
        ("docker", config.docker.enabled),
        ("file_integrity", config.file_integrity.enabled),
        ("log_integrity", config.log_integrity.enabled),
        ("attack_fingerprints", config.attack_fingerprints.enabled),
        ("active_response", config.active_response.enabled),
        ("panel", config.panel.enabled),
    ]
    .into_iter()
    .filter_map(|(name, enabled)| enabled.then_some(name.to_string()))
    .collect()
}

fn sanitize_node_metrics(metrics: &mut NodeMetrics) {
    metrics.country_code = metrics
        .country_code
        .as_deref()
        .and_then(normalize_node_country_code);
    metrics.country = metrics
        .country
        .as_deref()
        .and_then(safe_node_location_value);
    metrics.region = metrics.region.as_deref().and_then(safe_node_location_value);
    metrics.city = metrics.city.as_deref().and_then(safe_node_location_value);
}

fn normalize_node_country_code(value: &str) -> Option<String> {
    let code = value.trim().to_ascii_uppercase();
    if code.len() == 2 && code.chars().all(|ch| ch.is_ascii_alphabetic()) {
        Some(code)
    } else {
        None
    }
}

fn safe_node_location_value(value: &str) -> Option<String> {
    let redacted = remove_ips_in_text(value).trim().to_string();
    if redacted.is_empty() || redacted.eq_ignore_ascii_case("redacted") {
        return None;
    }
    Some(truncate_node_location_value(&redacted))
}

fn truncate_node_location_value(value: &str) -> String {
    const MAX_LOCATION_BYTES: usize = 96;
    if value.len() <= MAX_LOCATION_BYTES {
        return value.to_string();
    }
    let mut end = MAX_LOCATION_BYTES;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

fn should_redact_panel_ips(config: &SentinelConfig) -> bool {
    config.panel.privacy_mode.eq_ignore_ascii_case("strict") || config.privacy.mask_ip
}

fn redact_subject(config: &SentinelConfig, value: &str) -> String {
    redact_text(config, value)
}

fn redact_text(config: &SentinelConfig, value: &str) -> String {
    if should_redact_panel_ips(config) {
        remove_ips_in_text(value)
    } else {
        value.to_string()
    }
}

fn redact_evidence_value(config: &SentinelConfig, key: &str, value: &str) -> String {
    let normalized_key = key.to_ascii_lowercase();
    let mut out = if should_redact_panel_ips(config) {
        if normalized_key.contains("ip") || normalized_key.contains("addr") {
            remove_ip(value)
        } else {
            remove_ips_in_text(value)
        }
    } else {
        value.to_string()
    };
    if config.panel.privacy_mode.eq_ignore_ascii_case("strict")
        && (normalized_key.contains("command") || normalized_key == "cmdline")
    {
        out = mask_command_args(&out);
    }
    out
}

fn truncate_panel_value(value: &str) -> String {
    if value.len() <= MAX_PANEL_EVIDENCE_VALUE_BYTES {
        return value.to_string();
    }
    let mut end = MAX_PANEL_EVIDENCE_VALUE_BYTES;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &value[..end])
}

fn duration_seconds(seconds: u64) -> i64 {
    if seconds > i64::MAX as u64 {
        i64::MAX
    } else {
        seconds as i64
    }
}

#[cfg(test)]
mod tests {
    use super::{
        enqueue_payload, panel_envelope, panel_transport_body, parse_node_location_json,
        parse_node_location_trace, sanitize_panel_envelope, sign_request, summary_from_state,
        PanelActiveBlock, PanelBaselineDrift, PanelEnvelopeParts, PanelFinding, PanelIncident,
        PanelOutboxState, PanelScanSummary, PANEL_TRANSPORT_ENCODING,
    };
    use crate::active_response::BlockEntry;
    use crate::storage::SqliteStore;
    use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
    use chrono::{Duration as ChronoDuration, Utc};
    use sentinel_core::panel_auth::{panel_signature_hex, PANEL_INGEST_METHOD, PANEL_INGEST_PATH};
    use sentinel_core::{Category, Evidence, Finding, SentinelConfig, Severity};
    use std::collections::BTreeMap;
    use std::net::IpAddr;

    #[test]
    fn signing_is_deterministic_for_payload_hash_shape() {
        let signed = sign_request(
            "post",
            "/api/v1/ingest",
            b"{}",
            "secret-secret-secret",
            "node",
        )
        .expect("signed request");

        assert_eq!(signed.body_hash.len(), 64);
        assert_eq!(signed.signature.len(), 64);
        assert!(signed.nonce.starts_with("node:"));
        assert_eq!(
            signed.signature,
            panel_signature_hex(
                "secret-secret-secret",
                PANEL_INGEST_METHOD,
                PANEL_INGEST_PATH,
                signed.timestamp,
                &signed.nonce,
                &signed.body_hash,
            )
        );
    }

    #[test]
    fn panel_transport_body_hides_attack_text_until_decoded(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let store = SqliteStore::open(temp.path().join("sentinel.db"))?;
        let mut config = SentinelConfig::default();
        config.panel.node_name = "node-a".to_string();
        config.panel.node_location_enabled = false;
        let payload = panel_envelope(
            &config,
            &store,
            PanelEnvelopeParts {
                scan: PanelScanSummary {
                    finished_at: Utc::now(),
                    raw_events: 0,
                    diff_events: 0,
                    findings: 1,
                    incidents: 0,
                    suppressed_duplicates: 0,
                    maintenance_suppressed: 0,
                    active_response_applied: 0,
                    active_response_failed: 0,
                    collector_errors: 0,
                    stage_durations_ms: BTreeMap::new(),
                    event_count_by_source: BTreeMap::new(),
                },
                findings: vec![PanelFinding {
                    id: "finding-1".to_string(),
                    rule_id: "WEB-001".to_string(),
                    title: "command_injection probe".to_string(),
                    severity: Severity::High,
                    confidence: "high".to_string(),
                    category: "web".to_string(),
                    subject: "redacted".to_string(),
                    timestamp: Utc::now(),
                    dedup_key: "dedup".to_string(),
                    evidence: Vec::new(),
                    impact: Vec::new(),
                    recommendations: Vec::new(),
                }],
                incidents: Vec::new(),
                baseline_drifts: Vec::new(),
                active_blocks: Vec::new(),
                probe_sources: Vec::new(),
            },
        )?;

        let body = panel_transport_body(&payload)?;
        let text = String::from_utf8(body)?;
        assert!(!text.contains("command_injection"));
        let wrapper: serde_json::Value = serde_json::from_str(&text)?;
        assert_eq!(wrapper["encoding"], PANEL_TRANSPORT_ENCODING);
        let decoded = BASE64_STANDARD.decode(wrapper["payload"].as_str().unwrap())?;
        let decoded_payload: serde_json::Value = serde_json::from_slice(&decoded)?;
        assert_eq!(
            decoded_payload["findings"][0]["title"],
            "command_injection probe"
        );
        Ok(())
    }

    #[test]
    fn outbox_respects_max_items() -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let store = SqliteStore::open(temp.path().join("sentinel.db"))?;
        let mut config = SentinelConfig::default();
        config.panel.enabled = true;
        config.panel.secret = "secret-secret-secret".to_string();
        config.panel.url = "https://panel.example.test/api/v1/ingest".to_string();
        config.panel.outbox_max_items = 2;
        config.panel.node_location_enabled = false;
        let scan = PanelScanSummary {
            finished_at: Utc::now(),
            raw_events: 0,
            diff_events: 0,
            findings: 0,
            incidents: 0,
            suppressed_duplicates: 0,
            maintenance_suppressed: 0,
            active_response_applied: 0,
            active_response_failed: 0,
            collector_errors: 0,
            stage_durations_ms: BTreeMap::new(),
            event_count_by_source: BTreeMap::new(),
        };
        let payload = panel_envelope(
            &config,
            &store,
            PanelEnvelopeParts {
                scan,
                findings: Vec::new(),
                incidents: Vec::new(),
                baseline_drifts: Vec::new(),
                active_blocks: Vec::new(),
                probe_sources: Vec::new(),
            },
        )?;
        let mut state = PanelOutboxState::default();

        enqueue_payload(&config, &mut state, payload.clone(), "first".to_string())?;
        enqueue_payload(&config, &mut state, payload.clone(), "second".to_string())?;
        enqueue_payload(&config, &mut state, payload, "third".to_string())?;

        assert_eq!(summary_from_state(&state).pending, 2);
        assert_eq!(state.items[0].last_error, "second");
        Ok(())
    }

    #[test]
    fn evidence_is_filtered_and_truncated_for_panel_findings() {
        let mut config = SentinelConfig::default();
        config.panel.privacy_mode = "strict".to_string();
        let finding = Finding::new(
            "host",
            "ssh",
            "ssh",
            Severity::High,
            Category::Ssh,
            "SSH-001",
            "root@203.0.113.10",
        )
        .with_evidence(vec![
            Evidence::new("source_ip", "203.0.113.10"),
            Evidence::new("command_line", "/bin/bash -c whoami"),
        ]);

        let panel = super::panel_finding(&config, &finding);

        assert_eq!(panel.subject, "root@redacted");
        assert_eq!(panel.evidence[0].value, "redacted");
        assert_eq!(panel.evidence[1].value, "/bin/bash [args masked]");
    }

    #[test]
    fn strict_panel_identity_is_privacy_safe() -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let store = SqliteStore::open(temp.path().join("sentinel.db"))?;
        let mut config = SentinelConfig::default();
        config.panel.privacy_mode = "strict".to_string();
        config.agent.hostname = "203.0.113.10".to_string();
        config.agent.host_id = String::new();
        config.agent.display_name = String::new();
        config.panel.node_id = String::new();
        config.panel.node_name = String::new();
        config.panel.node_location_enabled = false;
        let scan = PanelScanSummary {
            finished_at: Utc::now(),
            raw_events: 0,
            diff_events: 0,
            findings: 0,
            incidents: 0,
            suppressed_duplicates: 0,
            maintenance_suppressed: 0,
            active_response_applied: 0,
            active_response_failed: 0,
            collector_errors: 0,
            stage_durations_ms: BTreeMap::new(),
            event_count_by_source: BTreeMap::new(),
        };

        let payload = panel_envelope(
            &config,
            &store,
            PanelEnvelopeParts {
                scan,
                findings: Vec::new(),
                incidents: Vec::new(),
                baseline_drifts: Vec::new(),
                active_blocks: Vec::new(),
                probe_sources: Vec::new(),
            },
        )?;
        let json = serde_json::to_string(&payload.node)?;

        assert_eq!(payload.schema_version, 2);
        assert_eq!(payload.node.node_name, "unnamed-node");
        assert_eq!(payload.node.node_id, "unnamed-node");
        assert!(payload.node.host_id.is_empty());
        assert!(payload.node.hostname.is_empty());
        assert!(!json.contains("203.0.113"));
        assert!(!json.contains("node_id"));
        assert!(!json.contains("host_id"));
        assert!(!json.contains("hostname"));
        Ok(())
    }

    #[test]
    fn panel_node_location_uploads_safe_public_location() -> Result<(), Box<dyn std::error::Error>>
    {
        let temp = tempfile::tempdir()?;
        let store = SqliteStore::open(temp.path().join("sentinel.db"))?;
        let mut config = SentinelConfig::default();
        config.panel.node_name = "apernet-sg".to_string();
        config.panel.node_location_enabled = false;

        let payload = panel_envelope(
            &config,
            &store,
            PanelEnvelopeParts {
                scan: PanelScanSummary {
                    finished_at: Utc::now(),
                    raw_events: 0,
                    diff_events: 0,
                    findings: 0,
                    incidents: 0,
                    suppressed_duplicates: 0,
                    maintenance_suppressed: 0,
                    active_response_applied: 0,
                    active_response_failed: 0,
                    collector_errors: 0,
                    stage_durations_ms: BTreeMap::new(),
                    event_count_by_source: BTreeMap::new(),
                },
                findings: Vec::new(),
                incidents: Vec::new(),
                baseline_drifts: Vec::new(),
                active_blocks: Vec::new(),
                probe_sources: Vec::new(),
            },
        )?;
        let metrics = payload.node.metrics.as_ref().expect("node metrics");
        assert!(metrics.country_code.is_none());
        assert!(metrics.country.is_none());
        assert!(metrics.city.is_none());

        let parsed = parse_node_location_json(
            r#"{"country_code":"SG","country_name":"Singapore","region":"Singapore","city":"Singapore","ip":"203.0.113.10"}"#,
        )
        .expect("parsed node location");
        assert_eq!(parsed.country_code.as_deref(), Some("SG"));
        assert_eq!(parsed.country.as_deref(), Some("Singapore"));
        assert_eq!(parsed.city.as_deref(), Some("Singapore"));

        let trace = parse_node_location_trace("ip=203.0.113.10\nloc=JP\ncolo=NRT\n")
            .expect("parsed cf trace");
        assert_eq!(trace.country_code.as_deref(), Some("JP"));

        let mut tampered = payload.clone();
        let metrics = tampered.node.metrics.as_mut().expect("node metrics");
        metrics.country_code = Some("US".to_string());
        metrics.country = Some("United States".to_string());
        metrics.city = Some("203.0.113.10".to_string());
        let sanitized = sanitize_panel_envelope(&config, tampered);
        let metrics = sanitized.node.metrics.as_ref().expect("node metrics");
        assert_eq!(metrics.country_code.as_deref(), Some("US"));
        assert_eq!(metrics.country.as_deref(), Some("United States"));
        assert!(metrics.city.is_none());
        Ok(())
    }

    #[test]
    fn legacy_panel_outbox_payload_is_sanitized() -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let store = SqliteStore::open(temp.path().join("sentinel.db"))?;
        let mut config = SentinelConfig::default();
        config.panel.privacy_mode = "strict".to_string();
        config.agent.hostname = "203.0.113.20".to_string();
        config.agent.host_id = String::new();
        config.agent.display_name = String::new();
        config.panel.node_location_enabled = false;
        let scan = PanelScanSummary {
            finished_at: Utc::now(),
            raw_events: 0,
            diff_events: 0,
            findings: 0,
            incidents: 0,
            suppressed_duplicates: 0,
            maintenance_suppressed: 0,
            active_response_applied: 0,
            active_response_failed: 0,
            collector_errors: 0,
            stage_durations_ms: BTreeMap::new(),
            event_count_by_source: BTreeMap::new(),
        };
        let mut payload = panel_envelope(
            &config,
            &store,
            PanelEnvelopeParts {
                scan,
                findings: Vec::new(),
                incidents: Vec::new(),
                baseline_drifts: Vec::new(),
                active_blocks: Vec::new(),
                probe_sources: Vec::new(),
            },
        )?;
        payload.node.node_id = "203.0.113.20".to_string();
        payload.node.node_name = "203.0.113.20".to_string();
        payload.node.host_id = "203.0.113.20".to_string();
        payload.node.hostname = "203.0.113.20".to_string();
        payload.findings.push(PanelFinding {
            id: "finding-1".to_string(),
            rule_id: "SSH-001".to_string(),
            title: "source 198.51.100.8 attempted login".to_string(),
            severity: Severity::High,
            confidence: "high".to_string(),
            category: "ssh".to_string(),
            subject: "root@198.51.100.8".to_string(),
            timestamp: Utc::now(),
            dedup_key: "ssh:198.51.100.8".to_string(),
            evidence: vec![
                Evidence::new("source_ip", "198.51.100.8"),
                Evidence::new("command_line", "/bin/bash -c curl 198.51.100.8"),
            ],
            impact: vec!["remote 198.51.100.8 may be probing SSH".to_string()],
            recommendations: vec!["review traffic from 198.51.100.8".to_string()],
        });
        payload.incidents.push(PanelIncident {
            id: "incident-1".to_string(),
            title: "incident from 198.51.100.8".to_string(),
            severity: Severity::High,
            score: 90,
            first_seen: Utc::now(),
            last_seen: Utc::now(),
            summary: "198.51.100.8 correlated across events".to_string(),
            correlation_key: "ssh:198.51.100.8".to_string(),
            subjects: vec!["root@198.51.100.8".to_string()],
            categories: vec!["ssh".to_string()],
            rules: vec!["SSH-001".to_string()],
            finding_ids: vec!["finding-1".to_string()],
            timeline: Vec::new(),
            attack_chain: Vec::new(),
            correlation: crate::incident::IncidentCorrelation::default(),
        });
        payload.baseline_drifts.push(PanelBaselineDrift {
            finding_id: "finding-2".to_string(),
            rule_id: "SERVICE-001".to_string(),
            category: "network".to_string(),
            severity: Severity::Medium,
            subject: "0.0.0.0:24409/udp".to_string(),
            timestamp: Utc::now(),
            tier: "suspicious".to_string(),
            score: Some(67),
            review_action: "review 198.51.100.8 before refresh".to_string(),
            reasons: vec!["public listener on 0.0.0.0".to_string()],
        });
        payload.active_blocks.push(PanelActiveBlock {
            ip: "198.51.100.8".to_string(),
            rule_id: "SSH-001".to_string(),
            finding_id: "finding-1".to_string(),
            reason: "blocked 198.51.100.8".to_string(),
            backend: "nftables".to_string(),
            blocked_at: Utc::now(),
            expires_at: None,
            expired: false,
            firewall_present: Some(true),
        });

        let sanitized = sanitize_panel_envelope(&config, payload);
        let json = serde_json::to_string(&sanitized)?;

        assert_eq!(sanitized.schema_version, 2);
        assert_eq!(sanitized.node.node_name, "unnamed-node");
        assert_eq!(sanitized.node.node_id, "unnamed-node");
        assert!(sanitized.node.host_id.is_empty());
        assert!(sanitized.node.hostname.is_empty());
        assert!(!json.contains("203.0.113"));
        assert!(!json.contains("0.0.0.0"));
        assert!(!json.contains("node_id"));
        assert!(!json.contains("host_id"));
        assert!(!json.contains("hostname"));
        assert!(!json.contains("/bin/bash -c"));
        assert!(json.contains(r#""ip":"198.51.100.8""#));
        assert!(json.contains("/bin/bash [args masked]"));
        Ok(())
    }

    #[test]
    fn panel_active_blocks_keep_admin_source_ip() {
        let mut config = SentinelConfig::default();
        config.panel.privacy_mode = "strict".to_string();
        let block = BlockEntry {
            ip: "203.0.113.44".to_string(),
            rule_id: "SSH-001".to_string(),
            finding_id: "finding-1".to_string(),
            reason: "blocked 203.0.113.44 after brute-force evidence".to_string(),
            backend: "nftables".to_string(),
            blocked_at: Utc::now(),
            expires_at: None,
            expired: false,
            firewall_present: Some(true),
        };

        let panel = super::panel_active_block(&config, block);
        let json = serde_json::to_string(&panel).expect("panel block json");

        assert!(json.contains("203.0.113.44"));
        assert!(json.contains("\"ip\""));
        assert!(json.contains("redacted"));
    }

    #[test]
    fn panel_active_blocks_prioritize_current_risky_entries() {
        let now = Utc::now();
        let mut blocks = vec![
            BlockEntry {
                ip: "203.0.113.30".to_string(),
                rule_id: "WEB-001".to_string(),
                finding_id: "old-expired".to_string(),
                reason: "expired".to_string(),
                backend: "nftables".to_string(),
                blocked_at: now - ChronoDuration::hours(3),
                expires_at: Some(now - ChronoDuration::minutes(1)),
                expired: true,
                firewall_present: None,
            },
            BlockEntry {
                ip: "203.0.113.20".to_string(),
                rule_id: "WEB-001".to_string(),
                finding_id: "temporary".to_string(),
                reason: "temporary".to_string(),
                backend: "nftables".to_string(),
                blocked_at: now - ChronoDuration::minutes(5),
                expires_at: Some(now + ChronoDuration::hours(1)),
                expired: false,
                firewall_present: None,
            },
            BlockEntry {
                ip: "203.0.113.10".to_string(),
                rule_id: "SSH-003".to_string(),
                finding_id: "permanent".to_string(),
                reason: "permanent".to_string(),
                backend: "nftables".to_string(),
                blocked_at: now - ChronoDuration::hours(1),
                expires_at: None,
                expired: false,
                firewall_present: None,
            },
        ];

        super::sort_panel_active_blocks(&mut blocks);

        assert_eq!(blocks[0].finding_id, "permanent");
        assert_eq!(blocks[1].finding_id, "temporary");
        assert_eq!(blocks[2].finding_id, "old-expired");
    }

    #[test]
    fn remote_ip_intel_limit_covers_panel_batch_size() {
        let mut config = SentinelConfig::default();
        config.panel.batch_size = 180;
        config.panel.ip_intel_remote_max_lookups = 64;
        config.panel.ip_intel_max_entries = 20_000;

        assert_eq!(super::effective_remote_ip_intel_limit(&config), 180);

        config.panel.ip_intel_max_entries = 128;
        assert_eq!(super::effective_remote_ip_intel_limit(&config), 128);
    }

    #[test]
    fn panel_probe_sources_aggregate_public_sources() {
        let mut config = SentinelConfig::default();
        let temp = tempfile::tempdir().expect("temp dir");
        let intel_path = temp.path().join("ip-intel.csv");
        std::fs::write(
            &intel_path,
            "cidr,country,asn,organization\n47.242.23.0/24,JP,AS45102,Example Cloud\n47.0.0.0/8,ZZ,AS0,Broad Match\n",
        )
        .expect("write ip intel");
        config.panel.ip_intel_paths = vec![intel_path];
        let now = Utc::now();
        let findings = vec![
            Finding::new(
                "host",
                "web",
                "47.242.23.111",
                Severity::Medium,
                Category::Web,
                "WEB-001",
                "web probe",
            )
            .with_evidence(vec![
                Evidence::new("ip", "47.242.23.111"),
                Evidence::new("probe_family", "env_file"),
                Evidence::new("response_profile", "missing_or_rejected"),
                Evidence::new("request_count", "3"),
            ]),
            Finding::new(
                "host",
                "ssh",
                "47.242.23.111",
                Severity::High,
                Category::Ssh,
                "SSH-003",
                "ssh brute force",
            )
            .with_evidence(vec![
                Evidence::new("source_ip", "47.242.23.111"),
                Evidence::new("failure_count", "8"),
            ]),
            Finding::new(
                "host",
                "ssh",
                "10.0.0.5",
                Severity::High,
                Category::Ssh,
                "SSH-003",
                "private ssh brute force",
            )
            .with_evidence(vec![
                Evidence::new("source_ip", "10.0.0.5"),
                Evidence::new("failure_count", "8"),
            ]),
        ];
        let blocks = vec![BlockEntry {
            ip: "47.242.23.111".to_string(),
            rule_id: "SSH-003".to_string(),
            finding_id: "finding-ssh".to_string(),
            reason: "ssh brute force failure_count=8".to_string(),
            backend: "nftables".to_string(),
            blocked_at: now,
            expires_at: Some(now + ChronoDuration::hours(1)),
            expired: false,
            firewall_present: Some(true),
        }];

        let sources = super::panel_probe_sources(&config, &findings, &blocks);

        assert_eq!(sources.len(), 1);
        let source = &sources[0];
        assert_eq!(source.source_ip, "47.242.23.111");
        assert_eq!(source.network_prefix, "47.242.23.0/24");
        assert_eq!(source.country, "JP");
        assert_eq!(source.asn, "AS45102");
        assert_eq!(source.organization, "Example Cloud");
        assert_eq!(source.seen_count, 4);
        assert_eq!(source.block_status, "blocked");
        assert!(source.rule_ids.contains(&"WEB-001".to_string()));
        assert!(source.rule_ids.contains(&"SSH-003".to_string()));
        assert!(source.latest_reason.contains("ssh_bruteforce"));
        assert!(source.block_reason.contains("failure_count=8"));
    }

    #[test]
    fn panel_probe_sources_derive_category_from_block_rule() {
        let config = SentinelConfig::default();
        let now = Utc::now();
        let blocks = vec![BlockEntry {
            ip: "47.242.23.112".to_string(),
            rule_id: "WEB-001".to_string(),
            finding_id: "finding-web".to_string(),
            reason: "web attack threshold reached".to_string(),
            backend: "nftables".to_string(),
            blocked_at: now,
            expires_at: Some(now + ChronoDuration::hours(1)),
            expired: false,
            firewall_present: Some(true),
        }];

        let sources = super::panel_probe_sources(&config, &[], &blocks);

        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0].source_ip, "47.242.23.112");
        assert!(sources[0].categories.contains(&"web".to_string()));
        assert!(sources[0].rule_ids.contains(&"WEB-001".to_string()));
    }

    #[test]
    fn parse_cymru_ip_intel_line_builds_cidr_entry() {
        let entry = super::parse_cymru_ip_intel_line(
            "15169 | 8.8.8.8 | 8.8.8.0/24 | US | arin | 1992-12-01 | GOOGLE, US",
        )
        .expect("cymru line");

        assert_eq!(entry.network, "8.8.8.0".parse::<IpAddr>().expect("ip"));
        assert_eq!(entry.prefix, 24);
        assert_eq!(entry.country, "US");
        assert_eq!(entry.asn, "AS15169");
        assert_eq!(entry.organization, "GOOGLE, US");
    }

    #[test]
    fn normalize_panel_base_url_enforces_https_except_loopback() {
        assert!(super::normalize_panel_base_url("http://panel.example.com", false).is_err());
        assert_eq!(
            super::normalize_panel_base_url("https://panel.example.com/api/v1/ingest", false)
                .expect("https"),
            "https://panel.example.com"
        );
        assert_eq!(
            super::normalize_panel_base_url("http://127.0.0.1:8080/", false).expect("loopback"),
            "http://127.0.0.1:8080"
        );
    }

    #[tokio::test]
    async fn at14_at15_v2_enroll_and_offline_outbox_recovery(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let temp = tempfile::tempdir()?;
        let store = SqliteStore::open(temp.path().join("sentinel.db"))?;
        let mut config = SentinelConfig::default();
        config.storage.path = temp.path().join("sentinel.db");
        config.agent.hostname = "edge-host-01".to_string();
        config.panel.node_location_enabled = false;
        config.panel.request_timeout_seconds = 5;

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let captured = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
        let captured_clone = Arc::clone(&captured);
        let secret = "node_secret_test_value_123456";

        let server_task = tokio::spawn(async move {
            // Serve 3 requests: enroll, heartbeat, events
            for idx in 0..3 {
                let (mut sock, _) = listener.accept().await.expect("accept");
                let mut buf = vec![0u8; 65536];
                let n = sock.read(&mut buf).await.expect("read");
                let raw = String::from_utf8_lossy(&buf[..n]).to_string();
                let first_line = raw.lines().next().unwrap_or("").to_string();
                captured_clone.lock().expect("lock").push((first_line, raw));

                let body = if idx == 0 {
                    format!(
                        r#"{{"node_id":"node-uuid-1","key_id":"key-1","node_secret":"{secret}","server_time":"2026-12-01T00:00:00Z"}}"#
                    )
                } else {
                    r#"{"ok":true,"accepted":1,"duplicates":0}"#.to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.expect("write");
                let _ = sock.shutdown().await;
            }
        });

        let enrolled = super::enroll_node(
            &config,
            &store,
            super::EnrollNodeRequest {
                panel_base_url: &format!("http://{addr}"),
                enrollment_token: "enr_single_use_tok",
                display_name: Some("edge-01"),
                allow_insecure_http: false,
            },
        )
        .await?;
        assert_eq!(enrolled.node_id, "node-uuid-1");
        assert!(temp.path().join("panel-credentials.json").exists());

        // Add finding and enqueue outbox when panel is unreachable (AT-14)
        let mut offline_cfg = config.clone();
        offline_cfg.panel.url = "http://127.0.0.1:1".to_string();
        let finding = Finding::new(
            "host",
            "ssh",
            "ssh_bruteforce",
            Severity::High,
            Category::Ssh,
            "SSH-002",
            "SSH brute force",
        );
        let mut outbox = super::load_outbox(&store)?;
        store.save_findings(&[finding])?;
        let payload = super::build_snapshot_payload(&config, &store)?;
        super::enqueue_payload(
            &config,
            &mut outbox,
            payload,
            "simulated offline".to_string(),
        )?;
        super::save_outbox(&store, &outbox)?;
        assert_eq!(super::outbox_summary(&store)?.pending, 1);

        // Flush recovers via v2 HMAC-signed heartbeat + events
        let flushed = super::flush_outbox(&config, &store).await?;
        assert_eq!(flushed.pending, 0);
        assert!(flushed.last_success_at.is_some());

        server_task.await?;
        let requests = captured.lock().expect("lock");
        assert_eq!(requests.len(), 3);
        assert!(requests[0].0.starts_with("POST /api/v2/agent/enroll "));
        assert!(requests[1].0.starts_with("POST /api/v2/agent/heartbeat "));
        assert!(requests[2].0.starts_with("POST /api/v2/agent/events "));
        assert!(requests[1]
            .1
            .to_ascii_lowercase()
            .contains("x-liteguard-signature:"));
        assert!(requests[2]
            .1
            .to_ascii_lowercase()
            .contains("x-liteguard-node-id: node-uuid-1"));
        Ok(())
    }

    #[test]
    fn build_live_network_items_prioritizes_risky_outbound_and_respects_privacy() {
        use sentinel_core::RawEvent;
        let mut config = SentinelConfig::default();
        config.panel.privacy_mode = "summary".to_string();
        let events = vec![
            RawEvent::new("network", "listening_socket")
                .with_field("protocol", "tcp")
                .with_field("local_addr", "0.0.0.0")
                .with_field("local_port", "2375")
                .with_field("process_name", "dockerd"),
            RawEvent::new("network", "outbound_connection")
                .with_field("protocol", "tcp")
                .with_field("local_addr", "10.0.0.5")
                .with_field("local_port", "51000")
                .with_field("remote_addr", "198.51.100.77")
                .with_field("remote_port", "4444")
                .with_field("socket_state", "syn_sent")
                .with_field("remote_public", "true")
                .with_field("process_name", "curl"),
            RawEvent::new("network", "outbound_connection")
                .with_field("protocol", "tcp")
                .with_field("local_addr", "100.64.0.2")
                .with_field("local_port", "52000")
                .with_field("remote_addr", "100.64.0.99")
                .with_field("remote_port", "445")
                .with_field("socket_state", "established")
                .with_field("remote_mesh", "true")
                .with_field("process_name", "smbclient"),
        ];

        let items = super::build_live_network_items(&config, &events);
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].remote_addr, "198.51.100.77");
        assert_eq!(items[0].socket_state, "syn_sent");
        assert_eq!(items[1].remote_addr, "100.64.0.99");
        assert_eq!(items[1].scope, "mesh");

        config.privacy.mask_ip = true;
        let redacted = super::build_live_network_items(&config, &events);
        assert!(!redacted[0].remote_addr.contains("198.51.100.77"));
        assert_eq!(redacted[2].local_addr, "0.0.0.0");
    }
}
