use crate::active_response::ActiveResponseReport;
use crate::incident::{Incident, HOST_KILLCHAIN_RULE_ID};
use crate::utils::fs::hash_file_limited;
use chrono::{DateTime, Utc};
use sentinel_core::{DefenseLevel, Finding, RawEvent, SentinelConfig, SentinelError, SentinelResult, Severity};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const SNAPSHOT_DIR_NAME: &str = "evidence-snapshots";
const MAX_RETAINED_SNAPSHOTS: usize = 32;
const MAX_SNAPSHOT_PROCESSES: usize = 64;
const MAX_SNAPSHOT_SOCKETS: usize = 64;
const MAX_AGENT_BINARY_HASH_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForensicSnapshotReceipt {
    pub snapshot_id: String,
    pub path: PathBuf,
    pub sha256: String,
    pub captured_at: DateTime<Utc>,
    pub trigger_reason: String,
    pub finding_count: usize,
    pub incident_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ForensicSnapshotPayload {
    schema_version: u16,
    snapshot_id: String,
    captured_at: DateTime<Utc>,
    host_id: String,
    display_name: String,
    defense_level: String,
    resource_profile: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_binary_blake3: Option<String>,
    trigger_reason: String,
    findings: Vec<Finding>,
    incidents: Vec<Incident>,
    active_response_blocks: Vec<ForensicBlockItem>,
    mesh_isolation_applied: bool,
    suspicious_processes: Vec<ForensicProcessItem>,
    outbound_connections: Vec<ForensicSocketItem>,
    listeners: Vec<ForensicSocketItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ForensicBlockItem {
    finding_id: String,
    ip: String,
    status: String,
    reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ForensicProcessItem {
    pid: String,
    ppid: String,
    name: String,
    exe_path: String,
    cmdline: String,
    parent_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ForensicSocketItem {
    protocol: String,
    local_addr: String,
    local_port: String,
    remote_addr: String,
    remote_port: String,
    socket_state: String,
    process_name: String,
    pid: String,
}

/// Compute and cache the BLAKE3 hash of the currently running agent binary once per process lifetime.
pub fn current_agent_binary_blake3() -> Option<String> {
    static HASH: OnceLock<Option<String>> = OnceLock::new();
    HASH.get_or_init(|| {
        let exe = std::env::current_exe().ok()?;
        hash_file_limited(&exe, MAX_AGENT_BINARY_HASH_BYTES)
            .ok()
            .flatten()
    })
    .clone()
}

/// Capture a bounded, privacy-redacted forensic evidence snapshot when a host kill-chain
/// (`CHAIN-001`) or L3/L4 containment event occurs. Never stores private key or password contents.
pub fn capture_forensic_snapshot(
    config: &SentinelConfig,
    findings: &[Finding],
    incidents: &[Incident],
    active_response: &ActiveResponseReport,
    raw_events: &[RawEvent],
) -> SentinelResult<Option<ForensicSnapshotReceipt>> {
    let Some(trigger_reason) = snapshot_trigger_reason(config, findings, active_response) else {
        return Ok(None);
    };
    let dir = snapshot_dir(config);
    fs::create_dir_all(&dir).map_err(|err| SentinelError::io(&dir, err))?;

    let now = Utc::now();
    let short_id = uuid::Uuid::new_v4().simple().to_string();
    let short_id = &short_id[..8];
    let snapshot_id = format!("incident-{}-{short_id}", now.format("%Y%m%dT%H%M%SZ"));
    let filename = format!("{snapshot_id}.json");
    let path = dir.join(filename);

    let payload = ForensicSnapshotPayload {
        schema_version: 1,
        snapshot_id: snapshot_id.clone(),
        captured_at: now,
        host_id: config.host_id(),
        display_name: config.display_name(),
        defense_level: config
            .active_response
            .effective_defense_level()
            .as_str()
            .to_string(),
        resource_profile: config.agent.resource_profile.clone(),
        agent_binary_blake3: current_agent_binary_blake3(),
        trigger_reason: trigger_reason.clone(),
        findings: findings.to_vec(),
        incidents: incidents.to_vec(),
        active_response_blocks: active_response
            .block_actions
            .iter()
            .map(|a| ForensicBlockItem {
                finding_id: a.finding_id.clone(),
                ip: a.ip.to_string(),
                status: a.status.as_str().to_string(),
                reason: a.reason.clone(),
            })
            .collect(),
        mesh_isolation_applied: active_response.mesh_isolation_applied,
        suspicious_processes: collect_suspicious_processes(raw_events, config),
        outbound_connections: collect_sockets(raw_events, "outbound_connection"),
        listeners: collect_sockets(raw_events, "listening_socket"),
    };

    let bytes = serde_json::to_vec_pretty(&payload)
        .map_err(|err| SentinelError::Config(format!("failed serializing forensic snapshot: {err}")))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let sha256 = format!("{:x}", hasher.finalize());

    fs::write(&path, &bytes).map_err(|err| SentinelError::io(&path, err))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    let _ = prune_old_snapshots(&dir, MAX_RETAINED_SNAPSHOTS);

    Ok(Some(ForensicSnapshotReceipt {
        snapshot_id,
        path,
        sha256,
        captured_at: now,
        trigger_reason,
        finding_count: findings.len(),
        incident_count: incidents.len(),
    }))
}

pub fn snapshot_dir(config: &SentinelConfig) -> PathBuf {
    config.agent.data_dir.join(SNAPSHOT_DIR_NAME)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForensicSnapshotSummary {
    pub snapshot_id: String,
    pub path: PathBuf,
    pub captured_at: DateTime<Utc>,
    pub trigger_reason: String,
    pub defense_level: String,
    pub finding_count: usize,
    pub incident_count: usize,
    pub size_bytes: u64,
}

pub fn list_forensic_snapshots(
    config: &SentinelConfig,
    limit: usize,
) -> SentinelResult<Vec<ForensicSnapshotSummary>> {
    let dir = snapshot_dir(config);
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut items = Vec::new();
    for entry in fs::read_dir(&dir)
        .map_err(|err| SentinelError::io(&dir, err))?
        .filter_map(Result::ok)
    {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(payload) = serde_json::from_str::<ForensicSnapshotPayload>(&raw) else {
            continue;
        };
        items.push(ForensicSnapshotSummary {
            snapshot_id: payload.snapshot_id,
            path,
            captured_at: payload.captured_at,
            trigger_reason: payload.trigger_reason,
            defense_level: payload.defense_level,
            finding_count: payload.findings.len(),
            incident_count: payload.incidents.len(),
            size_bytes: meta.len(),
        });
    }
    items.sort_by_key(|a| std::cmp::Reverse(a.captured_at));
    items.truncate(limit.max(1));
    Ok(items)
}

fn snapshot_trigger_reason(
    config: &SentinelConfig,
    findings: &[Finding],
    active_response: &ActiveResponseReport,
) -> Option<String> {
    if findings.iter().any(|f| f.rule_id == HOST_KILLCHAIN_RULE_ID) {
        return Some("host_killchain_detected".to_string());
    }
    if active_response.mesh_isolation_applied {
        return Some("mesh_isolation_triggered".to_string());
    }
    let level = config.active_response.effective_defense_level();
    if level >= DefenseLevel::L3
        && findings.iter().any(|f| f.severity == Severity::Critical)
    {
        return Some(format!("critical_finding_under_{}", level.as_str()));
    }
    None
}

fn collect_suspicious_processes(
    events: &[RawEvent],
    config: &SentinelConfig,
) -> Vec<ForensicProcessItem> {
    events
        .iter()
        .filter(|e| matches!(e.kind.as_str(), "process_snapshot" | "process_exec"))
        .filter(|e| {
            let exe = e.field("exe_path").unwrap_or("");
            let cmd = e.field("cmdline").unwrap_or("");
            let parent = e.field("parent_name").unwrap_or("").to_ascii_lowercase();
            exe.starts_with("/tmp/")
                || exe.starts_with("/var/tmp/")
                || exe.starts_with("/dev/shm/")
                || cmd.contains("/tmp/")
                || cmd.contains("/var/tmp/")
                || cmd.contains("/dev/shm/")
                || cmd.contains(" -R ")
                || parent.contains("php-fpm")
                || parent.contains("nginx")
                || parent.contains("apache")
        })
        .take(MAX_SNAPSHOT_PROCESSES)
        .map(|e| {
            let raw_cmd = e.field("cmdline").unwrap_or("");
            let cmdline = if config.privacy.mask_command_args {
                crate::utils::redact::mask_command_args(raw_cmd)
            } else {
                redact_inline_secrets(raw_cmd)
            };
            ForensicProcessItem {
                pid: e.field("pid").unwrap_or("").to_string(),
                ppid: e.field("ppid").unwrap_or("").to_string(),
                name: e.field("name").unwrap_or("").to_string(),
                exe_path: e.field("exe_path").unwrap_or("").to_string(),
                cmdline,
                parent_name: e.field("parent_name").unwrap_or("").to_string(),
            }
        })
        .collect()
}

fn redact_inline_secrets(cmd: &str) -> String {
    let mut out = Vec::new();
    let mut redact_next = false;
    for tok in cmd.split_whitespace() {
        if redact_next {
            out.push("[REDACTED]".to_string());
            redact_next = false;
            continue;
        }
        let lower = tok.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "-p" | "--password" | "--passwd" | "--token" | "--secret" | "--api-key"
        ) {
            out.push(tok.to_string());
            redact_next = true;
            continue;
        }
        if let Some((k, _)) = tok.split_once('=') {
            let kl = k.to_ascii_lowercase();
            if kl.contains("pass") || kl.contains("pwd") || kl.contains("token") || kl.contains("secret") {
                out.push(format!("{k}=[REDACTED]"));
                continue;
            }
        }
        if tok.starts_with("-p") && tok.len() > 2 && !tok.starts_with("-p/") {
            out.push("-p[REDACTED]".to_string());
            continue;
        }
        out.push(tok.to_string());
    }
    out.join(" ")
}

fn collect_sockets(events: &[RawEvent], kind: &str) -> Vec<ForensicSocketItem> {
    events
        .iter()
        .filter(|e| e.kind == kind)
        .take(MAX_SNAPSHOT_SOCKETS)
        .map(|e| ForensicSocketItem {
            protocol: e.field("protocol").unwrap_or("").to_string(),
            local_addr: e.field("local_addr").unwrap_or("").to_string(),
            local_port: e.field("local_port").unwrap_or("").to_string(),
            remote_addr: e.field("remote_addr").unwrap_or("").to_string(),
            remote_port: e.field("remote_port").unwrap_or("").to_string(),
            socket_state: e.field("socket_state").unwrap_or("").to_string(),
            process_name: e.field("process_name").unwrap_or("").to_string(),
            pid: e.field("pid").unwrap_or("").to_string(),
        })
        .collect()
}

fn prune_old_snapshots(dir: &Path, keep: usize) -> SentinelResult<()> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|err| SentinelError::io(dir, err))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
        .collect();
    if files.len() <= keep {
        return Ok(());
    }
    files.sort();
    let remove_count = files.len().saturating_sub(keep);
    for old in files.into_iter().take(remove_count) {
        let _ = fs::remove_file(old);
    }
    Ok(())
}
