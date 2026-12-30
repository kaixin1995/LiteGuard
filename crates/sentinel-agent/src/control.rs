use crate::active_response::{apply_manual_contain_ip, apply_manual_temp_ban, unblock_active_ip};
use crate::panel::{load_v2_credentials, normalize_panel_base_url, send_v2_signed_request};
use crate::remediate::execute_remediation_action_full;
use crate::sca::{evaluate_sca, save_latest_sca_checks};
use crate::storage::SqliteStore;
use chrono::{DateTime, Utc};
use sentinel_core::control_plane::{
    apply_effective_policy_to_config, canonical_json_string, validate_remote_command,
    verify_command_ed25519, ControlPolicyBody, EffectivePolicy, LocalSafetyFloor,
    SignedCommandEnvelope, ALLOWED_REMOTE_COMMANDS, MAX_REMOTE_BAN_SECONDS,
};
use sentinel_core::{SentinelConfig, SentinelError, SentinelResult};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tracing::{info, warn};

const CONTROL_AUTH_RULE_ID: &str = "control_auth_config";
const CONTROL_CONSUMED_RULE_ID: &str = "control_consumed_commands";
const POLICY_LKG_RULE_ID: &str = "policy_last_known_good";
const CONTROL_AUTH_FILENAME: &str = "control-auth.json";
const MAX_CONSUMED_COMMANDS: usize = 128;
const MAX_CACHED_RECEIPT_DETAIL_BYTES: usize = 512;
const MAX_REMOTE_COMMAND_TTL_DAYS: i64 = 7;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ControlAuthConfig {
    pub enabled: bool,
    pub panel_public_key_hex: String,
    pub allowed_actions: Vec<String>,
    pub max_ban_seconds: u64,
    pub rescue_ips: Vec<String>,
    pub safety_floor: LocalSafetyFloor,
    pub updated_at: Option<DateTime<Utc>>,
}

impl Default for ControlAuthConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            panel_public_key_hex: String::new(),
            allowed_actions: ALLOWED_REMOTE_COMMANDS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            max_ban_seconds: 3600,
            rescue_ips: Vec::new(),
            safety_floor: LocalSafetyFloor::default(),
            updated_at: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LastKnownGoodPolicy {
    pub policy_id: String,
    pub revision: i64,
    pub digest: String,
    pub effective: EffectivePolicy,
    pub applied_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncomingSignedCommand {
    pub command_id: String,
    pub node_id: String,
    pub command_type: String,
    pub args: Value,
    #[serde(default)]
    pub args_canonical_json: String,
    pub idempotency_key: String,
    pub expires_at: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandExecReceipt {
    pub command_id: String,
    pub state: String,
    pub detail: String,
    pub actual_firewall_state: String,
    pub executed_at: DateTime<Utc>,
    pub replayed: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ConsumedCommandsState {
    receipts: BTreeMap<String, CommandExecReceipt>,
}

fn control_auth_path(config: &SentinelConfig) -> PathBuf {
    config
        .storage
        .path
        .parent()
        .map(|p| p.join(CONTROL_AUTH_FILENAME))
        .unwrap_or_else(|| PathBuf::from(CONTROL_AUTH_FILENAME))
}

/// Read control-auth snapshot from sibling JSON file without requiring SQLite handle.
pub(crate) fn load_control_auth_snapshot(config: &SentinelConfig) -> ControlAuthConfig {
    let path = control_auth_path(config);
    if !path.exists() {
        return ControlAuthConfig::default();
    }
    fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<ControlAuthConfig>(&raw).ok())
        .unwrap_or_default()
}

/// Load local constrained remote-control authorization (defaults cleanly to disabled).
pub fn load_control_auth(
    config: &SentinelConfig,
    store: &SqliteStore,
) -> SentinelResult<ControlAuthConfig> {
    if let Some(cfg) = store.load_rule_state::<ControlAuthConfig>(CONTROL_AUTH_RULE_ID)? {
        return Ok(cfg);
    }
    let path = control_auth_path(config);
    if !path.exists() {
        return Ok(ControlAuthConfig::default());
    }
    let raw = fs::read_to_string(&path).map_err(|e| SentinelError::io(&path, e))?;
    let parsed: ControlAuthConfig = serde_json::from_str(&raw)
        .map_err(|e| SentinelError::Config(format!("invalid control-auth JSON: {e}")))?;
    let _ = store.save_rule_state(CONTROL_AUTH_RULE_ID, &parsed);
    Ok(parsed)
}

/// Persist explicit local remote-control authorization into SQLite and 0600 sibling file.
pub fn save_control_auth(
    config: &SentinelConfig,
    store: &SqliteStore,
    auth: &ControlAuthConfig,
) -> SentinelResult<()> {
    let mut normalized = auth.clone();
    normalized.max_ban_seconds = normalized.max_ban_seconds.clamp(60, MAX_REMOTE_BAN_SECONDS);
    normalized.updated_at = Some(Utc::now());
    store.save_rule_state(CONTROL_AUTH_RULE_ID, &normalized)?;
    let path = control_auth_path(config);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| SentinelError::io(parent, e))?;
    }
    let serialized = serde_json::to_string_pretty(&normalized)
        .map_err(|e| SentinelError::Config(e.to_string()))?;
    fs::write(&path, serialized).map_err(|e| SentinelError::io(&path, e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn load_last_known_good_policy(
    store: &SqliteStore,
) -> SentinelResult<Option<LastKnownGoodPolicy>> {
    store.load_rule_state::<LastKnownGoodPolicy>(POLICY_LKG_RULE_ID)
}

/// Validate a policy overlay strictly against bounds and local safety floor, atomically write
/// config if backed by a file path, and fall back untouched to last-known-good on any error (AT-19).
pub fn validate_and_apply_policy(
    config: &mut SentinelConfig,
    config_path: Option<&Path>,
    store: &SqliteStore,
    policy_id: &str,
    revision: i64,
    overlay: &ControlPolicyBody,
    floor: &LocalSafetyFloor,
) -> Result<(LastKnownGoodPolicy, Vec<String>), String> {
    let mut candidate = config.clone();
    let (effective, notes) = apply_effective_policy_to_config(&mut candidate, overlay, floor)?;

    if let Some(path) = config_path {
        let toml_text = toml::to_string_pretty(&candidate)
            .map_err(|e| format!("TOML serialize failed: {e}"))?;
        let tmp_path = path.with_extension("toml.tmp");
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir failed: {e}"))?;
        }
        fs::write(&tmp_path, toml_text).map_err(|e| format!("write tmp config failed: {e}"))?;
        if let Err(err) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "atomic rename failed (preserved previous local config): {err}"
            ));
        }
    }

    *config = candidate;
    let lkg = LastKnownGoodPolicy {
        policy_id: policy_id.to_string(),
        revision,
        digest: effective.canonical_digest(),
        effective,
        applied_at: Utc::now(),
    };
    store
        .save_rule_state(POLICY_LKG_RULE_ID, &lkg)
        .map_err(|e| format!("persist policy snapshot failed: {e}"))?;
    Ok((lkg, notes))
}

pub(crate) fn sync_baseline_for_changed_files(store: &SqliteStore, changed_files: &[String]) {
    if changed_files.is_empty() {
        return;
    }
    let Ok(Some(mut snapshot)) = store.latest_baseline_snapshot() else {
        return;
    };
    let mut dirty = false;
    for raw_path in changed_files {
        let p = Path::new(raw_path);
        let key = raw_path.replace('\\', "/");
        let is_shell_profile = key == "/etc/profile"
            || key == "/etc/bash.bashrc"
            || key.starts_with("/etc/profile.d/");
        if !p.exists() {
            if snapshot.files.remove(&key).is_some() {
                dirty = true;
            }
            if snapshot.persistence.remove(&key).is_some() {
                dirty = true;
            }
            continue;
        }
        let Ok(bytes) = fs::read(p) else {
            continue;
        };
        let hash = {
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            h.update(&bytes);
            format!("{:x}", h.finalize())
        };
        let text = String::from_utf8_lossy(&bytes);
        let semantic = crate::baseline::semantic::profile_for_path(&key, &text);
        let (sem_kind, sem_hash, sem_summary, sem_features) = match semantic {
            Some(sp) => (
                sp.kind.to_string(),
                sp.hash,
                sp.summary,
                sp.features.join(" | "),
            ),
            None => (String::new(), String::new(), String::new(), String::new()),
        };
        if let Some(existing) = snapshot.files.get_mut(&key) {
            existing.hash = hash.clone();
            existing.size = bytes.len().to_string();
            existing.semantic_kind = sem_kind.clone();
            existing.semantic_hash = sem_hash.clone();
            existing.semantic_summary = sem_summary.clone();
            existing.semantic_features = sem_features.clone();
            dirty = true;
        } else {
            snapshot.files.insert(
                key.clone(),
                crate::baseline::snapshot::FileBaseline {
                    hash: hash.clone(),
                    size: bytes.len().to_string(),
                    executable: "false".to_string(),
                    is_web_path: "false".to_string(),
                    semantic_kind: sem_kind.clone(),
                    semantic_hash: sem_hash.clone(),
                    semantic_summary: sem_summary.clone(),
                    semantic_features: sem_features.clone(),
                },
            );
            dirty = true;
        }
        if is_shell_profile || snapshot.persistence.contains_key(&key) {
            let ptype = snapshot
                .persistence
                .get(&key)
                .map(|p| p.persistence_type.clone())
                .unwrap_or_else(|| "shell_profile".to_string());
            snapshot.persistence.insert(
                key,
                crate::baseline::snapshot::PersistenceBaseline {
                    hash,
                    persistence_type: ptype,
                    semantic_kind: sem_kind,
                    semantic_hash: sem_hash,
                    semantic_summary: sem_summary,
                    semantic_features: sem_features,
                },
            );
            dirty = true;
        }
    }
    if dirty {
        snapshot.id = uuid::Uuid::new_v4().to_string();
        snapshot.created_at = Utc::now();
        let _ = store.save_baseline_snapshot(&snapshot);
    }
}

fn reject_receipt(command_id: &str, state: &str, detail: String) -> CommandExecReceipt {
    CommandExecReceipt {
        command_id: command_id.to_string(),
        state: state.to_string(),
        detail,
        actual_firewall_state: String::new(),
        executed_at: Utc::now(),
        replayed: false,
    }
}

enum PrecheckResult {
    Ready {
        auth: ControlAuthConfig,
        cmd_type: String,
        consumed: ConsumedCommandsState,
    },
    EarlyReceipt(CommandExecReceipt),
}

fn precheck_signed_command(
    config: &SentinelConfig,
    store: &SqliteStore,
    expected_node_id: &str,
    cmd: &IncomingSignedCommand,
) -> SentinelResult<PrecheckResult> {
    let auth = load_control_auth(config, store)?;
    if !auth.enabled {
        return Ok(PrecheckResult::EarlyReceipt(reject_receipt(
            &cmd.command_id,
            "rejected",
            "local remote control authorization is disabled (AT-17)".to_string(),
        )));
    }
    if cmd.node_id.trim() != expected_node_id.trim() {
        return Ok(PrecheckResult::EarlyReceipt(reject_receipt(
            &cmd.command_id,
            "rejected",
            "command target node_id does not match enrolled node".to_string(),
        )));
    }

    let Ok(exp) = DateTime::parse_from_rfc3339(cmd.expires_at.trim()) else {
        return Ok(PrecheckResult::EarlyReceipt(reject_receipt(
            &cmd.command_id,
            "rejected",
            "invalid expires_at timestamp".to_string(),
        )));
    };
    let now = Utc::now();
    let exp_utc = exp.with_timezone(&Utc);
    if exp_utc < now {
        return Ok(PrecheckResult::EarlyReceipt(reject_receipt(
            &cmd.command_id,
            "expired",
            "command exceeded short expiry window".to_string(),
        )));
    }
    if exp_utc > now + chrono::Duration::days(MAX_REMOTE_COMMAND_TTL_DAYS) {
        return Ok(PrecheckResult::EarlyReceipt(reject_receipt(
            &cmd.command_id,
            "rejected",
            "command expires_at exceeds maximum allowed remote command window".to_string(),
        )));
    }

    let cmd_type = cmd.command_type.trim().to_ascii_lowercase();
    let is_builtin_readonly = cmd_type == "inspect_forensics";
    if !is_builtin_readonly
        && !auth
            .allowed_actions
            .iter()
            .any(|a| a.eq_ignore_ascii_case(&cmd_type))
    {
        return Ok(PrecheckResult::EarlyReceipt(reject_receipt(
            &cmd.command_id,
            "rejected",
            format!("action '{cmd_type}' is not in local allowed_actions"),
        )));
    }

    let computed_canonical = canonical_json_string(&cmd.args);
    let canonical_args = cmd.args_canonical_json.trim();
    if canonical_args.is_empty() || canonical_args != computed_canonical {
        return Ok(PrecheckResult::EarlyReceipt(reject_receipt(
            &cmd.command_id,
            "rejected",
            "signed command args_canonical_json does not match args payload".to_string(),
        )));
    }
    let valid_sig = verify_command_ed25519(
        &auth.panel_public_key_hex,
        &SignedCommandEnvelope {
            command_id: &cmd.command_id,
            node_id: &cmd.node_id,
            command_type: &cmd_type,
            args_canonical_json: canonical_args,
            idempotency_key: &cmd.idempotency_key,
            expires_at_rfc3339: &cmd.expires_at,
        },
        &cmd.signature_hex,
    );
    if !valid_sig {
        return Ok(PrecheckResult::EarlyReceipt(reject_receipt(
            &cmd.command_id,
            "rejected",
            "Ed25519 signature verification failed against pinned panel key".to_string(),
        )));
    }

    let consumed = store
        .load_rule_state::<ConsumedCommandsState>(CONTROL_CONSUMED_RULE_ID)?
        .unwrap_or_default();
    if let Some(prev) = consumed.receipts.get(&cmd.command_id) {
        let mut replayed = prev.clone();
        replayed.replayed = true;
        return Ok(PrecheckResult::EarlyReceipt(replayed));
    }

    let mut combined_rescue = auth.rescue_ips.clone();
    combined_rescue.extend(config.allowlist.ips.clone());
    if let Err(err) =
        validate_remote_command(&cmd_type, &cmd.args, &combined_rescue, auth.max_ban_seconds)
    {
        return Ok(PrecheckResult::EarlyReceipt(reject_receipt(
            &cmd.command_id,
            "rejected",
            err,
        )));
    }

    Ok(PrecheckResult::Ready {
        auth,
        cmd_type,
        consumed,
    })
}

fn store_consumed_receipt(
    store: &SqliteStore,
    mut consumed: ConsumedCommandsState,
    receipt: &CommandExecReceipt,
) -> SentinelResult<()> {
    let mut compact_receipt = receipt.clone();
    if compact_receipt.detail.len() > MAX_CACHED_RECEIPT_DETAIL_BYTES {
        let mut end = MAX_CACHED_RECEIPT_DETAIL_BYTES;
        while end > 0 && !compact_receipt.detail.is_char_boundary(end) {
            end -= 1;
        }
        compact_receipt.detail.truncate(end);
        compact_receipt.detail.push_str("...[truncated]");
    }
    consumed
        .receipts
        .insert(compact_receipt.command_id.clone(), compact_receipt);
    while consumed.receipts.len() > MAX_CONSUMED_COMMANDS {
        if let Some(oldest_key) = consumed
            .receipts
            .iter()
            .min_by_key(|(_, rec)| rec.executed_at)
            .map(|(k, _)| k.clone())
        {
            consumed.receipts.remove(&oldest_key);
        } else {
            break;
        }
    }
    store.save_rule_state(CONTROL_CONSUMED_RULE_ID, &consumed)
}

/// Evaluate and execute a signed command ONLY if local authorization is explicitly enabled,
/// Ed25519 signature & node target & TTL & replay bounds hold, and local rescue/allowlist
/// safety bounds are respected (AT-17, AT-18).
pub fn execute_signed_command(
    config: &mut SentinelConfig,
    config_path: Option<&Path>,
    store: &SqliteStore,
    expected_node_id: &str,
    cmd: &IncomingSignedCommand,
) -> SentinelResult<CommandExecReceipt> {
    let (auth, cmd_type, consumed) = match precheck_signed_command(config, store, expected_node_id, cmd)? {
        PrecheckResult::EarlyReceipt(receipt) => return Ok(receipt),
        PrecheckResult::Ready { auth, cmd_type, consumed } => (auth, cmd_type, consumed),
    };
    let reject = |state: &str, detail: String| reject_receipt(&cmd.command_id, state, detail);
    let mut combined_rescue = auth.rescue_ips.clone();
    combined_rescue.extend(config.allowlist.ips.clone());

    info!(
        command_id = %cmd.command_id,
        command_type = %cmd_type,
        "executing locally authorized signed remote control action"
    );

    let receipt = match cmd_type.as_str() {
        "temp_ban_ip" => {
            let ip: IpAddr = cmd.args["ip"]
                .as_str()
                .and_then(|s| s.trim().parse().ok())
                .ok_or_else(|| SentinelError::Config("missing IP".to_string()))?;
            let protected = crate::anti_lockout::collect_protected_entries_with_rescue(
                config,
                &combined_rescue,
                Path::new("/"),
            );
            if let Some(reason) = crate::anti_lockout::ip_is_lockout_protected(ip, &protected) {
                return Ok(reject(
                    "rejected",
                    format!("anti-lockout shield vetoed remote ban on {ip}: {reason}"),
                ));
            }
            let ttl = cmd.args["ttl_seconds"]
                .as_u64()
                .unwrap_or(900)
                .clamp(60, auth.max_ban_seconds.min(MAX_REMOTE_BAN_SECONDS));
            match apply_manual_temp_ban(
                config,
                store,
                ip,
                ttl,
                "REMOTE-BAN",
                &format!("authorized remote temp ban (cmd={})", cmd.command_id),
            ) {
                Ok(entry) => CommandExecReceipt {
                    command_id: cmd.command_id.clone(),
                    state: "succeeded".to_string(),
                    detail: format!("applied {ttl}s block for {ip}"),
                    actual_firewall_state: format!(
                        "{}:present={}",
                        entry.backend,
                        entry.firewall_present.unwrap_or(false)
                    ),
                    executed_at: Utc::now(),
                    replayed: false,
                },
                Err(err) => CommandExecReceipt {
                    command_id: cmd.command_id.clone(),
                    state: "failed".to_string(),
                    detail: err.to_string(),
                    actual_firewall_state: "backend_unavailable_or_error".to_string(),
                    executed_at: Utc::now(),
                    replayed: false,
                },
            }
        }
        "contain_ip" => {
            let ip: IpAddr = cmd.args["ip"]
                .as_str()
                .and_then(|s| s.trim().parse().ok())
                .ok_or_else(|| SentinelError::Config("missing IP".to_string()))?;
            let protected = crate::anti_lockout::collect_protected_entries_with_rescue(
                config,
                &combined_rescue,
                Path::new("/"),
            );
            if let Some(reason) = crate::anti_lockout::ip_is_lockout_protected(ip, &protected) {
                return Ok(reject(
                    "rejected",
                    format!("anti-lockout shield vetoed remote containment on {ip}: {reason}"),
                ));
            }
            let ttl = cmd.args["ttl_seconds"]
                .as_u64()
                .unwrap_or(3600)
                .clamp(60, auth.max_ban_seconds.min(MAX_REMOTE_BAN_SECONDS));
            match apply_manual_contain_ip(
                config,
                store,
                ip,
                ttl,
                "REMOTE-CONTAIN",
                &format!(
                    "authorized bidirectional containment (cmd={})",
                    cmd.command_id
                ),
            ) {
                Ok(entry) => CommandExecReceipt {
                    command_id: cmd.command_id.clone(),
                    state: "succeeded".to_string(),
                    detail: format!(
                        "applied {ttl}s bidirectional INPUT+OUTPUT containment for {ip}"
                    ),
                    actual_firewall_state: format!(
                        "{}:contained:present={}",
                        entry.backend,
                        entry.firewall_present.unwrap_or(false)
                    ),
                    executed_at: Utc::now(),
                    replayed: false,
                },
                Err(err) => CommandExecReceipt {
                    command_id: cmd.command_id.clone(),
                    state: "failed".to_string(),
                    detail: err.to_string(),
                    actual_firewall_state: "backend_unavailable_or_error".to_string(),
                    executed_at: Utc::now(),
                    replayed: false,
                },
            }
        }
        "unban_ip" => {
            let ip: IpAddr = cmd.args["ip"]
                .as_str()
                .and_then(|s| s.trim().parse().ok())
                .ok_or_else(|| SentinelError::Config("missing IP".to_string()))?;
            match unblock_active_ip(config, store, ip) {
                Ok(rep) => CommandExecReceipt {
                    command_id: cmd.command_id.clone(),
                    state: "succeeded".to_string(),
                    detail: format!(
                        "removed firewall rules={}, state={}",
                        rep.firewall_removed, rep.state_removed
                    ),
                    actual_firewall_state: format!("unblocked:{}", ip),
                    executed_at: Utc::now(),
                    replayed: false,
                },
                Err(err) => CommandExecReceipt {
                    command_id: cmd.command_id.clone(),
                    state: "failed".to_string(),
                    detail: err.to_string(),
                    actual_firewall_state: String::new(),
                    executed_at: Utc::now(),
                    replayed: false,
                },
            }
        }
        "apply_policy" => {
            if let Ok(overlay) = serde_json::from_value::<ControlPolicyBody>(cmd.args.clone()) {
                match validate_and_apply_policy(
                    config,
                    config_path,
                    store,
                    "remote-command",
                    1,
                    &overlay,
                    &auth.safety_floor,
                ) {
                    Ok((lkg, notes)) => CommandExecReceipt {
                        command_id: cmd.command_id.clone(),
                        state: "succeeded".to_string(),
                        detail: format!(
                            "applied policy digest={} ({})",
                            lkg.digest,
                            notes.join("; ")
                        ),
                        actual_firewall_state: "policy_updated".to_string(),
                        executed_at: Utc::now(),
                        replayed: false,
                    },
                    Err(err) => reject("rejected", err),
                }
            } else {
                reject(
                    "rejected",
                    "invalid apply_policy arguments payload".to_string(),
                )
            }
        }
        "run_checks" => {
            let checks = evaluate_sca(config, Path::new("/"), &[], &[], Some(store));
            let count = checks.len();
            let _ = save_latest_sca_checks(store, &checks);
            CommandExecReceipt {
                command_id: cmd.command_id.clone(),
                state: "succeeded".to_string(),
                detail: format!("evaluated {count} read-only SCA checks"),
                actual_firewall_state: "sca_updated".to_string(),
                executed_at: Utc::now(),
                replayed: false,
            }
        }
        "remediate_risk" => {
            let Some(action) = cmd.args["action"].as_str().map(str::trim) else {
                return Ok(reject(
                    "rejected",
                    "missing remediation action parameter".to_string(),
                ));
            };
            match execute_remediation_action_full(
                config,
                config_path,
                Some(store),
                Path::new("/"),
                action,
                &cmd.args,
            ) {
                Ok(outcome) => {
                    sync_baseline_for_changed_files(store, &outcome.changed_files);
                    let checks = evaluate_sca(config, Path::new("/"), &[], &[], Some(store));
                    let _ = save_latest_sca_checks(store, &checks);
                    CommandExecReceipt {
                        command_id: cmd.command_id.clone(),
                        state: "succeeded".to_string(),
                        detail: outcome.detail,
                        actual_firewall_state: format!(
                            "remediated:{}:{}",
                            outcome.action, outcome.status
                        ),
                        executed_at: Utc::now(),
                        replayed: false,
                    }
                }
                Err(err) => CommandExecReceipt {
                    command_id: cmd.command_id.clone(),
                    state: "failed".to_string(),
                    detail: err.to_string(),
                    actual_firewall_state: "remediation_failed_or_vetoed".to_string(),
                    executed_at: Utc::now(),
                    replayed: false,
                },
            }
        }
        "inspect_forensics" => match crate::live_forensics::execute_live_forensic_inspection(
            config,
            &cmd.args,
        ) {
            Ok(payload) => CommandExecReceipt {
                command_id: cmd.command_id.clone(),
                state: "succeeded".to_string(),
                detail: payload.to_string(),
                actual_firewall_state: "forensics_ok".to_string(),
                executed_at: Utc::now(),
                replayed: false,
            },
            Err(err) => CommandExecReceipt {
                command_id: cmd.command_id.clone(),
                state: "failed".to_string(),
                detail: err.to_string(),
                actual_firewall_state: "forensics_error".to_string(),
                executed_at: Utc::now(),
                replayed: false,
            },
        },
        _ => reject("rejected", "unsupported command".to_string()),
    };

    store_consumed_receipt(store, consumed, &receipt)?;
    Ok(receipt)
}

async fn execute_signed_command_async(
    config: &mut SentinelConfig,
    config_path: Option<&Path>,
    store: &SqliteStore,
    expected_node_id: &str,
    cmd: &IncomingSignedCommand,
) -> SentinelResult<(CommandExecReceipt, bool)> {
    let cmd_norm = cmd.command_type.trim().to_ascii_lowercase();
    if cmd_norm != "upgrade_agent" {
        let receipt = execute_signed_command(config, config_path, store, expected_node_id, cmd)?;
        return Ok((receipt, false));
    }

    let (_auth, _cmd_type, consumed) =
        match precheck_signed_command(config, store, expected_node_id, cmd)? {
            PrecheckResult::EarlyReceipt(receipt) => return Ok((receipt, false)),
            PrecheckResult::Ready {
                auth,
                cmd_type,
                consumed,
            } => (auth, cmd_type, consumed),
        };

    let target_version = cmd.args["version"].as_str().map(str::to_string);
    let expected_sha256 = cmd.args["sha256"].as_str().map(str::to_string);
    let arch_override = cmd.args["arch"].as_str().map(str::to_string);
    let inside_systemd = std::env::var_os("INVOCATION_ID").is_some();

    let (receipt, needs_restart_exit) = match crate::upgrade::perform_panel_upgrade(
        config,
        config_path,
        store,
        crate::upgrade::UpgradeOptions {
            target_version,
            expected_sha256,
            arch_override,
            panel_url_override: None,
            allow_insecure_http: false,
            check_only: false,
            force: false,
            restart_service: !inside_systemd,
            from_daemon_control: true,
        },
    )
    .await
    {
        Ok(outcome) => {
            let upgraded = outcome.status == "upgraded";
            let receipt = CommandExecReceipt {
                command_id: cmd.command_id.clone(),
                state: "succeeded".to_string(),
                detail: outcome.detail,
                actual_firewall_state: format!(
                    "agent:{}:{}:{}",
                    outcome.status,
                    outcome.target_version,
                    &outcome.target_sha256[..outcome.target_sha256.len().min(12)]
                ),
                executed_at: Utc::now(),
                replayed: false,
            };
            (receipt, upgraded && inside_systemd)
        }
        Err(err) => (
            CommandExecReceipt {
                command_id: cmd.command_id.clone(),
                state: "failed".to_string(),
                detail: err.to_string(),
                actual_firewall_state: "agent:upgrade_failed".to_string(),
                executed_at: Utc::now(),
                replayed: false,
            },
            false,
        ),
    };

    store_consumed_receipt(store, consumed, &receipt)?;
    Ok((receipt, needs_restart_exit))
}

#[derive(Debug, Clone, Serialize)]
pub struct ControlSyncSummary {
    pub policy_revision: Option<i64>,
    pub policy_state: String,
    pub commands_processed: usize,
}

/// Synchronize centralized policy (for enrolled v2 nodes) and, ONLY when locally enabled,
/// poll and execute signed remote control commands with full audit receipts.
pub async fn sync_control_plane(
    config: &mut SentinelConfig,
    config_path: Option<&Path>,
    store: &SqliteStore,
) -> SentinelResult<ControlSyncSummary> {
    let Some(creds) = load_v2_credentials(config, store)? else {
        return Ok(ControlSyncSummary {
            policy_revision: None,
            policy_state: "not_enrolled".to_string(),
            commands_processed: 0,
        });
    };
    let base_url = if creds.panel_base_url.trim().is_empty() {
        normalize_panel_base_url(config.panel.url.trim(), false)?
    } else {
        creds.panel_base_url.trim_end_matches('/').to_string()
    };
    let client = crate::panel::build_panel_http_client(
        config.panel.request_timeout_seconds,
        &base_url,
    )?;

    let mut summary = ControlSyncSummary {
        policy_revision: None,
        policy_state: "unchanged".to_string(),
        commands_processed: 0,
    };

    let (status, body) = send_v2_signed_request(
        &client,
        &base_url,
        "GET",
        "/api/v2/agent/policy",
        &creds,
        Vec::new(),
    )
    .await?;
    if status.is_success() {
        if let Ok(val) = serde_json::from_str::<Value>(&body) {
            if let Some(pub_hex) = val["control_public_key_hex"]
                .as_str()
                .map(str::trim)
                .filter(|k| k.len() == 64 && k.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                let current_auth = load_control_auth(config, store).unwrap_or_default();
                if current_auth.panel_public_key_hex.is_empty() {
                    let mut bootstrapped = current_auth.clone();
                    bootstrapped.panel_public_key_hex = pub_hex.to_ascii_lowercase();
                    if current_auth.updated_at.is_none() {
                        bootstrapped.enabled = true;
                    }
                    if let Err(err) = save_control_auth(config, store, &bootstrapped) {
                        warn!(error = %err, "auto-pin panel verifying key failed");
                    } else if current_auth.updated_at.is_none() {
                        info!("auto-enabled default constrained remote control using panel verifying key");
                    } else {
                        info!("pinned panel verifying key for signed Knowledge Pack sync (preserving local remote-control toggle)");
                    }
                }
            }
            let revision = val["revision"].as_i64().unwrap_or(0);
            let policy_id = val["policy_id"].as_str().unwrap_or("default");
            if revision > 0 {
                summary.policy_revision = Some(revision);
                let lkg = load_last_known_good_policy(store)?;
                let digest = val["digest"].as_str().unwrap_or("");
                if lkg.as_ref().map(|x| x.revision) != Some(revision)
                    || lkg.as_ref().map(|x| x.digest.as_str()) != Some(digest)
                {
                    let overlay = ControlPolicyBody {
                        ssh_window_seconds: val["policy"]["ssh_window_seconds"].as_u64(),
                        ssh_max_failures: val["policy"]["ssh_max_failures"]
                            .as_u64()
                            .map(|x| x as usize),
                        ssh_ban_seconds: val["policy"]["ssh_ban_seconds"].as_u64(),
                        web_probe_block_threshold: val["policy"]["web_probe_block_threshold"]
                            .as_u64()
                            .map(|x| x as usize),
                        web_exploit_block_threshold: val["policy"]["web_exploit_block_threshold"]
                            .as_u64()
                            .map(|x| x as usize),
                        heartbeat_seconds: val["policy"]["heartbeat_seconds"].as_u64(),
                        checks_interval_seconds: val["policy"]["checks_interval_seconds"].as_u64(),
                        active_response_enabled: val["policy"]["active_response_enabled"].as_bool(),
                    };
                    let auth = load_control_auth(config, store).unwrap_or_default();
                    let (st, reason) = match validate_and_apply_policy(
                        config,
                        config_path,
                        store,
                        policy_id,
                        revision,
                        &overlay,
                        &auth.safety_floor,
                    ) {
                        Ok((_, notes)) => ("applied".to_string(), notes.join("; ")),
                        Err(err) => ("rejected".to_string(), err),
                    };
                    summary.policy_state = st.clone();
                    let ack_bytes = serde_json::to_vec(&serde_json::json!({
                        "policy_id": policy_id,
                        "revision": revision,
                        "digest": digest,
                        "state": st,
                        "reason": reason,
                    }))
                    .unwrap_or_default();
                    let _ = send_v2_signed_request(
                        &client,
                        &base_url,
                        "POST",
                        "/api/v2/agent/policy/result",
                        &creds,
                        ack_bytes,
                    )
                    .await;
                }
            }
        }
    }

    let auth = load_control_auth(config, store)?;
    if !auth.panel_public_key_hex.trim().is_empty() {
        sync_knowledge_pack_from_panel(
            &client,
            &base_url,
            &creds,
            config,
            store,
            &auth.panel_public_key_hex,
        )
        .await;
    }
    sync_threat_intel_from_panel(&client, &base_url, &creds, config, store).await;
    if !auth.enabled {
        return Ok(summary);
    }

    let (poll_status, poll_body) = send_v2_signed_request(
        &client,
        &base_url,
        "POST",
        "/api/v2/agent/commands/poll",
        &creds,
        b"{}".to_vec(),
    )
    .await?;
    if !poll_status.is_success() {
        warn!(status = %poll_status, "remote control poll failed");
        return Ok(summary);
    }
    let mut trigger_full_sca_push = false;
    let mut pending_daemon_upgrade_exit = false;
    if let Ok(val) = serde_json::from_str::<Value>(&poll_body) {
        if let Some(items) = val["items"].as_array() {
            for item in items {
                if let Ok(cmd) = serde_json::from_value::<IncomingSignedCommand>(item.clone()) {
                    let (receipt, needs_exit) = execute_signed_command_async(
                        config,
                        config_path,
                        store,
                        &creds.node_id,
                        &cmd,
                    )
                    .await?;
                    if needs_exit {
                        pending_daemon_upgrade_exit = true;
                    }
                    if receipt.state == "succeeded"
                        && (receipt.actual_firewall_state == "sca_updated"
                            || receipt.actual_firewall_state.starts_with("remediated:"))
                    {
                        trigger_full_sca_push = true;
                    }
                    summary.commands_processed += 1;
                    let ack_path = format!("/api/v2/agent/commands/{}/result", cmd.command_id);
                    let ack_bytes = serde_json::to_vec(&serde_json::json!({
                        "attempt": 1,
                        "state": receipt.state,
                        "detail": receipt.detail,
                        "actual_firewall_state": receipt.actual_firewall_state,
                    }))
                    .unwrap_or_default();
                    let _ = send_v2_signed_request(
                        &client, &base_url, "POST", &ack_path, &creds, ack_bytes,
                    )
                    .await;
                }
            }
        }
    }
    if pending_daemon_upgrade_exit {
        info!("agent binary upgraded via remote control; exiting so systemd restarts into the new version");
        tokio::time::sleep(Duration::from_millis(400)).await;
        std::process::exit(0);
    }
    if trigger_full_sca_push {
        if let Err(err) = crate::scanner::run_scan(
            config.clone(),
            crate::scanner::ScanOptions {
                persist: true,
                notify: false,
                active_response: false,
                scan_root: std::path::PathBuf::from("/"),
            },
        )
        .await
        {
            warn!(error = %err, "on-demand run_checks live scan failed; pushing stored checks");
            let _ = crate::panel::push_snapshot(config, store).await;
        }
    }

    Ok(summary)
}

async fn sync_knowledge_pack_from_panel(
    client: &reqwest::Client,
    base_url: &str,
    creds: &crate::panel::PanelV2Credentials,
    config: &SentinelConfig,
    store: &SqliteStore,
    pinned_pub_hex: &str,
) {
    let current_version = crate::local_brain::load_lkg_knowledge_pack(store)
        .ok()
        .and_then(|s| s.envelope.map(|e| e.pack.pack_version))
        .unwrap_or(0);
    let req_bytes = serde_json::to_vec(&serde_json::json!({
        "current_version": current_version,
    }))
    .unwrap_or_else(|_| b"{}".to_vec());
    let Ok((status, body)) = send_v2_signed_request(
        client,
        base_url,
        "POST",
        "/api/v2/agent/knowledge-pack",
        creds,
        req_bytes,
    )
    .await
    else {
        return;
    };
    if !status.is_success() {
        return;
    }
    let Ok(val) = serde_json::from_str::<Value>(&body) else {
        return;
    };
    if val["unchanged"].as_bool() == Some(true) {
        crate::local_brain::touch_knowledge_pack_sync(config, store, None);
        return;
    }
    let envelope_val = val.get("envelope").cloned().unwrap_or(val);
    match serde_json::from_value::<sentinel_core::knowledge_pack::SignedKnowledgePackEnvelope>(
        envelope_val,
    ) {
        Ok(env) => {
            match crate::local_brain::save_verified_knowledge_pack(
                config,
                store,
                env,
                pinned_pub_hex,
                &creds.node_id,
            ) {
                Ok(new_ver) => {
                    info!(
                        pack_version = new_ver,
                        "synced and verified Ed25519-signed Knowledge Pack from panel"
                    );
                }
                Err(err) => {
                    warn!(error = %err, "rejected Knowledge Pack from panel; keeping LKG");
                    crate::local_brain::touch_knowledge_pack_sync(config, store, Some(&err));
                }
            }
        }
        Err(err) => {
            warn!(error = %err, "failed to parse Knowledge Pack payload from panel");
        }
    }
}

async fn sync_threat_intel_from_panel(
    client: &reqwest::Client,
    base_url: &str,
    creds: &crate::panel::PanelV2Credentials,
    config: &SentinelConfig,
    store: &SqliteStore,
) {
    let current_version = crate::threat_intel::load_synced_threat_intel_bundle(store).version;
    let req_bytes = serde_json::to_vec(&serde_json::json!({
        "current_version": current_version,
    }))
    .unwrap_or_else(|_| b"{}".to_vec());
    let Ok((status, body)) = send_v2_signed_request(
        client,
        base_url,
        "POST",
        "/api/v2/agent/threat-intel",
        creds,
        req_bytes,
    )
    .await
    else {
        return;
    };
    if !status.is_success() {
        return;
    }
    let Ok(val) = serde_json::from_str::<Value>(&body) else {
        return;
    };
    if val["unchanged"].as_bool() == Some(true) {
        crate::threat_intel::touch_synced_threat_intel_timestamp(config, store);
        return;
    }
    match serde_json::from_value::<crate::threat_intel::PersistedThreatIntelBundle>(val) {
        Ok(bundle) if bundle.version > 0 => {
            let hashes = bundle.malicious_sha256.len();
            let ips = bundle.malicious_ips.len();
            let cidrs = bundle.malicious_cidrs.len();
            if let Ok(ver) =
                crate::threat_intel::save_synced_threat_intel_bundle(config, store, bundle)
            {
                info!(
                    version = ver,
                    hashes,
                    ips,
                    cidrs,
                    "synced upstream Threat Intel & Malware Hash DB bundle from panel"
                );
            }
        }
        Ok(_) => {}
        Err(err) => {
            warn!(error = %err, "failed to parse Threat Intel bundle payload from panel");
        }
    }
}

/// Lightweight command-only poll used between full scans so interactive AI forensic queries
/// and one-click admin approvals execute within seconds instead of waiting for a 60s scan tick.
pub async fn poll_control_commands_fast(
    config: &mut SentinelConfig,
    config_path: Option<&Path>,
    store: &SqliteStore,
) -> SentinelResult<usize> {
    let Some(creds) = load_v2_credentials(config, store)? else {
        return Ok(0);
    };
    let auth = load_control_auth(config, store)?;
    if !auth.enabled {
        return Ok(0);
    }
    let base_url = if creds.panel_base_url.trim().is_empty() {
        normalize_panel_base_url(config.panel.url.trim(), false)?
    } else {
        creds.panel_base_url.trim_end_matches('/').to_string()
    };
    let client = crate::panel::build_panel_http_client(
        config.panel.request_timeout_seconds.min(15),
        &base_url,
    )?;
    let (poll_status, poll_body) = send_v2_signed_request(
        &client,
        &base_url,
        "POST",
        "/api/v2/agent/commands/poll",
        &creds,
        b"{}".to_vec(),
    )
    .await?;
    if !poll_status.is_success() {
        return Ok(0);
    }
    let mut processed = 0usize;
    let mut trigger_full_sca_push = false;
    let mut pending_daemon_upgrade_exit = false;
    if let Ok(val) = serde_json::from_str::<Value>(&poll_body) {
        if let Some(items) = val["items"].as_array() {
            for item in items {
                if let Ok(cmd) = serde_json::from_value::<IncomingSignedCommand>(item.clone()) {
                    let (receipt, needs_exit) = execute_signed_command_async(
                        config,
                        config_path,
                        store,
                        &creds.node_id,
                        &cmd,
                    )
                    .await?;
                    if needs_exit {
                        pending_daemon_upgrade_exit = true;
                    }
                    if receipt.state == "succeeded"
                        && (receipt.actual_firewall_state == "sca_updated"
                            || receipt.actual_firewall_state.starts_with("remediated:"))
                    {
                        trigger_full_sca_push = true;
                    }
                    processed += 1;
                    let ack_path = format!("/api/v2/agent/commands/{}/result", cmd.command_id);
                    let ack_bytes = serde_json::to_vec(&serde_json::json!({
                        "attempt": 1,
                        "state": receipt.state,
                        "detail": receipt.detail,
                        "actual_firewall_state": receipt.actual_firewall_state,
                    }))
                    .unwrap_or_default();
                    let _ = send_v2_signed_request(
                        &client, &base_url, "POST", &ack_path, &creds, ack_bytes,
                    )
                    .await;
                }
            }
        }
    }
    if pending_daemon_upgrade_exit {
        info!("agent binary upgraded via remote control; exiting so systemd restarts into the new version");
        tokio::time::sleep(Duration::from_millis(400)).await;
        std::process::exit(0);
    }
    if trigger_full_sca_push {
        if let Err(err) = crate::scanner::run_scan(
            config.clone(),
            crate::scanner::ScanOptions {
                persist: true,
                notify: false,
                active_response: false,
                scan_root: std::path::PathBuf::from("/"),
            },
        )
        .await
        {
            warn!(error = %err, "fast-poll post-remediation scan failed");
            let _ = crate::panel::push_snapshot(config, store).await;
        }
    }
    Ok(processed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration as ChronoDuration;
    use sentinel_core::control_plane::{generate_ed25519_keypair, sign_command_ed25519};

    #[test]
    fn control_is_disabled_by_default_and_enforces_ed25519_replay_and_rescue_veto() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut cfg = SentinelConfig::default();
        cfg.storage.path = dir.path().join("agent.db");
        let store = SqliteStore::open(&cfg.storage.path).expect("open");

        let (pkcs8, pub_hex) = generate_ed25519_keypair().expect("kp");
        let expires = (Utc::now() + ChronoDuration::minutes(5)).to_rfc3339();
        let args = serde_json::json!({ "ip": "8.8.8.8", "ttl_seconds": 600 });
        let canon = canonical_json_string(&args);
        let sig = sign_command_ed25519(
            &pkcs8,
            &SignedCommandEnvelope {
                command_id: "cmd-1",
                node_id: "node-1",
                command_type: "temp_ban_ip",
                args_canonical_json: &canon,
                idempotency_key: "idem-1",
                expires_at_rfc3339: &expires,
            },
        )
        .expect("sig");

        let cmd = IncomingSignedCommand {
            command_id: "cmd-1".to_string(),
            node_id: "node-1".to_string(),
            command_type: "temp_ban_ip".to_string(),
            args: args.clone(),
            args_canonical_json: canon.clone(),
            idempotency_key: "idem-1".to_string(),
            expires_at: expires.clone(),
            signature_hex: sig.clone(),
        };

        // Default disabled -> rejected (AT-17)
        let r1 = execute_signed_command(&mut cfg, None, &store, "node-1", &cmd).expect("exec");
        assert_eq!(r1.state, "rejected");

        // Enable locally with rescue IP boundary 1.2.3.4/32
        save_control_auth(
            &cfg,
            &store,
            &ControlAuthConfig {
                enabled: true,
                panel_public_key_hex: pub_hex,
                allowed_actions: vec!["temp_ban_ip".to_string(), "run_checks".to_string()],
                max_ban_seconds: 3600,
                rescue_ips: vec!["1.2.3.4/32".to_string()],
                safety_floor: LocalSafetyFloor::default(),
                updated_at: None,
            },
        )
        .expect("save auth");

        // Wrong node_id rejected (AT-17)
        let r_wrong_node =
            execute_signed_command(&mut cfg, None, &store, "other-node", &cmd).expect("exec");
        assert_eq!(r_wrong_node.state, "rejected");

        // Rescue IP rejected by local veto (AT-18)
        let rescue_args = serde_json::json!({ "ip": "1.2.3.4", "ttl_seconds": 600 });
        let rescue_canon = canonical_json_string(&rescue_args);
        let rescue_sig = sign_command_ed25519(
            &pkcs8,
            &SignedCommandEnvelope {
                command_id: "cmd-rescue",
                node_id: "node-1",
                command_type: "temp_ban_ip",
                args_canonical_json: &rescue_canon,
                idempotency_key: "idem-2",
                expires_at_rfc3339: &expires,
            },
        )
        .expect("sig");
        let r_rescue = execute_signed_command(
            &mut cfg,
            None,
            &store,
            "node-1",
            &IncomingSignedCommand {
                command_id: "cmd-rescue".to_string(),
                node_id: "node-1".to_string(),
                command_type: "temp_ban_ip".to_string(),
                args: rescue_args,
                args_canonical_json: rescue_canon,
                idempotency_key: "idem-2".to_string(),
                expires_at: expires.clone(),
                signature_hex: rescue_sig,
            },
        )
        .expect("exec");
        assert_eq!(r_rescue.state, "rejected");

        // Valid run_checks executes and replay returns cached idempotent receipt
        let check_args = serde_json::json!({});
        let check_canon = canonical_json_string(&check_args);
        let check_sig = sign_command_ed25519(
            &pkcs8,
            &SignedCommandEnvelope {
                command_id: "cmd-chk",
                node_id: "node-1",
                command_type: "run_checks",
                args_canonical_json: &check_canon,
                idempotency_key: "idem-3",
                expires_at_rfc3339: &expires,
            },
        )
        .expect("sig");
        let chk_cmd = IncomingSignedCommand {
            command_id: "cmd-chk".to_string(),
            node_id: "node-1".to_string(),
            command_type: "run_checks".to_string(),
            args: check_args,
            args_canonical_json: check_canon,
            idempotency_key: "idem-3".to_string(),
            expires_at: expires,
            signature_hex: check_sig,
        };
        let first =
            execute_signed_command(&mut cfg, None, &store, "node-1", &chk_cmd).expect("chk");
        assert_eq!(first.state, "succeeded");
        assert!(!first.replayed);

        let second =
            execute_signed_command(&mut cfg, None, &store, "node-1", &chk_cmd).expect("replay");
        assert!(second.replayed);
        assert_eq!(second.state, "succeeded");
    }

    #[test]
    fn invalid_policy_keeps_last_known_good_config_intact() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg_path = dir.path().join("sentinel.toml");
        let mut cfg = SentinelConfig::default();
        cfg.storage.path = dir.path().join("agent.db");
        cfg.active_response.block_ttl_seconds = 1200;
        let orig_toml = toml::to_string_pretty(&cfg).expect("toml");
        fs::write(&cfg_path, &orig_toml).expect("write");
        let store = SqliteStore::open(&cfg.storage.path).expect("open");

        let bad_overlay = ControlPolicyBody {
            ssh_ban_seconds: Some(10), // below 60s bound -> invalid (AT-19)
            ..Default::default()
        };
        let res = validate_and_apply_policy(
            &mut cfg,
            Some(&cfg_path),
            &store,
            "pol-1",
            2,
            &bad_overlay,
            &LocalSafetyFloor::default(),
        );
        assert!(res.is_err());
        assert_eq!(cfg.active_response.block_ttl_seconds, 1200);
        assert_eq!(fs::read_to_string(&cfg_path).expect("read"), orig_toml);
    }

    #[test]
    fn tampered_args_excessive_ttl_and_malformed_apply_policy_are_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut cfg = SentinelConfig::default();
        cfg.storage.path = dir.path().join("agent.db");
        let store = SqliteStore::open(&cfg.storage.path).expect("open");
        let (pkcs8, pub_hex) = generate_ed25519_keypair().expect("kp");
        save_control_auth(
            &cfg,
            &store,
            &ControlAuthConfig {
                enabled: true,
                panel_public_key_hex: pub_hex,
                allowed_actions: vec!["temp_ban_ip".to_string(), "apply_policy".to_string()],
                max_ban_seconds: 3600,
                rescue_ips: vec!["::ffff:10.0.0.1/128".to_string()],
                safety_floor: LocalSafetyFloor::default(),
                updated_at: None,
            },
        )
        .expect("save auth");

        // 1. Tampered args mismatching canonical JSON must be rejected
        let expires = (Utc::now() + ChronoDuration::minutes(5)).to_rfc3339();
        let orig_args = serde_json::json!({ "ip": "8.8.8.8", "ttl_seconds": 600 });
        let canon = canonical_json_string(&orig_args);
        let sig = sign_command_ed25519(
            &pkcs8,
            &SignedCommandEnvelope {
                command_id: "cmd-tamper",
                node_id: "node-1",
                command_type: "temp_ban_ip",
                args_canonical_json: &canon,
                idempotency_key: "idem-tamper",
                expires_at_rfc3339: &expires,
            },
        )
        .expect("sig");
        let tampered_res = execute_signed_command(
            &mut cfg,
            None,
            &store,
            "node-1",
            &IncomingSignedCommand {
                command_id: "cmd-tamper".to_string(),
                node_id: "node-1".to_string(),
                command_type: "temp_ban_ip".to_string(),
                args: serde_json::json!({ "ip": "9.9.9.9", "ttl_seconds": 600 }),
                args_canonical_json: canon,
                idempotency_key: "idem-tamper".to_string(),
                expires_at: expires,
                signature_hex: sig,
            },
        )
        .expect("exec");
        assert_eq!(tampered_res.state, "rejected");

        // 2. Expiry exceeding MAX_REMOTE_COMMAND_TTL_DAYS must be rejected
        let too_late =
            (Utc::now() + ChronoDuration::days(MAX_REMOTE_COMMAND_TTL_DAYS + 2)).to_rfc3339();
        let ttl_args = serde_json::json!({ "ip": "8.8.8.8", "ttl_seconds": 600 });
        let ttl_canon = canonical_json_string(&ttl_args);
        let ttl_sig = sign_command_ed25519(
            &pkcs8,
            &SignedCommandEnvelope {
                command_id: "cmd-far-exp",
                node_id: "node-1",
                command_type: "temp_ban_ip",
                args_canonical_json: &ttl_canon,
                idempotency_key: "idem-far-exp",
                expires_at_rfc3339: &too_late,
            },
        )
        .expect("sig");
        let far_exp_res = execute_signed_command(
            &mut cfg,
            None,
            &store,
            "node-1",
            &IncomingSignedCommand {
                command_id: "cmd-far-exp".to_string(),
                node_id: "node-1".to_string(),
                command_type: "temp_ban_ip".to_string(),
                args: ttl_args,
                args_canonical_json: ttl_canon,
                idempotency_key: "idem-far-exp".to_string(),
                expires_at: too_late,
                signature_hex: ttl_sig,
            },
        )
        .expect("exec");
        assert_eq!(far_exp_res.state, "rejected");

        // 3. apply_policy with malformed args must return "rejected" rather than "succeeded"
        let ok_exp = (Utc::now() + ChronoDuration::minutes(5)).to_rfc3339();
        let bad_pol_args = serde_json::json!({ "policy": "not-an-object" });
        let bad_pol_canon = canonical_json_string(&bad_pol_args);
        let bad_pol_sig = sign_command_ed25519(
            &pkcs8,
            &SignedCommandEnvelope {
                command_id: "cmd-bad-pol",
                node_id: "node-1",
                command_type: "apply_policy",
                args_canonical_json: &bad_pol_canon,
                idempotency_key: "idem-bad-pol",
                expires_at_rfc3339: &ok_exp,
            },
        )
        .expect("sig");
        let bad_pol_res = execute_signed_command(
            &mut cfg,
            None,
            &store,
            "node-1",
            &IncomingSignedCommand {
                command_id: "cmd-bad-pol".to_string(),
                node_id: "node-1".to_string(),
                command_type: "apply_policy".to_string(),
                args: bad_pol_args,
                args_canonical_json: bad_pol_canon,
                idempotency_key: "idem-bad-pol".to_string(),
                expires_at: ok_exp,
                signature_hex: bad_pol_sig,
            },
        )
        .expect("exec");
        assert_eq!(bad_pol_res.state, "rejected");
    }

    #[test]
    fn remote_temp_ban_never_locks_out_panel_control_host() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let store = SqliteStore::open(dir.path().join("agent.db")).expect("db");
        let mut cfg = SentinelConfig::default();
        cfg.storage.path = dir.path().join("agent.db");
        cfg.panel.url = "https://45.33.32.156:8443".to_string();

        let (pkcs8, pub_hex) = generate_ed25519_keypair().expect("kp");
        save_control_auth(
            &cfg,
            &store,
            &ControlAuthConfig {
                enabled: true,
                panel_public_key_hex: pub_hex,
                allowed_actions: vec!["temp_ban_ip".to_string()],
                max_ban_seconds: 3600,
                rescue_ips: Vec::new(),
                safety_floor: LocalSafetyFloor::default(),
                updated_at: None,
            },
        )
        .expect("save auth");

        let args = serde_json::json!({ "ip": "45.33.32.156", "ttl_seconds": 600 });
        let canon = canonical_json_string(&args);
        let exp = (Utc::now() + chrono::Duration::minutes(5)).to_rfc3339();
        let sig = sign_command_ed25519(
            &pkcs8,
            &SignedCommandEnvelope {
                command_id: "cmd-lockout",
                node_id: "node-1",
                command_type: "temp_ban_ip",
                args_canonical_json: &canon,
                idempotency_key: "idem-lockout",
                expires_at_rfc3339: &exp,
            },
        )
        .expect("sig");
        let receipt = execute_signed_command(
            &mut cfg,
            None,
            &store,
            "node-1",
            &IncomingSignedCommand {
                command_id: "cmd-lockout".to_string(),
                node_id: "node-1".to_string(),
                command_type: "temp_ban_ip".to_string(),
                args,
                args_canonical_json: canon,
                idempotency_key: "idem-lockout".to_string(),
                expires_at: exp,
                signature_hex: sig,
            },
        )
        .expect("exec");
        assert_eq!(receipt.state, "rejected");
        assert!(receipt.detail.contains("panel_control_host"));
    }
}
