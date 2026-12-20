use crate::maintenance::start_maintenance;
use crate::panel::{
    build_panel_http_client, canonical_host_arch, current_binary_sha256, load_v2_credentials,
    normalize_panel_base_url, send_v2_signed_bytes, send_v2_signed_request, PanelV2Credentials,
};
use crate::storage::SqliteStore;
use chrono::{DateTime, Utc};
use sentinel_core::control_plane::{verify_release_ed25519, SignedReleaseEnvelope};
use sentinel_core::{SentinelConfig, SentinelError, SentinelResult};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use tracing::{error, info, warn};

const MAX_AGENT_BINARY_BYTES: usize = 128 * 1024 * 1024;
const UPGRADE_MAINTENANCE_SECONDS: u64 = 300;
const PENDING_UPGRADE_FILENAME: &str = "pending-upgrade.json";
const DEFAULT_BOOT_GUARD_ATTEMPTS: u8 = 2;
const CANDIDATE_SYSTEMD_SERVICES: &[&str] = &["liteguard-agent", "vps-sentinel"];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentReleaseManifest {
    pub version: String,
    pub os: String,
    pub arch: String,
    pub sha256: String,
    pub size_bytes: u64,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub ed25519_signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingUpgradeState {
    pub target_path: PathBuf,
    pub backup_path: PathBuf,
    #[serde(default)]
    pub config_path: Option<PathBuf>,
    #[serde(default)]
    pub config_backup_path: Option<PathBuf>,
    pub previous_version: String,
    pub previous_sha256: String,
    pub target_version: String,
    pub target_sha256: String,
    pub attempts_remaining: u8,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootGuardOutcome {
    NoPending,
    ClearedStale,
    Proceeding {
        attempts_left: u8,
    },
    RolledBack {
        previous_version: String,
        target_version: String,
    },
}

#[derive(Debug, Clone, Default)]
pub struct UpgradeOptions {
    pub target_version: Option<String>,
    pub expected_sha256: Option<String>,
    pub arch_override: Option<String>,
    pub panel_url_override: Option<String>,
    pub allow_insecure_http: bool,
    pub check_only: bool,
    pub force: bool,
    pub restart_service: bool,
    pub from_daemon_control: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpgradeOutcome {
    pub status: String,
    pub previous_version: String,
    pub target_version: String,
    pub arch: String,
    pub previous_sha256: String,
    pub target_sha256: String,
    pub binary_path: String,
    pub restarted_service: Option<String>,
    pub detail: String,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
}

fn validate_arch(raw: Option<&str>) -> SentinelResult<String> {
    let arch = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| canonical_host_arch());
    match arch {
        "x86_64" | "amd64" => Ok("x86_64".to_string()),
        "aarch64" | "arm64" => Ok("aarch64".to_string()),
        other => Err(SentinelError::Config(format!(
            "unsupported agent upgrade architecture: {other}"
        ))),
    }
}

fn verify_elf_binary_for_arch(bytes: &[u8], expected_arch: &str) -> SentinelResult<()> {
    if bytes.len() < 64 || &bytes[0..4] != b"\x7fELF" {
        return Err(SentinelError::Config(
            "downloaded upgrade payload is not a valid Linux ELF executable".to_string(),
        ));
    }
    if bytes[4] != 2 || bytes[5] != 1 {
        return Err(SentinelError::Config(
            "downloaded upgrade payload must be a 64-bit little-endian Linux ELF".to_string(),
        ));
    }
    let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    let actual_arch = match e_machine {
        0x003e => "x86_64",
        0x00b7 => "aarch64",
        _ => {
            return Err(SentinelError::Config(format!(
                "downloaded ELF has unsupported machine architecture: 0x{e_machine:04x}"
            )))
        }
    };
    if actual_arch != expected_arch {
        return Err(SentinelError::Config(format!(
            "downloaded ELF architecture '{actual_arch}' does not match expected '{expected_arch}'"
        )));
    }
    Ok(())
}

fn parse_semver_core(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().trim_start_matches('v');
    let core = trimmed.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    Some((major, minor, patch))
}

fn resolve_panel_context(
    config: &SentinelConfig,
    store: &SqliteStore,
    override_url: Option<&str>,
    allow_insecure_http: bool,
) -> SentinelResult<(reqwest::Client, String, PanelV2Credentials)> {
    let mut creds = load_v2_credentials(config, store)?.ok_or_else(|| {
        SentinelError::Config(
            "node is not enrolled with a LiteGuard panel yet; run `vps-sentinel panel enroll` first"
                .to_string(),
        )
    })?;
    if let Some(url) = override_url.map(str::trim).filter(|s| !s.is_empty()) {
        creds.panel_base_url = normalize_panel_base_url(url, allow_insecure_http)?;
    } else {
        let enforce_https = !allow_insecure_http && creds.panel_base_url.starts_with("https://");
        creds.panel_base_url = normalize_panel_base_url(&creds.panel_base_url, !enforce_https)?;
    }
    let base_url = creds.panel_base_url.trim_end_matches('/').to_string();
    let timeout_secs = config.panel.request_timeout_seconds.max(120);
    let client = build_panel_http_client(timeout_secs, &base_url)?;
    Ok((client, base_url, creds))
}

pub async fn fetch_panel_release_manifest(
    config: &SentinelConfig,
    store: &SqliteStore,
    arch_override: Option<&str>,
    panel_url_override: Option<&str>,
    allow_insecure_http: bool,
) -> SentinelResult<AgentReleaseManifest> {
    let arch = validate_arch(arch_override)?;
    let (client, base_url, creds) =
        resolve_panel_context(config, store, panel_url_override, allow_insecure_http)?;
    let path = format!("/api/v2/agent/releases/linux/{arch}/manifest");
    let (status, body) =
        send_v2_signed_request(&client, &base_url, "GET", &path, &creds, Vec::new()).await?;
    if !status.is_success() {
        return Err(SentinelError::Notify(format!(
            "panel returned HTTP {status} when querying agent release manifest: {body}"
        )));
    }
    serde_json::from_str::<AgentReleaseManifest>(&body).map_err(|err| {
        SentinelError::Config(format!("invalid agent release manifest from panel: {err}"))
    })
}

fn target_binary_path() -> SentinelResult<PathBuf> {
    let exe = std::env::current_exe().map_err(|err| {
        SentinelError::Config(format!("failed to determine current executable path: {err}"))
    })?;
    Ok(fs::canonicalize(&exe).unwrap_or(exe))
}

fn check_target_dir_writable(target_path: &Path, from_daemon_control: bool) -> SentinelResult<()> {
    let Some(parent) = target_path.parent() else {
        return Err(SentinelError::Config(format!(
            "cannot resolve parent directory for executable {}",
            target_path.display()
        )));
    };
    let probe_path = parent.join(format!(".vps-sentinel.probe.{}", std::process::id()));
    match fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&probe_path)
    {
        Ok(file) => {
            drop(file);
            let _ = fs::remove_file(&probe_path);
            Ok(())
        }
        Err(err) if from_daemon_control => Err(SentinelError::Config(format!(
            "受 systemd 只读保护（或权限不足）影响，守护进程无法直接覆盖 {} ({err})。请在本机执行一次 `sudo vps-sentinel upgrade`，完成后即可解锁面板一键升级。",
            target_path.display()
        ))),
        Err(err) => Err(SentinelError::io(target_path, err)),
    }
}

fn ensure_executable_permissions(path: &Path) -> SentinelResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))
            .map_err(|err| SentinelError::io(path, err))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn verify_staged_binary_runs(staged_path: &Path) -> SentinelResult<String> {
    let output = Command::new(staged_path)
        .arg("--version")
        .output()
        .map_err(|err| {
            SentinelError::Config(format!(
                "staged upgrade binary {} failed to execute: {err}",
                staged_path.display()
            ))
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(SentinelError::Config(format!(
            "staged upgrade binary --version exited with {}: {}",
            output.status, stderr
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn run_post_swap_config_checks(
    binary_path: &Path,
    config_path: Option<&Path>,
) -> SentinelResult<()> {
    let args_prefix: Vec<String> = match config_path {
        Some(p) => vec!["--config".to_string(), p.display().to_string()],
        None => Vec::new(),
    };
    for sub in [
        vec!["config", "migrate"],
        vec!["config", "sync-defaults"],
        vec!["config", "validate"],
    ] {
        let mut cmd = Command::new(binary_path);
        for arg in &args_prefix {
            cmd.arg(arg);
        }
        for s in sub {
            cmd.arg(s);
        }
        let out = cmd.output().map_err(|err| {
            SentinelError::Config(format!(
                "failed executing `{}` after binary replacement: {err}",
                binary_path.display()
            ))
        })?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            return Err(SentinelError::Config(format!(
                "post-upgrade config check failed ({}): {stderr} {stdout}",
                out.status
            )));
        }
    }
    Ok(())
}

pub(crate) fn swap_binary_atomically_with_rollback<F>(
    target_path: &Path,
    staged_path: &Path,
    post_swap_verify: F,
) -> SentinelResult<PathBuf>
where
    F: FnOnce(&Path) -> SentinelResult<()>,
{
    let parent = target_path.parent().ok_or_else(|| {
        SentinelError::Config(format!("missing parent directory for {}", target_path.display()))
    })?;
    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vps-sentinel");
    let backup_path = parent.join(format!("{file_name}.bak"));
    if backup_path.exists() {
        let _ = fs::remove_file(&backup_path);
    }

    let had_original = target_path.exists();
    if had_original {
        fs::rename(target_path, &backup_path).map_err(|err| SentinelError::io(target_path, err))?;
    }

    if let Err(err) = fs::rename(staged_path, target_path) {
        if had_original && backup_path.exists() {
            let _ = fs::rename(&backup_path, target_path);
        }
        return Err(SentinelError::io(target_path, err));
    }

    if let Err(err) = post_swap_verify(target_path) {
        let _ = fs::remove_file(target_path);
        if had_original && backup_path.exists() {
            let _ = fs::rename(&backup_path, target_path);
        }
        return Err(err);
    }

    Ok(backup_path)
}

fn detect_systemd_service_name() -> Option<&'static str> {
    if !Path::new("/run/systemd/system").exists() {
        return None;
    }
    for svc in CANDIDATE_SYSTEMD_SERVICES {
        if let Ok(out) = Command::new("systemctl")
            .args(["is-active", "--quiet", svc])
            .status()
        {
            if out.success() {
                return Some(svc);
            }
        }
    }
    for svc in CANDIDATE_SYSTEMD_SERVICES {
        if let Ok(out) = Command::new("systemctl")
            .args(["is-enabled", "--quiet", svc])
            .status()
        {
            if out.success() {
                return Some(svc);
            }
        }
    }
    None
}

fn ensure_systemd_unit_writable_bin_dir(service_name: &str, target_path: &Path) -> bool {
    let Some(bin_dir) = target_path.parent().and_then(|p| p.to_str()) else {
        return false;
    };
    let unit_path = PathBuf::from(format!("/etc/systemd/system/{service_name}.service"));
    let Ok(raw) = fs::read_to_string(&unit_path) else {
        return false;
    };
    let mut updated_lines = Vec::new();
    let mut saw_rw_paths = false;
    let mut changed = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed == "ProtectSystem=full" || trimmed == "ProtectSystem=strict" {
            // ProtectSystem=full mounts /etc read-only, which breaks L1/L2 remediations
            // writing to /etc/profile.d, /etc/ssh/sshd_config.d, /etc/nginx, /etc/nftables.conf.
            // ProtectSystem=yes still keeps /usr, /boot, /efi read-only while allowing /etc.
            updated_lines.push("ProtectSystem=yes".to_string());
            changed = true;
            continue;
        }
        if trimmed == "ProtectHome=read-only" || trimmed == "ProtectHome=true" {
            // Allow SSH key/directory permission fixes under /root/.ssh and /home/*/.ssh.
            updated_lines.push("ProtectHome=no".to_string());
            changed = true;
            continue;
        }
        if let Some(rest) = line.strip_prefix("ReadWritePaths=") {
            saw_rw_paths = true;
            let has_dir = rest.split_whitespace().any(|entry| entry == bin_dir);
            if !has_dir {
                updated_lines.push(format!("{line} {bin_dir}"));
                changed = true;
                continue;
            }
        }
        updated_lines.push(line.to_string());
    }
    if !saw_rw_paths
        && updated_lines
            .iter()
            .any(|l| l.trim().starts_with("ProtectSystem="))
    {
        let mut inserted = Vec::with_capacity(updated_lines.len() + 1);
        let mut added = false;
        for line in updated_lines {
            let is_protect = line.trim().starts_with("ProtectSystem=");
            inserted.push(line);
            if is_protect && !added {
                inserted.push(format!("ReadWritePaths={bin_dir}"));
                added = true;
                changed = true;
            }
        }
        updated_lines = inserted;
    }
    if changed {
        let mut next = updated_lines.join("\n");
        if raw.ends_with('\n') {
            next.push('\n');
        }
        if fs::write(&unit_path, next).is_ok() {
            let _ = Command::new("systemctl").arg("daemon-reload").status();
            info!(
                service = service_name,
                bin_dir, "updated systemd sandbox & ReadWritePaths for remediation and self-upgrade"
            );
            return true;
        }
    }
    false
}

fn pending_upgrade_marker_path(config: &SentinelConfig) -> PathBuf {
    config.agent.data_dir.join(PENDING_UPGRADE_FILENAME)
}

fn config_upgrade_backup_path(config: &SentinelConfig) -> PathBuf {
    config.agent.data_dir.join("config.toml.upgrade.bak")
}

fn save_pending_upgrade_state(path: &Path, state: &PendingUpgradeState) -> SentinelResult<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| SentinelError::io(parent, err))?;
    }
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    let body = serde_json::to_vec_pretty(state)
        .map_err(|err| SentinelError::Config(err.to_string()))?;
    let mut file = fs::File::create(&tmp).map_err(|err| SentinelError::io(&tmp, err))?;
    file.write_all(&body).map_err(|err| SentinelError::io(&tmp, err))?;
    file.sync_all().map_err(|err| SentinelError::io(&tmp, err))?;
    drop(file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path).map_err(|err| {
        let _ = fs::remove_file(&tmp);
        SentinelError::io(path, err)
    })
}

fn backup_config_for_upgrade(
    config: &SentinelConfig,
    config_path: Option<&Path>,
) -> Option<(PathBuf, PathBuf)> {
    let cfg = config_path?;
    if !cfg.is_file() {
        return None;
    }
    let bak = config_upgrade_backup_path(config);
    if let Some(parent) = bak.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if fs::copy(cfg, &bak).is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&bak, fs::Permissions::from_mode(0o600));
        }
        Some((cfg.to_path_buf(), bak))
    } else {
        None
    }
}

fn atomic_copy_replace(src: &Path, dst: &Path, executable: bool) -> SentinelResult<()> {
    let parent = dst.parent().ok_or_else(|| {
        SentinelError::Config(format!("missing parent directory for {}", dst.display()))
    })?;
    let name = dst.file_name().and_then(|s| s.to_str()).unwrap_or("file");
    let tmp = parent.join(format!(".{name}.restore.tmp.{}", std::process::id()));
    let mut reader = fs::File::open(src).map_err(|err| SentinelError::io(src, err))?;
    let mut writer = fs::File::create(&tmp).map_err(|err| SentinelError::io(&tmp, err))?;
    std::io::copy(&mut reader, &mut writer).map_err(|err| {
        let _ = fs::remove_file(&tmp);
        SentinelError::io(&tmp, err)
    })?;
    writer.sync_all().map_err(|err| {
        let _ = fs::remove_file(&tmp);
        SentinelError::io(&tmp, err)
    })?;
    drop(writer);
    if executable {
        ensure_executable_permissions(&tmp)?;
    }
    fs::rename(&tmp, dst).map_err(|err| {
        let _ = fs::remove_file(&tmp);
        SentinelError::io(dst, err)
    })
}

pub(crate) fn restore_upgrade_backup(
    target_path: &Path,
    backup_path: &Path,
    config_path: Option<&Path>,
    config_backup_path: Option<&Path>,
) -> SentinelResult<()> {
    if !backup_path.is_file() {
        return Err(SentinelError::Config(format!(
            "cannot auto-rollback: backup binary missing at {}",
            backup_path.display()
        )));
    }
    atomic_copy_replace(backup_path, target_path, true)?;
    if let (Some(cfg), Some(cfg_bak)) = (config_path, config_backup_path) {
        if cfg_bak.is_file() {
            atomic_copy_replace(cfg_bak, cfg, false)?;
        }
    }
    Ok(())
}

pub fn has_pending_upgrade(config: &SentinelConfig) -> bool {
    pending_upgrade_marker_path(config).is_file()
}

pub fn confirm_pending_upgrade_healthy(config: &SentinelConfig) {
    let marker = pending_upgrade_marker_path(config);
    if marker.exists() {
        if let Err(err) = fs::remove_file(&marker) {
            warn!(error = %err, path = %marker.display(), "failed removing confirmed pending-upgrade marker");
        } else {
            info!(path = %marker.display(), "confirmed newly upgraded agent healthy; cleared rollback guard");
        }
    }
}

pub fn evaluate_boot_guard_at(marker_path: &Path, current_sha256: &str) -> BootGuardOutcome {
    if !marker_path.is_file() {
        return BootGuardOutcome::NoPending;
    }
    let Ok(raw) = fs::read_to_string(marker_path) else {
        let _ = fs::remove_file(marker_path);
        return BootGuardOutcome::ClearedStale;
    };
    let Ok(mut pending) = serde_json::from_str::<PendingUpgradeState>(&raw) else {
        let _ = fs::remove_file(marker_path);
        return BootGuardOutcome::ClearedStale;
    };
    if !current_sha256.is_empty() && !current_sha256.eq_ignore_ascii_case(&pending.target_sha256) {
        let _ = fs::remove_file(marker_path);
        return BootGuardOutcome::ClearedStale;
    }
    if pending.attempts_remaining == 0 {
        match restore_upgrade_backup(
            &pending.target_path,
            &pending.backup_path,
            pending.config_path.as_deref(),
            pending.config_backup_path.as_deref(),
        ) {
            Ok(()) => {
                let _ = fs::remove_file(marker_path);
                error!(
                    previous_version = %pending.previous_version,
                    target_version = %pending.target_version,
                    target = %pending.target_path.display(),
                    "upgraded agent exhausted startup boot attempts; automatically restored previous version"
                );
                return BootGuardOutcome::RolledBack {
                    previous_version: pending.previous_version,
                    target_version: pending.target_version,
                };
            }
            Err(err) => {
                error!(error = %err, "failed executing boot-guard automatic rollback");
                let _ = fs::remove_file(marker_path);
                return BootGuardOutcome::ClearedStale;
            }
        }
    }
    pending.attempts_remaining -= 1;
    let attempts_left = pending.attempts_remaining;
    if let Err(err) = save_pending_upgrade_state(marker_path, &pending) {
        warn!(error = %err, "failed persisting decremented pending-upgrade boot counter");
    }
    BootGuardOutcome::Proceeding { attempts_left }
}

pub fn enforce_pending_upgrade_boot_guard(config: &SentinelConfig) -> BootGuardOutcome {
    let marker = pending_upgrade_marker_path(config);
    let current_sha = current_binary_sha256();
    evaluate_boot_guard_at(&marker, &current_sha)
}

fn verify_systemd_service_healthy(service_name: &str) -> Result<(), String> {
    let mut initial_pid: Option<String> = None;
    for attempt in 0..4 {
        std::thread::sleep(Duration::from_secs(1));
        let out = Command::new("systemctl")
            .args([
                "show",
                "-p",
                "ActiveState",
                "-p",
                "SubState",
                "-p",
                "ExecMainPID",
                service_name,
            ])
            .output()
            .map_err(|err| format!("systemctl show failed: {err}"))?;
        if !out.status.success() {
            return Err(format!("systemctl show exited with {}", out.status));
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let mut active = "";
        let mut sub = "";
        let mut pid = "";
        for line in text.lines() {
            if let Some(v) = line.strip_prefix("ActiveState=") {
                active = v.trim();
            } else if let Some(v) = line.strip_prefix("SubState=") {
                sub = v.trim();
            } else if let Some(v) = line.strip_prefix("ExecMainPID=") {
                pid = v.trim();
            }
        }
        if active != "active" || sub != "running" || pid.is_empty() || pid == "0" {
            return Err(format!(
                "check #{attempt} ActiveState={active} SubState={sub} ExecMainPID={pid}"
            ));
        }
        match &initial_pid {
            None => initial_pid = Some(pid.to_string()),
            Some(prev) if prev != pid => {
                return Err(format!(
                    "service crash-looped right after restart (PID changed {prev} -> {pid})"
                ));
            }
            Some(_) => {}
        }
    }
    Ok(())
}

fn rollback_after_restart_failure(
    svc: &str,
    marker_path: &Path,
    target_path: &Path,
    backup_path: &Path,
    config_backup: Option<&(PathBuf, PathBuf)>,
    previous_version: &str,
    failure_reason: &str,
) -> SentinelError {
    let cfg_pair = config_backup.map(|(c, b)| (c.as_path(), b.as_path()));
    let rollback_status = restore_upgrade_backup(
        target_path,
        backup_path,
        cfg_pair.map(|x| x.0),
        cfg_pair.map(|x| x.1),
    );
    let _ = fs::remove_file(marker_path);
    match rollback_status {
        Ok(()) => {
            let restart_res = Command::new("systemctl").args(["restart", svc]).status();
            let recovered = restart_res.map(|s| s.success()).unwrap_or(false);
            SentinelError::Config(format!(
                "新版采集端启动校验失败（{failure_reason}），已自动回滚至原版本 v{previous_version}（服务恢复状态：{}）",
                if recovered { "已恢复运行" } else { "请检查 systemctl status" }
            ))
        }
        Err(rb_err) => SentinelError::Config(format!(
            "新版采集端启动校验失败（{failure_reason}），且自动回滚失败：{rb_err}"
        )),
    }
}

fn verify_manifest_constraints(
    config: &SentinelConfig,
    store: &SqliteStore,
    expected_arch: &str,
    previous_version: &str,
    manifest: &AgentReleaseManifest,
    opts: &UpgradeOptions,
) -> SentinelResult<()> {
    if !manifest.os.trim().eq_ignore_ascii_case("linux") {
        return Err(SentinelError::Config(format!(
            "unsupported manifest OS '{}'",
            manifest.os
        )));
    }
    let manifest_arch = validate_arch(Some(&manifest.arch))?;
    if manifest_arch != expected_arch {
        return Err(SentinelError::Config(format!(
            "manifest arch mismatch: expected '{expected_arch}', got '{manifest_arch}'"
        )));
    }
    if manifest.size_bytes < 64 || manifest.size_bytes as usize > MAX_AGENT_BINARY_BYTES {
        return Err(SentinelError::Config(format!(
            "manifest size_bytes {} is outside allowed bounds",
            manifest.size_bytes
        )));
    }
    if let Some(expected_ver) = opts
        .target_version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if manifest.version != expected_ver {
            return Err(SentinelError::Config(format!(
                "panel manifest version mismatch: signed command requested '{expected_ver}' but panel hosts '{}'",
                manifest.version
            )));
        }
    }
    if let Some(expected_sha) = opts
        .expected_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !manifest.sha256.eq_ignore_ascii_case(expected_sha) {
            return Err(SentinelError::Config(format!(
                "panel manifest sha256 mismatch: signed command pinned '{expected_sha}' but panel returned '{}'",
                manifest.sha256
            )));
        }
    }
    if let (Some(cur), Some(cand)) = (
        parse_semver_core(previous_version),
        parse_semver_core(&manifest.version),
    ) {
        if cand < cur && (opts.from_daemon_control || !opts.force) {
            return Err(SentinelError::Config(format!(
                "拒绝降级：当前版本 v{previous_version} 高于服务端版本 v{}（防回滚降级保护）",
                manifest.version
            )));
        }
    }
    let pinned_pub = crate::control::load_control_auth(config, store)
        .map(|a| a.panel_public_key_hex)
        .unwrap_or_default();
    if !pinned_pub.trim().is_empty()
        && (opts.from_daemon_control || !manifest.ed25519_signature.trim().is_empty())
    {
        if manifest.ed25519_signature.trim().is_empty() {
            return Err(SentinelError::Config(
                "panel release manifest missing required Ed25519 signature".to_string(),
            ));
        }
        let env = SignedReleaseEnvelope {
            os: &manifest.os,
            arch: &manifest.arch,
            version: &manifest.version,
            sha256: &manifest.sha256,
            size_bytes: manifest.size_bytes,
        };
        if !verify_release_ed25519(&pinned_pub, &env, &manifest.ed25519_signature) {
            return Err(SentinelError::Config(
                "panel release manifest failed Ed25519 cryptographic signature verification"
                    .to_string(),
            ));
        }
    }
    Ok(())
}

pub async fn perform_panel_upgrade(
    config: &SentinelConfig,
    config_path: Option<&Path>,
    store: &SqliteStore,
    opts: UpgradeOptions,
) -> SentinelResult<UpgradeOutcome> {
    let arch = validate_arch(opts.arch_override.as_deref())?;
    let previous_version = env!("CARGO_PKG_VERSION").to_string();
    let previous_sha256 = current_binary_sha256();
    let target_path = target_binary_path()?;

    let (client, base_url, creds) = resolve_panel_context(
        config,
        store,
        opts.panel_url_override.as_deref(),
        opts.allow_insecure_http,
    )?;

    let manifest_path = format!("/api/v2/agent/releases/linux/{arch}/manifest");
    let (m_status, m_body) =
        send_v2_signed_request(&client, &base_url, "GET", &manifest_path, &creds, Vec::new())
            .await?;
    if !m_status.is_success() {
        return Err(SentinelError::Notify(format!(
            "failed to query panel release manifest (HTTP {m_status}): {m_body}"
        )));
    }
    let manifest: AgentReleaseManifest = serde_json::from_str(&m_body).map_err(|err| {
        SentinelError::Config(format!("invalid release manifest JSON from panel: {err}"))
    })?;
    verify_manifest_constraints(config, store, &arch, &previous_version, &manifest, &opts)?;

    if !opts.force
        && !previous_sha256.is_empty()
        && previous_sha256.eq_ignore_ascii_case(&manifest.sha256)
    {
        let mut restarted_service = None;
        let mut extra_note = String::new();
        if !opts.from_daemon_control && !opts.check_only {
            if let Some(svc) = detect_systemd_service_name() {
                if ensure_systemd_unit_writable_bin_dir(svc, &target_path) {
                    let _ = Command::new("systemctl").args(["restart", svc]).status();
                    restarted_service = Some(svc.to_string());
                    extra_note = "；已同步修复旧版 systemd 只读沙箱并重载服务。".to_string();
                }
            }
        }
        return Ok(UpgradeOutcome {
            status: "up_to_date".to_string(),
            previous_version: previous_version.clone(),
            target_version: manifest.version,
            arch,
            previous_sha256,
            target_sha256: manifest.sha256,
            binary_path: target_path.display().to_string(),
            restarted_service,
            detail: format!(
                "当前采集端已运行服务端最新构建（版本与 SHA-256 完全一致），无需重复升级{extra_note}"
            ),
        });
    }

    if opts.check_only {
        return Ok(UpgradeOutcome {
            status: "check_available".to_string(),
            previous_version,
            target_version: manifest.version.clone(),
            arch,
            previous_sha256,
            target_sha256: manifest.sha256,
            binary_path: target_path.display().to_string(),
            restarted_service: None,
            detail: format!("发现服务端托管的新采集端构建 v{}，可执行 `vps-sentinel upgrade` 完成升级。", manifest.version),
        });
    }

    check_target_dir_writable(&target_path, opts.from_daemon_control)?;

    let download_path = format!("/api/v2/agent/releases/linux/{arch}/download");
    let (d_status, payload) =
        send_v2_signed_bytes(&client, &base_url, "GET", &download_path, &creds, Vec::new())
            .await?;
    if !d_status.is_success() {
        let preview = String::from_utf8_lossy(&payload);
        return Err(SentinelError::Notify(format!(
            "failed to download agent binary from panel (HTTP {d_status}): {preview}"
        )));
    }
    if payload.is_empty()
        || payload.len() > MAX_AGENT_BINARY_BYTES
        || payload.len() as u64 != manifest.size_bytes
    {
        return Err(SentinelError::Config(format!(
            "downloaded agent binary size {} does not match manifest size {}",
            payload.len(),
            manifest.size_bytes
        )));
    }
    verify_elf_binary_for_arch(&payload, &arch)?;

    let actual_sha256 = sha256_hex(&payload);
    if !actual_sha256.eq_ignore_ascii_case(&manifest.sha256) {
        return Err(SentinelError::Config(format!(
            "downloaded binary sha256 mismatch: expected {}, got {}",
            manifest.sha256, actual_sha256
        )));
    }
    if let Some(expected_sha) = opts
        .expected_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !actual_sha256.eq_ignore_ascii_case(expected_sha) {
            return Err(SentinelError::Config(format!(
                "downloaded binary sha256 failed signed command verification: expected {expected_sha}, got {actual_sha256}"
            )));
        }
    }

    let _ = start_maintenance(
        store,
        config,
        Some(UPGRADE_MAINTENANCE_SECONDS),
        "panel agent upgrade".to_string(),
    );

    let parent = target_path
        .parent()
        .ok_or_else(|| SentinelError::Config("missing binary parent directory".to_string()))?;
    let staged_path = parent.join(format!(".vps-sentinel.staging.{}", std::process::id()));
    {
        let mut staged_file =
            fs::File::create(&staged_path).map_err(|err| SentinelError::io(&staged_path, err))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&staged_path, fs::Permissions::from_mode(0o700));
        }
        staged_file
            .write_all(&payload)
            .map_err(|err| SentinelError::io(&staged_path, err))?;
        staged_file
            .sync_all()
            .map_err(|err| SentinelError::io(&staged_path, err))?;
    }

    if let Err(err) = ensure_executable_permissions(&staged_path) {
        let _ = fs::remove_file(&staged_path);
        return Err(err);
    }
    let version_banner = match verify_staged_binary_runs(&staged_path) {
        Ok(banner) => banner,
        Err(err) => {
            let _ = fs::remove_file(&staged_path);
            return Err(err);
        }
    };

    let config_backup = backup_config_for_upgrade(config, config_path);
    let swap_res = swap_binary_atomically_with_rollback(&target_path, &staged_path, |new_bin| {
        run_post_swap_config_checks(new_bin, config_path)
    });
    if staged_path.exists() {
        let _ = fs::remove_file(&staged_path);
    }
    let backup_path = match swap_res {
        Ok(bak) => bak,
        Err(err) => {
            if let Some((cfg, cfg_bak)) = &config_backup {
                let _ = atomic_copy_replace(cfg_bak, cfg, false);
            }
            return Err(err);
        }
    };
    info!(
        version = %manifest.version,
        sha256 = %actual_sha256,
        backup = %backup_path.display(),
        banner = %version_banner,
        "agent binary upgraded from central panel"
    );

    let marker_path = pending_upgrade_marker_path(config);
    let pending_state = PendingUpgradeState {
        target_path: target_path.clone(),
        backup_path: backup_path.clone(),
        config_path: config_backup.as_ref().map(|(c, _)| c.clone()),
        config_backup_path: config_backup.as_ref().map(|(_, b)| b.clone()),
        previous_version: previous_version.clone(),
        previous_sha256: previous_sha256.clone(),
        target_version: manifest.version.clone(),
        target_sha256: actual_sha256.clone(),
        attempts_remaining: DEFAULT_BOOT_GUARD_ATTEMPTS,
        created_at: Utc::now(),
    };
    if let Err(err) = save_pending_upgrade_state(&marker_path, &pending_state) {
        warn!(error = %err, "failed saving pending-upgrade boot-guard state");
    }

    let detected_svc = detect_systemd_service_name().map(str::to_string);
    if !opts.from_daemon_control {
        if let Some(svc) = detected_svc.as_deref() {
            let _ = ensure_systemd_unit_writable_bin_dir(svc, &target_path);
        }
    }

    let mut restarted_service = None;
    if opts.restart_service && !opts.from_daemon_control {
        if let Some(svc) = detected_svc.as_deref() {
            match Command::new("systemctl").args(["restart", svc]).status() {
                Ok(st) if st.success() => {
                    if let Err(reason) = verify_systemd_service_healthy(svc) {
                        return Err(rollback_after_restart_failure(
                            svc,
                            &marker_path,
                            &target_path,
                            &backup_path,
                            config_backup.as_ref(),
                            &previous_version,
                            &reason,
                        ));
                    }
                    restarted_service = Some(svc.to_string());
                }
                Ok(st) => {
                    return Err(rollback_after_restart_failure(
                        svc,
                        &marker_path,
                        &target_path,
                        &backup_path,
                        config_backup.as_ref(),
                        &previous_version,
                        &format!("`systemctl restart {svc}` exited with {st}"),
                    ));
                }
                Err(err) => {
                    return Err(rollback_after_restart_failure(
                        svc,
                        &marker_path,
                        &target_path,
                        &backup_path,
                        config_backup.as_ref(),
                        &previous_version,
                        &format!("failed executing systemctl restart {svc}: {err}"),
                    ));
                }
            }
        }
    }

    Ok(UpgradeOutcome {
        status: "upgraded".to_string(),
        previous_version,
        target_version: manifest.version,
        arch,
        previous_sha256,
        target_sha256: actual_sha256,
        binary_path: target_path.display().to_string(),
        restarted_service,
        detail: format!("已从中心面板成功校验 SHA-256 并切换新版采集端（{version_banner}），配置迁移校验与自动回滚保护均已就绪。"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_core::control_plane::{generate_ed25519_keypair, sign_release_ed25519};

    #[test]
    fn elf_arch_verification_and_atomic_swap_rollback_work() {
        let mut fake_elf = vec![0u8; 128];
        fake_elf[0..4].copy_from_slice(b"\x7fELF");
        fake_elf[4] = 2;
        fake_elf[5] = 1;
        fake_elf[18..20].copy_from_slice(&0x003eu16.to_le_bytes());
        assert!(verify_elf_binary_for_arch(&fake_elf, "x86_64").is_ok());
        assert!(verify_elf_binary_for_arch(&fake_elf, "aarch64").is_err());
        assert!(verify_elf_binary_for_arch(b"not-an-elf", "x86_64").is_err());

        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("vps-sentinel");
        let staged = dir.path().join(".vps-sentinel.staging.1");
        fs::write(&target, b"old-bin").expect("old");
        fs::write(&staged, b"new-bin").expect("staged");

        let err = swap_binary_atomically_with_rollback(&target, &staged, |_| {
            Err(SentinelError::Config("boom".to_string()))
        })
        .expect_err("rollback should trigger");
        assert!(err.to_string().contains("boom"));
        assert_eq!(fs::read(&target).expect("restored"), b"old-bin");

        fs::write(&staged, b"new-bin-ok").expect("staged2");
        let bak = swap_binary_atomically_with_rollback(&target, &staged, |_| Ok(()))
            .expect("swap succeeds");
        assert_eq!(fs::read(&target).expect("upgraded"), b"new-bin-ok");
        assert_eq!(fs::read(&bak).expect("bak"), b"old-bin");
    }

    #[test]
    fn boot_guard_auto_rolls_back_binary_and_config_after_repeated_failures() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("vps-sentinel");
        let backup = dir.path().join("vps-sentinel.bak");
        let cfg = dir.path().join("config.toml");
        let cfg_bak = dir.path().join("config.toml.upgrade.bak");
        let marker = dir.path().join("pending-upgrade.json");

        fs::write(&target, b"broken-new-bin").expect("new bin");
        fs::write(&backup, b"healthy-old-bin").expect("old bin");
        fs::write(&cfg, b"broken = true\n").expect("new cfg");
        fs::write(&cfg_bak, b"healthy = true\n").expect("old cfg");

        let new_sha = sha256_hex(b"broken-new-bin");
        let state = PendingUpgradeState {
            target_path: target.clone(),
            backup_path: backup,
            config_path: Some(cfg.clone()),
            config_backup_path: Some(cfg_bak),
            previous_version: "0.3.1".to_string(),
            previous_sha256: sha256_hex(b"healthy-old-bin"),
            target_version: "0.3.2".to_string(),
            target_sha256: new_sha.clone(),
            attempts_remaining: 2,
            created_at: Utc::now(),
        };
        save_pending_upgrade_state(&marker, &state).expect("save marker");

        assert_eq!(
            evaluate_boot_guard_at(&marker, &new_sha),
            BootGuardOutcome::Proceeding { attempts_left: 1 }
        );
        assert_eq!(
            evaluate_boot_guard_at(&marker, &new_sha),
            BootGuardOutcome::Proceeding { attempts_left: 0 }
        );
        assert_eq!(
            evaluate_boot_guard_at(&marker, &new_sha),
            BootGuardOutcome::RolledBack {
                previous_version: "0.3.1".to_string(),
                target_version: "0.3.2".to_string(),
            }
        );
        assert_eq!(fs::read(&target).expect("restored bin"), b"healthy-old-bin");
        assert_eq!(fs::read(&cfg).expect("restored cfg"), b"healthy = true\n");
        assert!(!marker.exists());
    }

    #[test]
    fn manifest_guard_blocks_downgrade_and_tampered_ed25519_signature() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = SqliteStore::open(dir.path().join("sentinel.db")).expect("db");
        let mut config = SentinelConfig::default();
        config.agent.data_dir = dir.path().to_path_buf();
        config.storage.path = dir.path().join("sentinel.db");

        let (pkcs8, pub_hex) = generate_ed25519_keypair().expect("kp");
        let auth = crate::control::ControlAuthConfig {
            enabled: true,
            panel_public_key_hex: pub_hex,
            ..Default::default()
        };
        crate::control::save_control_auth(&config, &store, &auth).expect("save auth");

        let env = SignedReleaseEnvelope {
            os: "linux",
            arch: "x86_64",
            version: "9.9.9",
            sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            size_bytes: 1024,
        };
        let sig = sign_release_ed25519(&pkcs8, &env).expect("sig");
        let manifest = AgentReleaseManifest {
            version: "9.9.9".to_string(),
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            sha256: env.sha256.to_string(),
            size_bytes: 1024,
            notes: String::new(),
            created_at: String::new(),
            ed25519_signature: sig.clone(),
        };
        assert!(verify_manifest_constraints(
            &config,
            &store,
            "x86_64",
            "0.3.2",
            &manifest,
            &UpgradeOptions {
                from_daemon_control: true,
                ..Default::default()
            }
        )
        .is_ok());

        let tampered = AgentReleaseManifest {
            sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            ..manifest.clone()
        };
        assert!(verify_manifest_constraints(
            &config,
            &store,
            "x86_64",
            "0.3.2",
            &tampered,
            &UpgradeOptions {
                from_daemon_control: true,
                ..Default::default()
            }
        )
        .is_err());

        let downgrade = AgentReleaseManifest {
            version: "0.3.1".to_string(),
            ed25519_signature: sign_release_ed25519(
                &pkcs8,
                &SignedReleaseEnvelope {
                    os: "linux",
                    arch: "x86_64",
                    version: "0.3.1",
                    sha256: env.sha256,
                    size_bytes: 1024,
                },
            )
            .expect("sig"),
            ..manifest
        };
        assert!(verify_manifest_constraints(
            &config,
            &store,
            "x86_64",
            "0.3.2",
            &downgrade,
            &UpgradeOptions {
                from_daemon_control: true,
                force: true,
                ..Default::default()
            }
        )
        .is_err());
    }
}
