use crate::active_response::{
    apply_managed_public_port_block, apply_mesh_port_isolation, detect_firewall_backend_name,
    list_managed_public_port_blocks, remove_managed_public_port_block, remove_mesh_port_isolation,
    reset_managed_public_port_blocks,
};
use crate::storage::SqliteStore;
use crate::utils::command::command_output;
use crate::utils::fs::resolve_under_root;
use crate::utils::ssh_config::parse_ssh_config_directives;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use sentinel_core::control_plane::{
    validate_os_package_name, validate_posix_username, validate_sha512_crypt_hash,
    validate_ssh_public_key_line, ALLOWED_REMEDIATION_ACTIONS,
};
use sentinel_core::{SentinelConfig, SentinelError, SentinelResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemediationOutcome {
    pub action: String,
    pub status: String,
    pub detail: String,
    pub changed_files: Vec<String>,
    pub backup_files: Vec<String>,
}

/// Execute one strictly allowlisted host remediation action with built-in anti-lockout guards.
/// Arbitrary shell commands or user-supplied file paths are never accepted.
pub fn execute_remediation_action(
    config: &SentinelConfig,
    sys_root: &Path,
    action: &str,
) -> SentinelResult<RemediationOutcome> {
    execute_remediation_action_with_args(config, sys_root, action, &Value::Null)
}

pub fn execute_remediation_action_with_args(
    config: &SentinelConfig,
    sys_root: &Path,
    action: &str,
    args: &Value,
) -> SentinelResult<RemediationOutcome> {
    let mut owned = config.clone();
    execute_remediation_action_full(&mut owned, None, None, sys_root, action, args)
}

pub fn execute_remediation_action_full(
    config: &mut SentinelConfig,
    config_path: Option<&Path>,
    store: Option<&SqliteStore>,
    sys_root: &Path,
    action: &str,
    args: &Value,
) -> SentinelResult<RemediationOutcome> {
    let normalized = action.trim().to_ascii_lowercase();
    if !ALLOWED_REMEDIATION_ACTIONS.contains(&normalized.as_str()) {
        return Err(SentinelError::Config(format!(
            "unsupported remediation action '{action}'"
        )));
    }

    match normalized.as_str() {
        "fix_ssh_key_permissions" => fix_ssh_key_permissions(sys_root),
        "harden_ssh_root_login" => harden_ssh_root_login(sys_root),
        "harden_ssh_password_auth" => harden_ssh_password_auth(sys_root),
        "ssh_enable_password_auth" => apply_sshd_directive(
            sys_root,
            "ssh_enable_password_auth",
            "PasswordAuthentication",
            "yes",
            Some("已开启 SSH 密码认证（应急模式）；维护完成后可随时切回仅密钥登录。"),
        ),
        "ssh_set_root_login" => {
            let mode = args
                .get("mode")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("prohibit-password");
            if !matches!(mode, "prohibit-password" | "no" | "yes") {
                return Err(SentinelError::Config(
                    "ssh_set_root_login mode 仅支持 prohibit-password / no / yes".to_string(),
                ));
            }
            let keys = inspect_ssh_authorized_keys(sys_root);
            if mode == "no" && keys.non_root_keys == 0 {
                return Err(SentinelError::Config(
                    "防失联保护：未检测到配置了 SSH 公钥的普通用户，拒绝将 PermitRootLogin 设为 no".to_string(),
                ));
            }
            if mode == "prohibit-password" && keys.root_keys + keys.non_root_keys == 0 {
                return Err(SentinelError::Config(
                    "防失联保护：未检测到任何有效 SSH 公钥，拒绝收紧 root 登录策略".to_string(),
                ));
            }
            apply_sshd_directive(sys_root, "ssh_set_root_login", "PermitRootLogin", mode, None)
        }
        "isolate_mesh_ports" => {
            if sys_root != Path::new("/") {
                return Ok(RemediationOutcome {
                    action: normalized,
                    status: "applied".to_string(),
                    detail: "mesh lateral port isolation dry-run validated".to_string(),
                    changed_files: Vec::new(),
                    backup_files: Vec::new(),
                });
            }
            let fw_state = apply_mesh_port_isolation(config)?;
            Ok(RemediationOutcome {
                action: normalized,
                status: "applied".to_string(),
                detail: format!(
                    "已隔离组网侧敏感内网端口（保留 SSH/面板等管理入口），防火墙状态: {fw_state}"
                ),
                changed_files: Vec::new(),
                backup_files: Vec::new(),
            })
        }
        "unisolate_mesh_ports" => {
            if sys_root != Path::new("/") {
                return Ok(RemediationOutcome {
                    action: normalized,
                    status: "applied".to_string(),
                    detail: "mesh lateral port isolation removal dry-run validated".to_string(),
                    changed_files: Vec::new(),
                    backup_files: Vec::new(),
                });
            }
            let fw_state = remove_mesh_port_isolation(config)?;
            Ok(RemediationOutcome {
                action: normalized,
                status: "applied".to_string(),
                detail: format!("已解除组网侧端口隔离规则，防火墙状态: {fw_state}"),
                changed_files: Vec::new(),
                backup_files: Vec::new(),
            })
        }
        "firewall_block_public_port" => {
            let port = args
                .get("port")
                .and_then(Value::as_u64)
                .and_then(|v| u16::try_from(v).ok())
                .filter(|p| *p > 0)
                .ok_or_else(|| SentinelError::Config("缺少有效端口号".to_string()))?;
            let protocol = args
                .get("protocol")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_else(|| "tcp".to_string());
            let protected = collect_protected_firewall_ports(sys_root);
            if sys_root != Path::new("/") {
                if protected.contains(&port) {
                    return Err(SentinelError::Config(format!(
                        "防失联保护：端口 {port} 受保护禁止拦截"
                    )));
                }
                return Ok(RemediationOutcome {
                    action: normalized,
                    status: "applied".to_string(),
                    detail: format!("dry-run: block {port}/{protocol}"),
                    changed_files: Vec::new(),
                    backup_files: Vec::new(),
                });
            }
            let fw_state = apply_managed_public_port_block(config, port, &protocol, &protected)?;
            Ok(RemediationOutcome {
                action: normalized,
                status: "applied".to_string(),
                detail: format!(
                    "已禁止公网访问 {port}/{protocol}（保留本机回环与已建立连接），状态: {fw_state}"
                ),
                changed_files: Vec::new(),
                backup_files: Vec::new(),
            })
        }
        "firewall_allow_public_port" => {
            let port = args
                .get("port")
                .and_then(Value::as_u64)
                .and_then(|v| u16::try_from(v).ok())
                .filter(|p| *p > 0)
                .ok_or_else(|| SentinelError::Config("缺少有效端口号".to_string()))?;
            let protocol = args
                .get("protocol")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_else(|| "tcp".to_string());
            if sys_root != Path::new("/") {
                return Ok(RemediationOutcome {
                    action: normalized,
                    status: "applied".to_string(),
                    detail: format!("dry-run: allow {port}/{protocol}"),
                    changed_files: Vec::new(),
                    backup_files: Vec::new(),
                });
            }
            let fw_state = remove_managed_public_port_block(config, port, &protocol)?;
            Ok(RemediationOutcome {
                action: normalized,
                status: "applied".to_string(),
                detail: format!("已恢复公网放行 {port}/{protocol}，状态: {fw_state}"),
                changed_files: Vec::new(),
                backup_files: Vec::new(),
            })
        }
        "firewall_reset_port_guards" => {
            if sys_root != Path::new("/") {
                return Ok(RemediationOutcome {
                    action: normalized,
                    status: "applied".to_string(),
                    detail: "dry-run: reset port guards".to_string(),
                    changed_files: Vec::new(),
                    backup_files: Vec::new(),
                });
            }
            let fw_state = reset_managed_public_port_blocks(config)?;
            Ok(RemediationOutcome {
                action: normalized,
                status: "applied".to_string(),
                detail: format!("已清空全部托管端口拦截规则，状态: {fw_state}"),
                changed_files: Vec::new(),
                backup_files: Vec::new(),
            })
        }
        "enable_dangerous_cmd_guard" => enable_dangerous_cmd_guard(sys_root),
        "disable_dangerous_cmd_guard" => disable_dangerous_cmd_guard(sys_root),
        "fix_path_permission" => {
            let target_path = args
                .get("path")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            let target_mode = args
                .get("mode")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            fix_single_path_permission(config, sys_root, target_path, target_mode)
        }
        "fix_all_improper_permissions" => fix_all_improper_permissions(config, sys_root),
        "harden_mysql_secure_file_priv" => harden_mysql_secure_file_priv(sys_root),
        "enable_nginx_access_log" => enable_nginx_access_log(sys_root),
        "allowlist_add_port" => {
            let port = args
                .get("port")
                .and_then(Value::as_u64)
                .and_then(|v| u16::try_from(v).ok())
                .filter(|p| *p > 0)
                .ok_or_else(|| SentinelError::Config("缺少有效端口号".to_string()))?;
            update_allowlist_listening_port(config, config_path, port, true)
        }
        "allowlist_remove_port" => {
            let port = args
                .get("port")
                .and_then(Value::as_u64)
                .and_then(|v| u16::try_from(v).ok())
                .filter(|p| *p > 0)
                .ok_or_else(|| SentinelError::Config("缺少有效端口号".to_string()))?;
            update_allowlist_listening_port(config, config_path, port, false)
        }
        "harden_sshd_log_level" => apply_sshd_directive(
            sys_root,
            "harden_sshd_log_level",
            "LogLevel",
            "VERBOSE",
            Some("已将 SSH 日志级别收紧为 LogLevel VERBOSE（保留公钥指纹与失败明细，已通过 sshd -t 校验）。"),
        ),
        "vacuum_agent_db" => vacuum_agent_database(config, store),
        "quarantine_file" => {
            let target_path = args
                .get("path")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            if !target_path.starts_with('/')
                || target_path.contains("..")
                || target_path.len() > 512
                || sentinel_core::knowledge_pack::is_forbidden_quarantine_path(target_path)
            {
                return Err(SentinelError::Config(
                    "quarantine_file requires a safe non-system absolute path".to_string(),
                ));
            }
            let reason = args
                .get("reason")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("panel manual quarantine");
            let rule_id = args
                .get("rule_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("MANUAL-Q");
            let resolved = resolve_under_root(sys_root, Path::new(target_path));
            let entry = crate::quarantine::quarantine_file_with_scan_root(
                config, sys_root, &resolved, reason, rule_id,
            )?;
            Ok(RemediationOutcome {
                action: normalized,
                status: "applied".to_string(),
                detail: format!(
                    "已将 {} 无损隔离至隔离区（编号 {}，SHA-256 {}），可随时一键还原",
                    entry.original_path,
                    entry.id,
                    &entry.sha256[..entry.sha256.len().min(12)]
                ),
                changed_files: vec![entry.original_path],
                backup_files: vec![entry.quarantined_path],
            })
        }
        "restore_quarantined_file" => {
            let entry_id = args
                .get("entry_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            let overwrite = args
                .get("overwrite")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let restored =
                crate::quarantine::restore_quarantined_file(config, entry_id, overwrite)?;
            crate::local_brain::record_restored_trust_hash(config, store, &restored.sha256);
            Ok(RemediationOutcome {
                action: normalized,
                status: "applied".to_string(),
                detail: format!(
                    "已无损还原隔离文件 {}（编号 {}，SHA-256 校验通过，并加入本地防重复隔离保护）",
                    restored.original_path, restored.id
                ),
                changed_files: vec![restored.original_path],
                backup_files: Vec::new(),
            })
        }
        "terminate_process" => {
            crate::live_processes::execute_terminate_process_remediation(sys_root, args)
        }
        "uninstall_agent" => execute_remote_uninstall_agent(config, sys_root),
        "rescue_add_ssh_key" => execute_rescue_add_ssh_key(config, store, sys_root, args),
        "rescue_remove_ssh_keys" => execute_rescue_remove_ssh_keys(config, store, sys_root, args),
        "rescue_temp_ssh_password" => {
            execute_rescue_temp_ssh_password(config, store, sys_root, args)
        }
        "rescue_revoke_temp_password" => {
            execute_rescue_revoke_temp_password(config, store, sys_root)
        }
        "disable_cloud_init_authkeys_overwrite" => {
            execute_disable_cloud_init_authkeys_overwrite(sys_root)
        }
        "upgrade_os_packages" => execute_upgrade_os_packages(sys_root, args),
        "enable_nginx_lite_waf" => execute_enable_nginx_lite_waf(sys_root),
        "disable_nginx_lite_waf" => execute_disable_nginx_lite_waf(sys_root),
        _ => Err(SentinelError::Config(format!(
            "unsupported remediation action '{action}'"
        ))),
    }
}

fn execute_remote_uninstall_agent(
    config: &SentinelConfig,
    sys_root: &Path,
) -> SentinelResult<RemediationOutcome> {
    if sys_root != Path::new("/") {
        return Ok(RemediationOutcome {
            action: "uninstall_agent".to_string(),
            status: "applied".to_string(),
            detail: "dry-run: scheduled clean LiteGuard agent uninstall".to_string(),
            changed_files: Vec::new(),
            backup_files: Vec::new(),
        });
    }

    // Best-effort local rule cleanup before handing off to an isolated transient unit.
    let _ = reset_managed_public_port_blocks(config);
    let _ = disable_dangerous_cmd_guard(sys_root);

    let cleanup_cmd = concat!(
        "sleep 3; ",
        "for svc in vps-sentinel liteguard-agent; do ",
        "systemctl stop \"$svc\" >/dev/null 2>&1 || true; ",
        "systemctl disable \"$svc\" >/dev/null 2>&1 || true; ",
        "rm -f \"/etc/systemd/system/${svc}.service\" \"/lib/systemd/system/${svc}.service\"; ",
        "done; ",
        "systemctl daemon-reload >/dev/null 2>&1 || true; ",
        "systemctl reset-failed >/dev/null 2>&1 || true; ",
        "if command -v nft >/dev/null 2>&1; then ",
        "for tbl in \"inet vps_sentinel\" \"inet liteguard_ports\" \"inet liteguard_mesh\"; do nft delete table $tbl >/dev/null 2>&1 || true; done; ",
        "fi; ",
        "for ipt in iptables ip6tables; do ",
        "if command -v \"$ipt\" >/dev/null 2>&1; then ",
        "for chain in VPS_SENTINEL_BLOCK VPS_SENTINEL_OUT LITEGUARD_PORTS LITEGUARD_MESH; do ",
        "\"$ipt\" -D INPUT -j \"$chain\" >/dev/null 2>&1 || true; ",
        "\"$ipt\" -D OUTPUT -j \"$chain\" >/dev/null 2>&1 || true; ",
        "\"$ipt\" -D DOCKER-USER -j \"$chain\" >/dev/null 2>&1 || true; ",
        "\"$ipt\" -F \"$chain\" >/dev/null 2>&1 || true; ",
        "\"$ipt\" -X \"$chain\" >/dev/null 2>&1 || true; ",
        "done; fi; done; ",
        "rm -f /etc/profile.d/99-liteguard-cmd-guard.sh /etc/profile.d/liteguard-cmd-guard.sh; ",
        "if [ -f /etc/bash.bashrc ] && grep -q 'LiteGuard Dangerous Command Guard' /etc/bash.bashrc 2>/dev/null; then ",
        "TMP_RC=\"$(mktemp /tmp/bashrc.lg.XXXXXX)\"; ",
        "grep -v -E 'LiteGuard Dangerous Command Guard|99-liteguard-cmd-guard\\.sh|liteguard-cmd-guard\\.sh' /etc/bash.bashrc > \"$TMP_RC\" || true; ",
        "cat \"$TMP_RC\" > /etc/bash.bashrc; rm -f \"$TMP_RC\"; fi; ",
        "rm -f /usr/local/bin/vps-sentinel /usr/local/bin/vps-sentinel.bak /usr/local/bin/vs; ",
        "rm -rf /opt/liteguard-agent /etc/vps-sentinel /var/lib/vps-sentinel /var/log/vps-sentinel /etc/liteguard-agent /var/lib/liteguard-agent /var/log/liteguard-agent"
    );

    let unit_name = format!("liteguard-uninstall-{}", std::process::id());
    let output = std::process::Command::new("systemd-run")
        .args([
            "--quiet",
            "--no-block",
            "--collect",
            &format!("--unit={unit_name}"),
            "/bin/sh",
            "-c",
            cleanup_cmd,
        ])
        .output();

    match output {
        Ok(out) if out.status.success() => Ok(RemediationOutcome {
            action: "uninstall_agent".to_string(),
            status: "applied".to_string(),
            detail: "已启动远程卸载清理任务（3 秒后自动停止服务、清理 LiteGuard 防火墙链并删除客户端文件，不影响 SSH 与中心面板）".to_string(),
            changed_files: Vec::new(),
            backup_files: Vec::new(),
        }),
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            Err(SentinelError::Config(format!(
                "当前主机不支持 systemd-run 远程自卸载（{stderr}），请在终端运行一键卸载命令或 sudo vps-sentinel uninstall --yes"
            )))
        }
        Err(err) => Err(SentinelError::Config(format!(
            "无法调用 systemd-run 发起远程自卸载（{err}），请在终端运行一键卸载命令或 sudo vps-sentinel uninstall --yes"
        ))),
    }
}

fn update_allowlist_listening_port(
    config: &mut SentinelConfig,
    config_path: Option<&Path>,
    port: u16,
    add: bool,
) -> SentinelResult<RemediationOutcome> {
    let action = if add {
        "allowlist_add_port"
    } else {
        "allowlist_remove_port"
    };
    let mut ports: BTreeSet<u16> = config.allowlist.listening_ports.iter().copied().collect();
    let changed = if add {
        ports.insert(port)
    } else {
        ports.remove(&port)
    };
    config.allowlist.listening_ports = ports.into_iter().collect();

    let mut changed_files = Vec::new();
    let mut backup_files = Vec::new();
    let resolved_path = config_path
        .map(Path::to_path_buf)
        .or_else(|| config.source_path.clone());
    if changed {
        if let Some(path) = resolved_path {
            if path.exists() {
                let bak = path.with_extension("toml.bak.allowlist");
                if fs::copy(&path, &bak).is_ok() {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = fs::set_permissions(&bak, fs::Permissions::from_mode(0o600));
                    }
                    backup_files.push(bak.display().to_string());
                }
            }
            let serialized = toml::to_string_pretty(config)
                .map_err(|e| SentinelError::Config(format!("序列化配置失败: {e}")))?;
            let tmp_path = path.with_extension("toml.tmp");
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(|e| SentinelError::io(parent, e))?;
            }
            fs::write(&tmp_path, serialized).map_err(|e| SentinelError::io(&tmp_path, e))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
            }
            if let Err(err) = fs::rename(&tmp_path, &path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(SentinelError::io(&path, err));
            }
            changed_files.push(path.display().to_string());
        }
    }

    let detail = if add {
        if changed {
            format!(
                "已将业务端口 {port} 加入 allowlist.listening_ports（当前共 {} 个预期端口），SCA-008 将自动复归。",
                config.allowlist.listening_ports.len()
            )
        } else {
            format!("端口 {port} 已在 allowlist.listening_ports 白名单中，无需重复添加。")
        }
    } else if changed {
        format!(
            "已将端口 {port} 从 allowlist.listening_ports 中移除（当前剩余 {} 个预期端口）。",
            config.allowlist.listening_ports.len()
        )
    } else {
        format!("端口 {port} 当前不在 allowlist.listening_ports 中。")
    };

    Ok(RemediationOutcome {
        action: action.to_string(),
        status: if changed { "applied" } else { "noop" }.to_string(),
        detail,
        changed_files,
        backup_files,
    })
}

fn vacuum_agent_database(
    config: &SentinelConfig,
    store: Option<&SqliteStore>,
) -> SentinelResult<RemediationOutcome> {
    let owned;
    let db = match store {
        Some(s) => s,
        None => {
            owned = SqliteStore::open(config.storage.path.clone())?;
            &owned
        }
    };
    let before_bytes = db.stats().map(|s| s.database_bytes).unwrap_or(0);
    let prune_days = config.storage.retention_days.clamp(3, 14);
    let pruned = db.prune_older_than(prune_days).unwrap_or(0);
    let target_mb = (config.storage.max_database_size_mb.saturating_mul(65) / 100).max(32);
    let limit_deleted = db
        .enforce_size_limit(target_mb)
        .ok()
        .flatten()
        .map(|r| r.deleted_rows)
        .unwrap_or(0);
    db.vacuum()?;
    let after_bytes = db.stats().map(|s| s.database_bytes).unwrap_or(0);
    Ok(RemediationOutcome {
        action: "vacuum_agent_db".to_string(),
        status: "applied".to_string(),
        detail: format!(
            "已完成 Agent SQLite 清理与 VACUUM：体积从 {:.1} MiB 压缩至 {:.1} MiB（清理过期/超水位记录 {} 条）。",
            before_bytes as f64 / (1024.0 * 1024.0),
            after_bytes as f64 / (1024.0 * 1024.0),
            pruned + limit_deleted
        ),
        changed_files: vec![db.path().display().to_string()],
        backup_files: Vec::new(),
    })
}

pub fn collect_configured_ssh_ports(sys_root: &Path) -> Vec<u16> {
    let mut ports = BTreeSet::new();
    for path in collect_sshd_config_files(sys_root) {
        let Ok(content) = fs::read_to_string(path) else {
            continue;
        };
        for directive in parse_ssh_config_directives(&content) {
            if !directive.in_match_block && directive.key.eq_ignore_ascii_case("Port") {
                if let Ok(p) = directive.value.trim().parse::<u16>() {
                    if p > 0 {
                        ports.insert(p);
                    }
                }
            }
        }
    }
    if ports.is_empty() {
        ports.insert(22);
    }
    ports.into_iter().collect()
}

pub fn collect_protected_firewall_ports(sys_root: &Path) -> Vec<u16> {
    let mut set: BTreeSet<u16> = [22u16, 8858, 10144, 41641].into_iter().collect();
    for p in collect_configured_ssh_ports(sys_root) {
        set.insert(p);
    }
    set.into_iter().collect()
}

/// Collect live SSH, firewall, dangerous-command guard, and permission audit posture for the panel UI.
pub fn collect_host_control_snapshot(config: &SentinelConfig, sys_root: &Path) -> Value {
    let ssh_ports = collect_configured_ssh_ports(sys_root);
    let pw_raw = current_effective_ssh_directive(sys_root, "PasswordAuthentication");
    let password_auth_enabled = !matches!(pw_raw.as_deref(), Some("no"));
    let root_raw = current_effective_ssh_directive(sys_root, "PermitRootLogin")
        .unwrap_or_else(|| "prohibit-password".to_string());
    let keys = inspect_ssh_authorized_keys(sys_root);
    let backend = detect_firewall_backend_name(config);
    let protected_ports = collect_protected_firewall_ports(sys_root);
    let blocked_ports = list_managed_public_port_blocks(config);
    let cmd_guard = collect_cmd_guard_status(sys_root);
    let permissions = collect_permission_audit_snapshot(config, sys_root);
    let cloud_init_overwrite_services = detect_cloud_init_authkeys_overwrite_services(sys_root);
    let rescue_status = collect_ssh_rescue_status_json(config);

    json!({
        "ssh": {
            "ports": ssh_ports,
            "password_auth_enabled": password_auth_enabled,
            "permit_root_login": root_raw,
            "root_keys": keys.root_keys,
            "non_root_keys": keys.non_root_keys,
            "authorized_key_count": keys.root_keys + keys.non_root_keys,
            "can_disable_password": keys.root_keys + keys.non_root_keys > 0,
            "can_disable_root": keys.non_root_keys > 0,
            "cloud_init_overwrite_services": cloud_init_overwrite_services,
            "rescue": rescue_status,
        },
        "firewall": {
            "backend": backend,
            "available": backend != "none",
            "protected_ports": protected_ports,
            "blocked_ports": blocked_ports,
        },
        "cmd_guard": cmd_guard,
        "permissions": permissions,
    })
}

const CMD_GUARD_SCRIPT_PATH: &str = "/etc/profile.d/99-liteguard-cmd-guard.sh";
const CMD_GUARD_LOG_PATH: &str = "/var/log/liteguard-cmd-guard.log";
const CMD_GUARD_BASHRC_MARKER: &str = "# LiteGuard Dangerous Command Guard";

const CMD_GUARD_SCRIPT_BODY: &str = r#"# Managed by LiteGuard Dangerous Command Guard (safe & reversible)
# Blocks catastrophic destructive commands in interactive bash sessions.
if [ -n "${BASH_VERSION:-}" ]; then
  __lg_log_blocked_cmd() {
    local rule="$1"
    local cmd="$2"
    local ts
    ts="$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)"
    local esc_cmd
    esc_cmd="$(printf '%s' "$cmd" | tr '\n\r"' '   ' | cut -c1-240)"
    printf '{"ts":"%s","user":"%s","pwd":"%s","rule":"%s","cmd":"%s"}\n' \
      "$ts" "${USER:-unknown}" "${PWD:-}" "$rule" "$esc_cmd" \
      >> /var/log/liteguard-cmd-guard.log 2>/dev/null || true
    printf '\033[1;31m[LiteGuard 危险指令拦截]\033[0m 已阻止高危操作 (%s): %s\n' "$rule" "$esc_cmd" >&2
  }

  __lg_check_dangerous_cmd() {
    local cmd="$BASH_COMMAND"
    [ -z "$cmd" ] && return 0
    case "$cmd" in
      __lg_*|*"__lg_check_dangerous_cmd"*) return 0 ;;
    esac

    # Always block catastrophic root wipe regardless of bypass
    if printf '%s\n' "$cmd" | grep -Eq '(^|[;&|[:space:]])rm[[:space:]]+.*--no-preserve-root'; then
      __lg_log_blocked_cmd "rm_no_preserve_root" "$cmd"
      return 1
    fi
    if printf '%s\n' "$cmd" | grep -Eq '(^|[;&|[:space:]])rm[[:space:]]+(-[a-zA-Z]*[rR][a-zA-Z]*|--recursive)[[:space:]]+(-[a-zA-Z]+[[:space:]]+)*(/\*?|/etc/?|/usr/?|/var/?|/boot/?|/home/?|/root/?|/bin/?|/sbin/?|/lib/?|/lib64/?|/opt/?|/srv/?|~/?|\$HOME/?)([[:space:];&|]|$)'; then
      __lg_log_blocked_cmd "rm_critical_dir" "$cmd"
      return 1
    fi
    if printf '%s\n' "$cmd" | grep -Eq '(^|[;&|[:space:]])(mkfs(\.[a-z0-9]+)?|wipefs|shred)[[:space:]]+/dev/'; then
      __lg_log_blocked_cmd "disk_format_wipe" "$cmd"
      return 1
    fi
    if printf '%s\n' "$cmd" | grep -Eq '(^|[;&|[:space:]])dd[[:space:]]+.*of=/dev/(sd|vd|xvd|nvme|mmcblk)[a-z0-9]*'; then
      __lg_log_blocked_cmd "dd_disk_overwrite" "$cmd"
      return 1
    fi
    if printf '%s\n' "$cmd" | grep -Eq '(^|[;&|[:space:]])(chmod|chown)[[:space:]]+(-[a-zA-Z]*R[a-zA-Z]*|--recursive)[[:space:]]+.*([[:space:]]/(\*?)|[[:space:]]/etc/?|[[:space:]]/usr/?)([[:space:];&|]|$)'; then
      __lg_log_blocked_cmd "recursive_root_perm" "$cmd"
      return 1
    fi
    if printf '%s\n' "$cmd" | grep -Fq ':(){ :|:& };:'; then
      __lg_log_blocked_cmd "fork_bomb" "$cmd"
      return 1
    fi
    if printf '%s\n' "$cmd" | grep -Eq '(^|[;&|[:space:]])>[[:space:]]*/etc/(passwd|shadow|group|sudoers|ssh/sshd_config)([[:space:];&|]|$)'; then
      __lg_log_blocked_cmd "truncate_critical_file" "$cmd"
      return 1
    fi
    return 0
  }

  shopt -s extdebug 2>/dev/null || true
  trap '__lg_check_dangerous_cmd' DEBUG
fi
"#;

fn enable_dangerous_cmd_guard(sys_root: &Path) -> SentinelResult<RemediationOutcome> {
    let profile_dir = resolve_under_root(sys_root, Path::new("/etc/profile.d"));
    fs::create_dir_all(&profile_dir).map_err(|e| SentinelError::io(&profile_dir, e))?;
    let script_path = resolve_under_root(sys_root, Path::new(CMD_GUARD_SCRIPT_PATH));
    fs::write(&script_path, CMD_GUARD_SCRIPT_BODY).map_err(|e| SentinelError::io(&script_path, e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&script_path, fs::Permissions::from_mode(0o644));
    }

    let log_path = resolve_under_root(sys_root, Path::new(CMD_GUARD_LOG_PATH));
    if let Some(parent) = log_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if !log_path.exists() {
        let _ = fs::write(&log_path, "");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // World-appendable log file (0666) so non-root shells can also record blocked events
        let _ = fs::set_permissions(&log_path, fs::Permissions::from_mode(0o622));
    }

    let mut changed = vec![script_path.display().to_string()];
    let bashrc = resolve_under_root(sys_root, Path::new("/etc/bash.bashrc"));
    if bashrc.is_file() {
        let content = fs::read_to_string(&bashrc).unwrap_or_default();
        if !content.contains(CMD_GUARD_BASHRC_MARKER) {
            let mut next = content;
            if !next.ends_with('\n') {
                next.push('\n');
            }
            next.push_str(&format!(
                "{CMD_GUARD_BASHRC_MARKER}\n[ -r {CMD_GUARD_SCRIPT_PATH} ] && . {CMD_GUARD_SCRIPT_PATH}\n"
            ));
            fs::write(&bashrc, next).map_err(|e| SentinelError::io(&bashrc, e))?;
            changed.push(bashrc.display().to_string());
        }
    }

    Ok(RemediationOutcome {
        action: "enable_dangerous_cmd_guard".to_string(),
        status: "applied".to_string(),
        detail: "已开启危险指令拦截（覆盖清空系统根目录、格式化磁盘、dd 写盘、递归破坏权限、Fork 炸弹与清空认证文件；新开终端生效）".to_string(),
        changed_files: changed,
        backup_files: Vec::new(),
    })
}

fn disable_dangerous_cmd_guard(sys_root: &Path) -> SentinelResult<RemediationOutcome> {
    let mut changed = Vec::new();
    let script_path = resolve_under_root(sys_root, Path::new(CMD_GUARD_SCRIPT_PATH));
    if script_path.exists() {
        fs::remove_file(&script_path).map_err(|e| SentinelError::io(&script_path, e))?;
        changed.push(script_path.display().to_string());
    }
    let bashrc = resolve_under_root(sys_root, Path::new("/etc/bash.bashrc"));
    if bashrc.is_file() {
        let content = fs::read_to_string(&bashrc).unwrap_or_default();
        if content.contains(CMD_GUARD_BASHRC_MARKER) {
            let filtered: Vec<&str> = content
                .lines()
                .filter(|line| {
                    !line.contains(CMD_GUARD_BASHRC_MARKER)
                        && !line.contains(CMD_GUARD_SCRIPT_PATH)
                })
                .collect();
            let mut next = filtered.join("\n");
            if !next.ends_with('\n') {
                next.push('\n');
            }
            fs::write(&bashrc, next).map_err(|e| SentinelError::io(&bashrc, e))?;
            changed.push(bashrc.display().to_string());
        }
    }
    Ok(RemediationOutcome {
        action: "disable_dangerous_cmd_guard".to_string(),
        status: "applied".to_string(),
        detail: "已关闭危险指令拦截规则".to_string(),
        changed_files: changed,
        backup_files: Vec::new(),
    })
}

fn collect_cmd_guard_status(sys_root: &Path) -> Value {
    let script_path = resolve_under_root(sys_root, Path::new(CMD_GUARD_SCRIPT_PATH));
    let enabled = script_path.is_file();
    let log_path = resolve_under_root(sys_root, Path::new(CMD_GUARD_LOG_PATH));
    let mut blocked_count = 0usize;
    let mut recent_blocks: Vec<Value> = Vec::new();
    if let Ok(raw) = fs::read_to_string(&log_path) {
        let lines: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).collect();
        blocked_count = lines.len();
        for line in lines.iter().rev().take(5) {
            if let Ok(v) = serde_json::from_str::<Value>(line) {
                recent_blocks.push(v);
            }
        }
    }
    json!({
        "enabled": enabled,
        "blocked_count": blocked_count,
        "recent_blocks": recent_blocks,
        "protected_rules": [
            "禁止清空根目录及系统核心目录 (rm -rf / 等)",
            "禁止格式化/覆写物理磁盘 (mkfs / dd of=/dev/*)",
            "禁止递归修改根目录权限 (chmod/chown -R)",
            "禁止 Fork 炸弹与清空核心认证文件"
        ]
    })
}

#[derive(Debug, Clone, Serialize)]
struct PermissionIssue {
    path: String,
    current_mode: String,
    recommended_mode: String,
    severity: String,
    reason: String,
}

fn audit_improper_permissions(
    config: &SentinelConfig,
    sys_root: &Path,
) -> (usize, Vec<PermissionIssue>) {
    #[allow(unused_mut)]
    let mut checked = 0usize;
    let mut issues: Vec<PermissionIssue> = Vec::new();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mut check_max = |rel_path: &str, max_allowed_disallowed_bits: u32, rec: &str, sev: &str, reason: &str| {
            let full = resolve_under_root(sys_root, Path::new(rel_path));
            let Ok(meta) = fs::symlink_metadata(&full) else {
                return;
            };
            if meta.file_type().is_symlink() {
                return;
            }
            checked += 1;
            let mode = meta.permissions().mode() & 0o7777;
            if (mode & max_allowed_disallowed_bits) != 0 {
                issues.push(PermissionIssue {
                    path: rel_path.to_string(),
                    current_mode: format!("{mode:04o}"),
                    recommended_mode: rec.to_string(),
                    severity: sev.to_string(),
                    reason: reason.to_string(),
                });
            }
        };

        // 1. Core system account & privilege files
        check_max("/etc/passwd", 0o022, "0644", "high", "系统账号文件不应允许非 root 写入");
        check_max("/etc/group", 0o022, "0644", "high", "用户组文件不应允许非 root 写入");
        check_max("/etc/shadow", 0o027, "0640", "high", "密码哈希文件权限过宽，存在泄露风险");
        check_max("/etc/gshadow", 0o027, "0640", "high", "组密码文件权限过宽");
        check_max("/etc/sudoers", 0o237, "0440", "high", "sudoers 权限应限制为 0440");
        check_max("/etc/ssh/sshd_config", 0o077, "0600", "medium", "SSH 主配置建议限制为仅 root 读写 (0600)");
        check_max("/etc/crontab", 0o022, "0644", "high", "系统计划任务不应允许非 root 写入");

        // 2. /etc/sudoers.d & /etc/cron.d & /etc/ssh/sshd_config.d
        for (dir_rel, mask, rec, sev, reason) in [
            ("/etc/sudoers.d", 0o237u32, "0440", "high", "sudoers 子配置权限过宽"),
            ("/etc/cron.d", 0o022u32, "0644", "high", "计划任务配置不应允许组或其他用户写入"),
            ("/etc/ssh/sshd_config.d", 0o022u32, "0600", "medium", "SSH 子配置不应允许其他用户写入"),
        ] {
            let dir_full = resolve_under_root(sys_root, Path::new(dir_rel));
            if let Ok(entries) = fs::read_dir(&dir_full) {
                for entry in entries.flatten().take(64) {
                    let p = entry.path();
                    let Ok(meta) = fs::symlink_metadata(&p) else { continue; };
                    if !meta.file_type().is_file() { continue; }
                    let Some(name) = p.file_name().and_then(|n| n.to_str()) else { continue; };
                    if name == "README" { continue; }
                    let rel = format!("{dir_rel}/{name}");
                    checked += 1;
                    let mode = meta.permissions().mode() & 0o7777;
                    if (mode & mask) != 0 {
                        issues.push(PermissionIssue {
                            path: rel,
                            current_mode: format!("{mode:04o}"),
                            recommended_mode: rec.to_string(),
                            severity: sev.to_string(),
                            reason: reason.to_string(),
                        });
                    }
                }
            }
        }

        // 3. SSH directories & private keys
        for ssh_dir in collect_ssh_dirs(sys_root) {
            let rel_dir = ssh_dir
                .strip_prefix(sys_root)
                .map(|p| format!("/{}", p.display()))
                .unwrap_or_else(|_| ssh_dir.display().to_string());
            if let Ok(meta) = fs::symlink_metadata(&ssh_dir) {
                checked += 1;
                let mode = meta.permissions().mode() & 0o7777;
                if (mode & 0o077) != 0 {
                    issues.push(PermissionIssue {
                        path: rel_dir.clone(),
                        current_mode: format!("{mode:04o}"),
                        recommended_mode: "0700".to_string(),
                        severity: "high".to_string(),
                        reason: ".ssh 目录应仅限所有者访问 (0700)".to_string(),
                    });
                }
            }
            if let Ok(entries) = fs::read_dir(&ssh_dir) {
                for entry in entries.flatten().take(32) {
                    let p = entry.path();
                    let Ok(meta) = fs::symlink_metadata(&p) else { continue; };
                    if !meta.file_type().is_file() { continue; }
                    let Some(name) = p.file_name().and_then(|n| n.to_str()) else { continue; };
                    if !is_ssh_sensitive_permission_target(name) { continue; }
                    checked += 1;
                    let mode = meta.permissions().mode() & 0o7777;
                    if (mode & 0o077) != 0 {
                        issues.push(PermissionIssue {
                            path: format!("{rel_dir}/{name}"),
                            current_mode: format!("{mode:04o}"),
                            recommended_mode: "0600".to_string(),
                            severity: "high".to_string(),
                            reason: "SSH 密钥/授权文件权限过宽，应限制为 0600".to_string(),
                        });
                    }
                }
            }
        }

        // 4. Sticky bit on /tmp and /var/tmp
        for tmp_rel in ["/tmp", "/var/tmp"] {
            let full = resolve_under_root(sys_root, Path::new(tmp_rel));
            if let Ok(meta) = fs::symlink_metadata(&full) {
                if meta.file_type().is_dir() {
                    checked += 1;
                    let mode = meta.permissions().mode() & 0o7777;
                    if (mode & 0o1000) == 0 {
                        issues.push(PermissionIssue {
                            path: tmp_rel.to_string(),
                            current_mode: format!("{mode:04o}"),
                            recommended_mode: "1777".to_string(),
                            severity: "medium".to_string(),
                            reason: "公共临时目录缺少粘滞位 (Sticky Bit)，可能导致跨用户删改文件".to_string(),
                        });
                    }
                }
            }
        }

        // 5. Shallow scan of configured web_roots for world-writable or over-exposed config/secret files
        let mut scanned_web = 0usize;
        for root_cfg in &config.web.web_roots {
            let root_full = resolve_under_root(sys_root, root_cfg);
            if !root_full.is_dir() {
                continue;
            }
            let mut stack: Vec<(PathBuf, usize)> = vec![(root_full, 0)];
            while let Some((dir, depth)) = stack.pop() {
                if depth > 4 || scanned_web >= 800 || issues.len() >= 30 {
                    break;
                }
                let Ok(entries) = fs::read_dir(&dir) else { continue; };
                for entry in entries.flatten() {
                    if scanned_web >= 800 || issues.len() >= 30 {
                        break;
                    }
                    let p = entry.path();
                    let Ok(meta) = fs::symlink_metadata(&p) else { continue; };
                    if meta.file_type().is_symlink() {
                        continue;
                    }
                    let Some(name) = p.file_name().and_then(|n| n.to_str()) else { continue; };
                    if meta.file_type().is_dir() {
                        if !matches!(name, "node_modules" | ".git" | "vendor" | "cache" | "logs") {
                            stack.push((p, depth + 1));
                        }
                        continue;
                    }
                    if !meta.file_type().is_file() {
                        continue;
                    }
                    scanned_web += 1;
                    let lower = name.to_ascii_lowercase();
                    let is_public_cert_pem = lower.ends_with(".pem")
                        && (lower.contains("fullchain")
                            || lower.contains("chain")
                            || lower.contains("cert")
                            || lower.ends_with(".pub.pem")
                            || lower.contains("pubkey")
                            || lower.contains("public")
                            || lower.contains("ca-bundle"));
                    let is_private_pem = lower.ends_with(".pem")
                        && !is_public_cert_pem
                        && fs::read(&p)
                            .ok()
                            .map(|bytes| {
                                let head = String::from_utf8_lossy(&bytes[..bytes.len().min(256)]);
                                head.contains("PRIVATE KEY")
                            })
                            .unwrap_or(false);
                    let is_sensitive_cfg = lower == ".env"
                        || lower.ends_with(".env")
                        || lower == "config.php"
                        || lower == "wp-config.php"
                        || lower == "settings.py"
                        || lower.ends_with(".key")
                        || is_private_pem;
                    if !is_sensitive_cfg {
                        continue;
                    }
                    checked += 1;
                    let mode = meta.permissions().mode() & 0o7777;
                    let rel = p
                        .strip_prefix(sys_root)
                        .map(|x| format!("/{}", x.display()))
                        .unwrap_or_else(|_| p.display().to_string());
                    if (mode & 0o002) != 0 {
                        issues.push(PermissionIssue {
                            path: rel,
                            current_mode: format!("{mode:04o}"),
                            recommended_mode: "0640".to_string(),
                            severity: "high".to_string(),
                            reason: "敏感配置文件允许全局写入 (o+w)，存在篡改风险".to_string(),
                        });
                    } else if (lower.ends_with(".key") || is_private_pem || lower == ".env")
                        && (mode & 0o004) != 0
                    {
                        issues.push(PermissionIssue {
                            path: rel,
                            current_mode: format!("{mode:04o}"),
                            recommended_mode: "0640".to_string(),
                            severity: "medium".to_string(),
                            reason: "密钥或环境配置文件允许任意用户读取，建议收紧为 0640".to_string(),
                        });
                    }
                }
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = (config, sys_root);
    }

    issues.sort_by(|a, b| {
        let rank = |s: &str| match s {
            "high" => 0,
            "medium" => 1,
            _ => 2,
        };
        rank(&a.severity).cmp(&rank(&b.severity)).then(a.path.cmp(&b.path))
    });
    issues.truncate(30);
    (checked, issues)
}

fn collect_permission_audit_snapshot(config: &SentinelConfig, sys_root: &Path) -> Value {
    let (checked_count, issues) = audit_improper_permissions(config, sys_root);
    json!({
        "checked_count": checked_count,
        "issue_count": issues.len(),
        "issues": issues,
    })
}

fn is_allowed_permission_fix_path(config: &SentinelConfig, path: &str) -> bool {
    if !path.starts_with('/') || path.contains("..") {
        return false;
    }
    let fixed_prefixes = [
        "/etc/passwd",
        "/etc/group",
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/sudoers",
        "/etc/sudoers.d/",
        "/etc/ssh/",
        "/etc/crontab",
        "/etc/cron.d/",
        "/root/.ssh",
        "/tmp",
        "/var/tmp",
    ];
    if fixed_prefixes
        .iter()
        .any(|p| path == *p || (p.ends_with('/') && path.starts_with(p)) || path.starts_with("/root/.ssh/"))
    {
        return true;
    }
    if path.starts_with("/home/") && path.contains("/.ssh") {
        return true;
    }
    for root in &config.web.web_roots {
        let root_str = root.to_string_lossy();
        if !root_str.is_empty() && path.starts_with(root_str.as_ref()) {
            return true;
        }
    }
    false
}

fn fix_single_path_permission(
    config: &SentinelConfig,
    sys_root: &Path,
    target_path: &str,
    target_mode: &str,
) -> SentinelResult<RemediationOutcome> {
    if !is_allowed_permission_fix_path(config, target_path) {
        return Err(SentinelError::Config(format!(
            "路径 '{target_path}' 不在安全权限托管范围内，拒绝修改"
        )));
    }
    let mode_val = u32::from_str_radix(target_mode, 8)
        .map_err(|_| SentinelError::Config(format!("无效权限值 '{target_mode}'")))?;
    let full = resolve_under_root(sys_root, Path::new(target_path));
    if !full.exists() {
        return Err(SentinelError::Config(format!(
            "路径不存在: {}",
            full.display()
        )));
    }
    #[cfg(unix)]
    let prev_mode = {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::symlink_metadata(&full).map_err(|e| SentinelError::io(&full, e))?;
        if meta.file_type().is_symlink() {
            return Err(SentinelError::Config("拒绝直接修改软链接权限".to_string()));
        }
        let prev = meta.permissions().mode() & 0o7777;
        let is_dir = meta.file_type().is_dir();
        if is_dir && (mode_val & 0o100 == 0) {
            return Err(SentinelError::Config(format!(
                "拒绝将目录 '{target_path}' 设为不可进入权限 {target_mode}（可能导致 SSH 或系统访问中断）"
            )));
        }
        if matches!(target_path, "/etc/shadow" | "/etc/gshadow") && (mode_val & 0o007 != 0 || mode_val > 0o640) {
            return Err(SentinelError::Config(format!(
                "拒绝放宽敏感凭据文件 '{target_path}' 至不安全权限 {target_mode}"
            )));
        }
        if (target_path == "/etc/sudoers" || target_path.starts_with("/etc/sudoers.d/"))
            && !matches!(mode_val, 0o440 | 0o400)
        {
            return Err(SentinelError::Config(format!(
                "拒绝将 sudoers 文件 '{target_path}' 设为非 0440/0400 权限 {target_mode}（会导致 sudo 失效）"
            )));
        }
        if (target_path == "/root/.ssh" || target_path.ends_with("/.ssh")) && mode_val != 0o700 {
            return Err(SentinelError::Config(format!(
                "拒绝将 SSH 目录 '{target_path}' 设为非 0700 权限 {target_mode}（可能触发 OpenSSH StrictModes 拒登）"
            )));
        }
        if (target_path.contains("/.ssh/") || target_path.starts_with("/etc/ssh/ssh_host_"))
            && !target_path.ends_with(".pub")
            && !is_dir
            && (mode_val & 0o077 != 0)
        {
            return Err(SentinelError::Config(format!(
                "拒绝放宽 SSH 私钥/授权文件 '{target_path}' 权限至 {target_mode}（必须仅属主可读写，如 0600）"
            )));
        }
        if !matches!(target_path, "/tmp" | "/var/tmp") && (mode_val & !prev) != 0 {
            return Err(SentinelError::Config(format!(
                "拒绝放宽 '{target_path}' 权限（{prev:04o} -> {mode_val:04o}），仅允许单调收紧权限"
            )));
        }
        fs::set_permissions(&full, fs::Permissions::from_mode(mode_val))
            .map_err(|e| SentinelError::io(&full, e))?;
        format!("{prev:04o}")
    };
    #[cfg(not(unix))]
    let prev_mode = {
        let _ = mode_val;
        "0000".to_string()
    };

    Ok(RemediationOutcome {
        action: "fix_path_permission".to_string(),
        status: "applied".to_string(),
        detail: format!("已修复权限：{target_path} ({prev_mode} -> {target_mode})"),
        changed_files: vec![format!("{target_path} ({prev_mode} -> {target_mode})")],
        backup_files: Vec::new(),
    })
}

fn fix_all_improper_permissions(
    config: &SentinelConfig,
    sys_root: &Path,
) -> SentinelResult<RemediationOutcome> {
    let (_, issues) = audit_improper_permissions(config, sys_root);
    if issues.is_empty() {
        return Ok(RemediationOutcome {
            action: "fix_all_improper_permissions".to_string(),
            status: "already_secure".to_string(),
            detail: "所有受检关键文件与目录权限均已合规，无需修改".to_string(),
            changed_files: Vec::new(),
            backup_files: Vec::new(),
        });
    }
    let mut changed = Vec::new();
    for issue in issues {
        if let Ok(res) = fix_single_path_permission(
            config,
            sys_root,
            &issue.path,
            &issue.recommended_mode,
        ) {
            changed.extend(res.changed_files);
        }
    }
    Ok(RemediationOutcome {
        action: "fix_all_improper_permissions".to_string(),
        status: "applied".to_string(),
        detail: format!("已一键修复 {} 项异常文件/目录权限", changed.len()),
        changed_files: changed,
        backup_files: Vec::new(),
    })
}

fn harden_mysql_secure_file_priv(sys_root: &Path) -> SentinelResult<RemediationOutcome> {
    let target_dir = if resolve_under_root(sys_root, Path::new("/etc/mysql/mysql.conf.d")).is_dir()
        || resolve_under_root(sys_root, Path::new("/etc/mysql")).is_dir()
    {
        resolve_under_root(sys_root, Path::new("/etc/mysql/mysql.conf.d"))
    } else {
        resolve_under_root(sys_root, Path::new("/etc/my.cnf.d"))
    };
    fs::create_dir_all(&target_dir).map_err(|e| SentinelError::io(&target_dir, e))?;
    let conf_file = target_dir.join("99-liteguard-secure-file-priv.cnf");
    fs::write(&conf_file, "[mysqld]\nsecure_file_priv = NULL\n")
        .map_err(|e| SentinelError::io(&conf_file, e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&conf_file, fs::Permissions::from_mode(0o644));
    }
    Ok(RemediationOutcome {
        action: "harden_mysql_secure_file_priv".to_string(),
        status: "applied".to_string(),
        detail: format!(
            "已写入 {} (secure_file_priv = NULL)；请在低峰期重启 MySQL 服务使其生效",
            conf_file.display()
        ),
        changed_files: vec![conf_file.display().to_string()],
        backup_files: Vec::new(),
    })
}

fn enable_nginx_access_log(sys_root: &Path) -> SentinelResult<RemediationOutcome> {
    let nginx_dir = resolve_under_root(sys_root, Path::new("/etc/nginx"));
    if !nginx_dir.is_dir() {
        return Err(SentinelError::Config(
            "未检测到标准 /etc/nginx 目录，请按实际 Nginx 路径手工配置 access_log".to_string(),
        ));
    }
    let mut snapshots: BTreeMap<PathBuf, String> = BTreeMap::new();
    let mut changed = Vec::new();
    let mut stack = vec![nginx_dir];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else { continue; };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            if !p.is_file() {
                continue;
            }
            let Ok(content) = fs::read_to_string(&p) else { continue; };
            if !content.contains("access_log off;") {
                continue;
            }
            snapshots.insert(p.clone(), content.clone());
            let updated = content.replace("access_log off;", "access_log /var/log/nginx/access.log;");
            fs::write(&p, updated).map_err(|e| SentinelError::io(&p, e))?;
            changed.push(p.display().to_string());
        }
    }
    if changed.is_empty() {
        return Ok(RemediationOutcome {
            action: "enable_nginx_access_log".to_string(),
            status: "already_secure".to_string(),
            detail: "/etc/nginx 下未发现 access_log off; 配置".to_string(),
            changed_files: Vec::new(),
            backup_files: Vec::new(),
        });
    }
    if sys_root == Path::new("/") {
        let test = command_output("nginx", &["-t"], Duration::from_secs(5));
        if !test.as_ref().is_some_and(|o| o.status_success) {
            for (path, orig) in snapshots {
                let _ = fs::write(path, orig);
            }
            return Err(SentinelError::Command(
                "nginx -t 校验未通过，已自动回滚全部修改".to_string(),
            ));
        }
        let _ = command_output("nginx", &["-s", "reload"], Duration::from_secs(5));
    }
    Ok(RemediationOutcome {
        action: "enable_nginx_access_log".to_string(),
        status: "applied".to_string(),
        detail: format!("已为 {} 个 Nginx 配置开启访问日志并完成重载", changed.len()),
        changed_files: changed,
        backup_files: Vec::new(),
    })
}

fn fix_ssh_key_permissions(sys_root: &Path) -> SentinelResult<RemediationOutcome> {
    #[allow(unused_mut)]
    let mut changed = Vec::new();
    let ssh_dirs = collect_ssh_dirs(sys_root);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mut tighten_mode =
            |path: &Path, target_mode: u32, check_mask: u32| -> SentinelResult<()> {
                let Ok(meta) = fs::symlink_metadata(path) else {
                    return Ok(());
                };
                if meta.file_type().is_symlink() {
                    return Ok(());
                }
                let mode = meta.permissions().mode() & 0o7777;
                if (mode & check_mask) != 0 {
                    fs::set_permissions(path, fs::Permissions::from_mode(target_mode))
                        .map_err(|err| SentinelError::io(path, err))?;
                    changed.push(format!(
                        "{} ({:04o} -> {:04o})",
                        path.display(),
                        mode,
                        target_mode
                    ));
                }
                Ok(())
            };

        for dir in ssh_dirs {
            tighten_mode(&dir, 0o700, 0o077)?;
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let p = entry.path();
                let Ok(meta) = fs::symlink_metadata(&p) else {
                    continue;
                };
                if !meta.file_type().is_file() {
                    continue;
                }
                let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if is_ssh_sensitive_permission_target(name) {
                    tighten_mode(&p, 0o600, 0o077)?;
                }
            }
        }

        let sshd_main = resolve_under_root(sys_root, Path::new("/etc/ssh/sshd_config"));
        tighten_mode(&sshd_main, 0o600, 0o022)?;
        let sshd_dir = resolve_under_root(sys_root, Path::new("/etc/ssh/sshd_config.d"));
        if let Ok(entries) = fs::read_dir(&sshd_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().and_then(|e| e.to_str()) == Some("conf") {
                    tighten_mode(&p, 0o600, 0o022)?;
                }
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = (ssh_dirs, is_ssh_sensitive_permission_target("id_ed25519"));
    }

    let status = if changed.is_empty() {
        "already_secure"
    } else {
        "applied"
    };
    let detail = if changed.is_empty() {
        "所有可见 SSH 目录、authorized_keys 与私钥权限已符合最小权限要求 (700/600)".to_string()
    } else {
        format!(
            "已收紧 {} 项 SSH 关键路径/私钥文件权限: {}",
            changed.len(),
            changed.join("; ")
        )
    };
    Ok(RemediationOutcome {
        action: "fix_ssh_key_permissions".to_string(),
        status: status.to_string(),
        detail,
        changed_files: changed,
        backup_files: Vec::new(),
    })
}

fn is_ssh_sensitive_permission_target(name: &str) -> bool {
    if name.ends_with(".pub") || name == "known_hosts" || name == "known_hosts.old" {
        return false;
    }
    matches!(
        name,
        "authorized_keys"
            | "authorized_keys2"
            | "id_rsa"
            | "id_ed25519"
            | "id_ecdsa"
            | "id_dsa"
            | "id_ed25519_sk"
            | "id_ecdsa_sk"
            | "config"
    ) || name.ends_with(".pem")
        || name.ends_with(".key")
}

#[derive(Debug, Default)]
struct SshKeyInventory {
    root_keys: usize,
    non_root_keys: usize,
}

fn inspect_ssh_authorized_keys(sys_root: &Path) -> SshKeyInventory {
    let mut inv = SshKeyInventory::default();
    let root_ssh = resolve_under_root(sys_root, Path::new("/root/.ssh"));
    inv.root_keys = count_authorized_keys_in_dir(&root_ssh);

    let disabled_shells = read_disabled_shells(sys_root);
    let home_dir = resolve_under_root(sys_root, Path::new("/home"));
    if let Ok(entries) = fs::read_dir(&home_dir) {
        for entry in entries.flatten() {
            let user_home = entry.path();
            if !user_home.is_dir() {
                continue;
            }
            if let Some(username) = user_home.file_name().and_then(|s| s.to_str()) {
                if disabled_shells.contains(username) {
                    continue;
                }
            }
            inv.non_root_keys += count_authorized_keys_in_dir(&user_home.join(".ssh"));
        }
    }
    inv
}

fn read_disabled_shells(sys_root: &Path) -> BTreeSet<String> {
    let mut disabled = BTreeSet::new();
    let passwd = resolve_under_root(sys_root, Path::new("/etc/passwd"));
    let Ok(content) = fs::read_to_string(&passwd) else {
        return disabled;
    };
    for line in content.lines() {
        let cols: Vec<&str> = line.split(':').collect();
        if cols.len() >= 7 {
            let shell = cols[6].trim();
            if shell.ends_with("/nologin") || shell == "/bin/false" {
                disabled.insert(cols[0].trim().to_string());
            }
        }
    }
    disabled
}

fn count_authorized_keys_in_dir(ssh_dir: &Path) -> usize {
    let mut count = 0usize;
    for file in ["authorized_keys", "authorized_keys2"] {
        let p = ssh_dir.join(file);
        let Ok(content) = fs::read_to_string(p) else {
            continue;
        };
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if trimmed.contains("ssh-ed25519 ")
                || trimmed.contains("ssh-rsa ")
                || trimmed.contains("ecdsa-sha2-")
                || trimmed.contains("sk-ssh-")
                || trimmed.contains("sk-ecdsa-")
            {
                count += 1;
            }
        }
    }
    count
}

fn collect_ssh_dirs(sys_root: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let root_ssh = resolve_under_root(sys_root, Path::new("/root/.ssh"));
    if root_ssh.is_dir() {
        dirs.push(root_ssh);
    }
    let home_dir = resolve_under_root(sys_root, Path::new("/home"));
    if let Ok(entries) = fs::read_dir(home_dir) {
        for entry in entries.flatten() {
            let candidate = entry.path().join(".ssh");
            if candidate.is_dir() {
                dirs.push(candidate);
            }
        }
    }
    dirs
}

fn harden_ssh_password_auth(sys_root: &Path) -> SentinelResult<RemediationOutcome> {
    let keys = inspect_ssh_authorized_keys(sys_root);
    if keys.root_keys + keys.non_root_keys == 0 {
        return Err(SentinelError::Config(
            "anti-lockout shield: 未检测到有效的 SSH authorized_keys 公钥；拒绝禁用密码认证，避免服务器彻底失联。"
                .to_string(),
        ));
    }
    apply_sshd_directive(
        sys_root,
        "harden_ssh_password_auth",
        "PasswordAuthentication",
        "no",
        None,
    )
}

fn harden_ssh_root_login(sys_root: &Path) -> SentinelResult<RemediationOutcome> {
    let keys = inspect_ssh_authorized_keys(sys_root);
    if keys.root_keys + keys.non_root_keys == 0 {
        return Err(SentinelError::Config(
            "anti-lockout shield: 未检测到有效的 SSH authorized_keys 公钥；拒绝限制 Root 登录，避免服务器彻底失联。"
                .to_string(),
        ));
    }

    if keys.non_root_keys == 0 {
        // Only root authorized_keys exist: keep root key-only access instead of `no` so we never lock out the admin.
        let current = current_effective_ssh_directive(sys_root, "PermitRootLogin");
        if matches!(
            current.as_deref(),
            Some("no" | "prohibit-password" | "without-password")
        ) {
            return Ok(RemediationOutcome {
                action: "harden_ssh_root_login".to_string(),
                status: "already_secure".to_string(),
                detail: "仅检测到 root 公钥而无普通用户公钥；为防失联已保持 PermitRootLogin prohibit-password（禁止 root 密码登录）。创建普通 sudo 用户并配置公钥后，可再次收紧为 no。"
                    .to_string(),
                changed_files: Vec::new(),
                backup_files: Vec::new(),
            });
        }
        return apply_sshd_directive(
            sys_root,
            "harden_ssh_root_login",
            "PermitRootLogin",
            "prohibit-password",
            Some("未检测到普通用户公钥，为防止彻底失联，已自动收紧为仅允许密钥登录 root (prohibit-password) 而不是彻底禁用。"),
        );
    }

    apply_sshd_directive(
        sys_root,
        "harden_ssh_root_login",
        "PermitRootLogin",
        "no",
        None,
    )
}

fn current_effective_ssh_directive(sys_root: &Path, target_key: &str) -> Option<String> {
    // OpenSSH uses FIRST-obtained-value-wins semantics: drop-ins under
    // /etc/ssh/sshd_config.d/*.conf (included at top of sshd_config on Debian/Ubuntu)
    // take precedence over later directives in /etc/ssh/sshd_config.
    let files = collect_sshd_config_files(sys_root);
    for path in files {
        let Ok(content) = fs::read_to_string(path) else {
            continue;
        };
        for directive in parse_ssh_config_directives(&content) {
            if !directive.in_match_block && directive.key.eq_ignore_ascii_case(target_key) {
                return Some(directive.value.trim().to_ascii_lowercase());
            }
        }
    }
    None
}

fn collect_sshd_config_files(sys_root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let dir_path = resolve_under_root(sys_root, Path::new("/etc/ssh/sshd_config.d"));
    if let Ok(entries) = fs::read_dir(&dir_path) {
        let mut confs = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("conf"))
            .collect::<Vec<_>>();
        confs.sort();
        files.extend(confs);
    }
    let main_path = resolve_under_root(sys_root, Path::new("/etc/ssh/sshd_config"));
    if main_path.is_file() {
        files.push(main_path);
    }
    files
}

fn apply_sshd_directive(
    sys_root: &Path,
    action: &str,
    key: &str,
    target_value: &str,
    note: Option<&str>,
) -> SentinelResult<RemediationOutcome> {
    let main_path = resolve_under_root(sys_root, Path::new("/etc/ssh/sshd_config"));
    if !main_path.is_file() {
        return Err(SentinelError::Config(format!(
            "{} not found",
            main_path.display()
        )));
    }

    let files = collect_sshd_config_files(sys_root);
    let mut snapshots: BTreeMap<PathBuf, Option<String>> = BTreeMap::new();
    let mut changed_files = Vec::new();
    let mut backup_files = Vec::new();
    let mut found_non_match_directive = false;

    for path in &files {
        let original = fs::read_to_string(path).map_err(|err| SentinelError::io(path, err))?;
        let (rewritten, had_key, dirty) = rewrite_ssh_directive(&original, key, target_value);
        if had_key {
            found_non_match_directive = true;
        }
        if dirty {
            snapshots.insert(path.clone(), Some(original.clone()));
            if let Some(backup) = ensure_backup_file(path, &original)? {
                backup_files.push(backup.display().to_string());
            }
            fs::write(path, rewritten).map_err(|err| SentinelError::io(path, err))?;
            changed_files.push(path.display().to_string());
        }
    }

    if !found_non_match_directive {
        let main_content = fs::read_to_string(&main_path).unwrap_or_default();
        let dir_path = resolve_under_root(sys_root, Path::new("/etc/ssh/sshd_config.d"));
        let supports_dropin = dir_path.is_dir()
            && main_content
                .to_ascii_lowercase()
                .contains("/etc/ssh/sshd_config.d/");
        if supports_dropin {
            let dropin_path = dir_path.join("99-liteguard-hardening.conf");
            let prev = fs::read_to_string(&dropin_path).ok();
            snapshots.insert(dropin_path.clone(), prev.clone());
            let mut next =
                prev.unwrap_or_else(|| "# Managed by LiteGuard safe SSH hardening\n".to_string());
            if !next.ends_with('\n') {
                next.push('\n');
            }
            next.push_str(&format!("{key} {target_value}\n"));
            fs::write(&dropin_path, next).map_err(|err| SentinelError::io(&dropin_path, err))?;
            changed_files.push(dropin_path.display().to_string());
        } else {
            snapshots.insert(main_path.clone(), Some(main_content.clone()));
            if let Some(backup) = ensure_backup_file(&main_path, &main_content)? {
                backup_files.push(backup.display().to_string());
            }
            let mut next = main_content;
            if !next.ends_with('\n') {
                next.push('\n');
            }
            next.push_str(&format!("{key} {target_value}\n"));
            fs::write(&main_path, next).map_err(|err| SentinelError::io(&main_path, err))?;
            changed_files.push(main_path.display().to_string());
        }
    }

    if changed_files.is_empty() {
        return Ok(RemediationOutcome {
            action: action.to_string(),
            status: "already_secure".to_string(),
            detail: format!("SSH 配置已符合 {key} {target_value}，无需修改。"),
            changed_files,
            backup_files,
        });
    }

    if sys_root == Path::new("/") {
        if let Some(output) = command_output("sshd", &["-t"], Duration::from_secs(5)) {
            if !output.status_success {
                rollback_file_snapshots(&snapshots);
                let detail = output.stdout.trim();
                return Err(SentinelError::Command(if detail.is_empty() {
                    "sshd -t configuration check failed; rolled back all changes".to_string()
                } else {
                    format!("sshd -t configuration check failed; rolled back changes: {detail}")
                }));
            }
        }
        reload_ssh_service();
    }

    let detail = match note {
        Some(extra) => {
            format!("已设置 {key} {target_value}（保留现有 SSH 连接并已校验 sshd -t）。{extra}")
        }
        None => format!("已设置 {key} {target_value}（保留现有 SSH 连接并已校验 sshd -t）。"),
    };
    Ok(RemediationOutcome {
        action: action.to_string(),
        status: "applied".to_string(),
        detail,
        changed_files,
        backup_files,
    })
}

fn rewrite_ssh_directive(
    content: &str,
    target_key: &str,
    target_value: &str,
) -> (String, bool, bool) {
    let mut out = Vec::new();
    let mut in_match = false;
    let mut had_key = false;
    let mut dirty = false;

    for raw_line in content.lines() {
        let code = raw_line.split('#').next().unwrap_or("").trim();
        if !code.is_empty() {
            let mut parts = code.split_whitespace();
            let first = parts.next().unwrap_or("");
            let (key, val_rest) = if let Some((k, v)) = first.split_once('=') {
                (k, v)
            } else {
                (first, parts.next().unwrap_or(""))
            };
            if key.eq_ignore_ascii_case("Match") {
                in_match = true;
            } else if !in_match && key.eq_ignore_ascii_case(target_key) {
                had_key = true;
                if !val_rest.eq_ignore_ascii_case(target_value) {
                    dirty = true;
                    out.push(format!("{target_key} {target_value}"));
                    continue;
                }
            }
        }
        out.push(raw_line.to_string());
    }

    let mut joined = out.join("\n");
    if content.ends_with('\n') || !joined.is_empty() {
        joined.push('\n');
    }
    (joined, had_key, dirty)
}

fn ensure_backup_file(path: &Path, original_content: &str) -> SentinelResult<Option<PathBuf>> {
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return Ok(None);
    };
    let backup = path.with_file_name(format!("{file_name}.bak.liteguard"));
    if backup.exists() {
        return Ok(None);
    }
    fs::write(&backup, original_content).map_err(|err| SentinelError::io(&backup, err))?;
    Ok(Some(backup))
}

fn rollback_file_snapshots(snapshots: &BTreeMap<PathBuf, Option<String>>) {
    for (path, original) in snapshots {
        match original {
            Some(text) => {
                let _ = fs::write(path, text);
            }
            None => {
                let _ = fs::remove_file(path);
            }
        }
    }
}

fn reload_ssh_service() {
    for (prog, args) in [
        ("systemctl", &["reload", "ssh"][..]),
        ("systemctl", &["reload", "sshd"][..]),
        ("service", &["ssh", "reload"][..]),
        ("service", &["sshd", "reload"][..]),
    ] {
        if command_output(prog, args, Duration::from_secs(5)).is_some_and(|out| out.status_success)
        {
            return;
        }
    }
}

// ============================================================================
// Emergency SSH Rescue (ZeroGate Passkey-gated, time-bounded, self-reverting)
// ============================================================================

const SSH_RESCUE_STATE_RULE_ID: &str = "ssh_rescue_state";
const SSH_RESCUE_STATUS_FILENAME: &str = "ssh-rescue-status.json";
const RESCUE_KEY_MARKER_PREFIX: &str = "liteguard-rescue:";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedRescueKey {
    pub id: String,
    pub username: String,
    pub fingerprint: String,
    pub marker: String,
    pub added_at: DateTime<Utc>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedTempPassword {
    pub username: String,
    pub prev_password_auth: String,
    pub prev_permit_root_login: String,
    pub restore_lock: bool,
    /// Original active shadow hash (if user had one before rescue). Stored ONLY in
    /// root-only local Agent SQLite, NEVER exported to ssh-rescue-status.json or Panel.
    #[serde(default)]
    pub prev_shadow_hash: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SshRescueState {
    #[serde(default)]
    pub active_keys: Vec<ManagedRescueKey>,
    #[serde(default)]
    pub temp_password: Option<ManagedTempPassword>,
}

fn ssh_rescue_status_path(config: &SentinelConfig) -> PathBuf {
    config
        .storage
        .path
        .parent()
        .map(|p| p.join(SSH_RESCUE_STATUS_FILENAME))
        .unwrap_or_else(|| PathBuf::from(SSH_RESCUE_STATUS_FILENAME))
}

fn write_ssh_rescue_status_snapshot(config: &SentinelConfig, state: &SshRescueState) {
    let snap = json!({
        "active_keys": state.active_keys.iter().map(|k| json!({
            "id": k.id,
            "username": k.username,
            "fingerprint": k.fingerprint,
            "added_at": k.added_at,
            "expires_at": k.expires_at,
        })).collect::<Vec<_>>(),
        "temp_password": state.temp_password.as_ref().map(|tp| json!({
            "username": tp.username,
            "created_at": tp.created_at,
            "expires_at": tp.expires_at,
            "prev_password_auth": tp.prev_password_auth,
            "prev_permit_root_login": tp.prev_permit_root_login,
        })),
    });
    let path = ssh_rescue_status_path(config);
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(raw) = serde_json::to_string_pretty(&snap) {
        let _ = fs::write(path, raw);
    }
}

fn collect_ssh_rescue_status_json(config: &SentinelConfig) -> Value {
    let path = ssh_rescue_status_path(config);
    fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .unwrap_or_else(|| json!({ "active_keys": [], "temp_password": null }))
}

fn load_ssh_rescue_state(config: &SentinelConfig, store: Option<&SqliteStore>) -> SshRescueState {
    if let Some(s) = store {
        return s
            .load_rule_state::<SshRescueState>(SSH_RESCUE_STATE_RULE_ID)
            .ok()
            .flatten()
            .unwrap_or_default();
    }
    SqliteStore::open(config.storage.path.clone())
        .ok()
        .and_then(|s| s.load_rule_state::<SshRescueState>(SSH_RESCUE_STATE_RULE_ID).ok().flatten())
        .unwrap_or_default()
}

fn save_ssh_rescue_state(
    config: &SentinelConfig,
    store: Option<&SqliteStore>,
    state: &SshRescueState,
) {
    if let Some(s) = store {
        let _ = s.save_rule_state(SSH_RESCUE_STATE_RULE_ID, state);
    } else if let Ok(s) = SqliteStore::open(config.storage.path.clone()) {
        let _ = s.save_rule_state(SSH_RESCUE_STATE_RULE_ID, state);
    }
    write_ssh_rescue_status_snapshot(config, state);
}

#[derive(Debug, Clone)]
#[cfg_attr(not(unix), allow(dead_code))]
struct PasswdUserInfo {
    uid: u32,
    gid: u32,
    home: PathBuf,
    shell: String,
}

fn lookup_passwd_user(sys_root: &Path, username: &str) -> Option<PasswdUserInfo> {
    let passwd = resolve_under_root(sys_root, Path::new("/etc/passwd"));
    if let Ok(content) = fs::read_to_string(&passwd) {
        for line in content.lines() {
            let cols: Vec<&str> = line.split(':').collect();
            if cols.len() >= 7 && cols[0].trim() == username {
                let uid = cols[2].trim().parse::<u32>().ok()?;
                let gid = cols[3].trim().parse::<u32>().ok()?;
                let home = PathBuf::from(cols[5].trim());
                let shell = cols[6].trim().to_string();
                return Some(PasswdUserInfo {
                    uid,
                    gid,
                    home,
                    shell,
                });
            }
        }
    }
    // Fallback for test fixtures without /etc/passwd when targeting root
    if username == "root" && sys_root != Path::new("/") {
        return Some(PasswdUserInfo {
            uid: 0,
            gid: 0,
            home: PathBuf::from("/root"),
            shell: "/bin/bash".to_string(),
        });
    }
    None
}

/// Inspect `/etc/shadow` for `username`.
/// Returns `(is_locked, prev_active_hash_if_any)`.
fn read_shadow_password_state(sys_root: &Path, username: &str) -> (bool, Option<String>) {
    let shadow = resolve_under_root(sys_root, Path::new("/etc/shadow"));
    let Ok(content) = fs::read_to_string(&shadow) else {
        return (true, None);
    };
    for line in content.lines() {
        let cols: Vec<&str> = line.split(':').collect();
        if cols.len() >= 2 && cols[0].trim() == username {
            let hash_field = cols[1].trim();
            if hash_field.is_empty()
                || hash_field.starts_with('!')
                || hash_field.starts_with('*')
            {
                return (true, None);
            }
            if hash_field.starts_with('$') {
                return (false, Some(hash_field.to_string()));
            }
            return (false, None);
        }
    }
    (true, None)
}

const CLOUD_INIT_WANTS_DIRS: &[&str] = &[
    "/etc/systemd/system/multi-user.target.wants",
    "/etc/systemd/system/sysinit.target.wants",
    "/etc/systemd/system/default.target.wants",
    "/etc/systemd/system/cloud-init.target.wants",
    "/etc/systemd/system/network-online.target.wants",
];

/// Detect enabled systemd units that overwrite `/root/.ssh/authorized_keys` on boot
/// (such as DMIT's `cloud-init-replace-authkeys.service`).
pub fn detect_cloud_init_authkeys_overwrite_services(sys_root: &Path) -> Vec<String> {
    let mut found = BTreeSet::new();
    for wants_rel in CLOUD_INIT_WANTS_DIRS {
        let wants = resolve_under_root(sys_root, Path::new(wants_rel));
        let Ok(entries) = fs::read_dir(&wants) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if !fname.ends_with(".service") {
                continue;
            }
            let lower = fname.to_ascii_lowercase();
            if lower.contains("replace-authkeys") || lower.contains("overwrite-authkeys") {
                found.insert(fname.to_string());
                continue;
            }
            // Inspect unit file content if name looks cloud-init/authkey related
            if lower.contains("authkey") || lower.contains("cloud-init") {
                let unit_path = resolve_under_root(
                    sys_root,
                    &PathBuf::from(format!("/etc/systemd/system/{fname}")),
                );
                let content = fs::read_to_string(&unit_path)
                    .or_else(|_| fs::read_to_string(&p))
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if content.contains("replace-authkeys")
                    || (content.contains("authorized_keys")
                        && (content.contains("replace") || content.contains("overwrite")))
                {
                    found.insert(fname.to_string());
                }
            }
        }
    }
    found.into_iter().collect()
}

fn execute_disable_cloud_init_authkeys_overwrite(
    sys_root: &Path,
) -> SentinelResult<RemediationOutcome> {
    let services = detect_cloud_init_authkeys_overwrite_services(sys_root);
    if services.is_empty() {
        return Ok(RemediationOutcome {
            action: "disable_cloud_init_authkeys_overwrite".to_string(),
            status: "already_secure".to_string(),
            detail: "未检测到已启用的开机覆写 SSH 公钥服务，无需处理。".to_string(),
            changed_files: Vec::new(),
            backup_files: Vec::new(),
        });
    }
    let mut disabled = Vec::new();
    for svc in &services {
        if sys_root == Path::new("/") {
            let _ = command_output("systemctl", &["disable", svc], Duration::from_secs(8));
        }
        // Also remove wants symlinks directly (handles temp sys_root tests and broken units cleanly)
        for wants_rel in CLOUD_INIT_WANTS_DIRS {
            let link = resolve_under_root(sys_root, Path::new(wants_rel)).join(svc);
            if fs::symlink_metadata(&link).is_ok() {
                let _ = fs::remove_file(&link);
            }
        }
        disabled.push(svc.clone());
    }
    Ok(RemediationOutcome {
        action: "disable_cloud_init_authkeys_overwrite".to_string(),
        status: "applied".to_string(),
        detail: format!(
            "已禁用开机覆写 SSH 公钥服务 [{}]，以后重启不会再清空您添加的公钥。",
            disabled.join(", ")
        ),
        changed_files: disabled,
        backup_files: Vec::new(),
    })
}

fn write_authorized_keys_atomic(
    auth_keys_path: &Path,
    content: &str,
    user_info: Option<&PasswdUserInfo>,
    sys_root: &Path,
) -> SentinelResult<()> {
    let tmp_name = format!(
        ".authorized_keys.lg.tmp.{}",
        &Uuid::new_v4().simple().to_string()[..8]
    );
    let tmp_path = auth_keys_path
        .parent()
        .map(|p| p.join(&tmp_name))
        .unwrap_or_else(|| PathBuf::from(&tmp_name));
    fs::write(&tmp_path, content).map_err(|e| SentinelError::io(&tmp_path, e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        if sys_root == Path::new("/") {
            if let Some(info) = user_info {
                if let Ok(c_file) = std::ffi::CString::new(tmp_path.to_string_lossy().as_bytes()) {
                    unsafe {
                        libc::chown(c_file.as_ptr(), info.uid, info.gid);
                    }
                }
            }
        }
    }
    let _ = (user_info, sys_root);
    if let Err(err) = fs::rename(&tmp_path, auth_keys_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SentinelError::io(auth_keys_path, err));
    }
    Ok(())
}

fn format_cst_time(dt: DateTime<Utc>) -> String {
    let cst = dt + ChronoDuration::hours(8);
    format!("{} (UTC+8)", cst.format("%m-%d %H:%M"))
}

fn execute_rescue_add_ssh_key(
    config: &SentinelConfig,
    store: Option<&SqliteStore>,
    sys_root: &Path,
    args: &Value,
) -> SentinelResult<RemediationOutcome> {
    let raw_key = args
        .get("public_key")
        .and_then(Value::as_str)
        .unwrap_or("");
    let (canonical_key, fingerprint) =
        validate_ssh_public_key_line(raw_key).map_err(SentinelError::Config)?;
    let username = validate_posix_username(
        args.get("username")
            .and_then(Value::as_str)
            .unwrap_or("root"),
    )
    .map_err(SentinelError::Config)?;
    let ttl_minutes = args
        .get("ttl_minutes")
        .and_then(Value::as_u64)
        .unwrap_or(120);
    if ttl_minutes != 0 && !(5..=10_080).contains(&ttl_minutes) {
        return Err(SentinelError::Config(
            "ttl_minutes 必须为 0（永久）或 5..=10080 分钟".to_string(),
        ));
    }
    let disable_cloud_init = args
        .get("disable_cloud_init_overwrite")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let user_info = lookup_passwd_user(sys_root, &username).ok_or_else(|| {
        SentinelError::Config(format!("目标主机上不存在用户 '{username}'"))
    })?;
    if username != "root"
        && (user_info.shell.ends_with("/nologin") || user_info.shell == "/bin/false")
    {
        return Err(SentinelError::Config(format!(
            "用户 '{username}' 登录 Shell 已禁用（{}），无法通过 SSH 登录",
            user_info.shell
        )));
    }

    let ssh_dir = resolve_under_root(sys_root, &user_info.home.join(".ssh"));
    fs::create_dir_all(&ssh_dir).map_err(|e| SentinelError::io(&ssh_dir, e))?;
    let auth_keys_path = ssh_dir.join("authorized_keys");
    let existing = fs::read_to_string(&auth_keys_path).unwrap_or_default();

    let rescue_id = Uuid::new_v4().simple().to_string()[..10].to_string();
    let marker = format!("{RESCUE_KEY_MARKER_PREFIX}{rescue_id}");
    let now = Utc::now();
    let expires_at = if ttl_minutes > 0 {
        Some(now + ChronoDuration::minutes(ttl_minutes as i64))
    } else {
        None
    };

    // Only append if this exact canonical key (algo + base64 body) isn't already authorized
    let mut canonical_parts = canonical_key.split_whitespace();
    let canon_algo = canonical_parts.next().unwrap_or("");
    let canon_b64 = canonical_parts.next().unwrap_or("");
    let already_present = existing.lines().any(|line| {
        let mut p = line.split_whitespace();
        p.next() == Some(canon_algo) && p.next() == Some(canon_b64)
    });
    let mut changed_files = Vec::new();
    if !already_present {
        let mut next = existing;
        if !next.is_empty() && !next.ends_with('\n') {
            next.push('\n');
        }
        next.push_str(&format!("{canonical_key} {marker}\n"));
        write_authorized_keys_atomic(&auth_keys_path, &next, Some(&user_info), sys_root)?;
        changed_files.push(auth_keys_path.display().to_string());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&ssh_dir, fs::Permissions::from_mode(0o700));
        let _ = fs::set_permissions(&auth_keys_path, fs::Permissions::from_mode(0o600));
        if sys_root == Path::new("/") {
            let _ = unsafe {
                if let Ok(c_dir) = std::ffi::CString::new(ssh_dir.to_string_lossy().as_bytes()) {
                    libc::chown(c_dir.as_ptr(), user_info.uid, user_info.gid);
                }
                if let Ok(c_file) =
                    std::ffi::CString::new(auth_keys_path.to_string_lossy().as_bytes())
                {
                    libc::chown(c_file.as_ptr(), user_info.uid, user_info.gid);
                }
                0
            };
        }
    }

    if !already_present {
        let mut state = load_ssh_rescue_state(config, store);
        state.active_keys.push(ManagedRescueKey {
            id: rescue_id.clone(),
            username: username.clone(),
            fingerprint: fingerprint.clone(),
            marker: marker.clone(),
            added_at: now,
            expires_at,
        });
        save_ssh_rescue_state(config, store, &state);
    }

    let mut extra_note = String::new();
    if disable_cloud_init {
        if let Ok(ci_res) = execute_disable_cloud_init_authkeys_overwrite(sys_root) {
            if ci_res.status == "applied" {
                extra_note.push_str(&format!("；{}", ci_res.detail));
                changed_files.extend(ci_res.changed_files);
            }
        }
    }
    if username == "root"
        && current_effective_ssh_directive(sys_root, "PermitRootLogin").as_deref() == Some("no")
    {
        extra_note.push_str("；注意：当前 PermitRootLogin 为 no，请在上方点击「Root 仅密钥」后再使用 root 登录");
    }
    if current_effective_ssh_directive(sys_root, "PubkeyAuthentication").as_deref() == Some("no") {
        extra_note.push_str("；注意：当前 sshd 已禁用 PubkeyAuthentication，需先恢复公钥认证");
    }

    let ttl_desc = match expires_at {
        Some(exp) => format!(
            "临时有效 {ttl_minutes} 分钟（到期 {} 自动撤销）",
            format_cst_time(exp)
        ),
        None => "永久保留（随时可一键撤销）".to_string(),
    };
    let detail = if already_present {
        format!("该公钥（{fingerprint}）已在 {username} 的 authorized_keys 中，已校验目录权限为 700/600{extra_note}。")
    } else {
        format!("已安全写入救援公钥至 {username}（指纹 {fingerprint}，{ttl_desc}）{extra_note}。")
    };

    Ok(RemediationOutcome {
        action: "rescue_add_ssh_key".to_string(),
        status: "applied".to_string(),
        detail,
        changed_files,
        backup_files: Vec::new(),
    })
}

fn remove_rescue_marker_lines(
    auth_keys_path: &Path,
    markers: &[String],
    user_info: Option<&PasswdUserInfo>,
    sys_root: &Path,
) -> bool {
    let Ok(content) = fs::read_to_string(auth_keys_path) else {
        return false;
    };
    let mut removed = false;
    let kept: Vec<&str> = content
        .lines()
        .filter(|line| {
            let should_drop = markers.iter().any(|m| line.contains(m.as_str()));
            if should_drop {
                removed = true;
            }
            !should_drop
        })
        .collect();
    if removed {
        let mut out = kept.join("\n");
        if !out.is_empty() {
            out.push('\n');
        }
        let _ = write_authorized_keys_atomic(auth_keys_path, &out, user_info, sys_root);
    }
    removed
}

fn execute_rescue_remove_ssh_keys(
    config: &SentinelConfig,
    store: Option<&SqliteStore>,
    sys_root: &Path,
    args: &Value,
) -> SentinelResult<RemediationOutcome> {
    let filter_user = args
        .get("username")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let filter_id = args
        .get("rescue_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut state = load_ssh_rescue_state(config, store);
    let mut to_remove_by_user: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut retained = Vec::new();
    for k in state.active_keys.drain(..) {
        let matches_user = match filter_user {
            None => true,
            Some(u) => u == k.username,
        };
        let matches_id = match filter_id {
            None => true,
            Some(id) => id == k.id,
        };
        if matches_user && matches_id {
            to_remove_by_user
                .entry(k.username.clone())
                .or_default()
                .push(k.marker.clone());
        } else {
            retained.push(k);
        }
    }
    state.active_keys = retained;

    let mut removed_count = 0usize;
    let mut changed_files = Vec::new();
    for (uname, markers) in &to_remove_by_user {
        if let Some(info) = lookup_passwd_user(sys_root, uname) {
            let p = resolve_under_root(sys_root, &info.home.join(".ssh/authorized_keys"));
            if remove_rescue_marker_lines(&p, markers, Some(&info), sys_root) {
                removed_count += markers.len();
                changed_files.push(p.display().to_string());
            }
        }
    }

    // Also sweep any stray `liteguard-rescue:` lines for target user if no filter_id specified
    if filter_id.is_none() {
        let target_u = filter_user.unwrap_or("root");
        if let Some(info) = lookup_passwd_user(sys_root, target_u) {
            let p = resolve_under_root(sys_root, &info.home.join(".ssh/authorized_keys"));
            if remove_rescue_marker_lines(
                &p,
                &[RESCUE_KEY_MARKER_PREFIX.to_string()],
                Some(&info),
                sys_root,
            ) {
                removed_count = removed_count.max(1);
                if !changed_files.iter().any(|x| x == &p.display().to_string()) {
                    changed_files.push(p.display().to_string());
                }
            }
        }
    }

    save_ssh_rescue_state(config, store, &state);
    Ok(RemediationOutcome {
        action: "rescue_remove_ssh_keys".to_string(),
        status: "applied".to_string(),
        detail: if removed_count > 0 {
            format!("已清理 {removed_count} 把 LiteGuard 应急救援公钥（保留您原有的其他公钥）。")
        } else {
            "当前没有活跃的 LiteGuard 应急救援公钥需要清理。".to_string()
        },
        changed_files,
        backup_files: Vec::new(),
    })
}

fn apply_chpasswd_encrypted(username: &str, crypt_hash: &str) -> SentinelResult<()> {
    let mut child = Command::new("chpasswd")
        .arg("-e")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| SentinelError::Command(format!("启动 chpasswd -e 失败: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        let payload = format!("{username}:{crypt_hash}\n");
        stdin
            .write_all(payload.as_bytes())
            .map_err(|e| SentinelError::Command(format!("写入 chpasswd stdin 失败: {e}")))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| SentinelError::Command(format!("等待 chpasswd 退出失败: {e}")))?;
    if !output.status.success() {
        let err_txt = String::from_utf8_lossy(&output.stderr);
        return Err(SentinelError::Command(format!(
            "chpasswd -e 执行失败: {}",
            err_txt.trim()
        )));
    }
    Ok(())
}

fn restore_user_shadow_after_rescue(tp: &ManagedTempPassword, sys_root: &Path) -> &'static str {
    if sys_root != Path::new("/") {
        return if tp.prev_shadow_hash.is_some() {
            "并恢复原密码哈希"
        } else {
            "并重新锁定密码"
        };
    }
    if let Some(orig_hash) = tp.prev_shadow_hash.as_deref().filter(|s| s.starts_with('$')) {
        if apply_chpasswd_encrypted(&tp.username, orig_hash).is_ok() {
            return "并恢复原账号密码（一次性密码已立即作废）";
        }
    }
    let _ = command_output("passwd", &["-l", &tp.username], Duration::from_secs(5));
    "并锁定一次性密码"
}

fn execute_rescue_temp_ssh_password(
    config: &SentinelConfig,
    store: Option<&SqliteStore>,
    sys_root: &Path,
    args: &Value,
) -> SentinelResult<RemediationOutcome> {
    let username = validate_posix_username(
        args.get("username")
            .and_then(Value::as_str)
            .unwrap_or("root"),
    )
    .map_err(SentinelError::Config)?;
    let password_crypt = args
        .get("password_crypt")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    validate_sha512_crypt_hash(password_crypt).map_err(SentinelError::Config)?;
    let ttl_minutes = args
        .get("ttl_minutes")
        .and_then(Value::as_u64)
        .unwrap_or(15)
        .clamp(5, 60);

    let user_info = lookup_passwd_user(sys_root, &username)
        .ok_or_else(|| SentinelError::Config(format!("目标主机不存在用户 '{username}'")))?;
    if username != "root"
        && (user_info.shell.ends_with("/nologin") || user_info.shell == "/bin/false")
    {
        return Err(SentinelError::Config(format!(
            "用户 '{username}' 登录 Shell 已禁用（{}）",
            user_info.shell
        )));
    }

    let mut state = load_ssh_rescue_state(config, store);
    // Preserve TRUE pre-rescue sshd settings if re-triggering while a temp password is already active.
    // If switching to a DIFFERENT user, immediately invalidate/restore the previous user's shadow entry first!
    let (prev_pw, prev_root, restore_lock, prev_shadow_hash) =
        if let Some(existing) = state.temp_password.take() {
            if existing.username == username {
                (
                    existing.prev_password_auth,
                    existing.prev_permit_root_login,
                    existing.restore_lock,
                    existing.prev_shadow_hash,
                )
            } else {
                let _ = restore_user_shadow_after_rescue(&existing, sys_root);
                let (locked, shadow_hash) = read_shadow_password_state(sys_root, &username);
                (
                    existing.prev_password_auth,
                    existing.prev_permit_root_login,
                    locked,
                    shadow_hash,
                )
            }
        } else {
            let (locked, shadow_hash) = read_shadow_password_state(sys_root, &username);
            (
                current_effective_ssh_directive(sys_root, "PasswordAuthentication")
                    .unwrap_or_else(|| "no".to_string()),
                current_effective_ssh_directive(sys_root, "PermitRootLogin")
                    .unwrap_or_else(|| "prohibit-password".to_string()),
                locked,
                shadow_hash,
            )
        };

    if sys_root == Path::new("/") {
        apply_chpasswd_encrypted(&username, password_crypt)?;
    }

    let mut changed_files = Vec::new();
    let pw_res = apply_sshd_directive(
        sys_root,
        "rescue_temp_ssh_password",
        "PasswordAuthentication",
        "yes",
        None,
    )?;
    changed_files.extend(pw_res.changed_files);

    if username == "root" && prev_root != "yes" {
        let root_res = apply_sshd_directive(
            sys_root,
            "rescue_temp_ssh_password",
            "PermitRootLogin",
            "yes",
            None,
        )?;
        changed_files.extend(root_res.changed_files);
    }

    let now = Utc::now();
    let expires_at = now + ChronoDuration::minutes(ttl_minutes as i64);
    state.temp_password = Some(ManagedTempPassword {
        username: username.clone(),
        prev_password_auth: prev_pw,
        prev_permit_root_login: prev_root,
        restore_lock,
        prev_shadow_hash,
        created_at: now,
        expires_at,
    });
    save_ssh_rescue_state(config, store, &state);

    Ok(RemediationOutcome {
        action: "rescue_temp_ssh_password".to_string(),
        status: "applied".to_string(),
        detail: format!(
            "已为用户 {username} 开启 {ttl_minutes} 分钟限时应急 SSH 密码登录（到期 {} 自动恢复原 SSH 策略并作废一次性密码）。",
            format_cst_time(expires_at)
        ),
        changed_files,
        backup_files: Vec::new(),
    })
}

fn execute_rescue_revoke_temp_password(
    config: &SentinelConfig,
    store: Option<&SqliteStore>,
    sys_root: &Path,
) -> SentinelResult<RemediationOutcome> {
    let mut state = load_ssh_rescue_state(config, store);
    let Some(tp) = state.temp_password.take() else {
        return Ok(RemediationOutcome {
            action: "rescue_revoke_temp_password".to_string(),
            status: "already_secure".to_string(),
            detail: "当前未处于限时应急密码救援模式。".to_string(),
            changed_files: Vec::new(),
            backup_files: Vec::new(),
        });
    };

    let mut changed_files = Vec::new();
    let target_pw = if matches!(tp.prev_password_auth.as_str(), "yes" | "no") {
        tp.prev_password_auth.as_str()
    } else {
        "no"
    };
    if let Ok(r) = apply_sshd_directive(
        sys_root,
        "rescue_revoke_temp_password",
        "PasswordAuthentication",
        target_pw,
        None,
    ) {
        changed_files.extend(r.changed_files);
    }
    let target_root = if matches!(
        tp.prev_permit_root_login.as_str(),
        "prohibit-password" | "without-password" | "no" | "yes"
    ) {
        tp.prev_permit_root_login.as_str()
    } else {
        "prohibit-password"
    };
    if tp.username == "root" {
        if let Ok(r) = apply_sshd_directive(
            sys_root,
            "rescue_revoke_temp_password",
            "PermitRootLogin",
            target_root,
            None,
        ) {
            changed_files.extend(r.changed_files);
        }
    }

    let shadow_note = restore_user_shadow_after_rescue(&tp, sys_root);

    save_ssh_rescue_state(config, store, &state);
    Ok(RemediationOutcome {
        action: "rescue_revoke_temp_password".to_string(),
        status: "applied".to_string(),
        detail: format!(
            "已立即关闭用户 {} 的应急密码登录，恢复 PasswordAuthentication={}、PermitRootLogin={}{}。",
            tp.username, target_pw, target_root, shadow_note
        ),
        changed_files,
        backup_files: Vec::new(),
    })
}

/// Automatically expire temporary rescue SSH keys and revert temporary SSH password access
/// when their TTL elapses (invoked on daemon boot and periodically during daemon loop).
pub fn reconcile_ssh_rescue_expirations(
    config: &SentinelConfig,
    store: &SqliteStore,
    sys_root: &Path,
) {
    let mut state = load_ssh_rescue_state(config, Some(store));
    let now = Utc::now();
    let mut dirty = false;

    // 1. Expire temporary rescue SSH keys
    let mut expired_by_user: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut kept_keys = Vec::new();
    for key in state.active_keys.drain(..) {
        if key.expires_at.is_some_and(|exp| now >= exp) {
            expired_by_user
                .entry(key.username.clone())
                .or_default()
                .push(key.marker.clone());
            dirty = true;
        } else {
            kept_keys.push(key);
        }
    }
    state.active_keys = kept_keys;
    for (uname, markers) in &expired_by_user {
        if let Some(info) = lookup_passwd_user(sys_root, uname) {
            let p = resolve_under_root(sys_root, &info.home.join(".ssh/authorized_keys"));
            if remove_rescue_marker_lines(&p, markers, Some(&info), sys_root) {
                let logical_path = info.home.join(".ssh/authorized_keys").display().to_string();
                crate::control::sync_baseline_for_changed_files(store, &[logical_path]);
            }
            tracing::info!(
                username = %uname,
                removed = markers.len(),
                "auto-expired temporary LiteGuard rescue SSH key(s)"
            );
        }
    }

    if dirty {
        save_ssh_rescue_state(config, Some(store), &state);
    }

    // 2. Expire temporary SSH password access
    if state
        .temp_password
        .as_ref()
        .is_some_and(|tp| now >= tp.expires_at)
    {
        match execute_rescue_revoke_temp_password(config, Some(store), sys_root) {
            Ok(outcome) => {
                crate::control::sync_baseline_for_changed_files(store, &outcome.changed_files);
                tracing::info!(detail = %outcome.detail, "auto-reverted expired temporary SSH rescue password");
            }
            Err(err) => {
                tracing::warn!(error = %err, "failed auto-reverting expired temporary SSH rescue password");
            }
        }
    }
}

// ============================================================================
// Safe Non-Interactive OS Package Security Upgrade (CVE Remediation)
// ============================================================================

fn parse_apt_cache_policy(stdout: &str) -> BTreeMap<String, (String, String)> {
    let mut out = BTreeMap::new();
    let mut current_pkg = String::new();
    let mut installed = String::new();
    let mut candidate = String::new();
    let flush = |pkg: &mut String,
                 inst: &mut String,
                 cand: &mut String,
                 map: &mut BTreeMap<String, (String, String)>| {
        if !pkg.is_empty() {
            map.insert(pkg.clone(), (inst.clone(), cand.clone()));
        }
        pkg.clear();
        inst.clear();
        cand.clear();
    };
    for line in stdout.lines() {
        if !line.starts_with(' ') && !line.starts_with('\t') && line.ends_with(':') {
            flush(&mut current_pkg, &mut installed, &mut candidate, &mut out);
            current_pkg = line.trim_end_matches(':').trim().to_string();
        } else if let Some(rest) = line.trim().strip_prefix("Installed:") {
            installed = rest.trim().to_string();
        } else if let Some(rest) = line.trim().strip_prefix("Candidate:") {
            candidate = rest.trim().to_string();
        }
    }
    flush(&mut current_pkg, &mut installed, &mut candidate, &mut out);
    out
}

fn query_dpkg_versions(pkgs: &[String]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if pkgs.is_empty() {
        return out;
    }
    let mut args = vec!["-W", "-f=${Package}\t${Version}\n"];
    for p in pkgs {
        args.push(p.as_str());
    }
    if let Some(res) = command_output("dpkg-query", &args, Duration::from_secs(10)) {
        for line in res.stdout.lines() {
            if let Some((name, ver)) = line.split_once('\t') {
                let n = name.trim();
                let v = ver.trim();
                if !n.is_empty() && !v.is_empty() {
                    out.insert(n.to_string(), v.to_string());
                }
            }
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UpgradePreflightSummary {
    root_avail_mb: u64,
    root_used_pct: u8,
    var_avail_mb: u64,
    var_used_pct: u8,
    mem_avail_mb: u64,
    load1_x100: u32,
    cpu_cores: usize,
}

fn parse_df_pm_single(stdout: &str) -> Option<(u64, u8)> {
    // POSIX `df -Pm <path>`: Filesystem 1048576-blocks Used Available Capacity Mounted on
    for line in stdout.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 5 {
            let avail_mb = cols[3].parse::<u64>().ok()?;
            let used_pct = cols[4].trim_end_matches('%').parse::<u8>().ok()?;
            return Some((avail_mb, used_pct));
        }
    }
    None
}

fn parse_proc_meminfo_avail_mb(content: &str) -> Option<u64> {
    let mut mem_avail_kb: Option<u64> = None;
    let mut mem_free_kb: Option<u64> = None;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:") {
            mem_avail_kb = rest.split_whitespace().next().and_then(|s| s.parse().ok());
            break;
        }
        if let Some(rest) = line.strip_prefix("MemFree:") {
            mem_free_kb = rest.split_whitespace().next().and_then(|s| s.parse().ok());
        }
    }
    mem_avail_kb.or(mem_free_kb).map(|kb| kb / 1024)
}

fn parse_proc_load1(content: &str) -> Option<f64> {
    content
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok())
}

fn parse_apt_sim_removals(stdout: &str) -> Vec<String> {
    let mut removed = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Remv ") {
            if let Some(pkg) = rest.split_whitespace().next() {
                removed.push(pkg.to_string());
            }
        }
    }
    removed
}

/// Availability-first pre-flight check before any OS package upgrade:
/// refuses upgrade if disk space, available RAM, or CPU load cannot safely sustain
/// an upgrade without risking disk exhaustion, OOM-killing sshd/apps, or breaking dpkg.
fn preflight_host_resources_for_upgrade(pkgs: &[String]) -> SentinelResult<UpgradePreflightSummary> {
    const MIN_DISK_FREE_MB: u64 = 512;
    const MAX_DISK_USED_PCT: u8 = 92;
    const MIN_BOOT_FREE_MB: u64 = 150;
    const MIN_MEM_AVAIL_MB: u64 = 128;

    let (root_avail_mb, root_used_pct) =
        command_output("env", &["LC_ALL=C", "df", "-Pm", "/"], Duration::from_secs(5))
            .and_then(|o| parse_df_pm_single(&o.stdout))
            .unwrap_or((2048, 50));
    if root_avail_mb < MIN_DISK_FREE_MB || root_used_pct >= MAX_DISK_USED_PCT {
        return Err(SentinelError::Config(format!(
            "可用性防呆拦截：根分区 / 剩余空间仅 {root_avail_mb} MiB（使用率 {root_used_pct}%），低于安全升级红线（需 >= {MIN_DISK_FREE_MB} MiB 且 < {MAX_DISK_USED_PCT}%），已自动暂缓升级以防撑爆磁盘"
        )));
    }

    let (var_avail_mb, var_used_pct) =
        command_output("env", &["LC_ALL=C", "df", "-Pm", "/var"], Duration::from_secs(5))
            .and_then(|o| parse_df_pm_single(&o.stdout))
            .unwrap_or((root_avail_mb, root_used_pct));
    if var_avail_mb < MIN_DISK_FREE_MB || var_used_pct >= MAX_DISK_USED_PCT {
        return Err(SentinelError::Config(format!(
            "可用性防呆拦截：/var 分区剩余空间仅 {var_avail_mb} MiB（使用率 {var_used_pct}%），低于安全升级红线，已自动暂缓升级"
        )));
    }

    let touches_boot = pkgs.iter().any(|p| {
        let lower = p.to_ascii_lowercase();
        lower.starts_with("linux-") || lower.starts_with("grub") || lower.starts_with("initramfs")
    });
    if touches_boot {
        if let Some((boot_avail_mb, boot_pct)) =
            command_output("env", &["LC_ALL=C", "df", "-Pm", "/boot"], Duration::from_secs(5))
                .and_then(|o| parse_df_pm_single(&o.stdout))
        {
            if boot_avail_mb < MIN_BOOT_FREE_MB || boot_pct >= 92 {
                return Err(SentinelError::Config(format!(
                    "可用性防呆拦截：/boot 分区仅剩 {boot_avail_mb} MiB（{boot_pct}%），不足以安全升级内核/引导组件（需 >= {MIN_BOOT_FREE_MB} MiB）"
                )));
            }
        }
    }

    let mem_avail_mb = fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| parse_proc_meminfo_avail_mb(&s))
        .unwrap_or(512);
    if mem_avail_mb < MIN_MEM_AVAIL_MB {
        return Err(SentinelError::Config(format!(
            "可用性防呆拦截：当前主机可用内存仅 {mem_avail_mb} MiB（低于安全阈值 {MIN_MEM_AVAIL_MB} MiB），为防升级触发 OOM 影响 SSH 或业务进程，已自动暂缓"
        )));
    }

    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .max(1);
    let load1 = fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| parse_proc_load1(&s))
        .unwrap_or(0.0);
    let load_limit = ((cpu_cores as f64) * 2.5).max(4.0);
    if load1 > load_limit {
        return Err(SentinelError::Config(format!(
            "可用性防呆拦截：当前主机 1 分钟负载偏高（{load1:.2} > 安全上限 {load_limit:.1}，{cpu_cores} 核），为保障业务流畅已自动延后升级"
        )));
    }

    Ok(UpgradePreflightSummary {
        root_avail_mb,
        root_used_pct,
        var_avail_mb,
        var_used_pct,
        mem_avail_mb,
        load1_x100: (load1 * 100.0) as u32,
        cpu_cores,
    })
}

fn run_privileged_upgrade_command(program: &str, args: &[&str]) -> SentinelResult<String> {
    // Agent systemd units run with ProtectSystem=yes (which mounts /usr read-only).
    // Dispatching via `systemd-run --wait --collect` executes the strictly validated
    // package manager command in a clean writable root mount namespace on systemd hosts.
    let has_systemd_run = Path::new("/run/systemd/system").is_dir()
        && command_output("which", &["systemd-run"], Duration::from_secs(3))
            .is_some_and(|o| o.status_success);
    if has_systemd_run {
        let unit_name = format!(
            "liteguard-pkg-upgrade-{}",
            &Uuid::new_v4().simple().to_string()[..8]
        );
        let mut sr_args: Vec<String> = vec![
            "--quiet".to_string(),
            "--pipe".to_string(),
            "--collect".to_string(),
            "--wait".to_string(),
            format!("--unit={unit_name}"),
            "--property=TimeoutStartSec=600".to_string(),
            "--".to_string(),
            program.to_string(),
        ];
        sr_args.extend(args.iter().map(|s| (*s).to_string()));
        let sr_refs: Vec<&str> = sr_args.iter().map(String::as_str).collect();
        let res = command_output("systemd-run", &sr_refs, Duration::from_secs(620)).ok_or_else(
            || SentinelError::Command("调用 systemd-run 执行软件包升级超时（>600s）或失败".to_string()),
        )?;
        if !res.status_success {
            let err_tail: String = res
                .stdout
                .lines()
                .rev()
                .take(4)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join(" | ");
            return Err(SentinelError::Command(format!(
                "软件包升级退出异常（unit {unit_name}）{}",
                if err_tail.is_empty() {
                    String::new()
                } else {
                    format!(": {err_tail}")
                }
            )));
        }
        return Ok(res.stdout);
    }

    let res = command_output(program, args, Duration::from_secs(600)).ok_or_else(|| {
        SentinelError::Command(format!("执行软件包管理器 {program} 超时（>600s）或不可用"))
    })?;
    if !res.status_success {
        return Err(SentinelError::Command(format!(
            "软件包升级失败: {}",
            res.stdout.trim().chars().take(240).collect::<String>()
        )));
    }
    Ok(res.stdout)
}

fn execute_upgrade_os_packages(
    sys_root: &Path,
    args: &Value,
) -> SentinelResult<RemediationOutcome> {
    let raw_pkgs = args
        .get("packages")
        .and_then(Value::as_array)
        .ok_or_else(|| SentinelError::Config("缺少 packages 软件包名数组".to_string()))?;
    if raw_pkgs.is_empty() || raw_pkgs.len() > 20 {
        return Err(SentinelError::Config(
            "单次仅允许升级 1..=20 个软件包".to_string(),
        ));
    }
    let mut pkgs: Vec<String> = Vec::with_capacity(raw_pkgs.len());
    let mut seen = BTreeSet::new();
    for item in raw_pkgs {
        let raw = item
            .as_str()
            .ok_or_else(|| SentinelError::Config("packages 元素必须为字符串".to_string()))?;
        let clean = validate_os_package_name(raw).map_err(SentinelError::Config)?;
        if seen.insert(clean.clone()) {
            pkgs.push(clean);
        }
    }

    if sys_root != Path::new("/") {
        return Ok(RemediationOutcome {
            action: "upgrade_os_packages".to_string(),
            status: "applied".to_string(),
            detail: format!("dry-run: 已校验安全升级软件包 [{}]", pkgs.join(", ")),
            changed_files: Vec::new(),
            backup_files: Vec::new(),
        });
    }

    // Availability-first pre-flight check (disk space, available memory, CPU load)
    let preflight = preflight_host_resources_for_upgrade(&pkgs)?;

    // Detect package manager (Debian/Ubuntu apt-get, Alpine apk, RHEL/Rocky/Alma dnf)
    let has_apt = command_output("which", &["apt-get"], Duration::from_secs(3))
        .is_some_and(|o| o.status_success);
    if has_apt {
        // Check dpkg consistency first: never mutate a broken/half-configured dpkg database
        if let Some(audit) = command_output("dpkg", &["--audit"], Duration::from_secs(10)) {
            if !audit.stdout.trim().is_empty() {
                return Err(SentinelError::Config(format!(
                    "可用性防呆拦截：检测到 dpkg 存在未完成或损坏状态，已停止自动升级以避免扩大故障（{}）",
                    audit.stdout.trim().chars().take(120).collect::<String>()
                )));
            }
        }

        let _ = command_output(
            "apt-get",
            &["-qq", "-o", "DPkg::Lock::Timeout=60", "update"],
            Duration::from_secs(60),
        );
        let mut policy_args: Vec<&str> = vec!["LC_ALL=C", "apt-cache", "policy", "--"];
        for p in &pkgs {
            policy_args.push(p.as_str());
        }
        let policy_out = command_output("env", &policy_args, Duration::from_secs(15))
            .map(|o| o.stdout)
            .unwrap_or_default();
        let policy_map = parse_apt_cache_policy(&policy_out);

        let mut upgradable: Vec<String> = Vec::new();
        let mut skipped: Vec<String> = Vec::new();
        for p in &pkgs {
            if let Some((inst, cand)) = policy_map.get(p) {
                if !inst.is_empty()
                    && inst != "(none)"
                    && !cand.is_empty()
                    && cand != "(none)"
                    && cand != inst
                {
                    upgradable.push(p.clone());
                } else {
                    skipped.push(format!("{p}({inst})"));
                }
            } else {
                skipped.push(p.clone());
            }
        }

        if upgradable.is_empty() {
            crate::panel::invalidate_os_packages_cache();
            return Ok(RemediationOutcome {
                action: "upgrade_os_packages".to_string(),
                status: "noop".to_string(),
                detail: format!(
                    "所选软件包 [{}] 在当前主机 apt 源中暂无更新候选版本（可能已是发行版最新，或属于未配置上游源的第三方包）。",
                    skipped.join(", ")
                ),
                changed_files: Vec::new(),
                backup_files: Vec::new(),
            });
        }

        // Dry-run simulation BEFORE actual upgrade: hard-veto if apt would remove ANY existing package!
        let mut sim_args: Vec<&str> = vec!["LC_ALL=C", "apt-get", "-s", "--only-upgrade", "install", "--"];
        for p in &upgradable {
            sim_args.push(p.as_str());
        }
        if let Some(sim_out) = command_output("env", &sim_args, Duration::from_secs(20)) {
            if !sim_out.status_success {
                return Err(SentinelError::Config(format!(
                    "可用性防呆拦截：apt-get 预演依赖校验未通过，已放弃升级以保护现有软件栈：{}",
                    sim_out.stdout.trim().chars().take(160).collect::<String>()
                )));
            }
            let removals = parse_apt_sim_removals(&sim_out.stdout);
            if !removals.is_empty() {
                return Err(SentinelError::Config(format!(
                    "可用性防呆拦截：预演发现升级可能触发卸载现有软件包 [{}]，为防止破坏业务程序已硬性中止升级",
                    removals.join(", ")
                )));
            }
        }

        let before_vers = query_dpkg_versions(&upgradable);
        let mut cmd_args: Vec<&str> = vec![
            "LC_ALL=C",
            "DEBIAN_FRONTEND=noninteractive",
            "NEEDRESTART_MODE=l",
            "apt-get",
            "-q",
            "-y",
            "--only-upgrade",
            "-o",
            "DPkg::Lock::Timeout=60",
            "-o",
            "Dpkg::Options::=--force-confdef",
            "-o",
            "Dpkg::Options::=--force-confold",
            "install",
            "--",
        ];
        for p in &upgradable {
            cmd_args.push(p.as_str());
        }
        let upgrade_res = run_privileged_upgrade_command("/usr/bin/env", &cmd_args);
        // Clean apt package cache on tight disks (< 1536 MiB free) so small VPS disks never bloat
        if preflight.var_avail_mb < 1536 {
            let _ = command_output("apt-get", &["-qq", "clean"], Duration::from_secs(15));
        }
        crate::panel::invalidate_os_packages_cache();

        let after_vers = query_dpkg_versions(&upgradable);
        let (all_advanced, summary_parts) =
            reconcile_post_upgrade_versions(&upgradable, &before_vers, &after_vers);
        let skip_note = if skipped.is_empty() {
            String::new()
        } else {
            format!("（已跳过无更新包：{}）", skipped.join(", "))
        };
        if let Err(err) = upgrade_res {
            // Reconcile against actual dpkg state so slow downloads that completed in the background
            // never cause false "execution failed" alerts.
            let dpkg_clean = command_output("dpkg", &["--audit"], Duration::from_secs(10))
                .map_or(true, |o| o.stdout.trim().is_empty());
            if all_advanced && dpkg_clean {
                return Ok(RemediationOutcome {
                    action: "upgrade_os_packages".to_string(),
                    status: "applied".to_string(),
                    detail: format!(
                        "升级耗时较长但经实机 dpkg 复核已全部安全升级 {} 个软件包（dpkg 状态正常）：{}{skip_note}",
                        upgradable.len(),
                        summary_parts.join("；")
                    ),
                    changed_files: Vec::new(),
                    backup_files: Vec::new(),
                });
            }
            return Err(SentinelError::Command(format!(
                "{err}（实机复核版本：{}）",
                summary_parts.join("；")
            )));
        }
        return Ok(RemediationOutcome {
            action: "upgrade_os_packages".to_string(),
            status: "applied".to_string(),
            detail: format!(
                "已通过可用性体检（剩余磁盘 {} MiB / 可用内存 {} MiB / 预演 0 卸载）并安全升级 {} 个软件包：{}{skip_note}",
                preflight.root_avail_mb.min(preflight.var_avail_mb),
                preflight.mem_avail_mb,
                upgradable.len(),
                summary_parts.join("；")
            ),
            changed_files: Vec::new(),
            backup_files: Vec::new(),
        });
    }

    let has_apk = command_output("which", &["apk"], Duration::from_secs(3))
        .is_some_and(|o| o.status_success);
    if has_apk {
        let _ = command_output("apk", &["update"], Duration::from_secs(30));
        let mut cmd_args: Vec<&str> = vec!["upgrade", "--no-cache", "--"];
        for p in &pkgs {
            cmd_args.push(p.as_str());
        }
        run_privileged_upgrade_command("apk", &cmd_args)?;
        crate::panel::invalidate_os_packages_cache();
        return Ok(RemediationOutcome {
            action: "upgrade_os_packages".to_string(),
            status: "applied".to_string(),
            detail: format!("已通过 apk 升级软件包：{}", pkgs.join(", ")),
            changed_files: Vec::new(),
            backup_files: Vec::new(),
        });
    }

    let has_dnf = command_output("which", &["dnf"], Duration::from_secs(3))
        .is_some_and(|o| o.status_success);
    if has_dnf {
        let mut cmd_args: Vec<&str> = vec!["upgrade", "-y", "--"];
        for p in &pkgs {
            cmd_args.push(p.as_str());
        }
        run_privileged_upgrade_command("dnf", &cmd_args)?;
        crate::panel::invalidate_os_packages_cache();
        return Ok(RemediationOutcome {
            action: "upgrade_os_packages".to_string(),
            status: "applied".to_string(),
            detail: format!("已通过 dnf 升级软件包：{}", pkgs.join(", ")),
            changed_files: Vec::new(),
            backup_files: Vec::new(),
        });
    }

    Err(SentinelError::Config(
        "当前主机未检测到受支持的包管理器（apt-get / apk / dnf）".to_string(),
    ))
}

fn reconcile_post_upgrade_versions(
    upgradable: &[String],
    before_vers: &BTreeMap<String, String>,
    after_vers: &BTreeMap<String, String>,
) -> (bool, Vec<String>) {
    let mut all_advanced = !upgradable.is_empty();
    let mut summary_parts = Vec::with_capacity(upgradable.len());
    for p in upgradable {
        let old_v = before_vers.get(p).map(String::as_str).unwrap_or("?");
        let new_v = after_vers.get(p).map(String::as_str).unwrap_or("?");
        if new_v == "?" || new_v.is_empty() || new_v == old_v {
            all_advanced = false;
        }
        summary_parts.push(format!("{p}: {old_v} → {new_v}"));
    }
    (all_advanced, summary_parts)
}

const NGINX_LITE_WAF_MAPS_REL: &str = "etc/nginx/conf.d/00-liteguard-waf-maps.conf";
const NGINX_LITE_WAF_SNIPPET_REL: &str = "etc/nginx/snippets/liteguard-waf-guard.conf";

const NGINX_LITE_WAF_MAPS_CONF: &str = r#"# Managed by LiteGuard v0.14+ (Safe Lightweight Inline WAF Maps)
# Blocks known offensive scanner/WebShell UAs and exploit payloads at Nginx before reaching apps.
map $http_user_agent $lg_waf_bad_ua {
    default 0;
    "~*(sqlmap|nikto|nuclei|acunetix|nessus|gobuster|dirsearch|ffuf|zgrab|masscan|wfuzz|feroxbuster|wpscan|hydra|havij|w3af|appscan|antsword|behinder|godzilla)" 1;
}

map $request_uri $lg_waf_bad_uri {
    default 0;
    "~*(\.\./|\.\.%5c|%2e%2e|%252e%252e|/\.env|/\.git/|/\.svn/|/wp-config\.php|eval-stdin\.php|pearcmd|php://filter|php://input|\$\{jndi:|union(\+|%20|/\*\*/)+select|into(\+|%20)+outfile|load_file\(|169\.254\.169\.254|100\.100\.100\.200)" 1;
}
"#;

const NGINX_LITE_WAF_SNIPPET_CONF: &str = r#"# Managed by LiteGuard v0.14+ (Include inside Nginx server{} block to enforce inline WAF)
if ($lg_waf_bad_ua) {
    return 403;
}
if ($lg_waf_bad_uri) {
    return 403;
}
"#;

const NGINX_LITE_WAF_DISABLED_STUB: &str = "# Managed by LiteGuard (Nginx Lite WAF disabled; safe no-op stub so existing server{} include directives stay valid)\n";

fn execute_enable_nginx_lite_waf(sys_root: &Path) -> SentinelResult<RemediationOutcome> {
    let nginx_dir = sys_root.join("etc/nginx");
    if !nginx_dir.exists() {
        return Err(SentinelError::Config(
            "当前主机未检测到 /etc/nginx 目录，无法启用 Nginx 轻量 WAF 规则".to_string(),
        ));
    }
    let maps_path = sys_root.join(NGINX_LITE_WAF_MAPS_REL);
    let snippet_path = sys_root.join(NGINX_LITE_WAF_SNIPPET_REL);
    if let Some(parent) = maps_path.parent() {
        fs::create_dir_all(parent).map_err(|err| SentinelError::io(parent, err))?;
    }
    if let Some(parent) = snippet_path.parent() {
        fs::create_dir_all(parent).map_err(|err| SentinelError::io(parent, err))?;
    }
    fs::write(&maps_path, NGINX_LITE_WAF_MAPS_CONF)
        .map_err(|err| SentinelError::io(&maps_path, err))?;
    fs::write(&snippet_path, NGINX_LITE_WAF_SNIPPET_CONF)
        .map_err(|err| SentinelError::io(&snippet_path, err))?;

    if sys_root == Path::new("/") {
        let test_out = command_output("nginx", &["-t"], Duration::from_secs(10));
        if !test_out.as_ref().is_some_and(|o| o.status_success) {
            let _ = fs::remove_file(&maps_path);
            let _ = fs::remove_file(&snippet_path);
            let detail = test_out
                .map(|o| o.stdout.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "nginx -t failed".to_string());
            return Err(SentinelError::Command(format!(
                "nginx -t 校验未通过，已自动回滚移除 WAF 配置，保障业务零中断：{detail}"
            )));
        }
        let _ = command_output("nginx", &["-s", "reload"], Duration::from_secs(10));
    }

    Ok(RemediationOutcome {
        action: "enable_nginx_lite_waf".to_string(),
        status: "applied".to_string(),
        detail: "已部署并校验 Nginx 轻量内联 WAF 映射规则（/etc/nginx/conf.d/00-liteguard-waf-maps.conf），并生成 server 级引用片段（/etc/nginx/snippets/liteguard-waf-guard.conf），nginx -t 校验通过。".to_string(),
        changed_files: vec![
            format!("/{NGINX_LITE_WAF_MAPS_REL}"),
            format!("/{NGINX_LITE_WAF_SNIPPET_REL}"),
        ],
        backup_files: Vec::new(),
    })
}

fn execute_disable_nginx_lite_waf(sys_root: &Path) -> SentinelResult<RemediationOutcome> {
    let maps_path = sys_root.join(NGINX_LITE_WAF_MAPS_REL);
    let snippet_path = sys_root.join(NGINX_LITE_WAF_SNIPPET_REL);
    let prev_maps = fs::read_to_string(&maps_path).ok();
    let prev_snippet = fs::read_to_string(&snippet_path).ok();
    let mut removed = Vec::new();
    for (p, rel) in [
        (&maps_path, NGINX_LITE_WAF_MAPS_REL),
        (&snippet_path, NGINX_LITE_WAF_SNIPPET_REL),
    ] {
        if p.exists() {
            fs::remove_file(p).map_err(|err| SentinelError::io(p, err))?;
            removed.push(format!("/{rel}"));
        }
    }
    let mut kept_noop_stub = false;
    if sys_root == Path::new("/") && !removed.is_empty() {
        let initial_ok = command_output("nginx", &["-t"], Duration::from_secs(10))
            .is_some_and(|o| o.status_success);
        if !initial_ok {
            // If an existing server{} block still has `include /etc/nginx/snippets/liteguard-waf-guard.conf;`,
            // write a harmless empty stub so Nginx stays 100% valid while WAF rules remain disabled.
            if let Some(parent) = snippet_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::write(&snippet_path, NGINX_LITE_WAF_DISABLED_STUB);
            let stub_out = command_output("nginx", &["-t"], Duration::from_secs(10));
            if stub_out.as_ref().is_some_and(|o| o.status_success) {
                kept_noop_stub = true;
            } else {
                // Roll back cleanly so Nginx configuration is never left broken.
                if let Some(orig) = prev_maps {
                    let _ = fs::write(&maps_path, orig);
                }
                if let Some(orig) = prev_snippet {
                    let _ = fs::write(&snippet_path, orig);
                }
                let detail = stub_out
                    .map(|o| o.stdout.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "nginx -t failed".to_string());
                return Err(SentinelError::Command(format!(
                    "关闭 Nginx 轻量 WAF 后 nginx -t 校验失败，已自动回滚原配置保障业务零中断：{detail}"
                )));
            }
        }
        let _ = command_output("nginx", &["-s", "reload"], Duration::from_secs(10));
    }
    Ok(RemediationOutcome {
        action: "disable_nginx_lite_waf".to_string(),
        status: "applied".to_string(),
        detail: if removed.is_empty() {
            "主机未部署 LiteGuard Nginx 轻量 WAF 片段，无需移除。".to_string()
        } else if kept_noop_stub {
            "已关闭 Nginx 轻量 WAF 并重载 Nginx；检测到站点配置仍引用了 snippet，已自动保留空占位文件以确保业务零中断。".to_string()
        } else {
            format!("已移除 Nginx 轻量 WAF 规则片段并重载 Nginx：{}", removed.join(", "))
        },
        changed_files: removed,
        backup_files: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn write_test_file(root: &Path, rel: &str, content: &str) -> PathBuf {
        let full = root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&full, content).unwrap();
        full
    }

    #[test]
    fn refuses_disabling_password_auth_when_no_authorized_keys_exist() {
        let dir = TempDir::new().unwrap();
        write_test_file(
            dir.path(),
            "etc/ssh/sshd_config",
            "PasswordAuthentication yes\nPermitRootLogin yes\n",
        );

        let err = execute_remediation_action(
            &SentinelConfig::default(),
            dir.path(),
            "harden_ssh_password_auth",
        )
        .unwrap_err();
        assert!(err.to_string().contains("anti-lockout shield"));
    }

    #[test]
    fn hardens_root_login_to_prohibit_password_when_only_root_key_exists() {
        let dir = TempDir::new().unwrap();
        write_test_file(
            dir.path(),
            "etc/ssh/sshd_config",
            "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\n",
        );
        write_test_file(
            dir.path(),
            "etc/ssh/sshd_config.d/99-permit-root-login.conf",
            "PermitRootLogin yes\n",
        );
        write_test_file(
            dir.path(),
            "root/.ssh/authorized_keys",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyData admin@host\n",
        );

        let out = execute_remediation_action(
            &SentinelConfig::default(),
            dir.path(),
            "harden_ssh_root_login",
        )
        .unwrap();
        assert_eq!(out.status, "applied");
        let dropin = fs::read_to_string(
            dir.path()
                .join("etc/ssh/sshd_config.d/99-permit-root-login.conf"),
        )
        .unwrap();
        assert!(dropin.contains("PermitRootLogin prohibit-password"));
    }

    #[test]
    fn hardens_password_and_root_login_to_no_when_non_root_user_has_key() {
        let dir = TempDir::new().unwrap();
        write_test_file(
            dir.path(),
            "etc/ssh/sshd_config",
            "PasswordAuthentication yes\nPermitRootLogin yes\n",
        );
        write_test_file(
            dir.path(),
            "home/ops/.ssh/authorized_keys",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockUserKey ops@host\n",
        );

        let pw = execute_remediation_action(
            &SentinelConfig::default(),
            dir.path(),
            "harden_ssh_password_auth",
        )
        .unwrap();
        assert_eq!(pw.status, "applied");

        let root_res = execute_remediation_action(
            &SentinelConfig::default(),
            dir.path(),
            "harden_ssh_root_login",
        )
        .unwrap();
        assert_eq!(root_res.status, "applied");

        let cfg = fs::read_to_string(dir.path().join("etc/ssh/sshd_config")).unwrap();
        assert!(cfg.contains("PasswordAuthentication no"));
        assert!(cfg.contains("PermitRootLogin no"));
        assert!(dir
            .path()
            .join("etc/ssh/sshd_config.bak.liteguard")
            .exists());
    }

    #[cfg(unix)]
    #[test]
    fn tightens_world_readable_ssh_private_key_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let ssh_dir = dir.path().join("root/.ssh");
        fs::create_dir_all(&ssh_dir).unwrap();
        fs::set_permissions(&ssh_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let key_path = ssh_dir.join("id_ed25519");
        fs::write(&key_path, "mock-private-key-metadata-test").unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();

        let res = execute_remediation_action(
            &SentinelConfig::default(),
            dir.path(),
            "fix_ssh_key_permissions",
        )
        .unwrap();
        assert_eq!(res.status, "applied");
        assert_eq!(
            fs::metadata(&ssh_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn rejects_arbitrary_unknown_remediation_action() {
        let dir = TempDir::new().unwrap();
        let err = execute_remediation_action(&SentinelConfig::default(), dir.path(), "rm -rf /")
            .unwrap_err();
        assert!(err.to_string().contains("unsupported remediation action"));
    }

    #[test]
    fn uninstall_agent_dry_run_succeeds_under_temp_root() {
        let dir = TempDir::new().unwrap();
        let res = execute_remediation_action(
            &SentinelConfig::default(),
            dir.path(),
            "uninstall_agent",
        )
        .unwrap();
        assert_eq!(res.status, "applied");
        assert_eq!(res.action, "uninstall_agent");
    }

    #[test]
    fn rescue_add_and_remove_ssh_key_preserves_existing_keys_and_disables_cloud_init() {
        let dir = TempDir::new().unwrap();
        write_test_file(
            dir.path(),
            "etc/passwd",
            "root:x:0:0:root:/root:/bin/bash\n",
        );
        write_test_file(
            dir.path(),
            "root/.ssh/authorized_keys",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOldExistingKey1111111111111111111111111111 user@laptop\n",
        );
        // Simulate an enabled cloud-init overwrite service symlink
        let wants_dir = dir.path().join("etc/systemd/system/multi-user.target.wants");
        fs::create_dir_all(&wants_dir).unwrap();
        write_test_file(
            dir.path(),
            "etc/systemd/system/multi-user.target.wants/cloud-init-replace-authkeys.service",
            "[Unit]\nDescription=Mock DMIT key replace\n",
        );

        let detected = detect_cloud_init_authkeys_overwrite_services(dir.path());
        assert_eq!(detected, vec!["cloud-init-replace-authkeys.service"]);

        let mut cfg = SentinelConfig::default();
        cfg.storage.path = dir.path().join("agent.db");
        let store = SqliteStore::open(&cfg.storage.path).unwrap();

        let valid_pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl rescue@admin";
        let add_res = execute_remediation_action_full(
            &mut cfg,
            None,
            Some(&store),
            dir.path(),
            "rescue_add_ssh_key",
            &json!({
                "action": "rescue_add_ssh_key",
                "username": "root",
                "public_key": valid_pub,
                "ttl_minutes": 120,
                "disable_cloud_init_overwrite": true
            }),
        )
        .unwrap();
        assert_eq!(add_res.status, "applied");
        assert!(add_res.detail.contains("SHA256:"));

        let ak = fs::read_to_string(dir.path().join("root/.ssh/authorized_keys")).unwrap();
        assert!(ak.contains("user@laptop"));
        assert!(ak.contains("AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"));
        assert!(ak.contains("liteguard-rescue:"));
        assert!(detect_cloud_init_authkeys_overwrite_services(dir.path()).is_empty());

        let state = load_ssh_rescue_state(&cfg, Some(&store));
        assert_eq!(state.active_keys.len(), 1);
        let rescue_id = state.active_keys[0].id.clone();

        // Removing the rescue key must leave existing user key untouched
        let rem_res = execute_remediation_action_full(
            &mut cfg,
            None,
            Some(&store),
            dir.path(),
            "rescue_remove_ssh_keys",
            &json!({
                "action": "rescue_remove_ssh_keys",
                "username": "root",
                "rescue_id": rescue_id
            }),
        )
        .unwrap();
        assert_eq!(rem_res.status, "applied");
        let ak_after = fs::read_to_string(dir.path().join("root/.ssh/authorized_keys")).unwrap();
        assert!(ak_after.contains("user@laptop"));
        assert!(!ak_after.contains("liteguard-rescue:"));
        assert!(load_ssh_rescue_state(&cfg, Some(&store)).active_keys.is_empty());
    }

    #[test]
    fn rescue_temp_password_enables_and_auto_reverts_on_expiry() {
        let dir = TempDir::new().unwrap();
        write_test_file(
            dir.path(),
            "etc/passwd",
            "root:x:0:0:root:/root:/bin/bash\n",
        );
        write_test_file(
            dir.path(),
            "etc/ssh/sshd_config",
            "Port 22\nPasswordAuthentication no\nPermitRootLogin prohibit-password\n",
        );
        write_test_file(
            dir.path(),
            "etc/ssh/sshd_config.d/30-pubkey-only.conf",
            "PasswordAuthentication no\n",
        );

        let mut cfg = SentinelConfig::default();
        cfg.storage.path = dir.path().join("agent.db");
        let store = SqliteStore::open(&cfg.storage.path).unwrap();

        let crypt_hash =
            sentinel_core::control_plane::sha512_crypt_hash(b"TempRescue#2026!", "Salt1234")
                .unwrap();

        let res = execute_remediation_action_full(
            &mut cfg,
            None,
            Some(&store),
            dir.path(),
            "rescue_temp_ssh_password",
            &json!({
                "action": "rescue_temp_ssh_password",
                "username": "root",
                "password_crypt": crypt_hash,
                "ttl_minutes": 15
            }),
        )
        .unwrap();
        assert_eq!(res.status, "applied");

        let main_cfg = fs::read_to_string(dir.path().join("etc/ssh/sshd_config")).unwrap();
        let dropin_cfg =
            fs::read_to_string(dir.path().join("etc/ssh/sshd_config.d/30-pubkey-only.conf"))
                .unwrap();
        assert!(main_cfg.contains("PasswordAuthentication yes"));
        assert!(main_cfg.contains("PermitRootLogin yes"));
        assert!(dropin_cfg.contains("PasswordAuthentication yes"));

        // Force expiry in persisted state and verify reconcile auto-reverts both files
        let mut st = load_ssh_rescue_state(&cfg, Some(&store));
        st.temp_password.as_mut().unwrap().expires_at = Utc::now() - ChronoDuration::seconds(10);
        save_ssh_rescue_state(&cfg, Some(&store), &st);

        reconcile_ssh_rescue_expirations(&cfg, &store, dir.path());

        let main_after = fs::read_to_string(dir.path().join("etc/ssh/sshd_config")).unwrap();
        let dropin_after =
            fs::read_to_string(dir.path().join("etc/ssh/sshd_config.d/30-pubkey-only.conf"))
                .unwrap();
        assert!(main_after.contains("PasswordAuthentication no"));
        assert!(main_after.contains("PermitRootLogin prohibit-password"));
        assert!(dropin_after.contains("PasswordAuthentication no"));
        assert!(load_ssh_rescue_state(&cfg, Some(&store)).temp_password.is_none());
    }

    #[test]
    fn ssh_directive_follows_openssh_first_wins_and_shadow_hash_capture_works() {
        let dir = TempDir::new().unwrap();
        write_test_file(
            dir.path(),
            "etc/ssh/sshd_config.d/30-pubkey-only.conf",
            "PasswordAuthentication no\nPermitRootLogin prohibit-password\n",
        );
        write_test_file(
            dir.path(),
            "etc/ssh/sshd_config",
            "PasswordAuthentication yes\nPermitRootLogin yes\n",
        );
        assert_eq!(
            current_effective_ssh_directive(dir.path(), "PasswordAuthentication").as_deref(),
            Some("no")
        );
        assert_eq!(
            current_effective_ssh_directive(dir.path(), "PermitRootLogin").as_deref(),
            Some("prohibit-password")
        );

        write_test_file(
            dir.path(),
            "etc/shadow",
            "root:$6$origsalt$orighash123:20000:0:99999:7:::\nlocked:!*:20000:0:99999:7:::\n",
        );
        assert_eq!(
            read_shadow_password_state(dir.path(), "root"),
            (false, Some("$6$origsalt$orighash123".to_string()))
        );
        assert_eq!(
            read_shadow_password_state(dir.path(), "locked"),
            (true, None)
        );
    }

    #[test]
    fn parses_apt_cache_policy_and_dry_runs_upgrade_os_packages() {
        let sample = "\
nodejs:
  Installed: 24.19.0-1nodesource1
  Candidate: 24.19.0-1nodesource1
containerd.io:
  Installed: 2.4.2-4~debian.12~bookworm
  Candidate: 2.4.3-1~debian.12~bookworm
";
        let map = parse_apt_cache_policy(sample);
        assert_eq!(
            map.get("nodejs"),
            Some(&(
                "24.19.0-1nodesource1".to_string(),
                "24.19.0-1nodesource1".to_string()
            ))
        );
        assert_eq!(
            map.get("containerd.io"),
            Some(&(
                "2.4.2-4~debian.12~bookworm".to_string(),
                "2.4.3-1~debian.12~bookworm".to_string()
            ))
        );

        let dir = TempDir::new().unwrap();
        let res = execute_remediation_action_with_args(
            &SentinelConfig::default(),
            dir.path(),
            "upgrade_os_packages",
            &json!({ "action": "upgrade_os_packages", "packages": ["curl", "libbrotli1"] }),
        )
        .unwrap();
        assert_eq!(res.status, "applied");
        assert!(res.detail.contains("curl"));

        // Verify pre-flight parsers for disk, memory, load, and apt dry-run removal detection
        let df_sample = "Filesystem     1048576-blocks  Used Available Capacity Mounted on\n/dev/vda1                9800  4800      4600      52% /\n";
        assert_eq!(parse_df_pm_single(df_sample), Some((4600, 52)));

        let mem_sample = "MemTotal:         988424 kB\nMemFree:           64000 kB\nMemAvailable:     412672 kB\n";
        assert_eq!(parse_proc_meminfo_avail_mb(mem_sample), Some(403));

        assert_eq!(parse_proc_load1("0.42 0.31 0.25 1/128 9821\n"), Some(0.42));

        let sim_safe = "Inst curl [7.88.1-10+deb12u14] (7.88.1-10+deb12u15 Debian:12)\nConf curl (7.88.1-10+deb12u15 Debian:12)\n";
        assert!(parse_apt_sim_removals(sim_safe).is_empty());

        let sim_dangerous = "Remv docker-ce [5:29.10.1]\nInst curl [7.88.1]\n";
        assert_eq!(parse_apt_sim_removals(sim_dangerous), vec!["docker-ce"]);

        // Verify post-timeout version reconciliation accurately detects completed vs stalled upgrades
        let pkgs = vec!["docker-ce".to_string(), "tailscale".to_string()];
        let before: BTreeMap<String, String> = [
            ("docker-ce".to_string(), "5:29.10.1".to_string()),
            ("tailscale".to_string(), "1.104.7".to_string()),
        ]
        .into_iter()
        .collect();
        let after_all: BTreeMap<String, String> = [
            ("docker-ce".to_string(), "5:29.10.2".to_string()),
            ("tailscale".to_string(), "1.106.6".to_string()),
        ]
        .into_iter()
        .collect();
        let (ok_all, parts_all) = reconcile_post_upgrade_versions(&pkgs, &before, &after_all);
        assert!(ok_all);
        assert_eq!(parts_all.len(), 2);

        let after_partial: BTreeMap<String, String> = [
            ("docker-ce".to_string(), "5:29.10.1".to_string()),
            ("tailscale".to_string(), "1.106.6".to_string()),
        ]
        .into_iter()
        .collect();
        let (ok_partial, _) = reconcile_post_upgrade_versions(&pkgs, &before, &after_partial);
        assert!(!ok_partial);
    }

    #[test]
    fn enable_and_disable_nginx_lite_waf_writes_quoted_maps_and_cleans_up() {
        let dir = TempDir::new().unwrap();
        let cfg = SentinelConfig::default();
        // Fails cleanly if /etc/nginx does not exist
        let err = execute_remediation_action(&cfg, dir.path(), "enable_nginx_lite_waf").unwrap_err();
        assert!(err.to_string().contains("/etc/nginx"));

        fs::create_dir_all(dir.path().join("etc/nginx")).unwrap();
        let enabled = execute_remediation_action(&cfg, dir.path(), "enable_nginx_lite_waf").unwrap();
        assert_eq!(enabled.status, "applied");
        let maps = fs::read_to_string(dir.path().join(NGINX_LITE_WAF_MAPS_REL)).unwrap();
        // Regexes containing `{` must be double-quoted for Nginx config parser validity
        assert!(maps.contains("\"~*(sqlmap|"));
        assert!(maps.contains("\"~*(\\.\\./|"));
        assert!(dir.path().join(NGINX_LITE_WAF_SNIPPET_REL).is_file());

        let disabled = execute_remediation_action(&cfg, dir.path(), "disable_nginx_lite_waf").unwrap();
        assert_eq!(disabled.status, "applied");
        assert!(!dir.path().join(NGINX_LITE_WAF_MAPS_REL).exists());
        assert!(!dir.path().join(NGINX_LITE_WAF_SNIPPET_REL).exists());
    }
}
