use crate::{SentinelConfig, SentinelError, SentinelResult};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const MAX_REMOTE_BAN_SECONDS: u64 = 86_400;
pub const ALLOWED_REMOTE_COMMANDS: &[&str] = &[
    "temp_ban_ip",
    "contain_ip",
    "unban_ip",
    "apply_policy",
    "run_checks",
    "remediate_risk",
    "upgrade_agent",
    "inspect_forensics",
];
pub const ALLOWED_REMEDIATION_ACTIONS: &[&str] = &[
    "fix_ssh_key_permissions",
    "harden_ssh_root_login",
    "harden_ssh_password_auth",
    "ssh_enable_password_auth",
    "ssh_set_root_login",
    "isolate_mesh_ports",
    "unisolate_mesh_ports",
    "firewall_block_public_port",
    "firewall_allow_public_port",
    "firewall_reset_port_guards",
    "enable_dangerous_cmd_guard",
    "disable_dangerous_cmd_guard",
    "fix_path_permission",
    "fix_all_improper_permissions",
    "harden_mysql_secure_file_priv",
    "enable_nginx_access_log",
    "enable_nginx_lite_waf",
    "disable_nginx_lite_waf",
    "allowlist_add_port",
    "allowlist_remove_port",
    "harden_sshd_log_level",
    "vacuum_agent_db",
    "quarantine_file",
    "restore_quarantined_file",
    "terminate_process",
    "uninstall_agent",
    "rescue_add_ssh_key",
    "rescue_remove_ssh_keys",
    "rescue_temp_ssh_password",
    "rescue_revoke_temp_password",
    "disable_cloud_init_authkeys_overwrite",
    "upgrade_os_packages",
];

/// Strictly validate an OS package name (Debian/Ubuntu/Alpine/RPM safe subset).
/// Rejects shell metacharacters, leading dashes (CLI flags), path separators, spaces, and `..`.
pub fn validate_os_package_name(raw: &str) -> Result<String, String> {
    let p = raw.trim();
    if p.is_empty() || p.len() > 64 {
        return Err("软件包名长度需在 1..=64 字符之间".to_string());
    }
    let bytes = p.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(format!("非法软件包名 '{p}'（必须以小写字母或数字开头）"));
    }
    if p.contains("..") {
        return Err(format!("非法软件包名 '{p}'"));
    }
    if !bytes.iter().all(|b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'.' | b'+' | b'-' | b'_')
    }) {
        return Err(format!("软件包名 '{p}' 包含非法字符"));
    }
    Ok(p.to_string())
}

/// Hard-coded anti-lockout & service-continuity boundary for OS package upgrades.
/// Returns `true` (L2 — requires human approval) for kernel, init, libc, PAM, SSH, VPN,
/// firewall, container runtime, database, web server, mail daemon, and app runtime packages.
/// Returns `false` (L1 — eligible for autonomous AI Security Butler patching) for pure
/// userland CLI tools and shared libraries (e.g. curl, openssl, libxml2, brotli, git, sqlite3).
pub fn is_high_impact_os_package(pkg: &str) -> bool {
    let p = pkg.trim().to_ascii_lowercase();
    const HIGH_IMPACT_PREFIXES: &[&str] = &[
        "linux-image",
        "linux-headers",
        "linux-libc",
        "linux-base",
        "grub",
        "initramfs",
        "systemd",
        "udev",
        "libudev",
        "libc6",
        "libc-bin",
        "glibc",
        "dbus",
        "libpam",
        "pam",
        "openssh",
        "ssh",
        "tailscale",
        "wireguard",
        "nftables",
        "iptables",
        "ufw",
        "firewalld",
        "docker",
        "containerd",
        "runc",
        "podman",
        "proxmox",
        "pve-",
        "qemu",
        "lxc",
        "nginx",
        "apache2",
        "httpd",
        "caddy",
        "haproxy",
        "traefik",
        "mariadb",
        "mysql",
        "postgresql",
        "postgres",
        "redis",
        "valkey",
        "mongodb",
        "nodejs",
        "php",
        "postfix",
        "dovecot",
        "exim",
        "bind9",
        "named",
        "samba",
        "nfs-",
        "network-manager",
        "netplan",
        "isc-dhcp",
        "cloud-init",
    ];
    HIGH_IMPACT_PREFIXES
        .iter()
        .any(|prefix| p == *prefix || p.starts_with(prefix))
}

/// Strictly validate a POSIX login username for SSH rescue (rejects spaces, path traversal, shell metachars).
pub fn validate_posix_username(raw: &str) -> Result<String, String> {
    let u = raw.trim();
    if u.is_empty() || u.len() > 32 {
        return Err("用户名长度需在 1..=32 字符之间".to_string());
    }
    let bytes = u.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0] == b'_') {
        return Err("用户名必须以小写字母或下划线开头".to_string());
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
    {
        return Err("用户名仅允许小写字母、数字、下划线与连字符".to_string());
    }
    Ok(u.to_string())
}

/// Strictly validate a single-line OpenSSH public key WITHOUT any leading options (blocks `command=`, `from=`, newlines, etc.).
/// Returns `(canonical_key_type_and_body, sha256_fingerprint)`.
pub fn validate_ssh_public_key_line(raw: &str) -> Result<(String, String), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return Err("SSH 公钥不能为空且长度不能超过 2048 字节".to_string());
    }
    if trimmed.chars().any(|c| c.is_control() || c == '\n' || c == '\r') {
        return Err("SSH 公钥必须为单行，禁止包含换行符或控制字符".to_string());
    }
    let mut parts = trimmed.split_whitespace();
    let algo = parts
        .next()
        .ok_or_else(|| "缺少 SSH 公钥算法标识（例如 ssh-ed25519）".to_string())?;
    if !matches!(
        algo,
        "ssh-ed25519"
            | "ssh-rsa"
            | "ecdsa-sha2-nistp256"
            | "ecdsa-sha2-nistp384"
            | "ecdsa-sha2-nistp521"
            | "sk-ssh-ed25519@openssh.com"
            | "sk-ecdsa-sha2-nistp256@openssh.com"
    ) {
        return Err(format!(
            "不支持或存在前置选项的 SSH 公钥格式 '{algo}'（仅允许纯公钥行，禁止 command= 等选项）"
        ));
    }
    let key_b64 = parts
        .next()
        .ok_or_else(|| "SSH 公钥缺少 Base64 密钥主体".to_string())?;
    if key_b64.len() < 40 || key_b64.len() > 1600 {
        return Err("SSH 公钥 Base64 主体长度异常".to_string());
    }
    use base64::Engine as _;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(key_b64)
        .map_err(|_| "SSH 公钥 Base64 解码失败，请确认复制了完整公钥".to_string())?;
    if decoded.len() < 24 {
        return Err("SSH 公钥二进制主体过短".to_string());
    }
    // Check OpenSSH wire format prefix length matches declared algo name
    if decoded.len() >= 4 {
        let algo_len = u32::from_be_bytes([decoded[0], decoded[1], decoded[2], decoded[3]]) as usize;
        if decoded.len() < 4 + algo_len || &decoded[4..4 + algo_len] != algo.as_bytes() {
            return Err("SSH 公钥内部算法头与声明的算法不匹配".to_string());
        }
    }
    let digest = Sha256::digest(&decoded);
    let fp = format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest)
    );
    Ok((format!("{algo} {key_b64}"), fp))
}

/// Pure-Rust POSIX SHA-512 crypt (`$6$...`) per Ulrich Drepper's specification, compatible with Linux `chpasswd -e`.
/// Plaintext passwords are NEVER stored in commands/logs; only this salted `$6$` hash is transmitted inside signed commands.
pub fn sha512_crypt_hash(password: &[u8], salt_raw: &str) -> Result<String, String> {
    use sha2::Sha512;
    const B64_CRYPT: &[u8; 64] =
        b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

    let salt_bytes: Vec<u8> = salt_raw
        .bytes()
        .take(16)
        .filter(|b| B64_CRYPT.contains(b))
        .collect();
    if salt_bytes.is_empty() {
        return Err("invalid sha512-crypt salt".to_string());
    }
    let salt_str = String::from_utf8(salt_bytes.clone()).map_err(|e| e.to_string())?;
    let rounds: usize = 5000;

    // 1-8: Digest B = SHA512(password + salt + password)
    let mut b_ctx = Sha512::new();
    b_ctx.update(password);
    b_ctx.update(&salt_bytes);
    b_ctx.update(password);
    let digest_b = b_ctx.finalize();

    // 1-12: Digest A
    let mut a_ctx = Sha512::new();
    a_ctx.update(password);
    a_ctx.update(&salt_bytes);
    let mut rem = password.len();
    while rem >= 64 {
        a_ctx.update(digest_b);
        rem -= 64;
    }
    if rem > 0 {
        a_ctx.update(&digest_b[..rem]);
    }
    let mut n = password.len();
    while n > 0 {
        if (n & 1) != 0 {
            a_ctx.update(digest_b);
        } else {
            a_ctx.update(password);
        }
        n >>= 1;
    }
    let mut digest_c = a_ctx.finalize();

    // 13-16: Digest DP -> sequence P
    let mut dp_ctx = Sha512::new();
    for _ in 0..password.len() {
        dp_ctx.update(password);
    }
    let digest_dp = dp_ctx.finalize();
    let mut seq_p = Vec::with_capacity(password.len());
    let mut rem_p = password.len();
    while rem_p >= 64 {
        seq_p.extend_from_slice(&digest_dp);
        rem_p -= 64;
    }
    if rem_p > 0 {
        seq_p.extend_from_slice(&digest_dp[..rem_p]);
    }

    // 17-20: Digest DS -> sequence S
    let mut ds_ctx = Sha512::new();
    let s_iters = 16usize + usize::from(digest_c[0]);
    for _ in 0..s_iters {
        ds_ctx.update(&salt_bytes);
    }
    let digest_ds = ds_ctx.finalize();
    let mut seq_s = Vec::with_capacity(salt_bytes.len());
    let mut rem_s = salt_bytes.len();
    while rem_s >= 64 {
        seq_s.extend_from_slice(&digest_ds);
        rem_s -= 64;
    }
    if rem_s > 0 {
        seq_s.extend_from_slice(&digest_ds[..rem_s]);
    }

    // 21: 5000 stretching rounds
    for i in 0..rounds {
        let mut r_ctx = Sha512::new();
        if (i & 1) != 0 {
            r_ctx.update(&seq_p);
        } else {
            r_ctx.update(digest_c);
        }
        if i % 3 != 0 {
            r_ctx.update(&seq_s);
        }
        if i % 7 != 0 {
            r_ctx.update(&seq_p);
        }
        if (i & 1) != 0 {
            r_ctx.update(digest_c);
        } else {
            r_ctx.update(&seq_p);
        }
        digest_c = r_ctx.finalize();
    }

    let mut encoded = String::with_capacity(86);
    let mut push_group = |b2: u8, b1: u8, b0: u8, count: usize| {
        let mut w = (u32::from(b2) << 16) | (u32::from(b1) << 8) | u32::from(b0);
        for _ in 0..count {
            encoded.push(B64_CRYPT[(w & 0x3f) as usize] as char);
            w >>= 6;
        }
    };
    let d = &digest_c;
    push_group(d[0], d[21], d[42], 4);
    push_group(d[22], d[43], d[1], 4);
    push_group(d[44], d[2], d[23], 4);
    push_group(d[3], d[24], d[45], 4);
    push_group(d[25], d[46], d[4], 4);
    push_group(d[47], d[5], d[26], 4);
    push_group(d[6], d[27], d[48], 4);
    push_group(d[28], d[49], d[7], 4);
    push_group(d[50], d[8], d[29], 4);
    push_group(d[9], d[30], d[51], 4);
    push_group(d[31], d[52], d[10], 4);
    push_group(d[53], d[11], d[32], 4);
    push_group(d[12], d[33], d[54], 4);
    push_group(d[34], d[55], d[13], 4);
    push_group(d[56], d[14], d[35], 4);
    push_group(d[15], d[36], d[57], 4);
    push_group(d[37], d[58], d[16], 4);
    push_group(d[59], d[17], d[38], 4);
    push_group(d[18], d[39], d[60], 4);
    push_group(d[40], d[61], d[19], 4);
    push_group(d[62], d[20], d[41], 4);
    push_group(0, 0, d[63], 2);

    Ok(format!("$6${salt_str}${encoded}"))
}

pub fn validate_sha512_crypt_hash(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with("$6$") || trimmed.len() < 95 || trimmed.len() > 140 {
        return Err("password_crypt 必须是合法的 Linux $6$ SHA-512 哈希".to_string());
    }
    let parts: Vec<&str> = trimmed.split('$').collect();
    if parts.len() != 4 || !parts[0].is_empty() || parts[1] != "6" {
        return Err("password_crypt 格式不合法".to_string());
    }
    let valid_chars = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'/')
    };
    if !valid_chars(parts[2]) || parts[2].len() > 16 || parts[3].len() != 86 || !valid_chars(parts[3])
    {
        return Err("password_crypt 盐值或摘要字符不合法".to_string());
    }
    Ok(())
}

/// Anti-lockout critical process protection shared by Panel validation and Agent execution.
/// Returns `Some(reason)` if terminating the process could brick the host or lock out SSH/Panel/Agent.
pub fn is_protected_system_process(
    pid: u32,
    ppid: u32,
    name: &str,
    exe: &str,
) -> Option<&'static str> {
    if pid <= 2 {
        return Some("系统内核/初始化核心进程（PID <= 2）受保护");
    }
    if ppid == 2 {
        return Some("Linux 内核线程（kthreadd 子进程）不可终止");
    }
    let n = name.trim().to_ascii_lowercase();
    let exe_base = exe
        .trim()
        .trim_end_matches(" (deleted)")
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();

    for cand in [n.as_str(), exe_base.as_str()] {
        if cand.is_empty() {
            continue;
        }
        if matches!(
            cand,
            "systemd"
                | "init"
                | "kthreadd"
                | "sshd"
                | "tailscaled"
                | "vps-sentinel"
                | "vps-sentinel-panel"
                | "liteguard-agent"
                | "liteguard-panel"
                | "systemd-journald"
                | "systemd-udevd"
                | "systemd-networkd"
                | "systemd-resolved"
                | "systemd-logind"
                | "dbus-daemon"
                | "dbus-broker"
                | "networkmanager"
                | "dhclient"
                | "dhcpcd"
                | "dockerd"
                | "containerd"
                | "rsyslogd"
                | "cron"
                | "crond"
                | "nft"
                | "iptables"
        ) || cand.starts_with("sshd:")
            || cand.starts_with("vps-sentinel")
            || cand.starts_with("liteguard-")
        {
            return Some("防失联核心系统/SSH/组网/安全守护进程受保护，禁止远程结束");
        }
    }
    None
}

/// Classify whether a remote command is L2 high-risk (requires recent password/TOTP reauth)
/// vs L1 low-risk reversible hygiene (can be executed with one-click approval in active admin session).
pub fn is_high_risk_remote_command(command_type: &str, args: &Value) -> bool {
    match command_type.trim().to_ascii_lowercase().as_str() {
        "run_checks" | "inspect_forensics" => false,
        "remediate_risk" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            if action == "upgrade_os_packages" {
                let Some(pkgs) = args.get("packages").and_then(Value::as_array) else {
                    return true;
                };
                if pkgs.is_empty() || pkgs.len() > 10 {
                    return true;
                }
                return pkgs.iter().any(|v| {
                    let Some(name) = v.as_str() else {
                        return true;
                    };
                    validate_os_package_name(name).is_err() || is_high_impact_os_package(name)
                });
            }
            !matches!(
                action.as_str(),
                "allowlist_add_port"
                    | "allowlist_remove_port"
                    | "fix_path_permission"
                    | "fix_all_improper_permissions"
                    | "fix_ssh_key_permissions"
                    | "harden_sshd_log_level"
                    | "vacuum_agent_db"
                    | "enable_dangerous_cmd_guard"
                    | "enable_nginx_access_log"
                    | "harden_mysql_secure_file_priv"
                    | "quarantine_file"
                    | "restore_quarantined_file"
                    | "disable_cloud_init_authkeys_overwrite"
            )
        }
        _ => true,
    }
}
pub const MESH_ISOLATE_EXCLUDED_PORTS: &[u16] = &[22, 80, 443, 8858, 10144, 41641];

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlPolicyBody {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_window_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_max_failures: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_ban_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_probe_block_threshold: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_exploit_block_threshold: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checks_interval_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_response_enabled: Option<bool>,
}

impl ControlPolicyBody {
    pub fn validate(&self) -> Result<(), String> {
        if let Some(v) = self.ssh_window_seconds {
            if !(60..=3600).contains(&v) {
                return Err("ssh_window_seconds must stay in 60..=3600".to_string());
            }
        }
        if let Some(v) = self.ssh_max_failures {
            if !(3..=1000).contains(&v) {
                return Err("ssh_max_failures must stay in 3..=1000".to_string());
            }
        }
        if let Some(v) = self.ssh_ban_seconds {
            if !(60..=MAX_REMOTE_BAN_SECONDS).contains(&v) {
                return Err("ssh_ban_seconds must stay in 60..=86400".to_string());
            }
        }
        if let Some(v) = self.web_probe_block_threshold {
            if !(3..=500).contains(&v) {
                return Err("web_probe_block_threshold must stay in 3..=500".to_string());
            }
        }
        if let Some(v) = self.web_exploit_block_threshold {
            if !(1..=100).contains(&v) {
                return Err("web_exploit_block_threshold must stay in 1..=100".to_string());
            }
        }
        if let Some(v) = self.heartbeat_seconds {
            if !(15..=600).contains(&v) {
                return Err("heartbeat_seconds must stay in 15..=600".to_string());
            }
        }
        if let Some(v) = self.checks_interval_seconds {
            if !(300..=604_800).contains(&v) {
                return Err("checks_interval_seconds must stay in 300..=604800".to_string());
            }
        }
        Ok(())
    }

    pub fn canonical_digest(&self) -> String {
        let val = serde_json::to_value(self).unwrap_or(Value::Null);
        let canonical = canonical_json_string(&val);
        sha256_hex(canonical.as_bytes())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectivePolicy {
    pub ssh_window_seconds: u64,
    pub ssh_max_failures: usize,
    pub ssh_ban_seconds: u64,
    pub web_probe_block_threshold: usize,
    pub web_exploit_block_threshold: usize,
    pub heartbeat_seconds: u64,
    pub checks_interval_seconds: u64,
    pub active_response_enabled: bool,
}

impl Default for EffectivePolicy {
    fn default() -> Self {
        Self {
            ssh_window_seconds: 300,
            ssh_max_failures: 10,
            ssh_ban_seconds: 900,
            web_probe_block_threshold: 25,
            web_exploit_block_threshold: 5,
            heartbeat_seconds: 60,
            checks_interval_seconds: 86_400,
            active_response_enabled: true,
        }
    }
}

impl EffectivePolicy {
    pub fn from_config(cfg: &SentinelConfig) -> Self {
        Self {
            ssh_window_seconds: cfg.ssh.failed_login_window_seconds.clamp(60, 3600),
            ssh_max_failures: cfg
                .active_response
                .ssh_failed_login_block_threshold
                .clamp(3, 1000),
            ssh_ban_seconds: cfg
                .active_response
                .block_ttl_seconds
                .clamp(60, MAX_REMOTE_BAN_SECONDS),
            web_probe_block_threshold: cfg.active_response.web_probe_block_threshold.clamp(3, 500),
            web_exploit_block_threshold: cfg
                .active_response
                .web_exploit_block_threshold
                .clamp(1, 100),
            heartbeat_seconds: cfg.panel.push_interval_seconds.clamp(15, 600),
            checks_interval_seconds: 86_400,
            active_response_enabled: cfg.active_response.enabled,
        }
    }

    pub fn canonical_digest(&self) -> String {
        let val = serde_json::to_value(self).unwrap_or(Value::Null);
        sha256_hex(canonical_json_string(&val).as_bytes())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LocalSafetyFloor {
    pub min_ssh_ban_seconds: u64,
    pub max_ssh_ban_seconds: u64,
    pub min_ssh_max_failures: usize,
    pub max_ssh_max_failures: usize,
    pub require_active_response: bool,
}

impl Default for LocalSafetyFloor {
    fn default() -> Self {
        Self {
            min_ssh_ban_seconds: 60,
            max_ssh_ban_seconds: MAX_REMOTE_BAN_SECONDS,
            min_ssh_max_failures: 3,
            max_ssh_max_failures: 1000,
            require_active_response: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyFieldDiff {
    pub field: String,
    pub before: String,
    pub after: String,
}

/// Merge global -> group -> node overlays and clamp against the non-overridable local floor.
pub fn resolve_layered_policy(
    base: &EffectivePolicy,
    global: Option<&ControlPolicyBody>,
    group: Option<&ControlPolicyBody>,
    node: Option<&ControlPolicyBody>,
    floor: &LocalSafetyFloor,
) -> (EffectivePolicy, Vec<String>) {
    let mut out = base.clone();
    let mut notes = Vec::new();

    for overlay in [global, group, node].into_iter().flatten() {
        if let Some(v) = overlay.ssh_window_seconds {
            out.ssh_window_seconds = v.clamp(60, 3600);
        }
        if let Some(v) = overlay.ssh_max_failures {
            out.ssh_max_failures = v.clamp(3, 1000);
        }
        if let Some(v) = overlay.ssh_ban_seconds {
            out.ssh_ban_seconds = v.clamp(60, MAX_REMOTE_BAN_SECONDS);
        }
        if let Some(v) = overlay.web_probe_block_threshold {
            out.web_probe_block_threshold = v.clamp(3, 500);
        }
        if let Some(v) = overlay.web_exploit_block_threshold {
            out.web_exploit_block_threshold = v.clamp(1, 100);
        }
        if let Some(v) = overlay.heartbeat_seconds {
            out.heartbeat_seconds = v.clamp(15, 600);
        }
        if let Some(v) = overlay.checks_interval_seconds {
            out.checks_interval_seconds = v.clamp(300, 604_800);
        }
        if let Some(v) = overlay.active_response_enabled {
            out.active_response_enabled = v;
        }
    }

    let clamped_ban = out.ssh_ban_seconds.clamp(
        floor.min_ssh_ban_seconds.max(60),
        floor.max_ssh_ban_seconds.min(MAX_REMOTE_BAN_SECONDS),
    );
    if clamped_ban != out.ssh_ban_seconds {
        notes.push(format!(
            "ssh_ban_seconds clamped from {} to local floor {clamped_ban}",
            out.ssh_ban_seconds
        ));
        out.ssh_ban_seconds = clamped_ban;
    }

    let clamped_fail = out.ssh_max_failures.clamp(
        floor.min_ssh_max_failures.max(3),
        floor.max_ssh_max_failures.min(1000),
    );
    if clamped_fail != out.ssh_max_failures {
        notes.push(format!(
            "ssh_max_failures clamped from {} to local floor {clamped_fail}",
            out.ssh_max_failures
        ));
        out.ssh_max_failures = clamped_fail;
    }

    if floor.require_active_response && !out.active_response_enabled {
        notes.push("active_response_enabled preserved=true by local safety floor".to_string());
        out.active_response_enabled = true;
    }

    (out, notes)
}

pub fn diff_effective_policies(
    before: &EffectivePolicy,
    after: &EffectivePolicy,
) -> Vec<PolicyFieldDiff> {
    let pairs = [
        (
            "ssh_window_seconds",
            before.ssh_window_seconds.to_string(),
            after.ssh_window_seconds.to_string(),
        ),
        (
            "ssh_max_failures",
            before.ssh_max_failures.to_string(),
            after.ssh_max_failures.to_string(),
        ),
        (
            "ssh_ban_seconds",
            before.ssh_ban_seconds.to_string(),
            after.ssh_ban_seconds.to_string(),
        ),
        (
            "web_probe_block_threshold",
            before.web_probe_block_threshold.to_string(),
            after.web_probe_block_threshold.to_string(),
        ),
        (
            "web_exploit_block_threshold",
            before.web_exploit_block_threshold.to_string(),
            after.web_exploit_block_threshold.to_string(),
        ),
        (
            "heartbeat_seconds",
            before.heartbeat_seconds.to_string(),
            after.heartbeat_seconds.to_string(),
        ),
        (
            "checks_interval_seconds",
            before.checks_interval_seconds.to_string(),
            after.checks_interval_seconds.to_string(),
        ),
        (
            "active_response_enabled",
            before.active_response_enabled.to_string(),
            after.active_response_enabled.to_string(),
        ),
    ];
    pairs
        .into_iter()
        .filter(|(_, a, b)| a != b)
        .map(|(field, a, b)| PolicyFieldDiff {
            field: field.to_string(),
            before: a,
            after: b,
        })
        .collect()
}

pub fn render_policy_toml_snippet(policy: &EffectivePolicy) -> String {
    format!(
        "[ssh]\nbruteforce_window_seconds = {}\n\n[active_response]\nenabled = {}\nblock_ttl_seconds = {}\nssh_failed_login_block_threshold = {}\nweb_probe_block_threshold = {}\nweb_exploit_block_threshold = {}\n\n[panel]\npush_interval_seconds = {}\n",
        policy.ssh_window_seconds,
        policy.active_response_enabled,
        policy.ssh_ban_seconds,
        policy.ssh_max_failures,
        policy.web_probe_block_threshold,
        policy.web_exploit_block_threshold,
        policy.heartbeat_seconds
    )
}

pub fn apply_effective_policy_to_config(
    cfg: &mut SentinelConfig,
    overlay: &ControlPolicyBody,
    floor: &LocalSafetyFloor,
) -> Result<(EffectivePolicy, Vec<String>), String> {
    overlay.validate()?;
    let current = EffectivePolicy::from_config(cfg);
    let (resolved, notes) = resolve_layered_policy(&current, Some(overlay), None, None, floor);
    cfg.ssh.failed_login_window_seconds = resolved.ssh_window_seconds;
    cfg.active_response.enabled = resolved.active_response_enabled;
    cfg.active_response.block_ttl_seconds = resolved.ssh_ban_seconds;
    cfg.active_response.ssh_failed_login_block_threshold = resolved.ssh_max_failures;
    cfg.active_response.web_probe_block_threshold = resolved.web_probe_block_threshold;
    cfg.active_response.web_exploit_block_threshold = resolved.web_exploit_block_threshold;
    cfg.panel.push_interval_seconds = resolved.heartbeat_seconds;
    Ok((resolved, notes))
}

#[derive(Debug, Clone)]
pub struct SignedCommandEnvelope<'a> {
    pub command_id: &'a str,
    pub node_id: &'a str,
    pub command_type: &'a str,
    pub args_canonical_json: &'a str,
    pub idempotency_key: &'a str,
    pub expires_at_rfc3339: &'a str,
}

pub fn command_signing_bytes(env: &SignedCommandEnvelope<'_>) -> Vec<u8> {
    format!(
        "liteguard-cmd-v2\n{}\n{}\n{}\n{}\n{}\n{}",
        env.command_id,
        env.node_id,
        env.command_type,
        env.args_canonical_json,
        env.idempotency_key,
        env.expires_at_rfc3339
    )
    .into_bytes()
}

pub fn generate_ed25519_keypair() -> SentinelResult<(Vec<u8>, String)> {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| SentinelError::Config("failed to generate Ed25519 keypair".to_string()))?;
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| SentinelError::Config("invalid generated Ed25519 keypair".to_string()))?;
    Ok((
        pkcs8.as_ref().to_vec(),
        hex_encode(keypair.public_key().as_ref()),
    ))
}

pub fn ed25519_public_hex_from_pkcs8(pkcs8: &[u8]) -> SentinelResult<String> {
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8)
        .map_err(|_| SentinelError::Config("invalid Ed25519 PKCS#8 key".to_string()))?;
    Ok(hex_encode(keypair.public_key().as_ref()))
}

#[derive(Debug, Clone)]
pub struct SignedReleaseEnvelope<'a> {
    pub os: &'a str,
    pub arch: &'a str,
    pub version: &'a str,
    pub sha256: &'a str,
    pub size_bytes: u64,
}

pub fn release_signing_bytes(env: &SignedReleaseEnvelope<'_>) -> Vec<u8> {
    format!(
        "liteguard-release-v1\n{}\n{}\n{}\n{}\n{}",
        env.os.trim().to_ascii_lowercase(),
        env.arch.trim().to_ascii_lowercase(),
        env.version.trim(),
        env.sha256.trim().to_ascii_lowercase(),
        env.size_bytes
    )
    .into_bytes()
}

pub(crate) fn sign_ed25519_bytes(pkcs8: &[u8], payload: &[u8]) -> SentinelResult<String> {
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8)
        .map_err(|_| SentinelError::Config("invalid Ed25519 PKCS#8 signing key".to_string()))?;
    let sig = keypair.sign(payload);
    Ok(hex_encode(sig.as_ref()))
}

pub(crate) fn verify_ed25519_bytes(public_key_hex: &str, payload: &[u8], sig_hex: &str) -> bool {
    let Some(pub_bytes) = hex_decode(public_key_hex.trim()) else {
        return false;
    };
    let Some(sig_bytes) = hex_decode(sig_hex.trim()) else {
        return false;
    };
    let verifier = UnparsedPublicKey::new(&ED25519, &pub_bytes);
    verifier.verify(payload, &sig_bytes).is_ok()
}

pub fn sign_command_ed25519(
    pkcs8: &[u8],
    env: &SignedCommandEnvelope<'_>,
) -> SentinelResult<String> {
    sign_ed25519_bytes(pkcs8, &command_signing_bytes(env))
}

pub fn verify_command_ed25519(
    public_key_hex: &str,
    env: &SignedCommandEnvelope<'_>,
    sig_hex: &str,
) -> bool {
    verify_ed25519_bytes(public_key_hex, &command_signing_bytes(env), sig_hex)
}

pub fn sign_release_ed25519(
    pkcs8: &[u8],
    env: &SignedReleaseEnvelope<'_>,
) -> SentinelResult<String> {
    sign_ed25519_bytes(pkcs8, &release_signing_bytes(env))
}

pub fn verify_release_ed25519(
    public_key_hex: &str,
    env: &SignedReleaseEnvelope<'_>,
    sig_hex: &str,
) -> bool {
    verify_ed25519_bytes(public_key_hex, &release_signing_bytes(env), sig_hex)
}

pub fn canonical_json_string(val: &Value) -> String {
    match val {
        Value::Object(map) => {
            let sorted: BTreeMap<&str, &Value> = map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            let mut out = String::from("{");
            for (i, (k, v)) in sorted.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let k_json = serde_json::to_string(k).unwrap_or_else(|_| "\"\"".to_string());
                out.push_str(&k_json);
                out.push(':');
                out.push_str(&canonical_json_string(v));
            }
            out.push('}');
            out
        }
        Value::Array(arr) => {
            let mut out = String::from("[");
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&canonical_json_string(item));
            }
            out.push(']');
            out
        }
        _ => serde_json::to_string(val).unwrap_or_else(|_| "null".to_string()),
    }
}

pub fn is_public_unicast_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_loopback()
                && !v4.is_private()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_multicast()
                && !v4.is_unspecified()
                && !is_cgnat_v4(v4)
                && v4.octets()[0] != 0
        }
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_public_unicast_ip(IpAddr::V4(mapped_v4));
            }
            let seg = v6.segments();
            let is_doc_v6 = seg[0] == 0x2001 && seg[1] == 0x0db8;
            let is_teredo_v6 = seg[0] == 0x2001 && seg[1] == 0x0000;
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && (seg[0] & 0xfe00) != 0xfc00
                && (seg[0] & 0xffc0) != 0xfe80
                && !is_doc_v6
                && !is_teredo_v6
        }
    }
}

fn is_cgnat_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 100 && (o[1] & 0b1100_0000) == 0b0100_0000
}

fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        other => other,
    }
}

pub fn ip_matches_cidr_list(ip: IpAddr, patterns: &[String]) -> bool {
    let norm_ip = canonicalize_ip(ip);
    patterns.iter().any(|pat| ip_matches_pattern(norm_ip, pat))
}

fn ip_matches_pattern(ip: IpAddr, pattern: &str) -> bool {
    let pattern = pattern.trim();
    if pattern.is_empty() {
        return false;
    }
    if let Some((net_s, prefix_s)) = pattern.split_once('/') {
        let Ok(net_raw) = net_s.parse::<IpAddr>() else {
            return false;
        };
        let net = canonicalize_ip(net_raw);
        let Ok(prefix) = prefix_s.parse::<u8>() else {
            return false;
        };
        return match (ip, net) {
            (IpAddr::V4(a), IpAddr::V4(b)) if prefix <= 32 => {
                let mask = if prefix == 0 {
                    0u32
                } else {
                    u32::MAX << (32 - prefix)
                };
                (u32::from(a) & mask) == (u32::from(b) & mask)
            }
            (IpAddr::V6(a), IpAddr::V6(b)) if prefix <= 128 => {
                let mask = if prefix == 0 {
                    0u128
                } else {
                    u128::MAX << (128 - prefix)
                };
                (u128::from(a) & mask) == (u128::from(b) & mask)
            }
            _ => false,
        };
    }
    pattern.parse::<IpAddr>().map(canonicalize_ip) == Ok(ip)
}

pub fn validate_remote_command(
    command_type: &str,
    args: &Value,
    rescue_cidrs: &[String],
    max_ban_seconds: u64,
) -> Result<(), String> {
    let cmd = command_type.trim();
    if !ALLOWED_REMOTE_COMMANDS.contains(&cmd) {
        return Err(format!("unsupported command_type: {cmd}"));
    }
    match cmd {
        "temp_ban_ip" | "contain_ip" => {
            if args.get("permanent").and_then(Value::as_bool) == Some(true) {
                return Err("permanent remote bans are strictly forbidden".to_string());
            }
            let ip_str = args
                .get("ip")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("{cmd} requires a single ip string"))?;
            if ip_str.contains('/') {
                return Err("CIDR/range bans are forbidden over remote control".to_string());
            }
            let ip: IpAddr = ip_str
                .parse()
                .map_err(|_| format!("{cmd} invalid IPv4/IPv6 address"))?;
            let allow_mesh = cmd == "contain_ip"
                || args.get("allow_mesh").and_then(Value::as_bool) == Some(true);
            let is_allowed_target =
                is_public_unicast_ip(ip) || (allow_mesh && is_tailscale_or_mesh_ip(ip));
            if !is_allowed_target {
                return Err(format!(
                    "target IP {ip} is non-public/loopback/protected and cannot be banned"
                ));
            }
            if ip_matches_cidr_list(ip, rescue_cidrs) {
                return Err(format!(
                    "target IP {ip} matches local rescue/allowlist veto boundary"
                ));
            }
            let ttl = args
                .get("ttl_seconds")
                .and_then(Value::as_u64)
                .unwrap_or(900);
            let effective_cap = max_ban_seconds.clamp(60, MAX_REMOTE_BAN_SECONDS);
            if ttl < 60 || ttl > effective_cap {
                return Err(format!(
                    "ttl_seconds={ttl} violates bounded temporary ban window 60..={effective_cap}"
                ));
            }
            Ok(())
        }
        "unban_ip" => {
            let ip_str = args
                .get("ip")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "unban_ip requires a single ip string".to_string())?;
            ip_str
                .parse::<IpAddr>()
                .map_err(|_| "unban_ip invalid IPv4/IPv6 address".to_string())?;
            Ok(())
        }
        "apply_policy" => Ok(()),
        "run_checks" => Ok(()),
        "remediate_risk" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "remediate_risk requires an allowlisted action".to_string())?;
            if !ALLOWED_REMEDIATION_ACTIONS.contains(&action) {
                return Err(format!(
                    "remediate_risk action '{action}' is not allowlisted"
                ));
            }
            if action == "isolate_mesh_ports" {
                if let Some(ports_arr) = args.get("ports").and_then(Value::as_array) {
                    if ports_arr.len() > 32 {
                        return Err("remediate_risk ports list exceeds max 32 entries".to_string());
                    }
                    for p in ports_arr {
                        let Some(port) = p.as_u64().and_then(|v| u16::try_from(v).ok()) else {
                            return Err("remediate_risk ports must contain valid u16 port numbers"
                                .to_string());
                        };
                        if port == 0 || MESH_ISOLATE_EXCLUDED_PORTS.contains(&port) {
                            return Err(format!(
                                "port {port} is anti-lockout protected and cannot be isolated"
                            ));
                        }
                    }
                }
            }
            if action == "ssh_set_root_login" {
                let mode = args
                    .get("mode")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                if !matches!(mode, "prohibit-password" | "no" | "yes") {
                    return Err(
                        "ssh_set_root_login requires mode in prohibit-password|no|yes".to_string(),
                    );
                }
            }
            if matches!(
                action,
                "firewall_block_public_port" | "firewall_allow_public_port"
            ) {
                let Some(port) = args
                    .get("port")
                    .and_then(Value::as_u64)
                    .and_then(|v| u16::try_from(v).ok())
                    .filter(|p| *p > 0)
                else {
                    return Err(format!("{action} requires valid port 1..=65535"));
                };
                let proto = args
                    .get("protocol")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_ascii_lowercase())
                    .unwrap_or_else(|| "tcp".to_string());
                if !matches!(proto.as_str(), "tcp" | "udp") {
                    return Err(format!("{action} requires protocol tcp or udp"));
                }
                if action == "firewall_block_public_port"
                    && matches!(port, 22 | 8858 | 10144 | 41641)
                {
                    return Err(format!(
                        "port {port} is anti-lockout protected and cannot be blocked"
                    ));
                }
            }
            if action == "fix_path_permission" {
                let path = args
                    .get("path")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                if !path.starts_with('/') || path.contains("..") || path.len() > 256 {
                    return Err(
                        "fix_path_permission requires a clean absolute path without '..'"
                            .to_string(),
                    );
                }
                let mode = args
                    .get("mode")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                if !matches!(
                    mode,
                    "0440" | "0600" | "0640" | "0644" | "0700" | "0750" | "0755" | "1777"
                ) {
                    return Err(
                        "fix_path_permission mode must be one of 0440/0600/0640/0644/0700/0750/0755/1777"
                            .to_string(),
                    );
                }
            }
            if matches!(action, "allowlist_add_port" | "allowlist_remove_port") {
                let valid_port = args
                    .get("port")
                    .and_then(Value::as_u64)
                    .and_then(|v| u16::try_from(v).ok())
                    .filter(|p| *p > 0)
                    .is_some();
                if !valid_port {
                    return Err(format!("{action} requires valid port 1..=65535"));
                }
            }
            if action == "quarantine_file" {
                let path = args
                    .get("path")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                if !path.starts_with('/')
                    || path.contains("..")
                    || path.len() > 512
                    || crate::knowledge_pack::is_forbidden_quarantine_path(path)
                {
                    return Err(
                        "quarantine_file requires a safe non-system absolute path".to_string(),
                    );
                }
            }
            if action == "restore_quarantined_file" {
                let entry_id = args
                    .get("entry_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                if entry_id.is_empty()
                    || entry_id.len() > 64
                    || !entry_id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                {
                    return Err(
                        "restore_quarantined_file requires a valid entry_id".to_string(),
                    );
                }
            }
            if action == "terminate_process" {
                let Some(pid) = args
                    .get("pid")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok())
                    .filter(|p| *p >= 3 && *p <= 4_194_304)
                else {
                    return Err("terminate_process requires valid pid in 3..=4194304".to_string());
                };
                let signal = args
                    .get("signal")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_ascii_uppercase())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "TERM".to_string());
                if !matches!(signal.as_str(), "TERM" | "KILL") {
                    return Err("terminate_process signal must be TERM or KILL".to_string());
                }
                if let Some(exp_name) = args
                    .get("expected_name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if exp_name.len() > 96 {
                        return Err("terminate_process expected_name too long".to_string());
                    }
                    if let Some(reason) = is_protected_system_process(pid, 1, exp_name, "") {
                        return Err(format!("refused terminate_process on '{exp_name}': {reason}"));
                    }
                }
            }
            if action == "rescue_add_ssh_key" {
                let key = args
                    .get("public_key")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                validate_ssh_public_key_line(key)?;
                let user = args
                    .get("username")
                    .and_then(Value::as_str)
                    .unwrap_or("root");
                validate_posix_username(user)?;
                if let Some(ttl) = args.get("ttl_minutes").and_then(Value::as_u64) {
                    if ttl != 0 && !(5..=10_080).contains(&ttl) {
                        return Err(
                            "rescue_add_ssh_key ttl_minutes 需为 0（永久）或 5..=10080 分钟"
                                .to_string(),
                        );
                    }
                }
            }
            if action == "rescue_remove_ssh_keys" {
                if let Some(user) = args.get("username").and_then(Value::as_str) {
                    if !user.trim().is_empty() {
                        validate_posix_username(user)?;
                    }
                }
            }
            if action == "rescue_temp_ssh_password" {
                let user = args
                    .get("username")
                    .and_then(Value::as_str)
                    .unwrap_or("root");
                validate_posix_username(user)?;
                let crypt_hash = args
                    .get("password_crypt")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                validate_sha512_crypt_hash(crypt_hash)?;
                let ttl = args
                    .get("ttl_minutes")
                    .and_then(Value::as_u64)
                    .unwrap_or(15);
                if !(5..=60).contains(&ttl) {
                    return Err("rescue_temp_ssh_password ttl_minutes 必须在 5..=60 分钟内".to_string());
                }
            }
            if action == "rescue_revoke_temp_password" || action == "disable_cloud_init_authkeys_overwrite" {
                // No extra dangerous args accepted
            }
            if action == "upgrade_os_packages" {
                let Some(pkgs) = args.get("packages").and_then(Value::as_array) else {
                    return Err("upgrade_os_packages 必须提供 packages 软件包名数组".to_string());
                };
                if pkgs.is_empty() || pkgs.len() > 20 {
                    return Err("upgrade_os_packages 单次仅允许升级 1..=20 个软件包".to_string());
                }
                for item in pkgs {
                    let Some(name) = item.as_str() else {
                        return Err("upgrade_os_packages packages 元素必须为字符串".to_string());
                    };
                    validate_os_package_name(name)?;
                }
            }
            Ok(())
        }
        "upgrade_agent" => validate_upgrade_agent_args(args),
        "inspect_forensics" => validate_inspect_forensics_args(args),
        _ => Err(format!("unsupported command_type: {cmd}")),
    }
}

fn normalize_forensic_lexical_path(raw: &str) -> Option<String> {
    let normalized_slashes = raw.trim().replace('\\', "/");
    if normalized_slashes.is_empty() || normalized_slashes.len() > 512 {
        return None;
    }
    let lowered = normalized_slashes.to_ascii_lowercase();
    let (prefix, rest) = if let Some(r) = lowered.strip_prefix('/') {
        ("/", r)
    } else if cfg!(windows)
        && lowered.len() >= 3
        && lowered.as_bytes()[0].is_ascii_alphabetic()
        && lowered.as_bytes()[1] == b':'
        && lowered.as_bytes()[2] == b'/'
    {
        (&lowered[..3], &lowered[3..])
    } else {
        return None;
    };
    let mut parts: Vec<&str> = Vec::new();
    for seg in rest.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Some(prefix.to_string());
    }
    Some(format!("{prefix}{}", parts.join("/")))
}

pub fn is_forbidden_forensic_file_path(raw: &str) -> bool {
    let Some(clean) = normalize_forensic_lexical_path(raw) else {
        return true;
    };
    let fname = clean.rsplit('/').next().unwrap_or("");
    if matches!(
        clean.as_str(),
        "/etc/shadow"
            | "/etc/gshadow"
            | "/etc/shadow-"
            | "/etc/gshadow-"
            | "/etc/sudoers"
            | "/etc/master.passwd"
    ) {
        return true;
    }
    if clean.starts_with("/etc/sudoers.d/")
        || clean == "/etc/sudoers.d"
        || clean.starts_with("/etc/vps-sentinel/")
        || clean == "/etc/vps-sentinel"
        || clean.starts_with("/etc/liteguard-agent/")
        || clean == "/etc/liteguard-agent"
        || clean.starts_with("/etc/liteguard-panel/")
        || clean == "/etc/liteguard-panel"
        || (clean.starts_with("/proc/") && (fname == "environ" || fname == "mem" || fname == "maps"))
    {
        return true;
    }
    if clean.contains("/.ssh/")
        || clean.ends_with("/.ssh")
        || clean.contains("/.gnupg/")
        || clean.contains("/.aws/")
        || clean.contains("/.kube/")
        || clean.contains("panel-credentials")
        || clean.contains("control-auth")
        || clean.contains("master.key")
    {
        return true;
    }
    fname == ".env"
        || fname.ends_with(".env")
        || fname.starts_with(".env.")
        || fname.ends_with(".key")
        || fname.ends_with(".p12")
        || fname.ends_with(".pfx")
        || fname.ends_with(".jks")
        || fname.ends_with(".db")
        || fname.ends_with(".sqlite")
        || fname.starts_with("id_rsa")
        || fname.starts_with("id_ed25519")
        || fname.starts_with("id_ecdsa")
        || fname.contains("privkey")
        || fname.contains("private_key")
        || fname.contains("secret")
}

fn validate_inspect_forensics_args(args: &Value) -> Result<(), String> {
    let Some(obj) = args.as_object() else {
        return Err("inspect_forensics args must be a JSON object".to_string());
    };
    let mode = obj
        .get("mode")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    match mode {
        "web_logs" => {
            if let Some(ts) = obj.get("timestamp").and_then(Value::as_str) {
                if ts.len() > 64 {
                    return Err("inspect_forensics web_logs timestamp too long".to_string());
                }
            }
            if let Some(q) = obj
                .get("query")
                .or_else(|| obj.get("keyword"))
                .and_then(Value::as_str)
            {
                if q.len() > 128 {
                    return Err("inspect_forensics web_logs query too long".to_string());
                }
            }
            if let Some(w) = obj.get("window_minutes").and_then(Value::as_u64) {
                if w == 0 || w > 120 {
                    return Err("inspect_forensics window_minutes must be in 1..=120".to_string());
                }
            }
            if let Some(m) = obj.get("max_lines").and_then(Value::as_u64) {
                if m == 0 || m > 80 {
                    return Err("inspect_forensics max_lines must be in 1..=80".to_string());
                }
            }
            Ok(())
        }
        "process_context" => {
            if let Some(name) = obj.get("process_name").and_then(Value::as_str) {
                if name.len() > 96 {
                    return Err("inspect_forensics process_name too long".to_string());
                }
            }
            Ok(())
        }
        "file_summary" => {
            let path = obj
                .get("path")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "inspect_forensics file_summary requires path".to_string())?;
            if is_forbidden_forensic_file_path(path) {
                return Err(format!(
                    "inspect_forensics refused sensitive or invalid path: {path}"
                ));
            }
            Ok(())
        }
        "network_docker" => {
            if let Some(p) = obj.get("port").and_then(Value::as_u64) {
                if p == 0 || p > 65535 {
                    return Err("inspect_forensics network_docker port must be 1..=65535".to_string());
                }
            }
            if let Some(c) = obj.get("container").and_then(Value::as_str) {
                if c.len() > 96 {
                    return Err("inspect_forensics network_docker container filter too long".to_string());
                }
            }
            Ok(())
        }
        "service_auth" => {
            if let Some(svc) = obj.get("service").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                if svc.len() > 64
                    || svc.starts_with('-')
                    || !svc
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'))
                {
                    return Err("inspect_forensics service_auth service name invalid".to_string());
                }
            }
            if let Some(kw) = obj
                .get("keyword")
                .or_else(|| obj.get("query"))
                .and_then(Value::as_str)
            {
                if kw.len() > 128 {
                    return Err("inspect_forensics service_auth keyword too long".to_string());
                }
            }
            if let Some(m) = obj.get("max_lines").and_then(Value::as_u64) {
                if m == 0 || m > 80 {
                    return Err("inspect_forensics service_auth max_lines must be 1..=80".to_string());
                }
            }
            Ok(())
        }
        "tailscale_mesh" => Ok(()),
        "live_processes" => {
            if let Some(q) = obj.get("query").and_then(Value::as_str) {
                if q.len() > 96 {
                    return Err("inspect_forensics live_processes query too long".to_string());
                }
            }
            if let Some(sort) = obj.get("sort").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                if !matches!(sort.to_ascii_lowercase().as_str(), "cpu" | "mem" | "memory" | "rss" | "pid" | "name") {
                    return Err("inspect_forensics live_processes sort invalid".to_string());
                }
            }
            if let Some(limit) = obj.get("limit").and_then(Value::as_u64) {
                if limit == 0 || limit > 200 {
                    return Err("inspect_forensics live_processes limit must be 1..=200".to_string());
                }
            }
            Ok(())
        }
        _ => Err(format!(
            "inspect_forensics mode '{mode}' must be one of web_logs|process_context|file_summary|network_docker|service_auth|tailscale_mesh|live_processes"
        )),
    }
}

fn validate_upgrade_agent_args(args: &Value) -> Result<(), String> {
    let Some(obj) = args.as_object() else {
        return Err("upgrade_agent args must be a JSON object".to_string());
    };
    for forbidden in ["url", "download_url", "panel_url", "command", "script"] {
        if obj.contains_key(forbidden) {
            return Err(format!(
                "upgrade_agent rejects '{forbidden}': binaries may only be fetched from pinned panel URL"
            ));
        }
    }
    let version = obj
        .get("version")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "upgrade_agent requires a non-empty version".to_string())?;
    if version.len() > 64
        || !version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
    {
        return Err("upgrade_agent version contains unsupported characters".to_string());
    }
    let sha256 = obj
        .get("sha256")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "upgrade_agent requires an expected sha256 hex digest".to_string())?;
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("upgrade_agent sha256 must be a 64-char hex digest".to_string());
    }
    if let Some(arch) = obj
        .get("arch")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !matches!(arch, "x86_64" | "aarch64") {
            return Err(format!("upgrade_agent unsupported arch '{arch}'"));
        }
    }
    Ok(())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_encode(&hasher.finalize())
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode(input: &str) -> Option<Vec<u8>> {
    if input.len() % 2 != 0 {
        return None;
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[allow(dead_code)]
fn _ipv6_placeholder(_ip: Ipv6Addr) {}

/// Unwrap IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) into their IPv4 form.
pub fn unwrap_mapped_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
    }
}

/// Return true if `ip` belongs to Tailscale CGNAT (`100.64.0.0/10`),
/// Tailscale IPv6 ULA (`fd7a:115c:a1e0::/48`), or general WireGuard/mesh ULA (`fc00::/7`).
pub fn is_tailscale_or_mesh_ip(ip: IpAddr) -> bool {
    match unwrap_mapped_ip(ip) {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 100 && (64..=127).contains(&b)
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            (segs[0] == 0xfd7a && segs[1] == 0x115c && segs[2] == 0xa1e0)
                || (segs[0] & 0xfe00) == 0xfc00
        }
    }
}

/// Return true if `ip` is non-public/internal (RFC1918, loopback, link-local, ULA) or mesh VPN (`100.64.0.0/10`).
pub fn is_internal_or_mesh_ip(ip: IpAddr) -> bool {
    let normalized = unwrap_mapped_ip(ip);
    if is_tailscale_or_mesh_ip(normalized) {
        return true;
    }
    match normalized {
        IpAddr::V4(v4) => {
            v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || (segs[0] & 0xffc0) == 0xfe80
                || (segs[0] & 0xfe00) == 0xfc00
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_command_signature_verifies_and_rejects_tampering() {
        let (pkcs8, pub_hex) = generate_ed25519_keypair().expect("keypair");
        let env = SignedCommandEnvelope {
            command_id: "cmd-1",
            node_id: "node-1",
            command_type: "temp_ban_ip",
            args_canonical_json: r#"{"ip":"8.8.8.8","ttl_seconds":900}"#,
            idempotency_key: "idem-1",
            expires_at_rfc3339: "2026-12-01T12:00:00Z",
        };
        let sig = sign_command_ed25519(&pkcs8, &env).expect("sign");
        assert!(verify_command_ed25519(&pub_hex, &env, &sig));

        let tampered = SignedCommandEnvelope {
            node_id: "node-2",
            ..env.clone()
        };
        assert!(!verify_command_ed25519(&pub_hex, &tampered, &sig));

        let rel = SignedReleaseEnvelope {
            os: "linux",
            arch: "x86_64",
            version: "0.3.2",
            sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            size_bytes: 123456,
        };
        let rel_sig = sign_release_ed25519(&pkcs8, &rel).expect("sign release");
        assert!(verify_release_ed25519(&pub_hex, &rel, &rel_sig));
        let rel_tampered = SignedReleaseEnvelope {
            version: "0.3.1",
            ..rel
        };
        assert!(!verify_release_ed25519(&pub_hex, &rel_tampered, &rel_sig));
    }

    #[test]
    fn remote_command_validator_enforces_at17_and_at18_bounds() {
        assert!(validate_remote_command(
            "exec_shell",
            &serde_json::json!({ "cmd": "id" }),
            &[],
            86400
        )
        .is_err());
        assert!(validate_remote_command(
            "temp_ban_ip",
            &serde_json::json!({ "ip": "127.0.0.1", "ttl_seconds": 300 }),
            &[],
            86400
        )
        .is_err());
        assert!(validate_remote_command(
            "temp_ban_ip",
            &serde_json::json!({ "ip": "8.8.8.8", "ttl_seconds": 300, "permanent": true }),
            &[],
            86400
        )
        .is_err());
        assert!(validate_remote_command(
            "temp_ban_ip",
            &serde_json::json!({ "ip": "8.8.8.8", "ttl_seconds": 90000 }),
            &[],
            86400
        )
        .is_err());
        assert!(validate_remote_command(
            "temp_ban_ip",
            &serde_json::json!({ "ip": "1.2.3.4", "ttl_seconds": 900 }),
            &["1.2.3.4/32".to_string()],
            86400
        )
        .is_err());
        assert!(validate_remote_command(
            "temp_ban_ip",
            &serde_json::json!({ "ip": "::ffff:127.0.0.1", "ttl_seconds": 900 }),
            &[],
            86400
        )
        .is_err());
        assert!(validate_remote_command(
            "temp_ban_ip",
            &serde_json::json!({ "ip": "::ffff:169.254.169.254", "ttl_seconds": 900 }),
            &[],
            86400
        )
        .is_err());
        assert!(validate_remote_command(
            "temp_ban_ip",
            &serde_json::json!({ "ip": "::ffff:1.2.3.4", "ttl_seconds": 900 }),
            &["1.2.3.0/24".to_string()],
            86400
        )
        .is_err());
        assert!(validate_remote_command(
            "temp_ban_ip",
            &serde_json::json!({ "ip": "8.8.8.8", "ttl_seconds": 900 }),
            &["1.2.3.4/32".to_string()],
            3600
        )
        .is_ok());
        assert!(validate_remote_command(
            "contain_ip",
            &serde_json::json!({ "ip": "100.64.0.99", "ttl_seconds": 600 }),
            &[],
            3600
        )
        .is_ok());
        assert!(validate_remote_command(
            "contain_ip",
            &serde_json::json!({ "ip": "192.168.1.10", "ttl_seconds": 600 }),
            &[],
            3600
        )
        .is_err());
        assert!(validate_remote_command(
            "remediate_risk",
            &serde_json::json!({ "action": "fix_ssh_key_permissions" }),
            &[],
            3600
        )
        .is_ok());
        assert!(validate_remote_command(
            "remediate_risk",
            &serde_json::json!({ "action": "rm_rf_shell" }),
            &[],
            3600
        )
        .is_err());
        assert!(validate_remote_command(
            "remediate_risk",
            &serde_json::json!({ "action": "isolate_mesh_ports", "ports": [22, 9000] }),
            &[],
            3600
        )
        .is_err());
        let valid_sha = "a".repeat(64);
        assert!(validate_remote_command(
            "upgrade_agent",
            &serde_json::json!({ "version": "0.3.2", "sha256": valid_sha, "arch": "x86_64" }),
            &[],
            3600
        )
        .is_ok());
        assert!(validate_remote_command(
            "upgrade_agent",
            &serde_json::json!({ "version": "0.3.2", "sha256": valid_sha, "url": "https://evil.example/a" }),
            &[],
            3600
        )
        .is_err());
        assert!(validate_remote_command(
            "upgrade_agent",
            &serde_json::json!({ "version": "0.3.2", "sha256": "short" }),
            &[],
            3600
        )
        .is_err());
    }

    #[test]
    fn layered_policy_respects_local_floor_and_rejects_unknown_fields() {
        let bad: Result<ControlPolicyBody, _> =
            serde_json::from_str(r#"{"unknown_shell":"rm -rf /"}"#);
        assert!(bad.is_err());

        let base = EffectivePolicy::default();
        let global = ControlPolicyBody {
            ssh_ban_seconds: Some(1200),
            ssh_max_failures: Some(8),
            active_response_enabled: Some(false),
            ..Default::default()
        };
        let floor = LocalSafetyFloor {
            min_ssh_ban_seconds: 1800,
            max_ssh_ban_seconds: 7200,
            min_ssh_max_failures: 5,
            max_ssh_max_failures: 15,
            require_active_response: true,
        };
        let (resolved, notes) = resolve_layered_policy(&base, Some(&global), None, None, &floor);
        assert_eq!(resolved.ssh_ban_seconds, 1800);
        assert!(resolved.active_response_enabled);
        assert!(!notes.is_empty());
    }

    #[test]
    fn tailscale_and_mesh_ip_classification_matches_cgnat_and_ula_boundaries() {
        assert!(is_tailscale_or_mesh_ip("100.64.0.1".parse().unwrap()));
        assert!(is_tailscale_or_mesh_ip("100.127.255.254".parse().unwrap()));
        assert!(is_tailscale_or_mesh_ip(
            "::ffff:100.100.10.2".parse().unwrap()
        ));
        assert!(is_tailscale_or_mesh_ip(
            "fd7a:115c:a1e0::1".parse().unwrap()
        ));
        assert!(!is_tailscale_or_mesh_ip("100.63.255.254".parse().unwrap()));
        assert!(!is_tailscale_or_mesh_ip("100.128.0.1".parse().unwrap()));
        assert!(!is_tailscale_or_mesh_ip("8.8.8.8".parse().unwrap()));
        assert!(is_internal_or_mesh_ip("192.168.1.50".parse().unwrap()));
        assert!(is_internal_or_mesh_ip("100.90.1.5".parse().unwrap()));
        assert!(!is_internal_or_mesh_ip("1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn inspect_forensics_validation_accepts_safe_modes_and_blocks_secrets() {
        assert!(!is_high_risk_remote_command(
            "inspect_forensics",
            &serde_json::json!({ "mode": "web_logs" })
        ));
        assert!(validate_remote_command(
            "inspect_forensics",
            &serde_json::json!({
                "mode": "web_logs",
                "timestamp": "2026-12-17T18:42:57Z",
                "window_minutes": 15,
                "keyword": "5244",
                "max_lines": 40
            }),
            &[],
            3600
        )
        .is_ok());
        assert!(validate_remote_command(
            "inspect_forensics",
            &serde_json::json!({ "mode": "process_context", "process_name": "php-fpm" }),
            &[],
            3600
        )
        .is_ok());
        assert!(validate_remote_command(
            "inspect_forensics",
            &serde_json::json!({ "mode": "file_summary", "path": "/home/wwwroot/site/api.php" }),
            &[],
            3600
        )
        .is_ok());

        for blocked in [
            "/etc/shadow",
            "/root/.ssh/id_ed25519",
            "/home/wwwroot/app/.env",
            "/opt/liteguard-panel/data/panel.db",
            "/etc/ssl/private/site.key",
            "/var/www/../etc/passwd",
            "relative/path.php",
        ] {
            assert!(
                validate_remote_command(
                    "inspect_forensics",
                    &serde_json::json!({ "mode": "file_summary", "path": blocked }),
                    &[],
                    3600
                )
                .is_err(),
                "path must be rejected: {blocked}"
            );
        }
        assert!(validate_remote_command(
            "inspect_forensics",
            &serde_json::json!({ "mode": "network_docker", "port": 10056 }),
            &[],
            3600
        )
        .is_ok());
        assert!(validate_remote_command(
            "inspect_forensics",
            &serde_json::json!({ "mode": "service_auth", "service": "ssh.service", "keyword": "Failed" }),
            &[],
            3600
        )
        .is_ok());
        assert!(validate_remote_command(
            "inspect_forensics",
            &serde_json::json!({ "mode": "service_auth", "service": "ssh;rm -rf /" }),
            &[],
            3600
        )
        .is_err());
        assert!(validate_remote_command(
            "inspect_forensics",
            &serde_json::json!({ "mode": "tailscale_mesh" }),
            &[],
            3600
        )
        .is_ok());
        assert!(validate_remote_command(
            "inspect_forensics",
            &serde_json::json!({ "mode": "shell_exec", "cmd": "id" }),
            &[],
            3600
        )
        .is_err());
    }

    #[test]
    fn sha512_crypt_matches_official_drepper_test_vector() {
        let got = sha512_crypt_hash(b"Hello world!", "saltstring").expect("hash");
        assert_eq!(
            got,
            "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"
        );
        assert!(validate_sha512_crypt_hash(&got).is_ok());
        assert!(validate_sha512_crypt_hash("plaintext-not-a-hash").is_err());
    }

    #[test]
    fn ssh_rescue_validators_reject_command_options_and_injection() {
        let valid_ed = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINODWjZlCVougUDqPU0x/Y6qCCxKmzVD8ljPvYl6lmvQ ssh-vps";
        let (canon, fp) = validate_ssh_public_key_line(valid_ed).expect("valid ed25519");
        assert!(canon.starts_with("ssh-ed25519 "));
        assert!(fp.starts_with("SHA256:"));

        assert!(validate_ssh_public_key_line(
            "command=\"/bin/sh\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINODWjZlCVougUDqPU0x/Y6qCCxKmzVD8ljPvYl6lmvQ evil"
        )
        .is_err());
        assert!(validate_ssh_public_key_line(&format!("{valid_ed}\nssh-ed25519 AAAAC3")).is_err());
        assert!(validate_posix_username("root").is_ok());
        assert!(validate_posix_username("root;id").is_err());
        assert!(validate_posix_username("../etc").is_err());
    }

    #[test]
    fn upgrade_os_packages_validates_names_and_enforces_l1_l2_boundary() {
        assert!(validate_os_package_name("libcurl4").is_ok());
        assert!(validate_os_package_name("containerd.io").is_ok());
        assert!(validate_os_package_name("g++").is_ok());
        assert!(validate_os_package_name("-y").is_err());
        assert!(validate_os_package_name("curl;id").is_err());
        assert!(validate_os_package_name("../etc/passwd").is_err());

        assert!(!is_high_impact_os_package("curl"));
        assert!(!is_high_impact_os_package("libxml2"));
        assert!(!is_high_impact_os_package("openssl"));
        assert!(!is_high_impact_os_package("libbrotli1"));
        assert!(is_high_impact_os_package("openssh-server"));
        assert!(is_high_impact_os_package("docker-ce"));
        assert!(is_high_impact_os_package("containerd.io"));
        assert!(is_high_impact_os_package("nodejs"));
        assert!(is_high_impact_os_package("tailscale"));
        assert!(is_high_impact_os_package("linux-image-amd64"));
        assert!(is_high_impact_os_package("nginx"));

        let safe_args = serde_json::json!({
            "action": "upgrade_os_packages",
            "packages": ["curl", "libbrotli1"]
        });
        assert!(validate_remote_command("remediate_risk", &safe_args, &[], 3600).is_ok());
        assert!(!is_high_risk_remote_command("remediate_risk", &safe_args));

        let high_impact_args = serde_json::json!({
            "action": "upgrade_os_packages",
            "packages": ["curl", "docker-ce"]
        });
        assert!(validate_remote_command("remediate_risk", &high_impact_args, &[], 3600).is_ok());
        assert!(is_high_risk_remote_command("remediate_risk", &high_impact_args));

        let bad_args = serde_json::json!({
            "action": "upgrade_os_packages",
            "packages": ["curl; rm -rf /"]
        });
        assert!(validate_remote_command("remediate_risk", &bad_args, &[], 3600).is_err());
    }
}
