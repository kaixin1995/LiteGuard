use crate::storage::SqliteStore;
use crate::utils::command::successful_stdout;
use crate::utils::fs::resolve_under_root;
use chrono::{DateTime, Utc};
use sentinel_core::{RawEvent, SentinelConfig, SentinelResult};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

const SCA_LATEST_RULE_ID: &str = "sca_latest_results";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScaStatus {
    Pass,
    Fail,
    Unknown,
    NotApplicable,
}

impl ScaStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Unknown => "unknown",
            Self::NotApplicable => "not_applicable",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScaCheckResult {
    pub check_id: String,
    pub title: String,
    pub category: String,
    pub severity: String,
    pub status: ScaStatus,
    pub evidence_summary: String,
    pub rationale: String,
    pub remediation: String,
    pub business_impact: String,
    pub verification: String,
    pub rule_version: String,
    pub applicable_distros: String,
    pub checked_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScaScoreSummary {
    pub score: Option<u8>,
    pub coverage_percent: Option<u8>,
    pub applicable: usize,
    pub determined: usize,
    pub critical_or_high_failures: usize,
}

#[derive(Debug, Default)]
struct ParsedSshConfig {
    present: bool,
    unreadable: bool,
    has_ambiguous_match: bool,
    has_unresolved_include: bool,
    options: BTreeMap<String, String>,
}

fn sca_checks_mem_cache()
-> &'static std::sync::Mutex<std::collections::HashMap<PathBuf, Vec<ScaCheckResult>>> {
    use std::sync::{Mutex, OnceLock};
    static CACHE: OnceLock<Mutex<std::collections::HashMap<PathBuf, Vec<ScaCheckResult>>>> =
        OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

fn sca_results_semantically_equal(left: &[ScaCheckResult], right: &[ScaCheckResult]) -> bool {
    left.len() == right.len()
        && left.iter().zip(right.iter()).all(|(a, b)| {
            a.check_id == b.check_id
                && a.status == b.status
                && a.severity == b.severity
                && a.evidence_summary == b.evidence_summary
                && a.rule_version == b.rule_version
        })
}

/// Persist the latest read-only SCA results into memory and only flush to SQLite when check outcomes change.
pub fn save_latest_sca_checks(
    store: &SqliteStore,
    checks: &[ScaCheckResult],
) -> SentinelResult<()> {
    let items = checks.to_vec();
    let key = store.path().to_path_buf();
    let unchanged = {
        let mut cache = sca_checks_mem_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let same = cache
            .get(&key)
            .map(|prev| sca_results_semantically_equal(prev, &items))
            .unwrap_or(false);
        cache.insert(key, items.clone());
        same
    };
    if unchanged {
        return Ok(());
    }
    store.save_rule_state(SCA_LATEST_RULE_ID, &items)
}

/// Load the latest persisted read-only SCA results from memory cache or local SQLite state.
pub fn load_latest_sca_checks(store: &SqliteStore) -> SentinelResult<Vec<ScaCheckResult>> {
    if let Ok(cache) = sca_checks_mem_cache().lock() {
        if let Some(items) = cache.get(store.path()) {
            return Ok(items.clone());
        }
    }
    store
        .load_rule_state::<Vec<ScaCheckResult>>(SCA_LATEST_RULE_ID)
        .map(|opt| opt.unwrap_or_default())
}

/// Compute weighted baseline score and coverage ratio per V3.0 §10:
/// weights critical=5, high=3, medium=2, low=1; score is `None` when no applicable
/// checks were conclusively determined.
pub fn compute_sca_score(checks: &[ScaCheckResult]) -> ScaScoreSummary {
    let mut applicable = 0usize;
    let mut determined = 0usize;
    let mut total_weight = 0usize;
    let mut passed_weight = 0usize;
    let mut critical_or_high_failures = 0usize;

    for check in checks {
        if check.status == ScaStatus::NotApplicable {
            continue;
        }
        applicable += 1;
        let weight = match check.severity.trim().to_ascii_lowercase().as_str() {
            "critical" => 5,
            "high" => 3,
            "medium" => 2,
            "low" => 1,
            _ => 1,
        };
        match check.status {
            ScaStatus::Pass => {
                determined += 1;
                total_weight += weight;
                passed_weight += weight;
            }
            ScaStatus::Fail => {
                determined += 1;
                total_weight += weight;
                if matches!(
                    check.severity.trim().to_ascii_lowercase().as_str(),
                    "critical" | "high"
                ) {
                    critical_or_high_failures += 1;
                }
            }
            ScaStatus::Unknown | ScaStatus::NotApplicable => {}
        }
    }

    let score = if determined == 0 || total_weight == 0 {
        None
    } else {
        Some(((passed_weight * 100) / total_weight) as u8)
    };
    let coverage_percent = (determined * 100).checked_div(applicable).map(|v| v as u8);
    ScaScoreSummary {
        score,
        coverage_percent,
        applicable,
        determined,
        critical_or_high_failures,
    }
}

/// Execute read-only host configuration checks SCA-001 through SCA-024 without mutating files,
/// firewall rules, or reading sensitive key/shadow secrets.
pub fn evaluate_sca(
    config: &SentinelConfig,
    scan_root: &Path,
    events: &[RawEvent],
    collector_errors: &[String],
    store: Option<&SqliteStore>,
) -> Vec<ScaCheckResult> {
    let now = Utc::now();
    let ssh_cfg = read_ssh_effective_config(scan_root);
    vec![
        eval_sca_001_ssh_password(&ssh_cfg, now),
        eval_sca_002_ssh_root_login(&ssh_cfg, now),
        eval_sca_003_ssh_empty_passwords(&ssh_cfg, now),
        eval_sca_004_ssh_key_permissions(scan_root, now),
        eval_sca_005_uid_zero_accounts(scan_root, events, now),
        eval_sca_006_sudoers(scan_root, now),
        eval_sca_007_firewall_state(events, collector_errors, now),
        eval_sca_008_public_listeners(config, events, now),
        eval_sca_009_security_updates(scan_root, now),
        eval_sca_010_time_sync(scan_root, now),
        eval_sca_011_log_availability(config, scan_root, collector_errors, now),
        eval_sca_012_agent_protection_status(config, collector_errors, store, now),
        eval_sca_013_sensitive_file_permissions(scan_root, now),
        eval_sca_014_disk_and_storage_headroom(config, store, now),
        eval_sca_015_backup_and_recovery(config, scan_root, now),
        eval_sca_016_mesh_lateral_isolation(scan_root, events, now),
        eval_sca_017_internal_service_mesh_exposure(config, events, now),
        eval_sca_018_anti_lockout_readiness(config, scan_root, now),
        eval_sca_019_docker_runtime_posture(scan_root, events, now),
        eval_sca_020_credential_and_key_exposure(scan_root, events, now),
        eval_sca_021_mysql_secure_file_priv(scan_root, events, now),
        eval_sca_022_short_lived_exec_telemetry(config, scan_root, now),
        eval_sca_023_ssh_loglevel_verbose(&ssh_cfg, now),
        eval_sca_024_pve_virtualization_audit(config, scan_root, now),
        eval_sca_025_cloud_init_ssh_key_overwrite(scan_root, now),
    ]
}

struct CheckMeta {
    id: &'static str,
    title: &'static str,
    category: &'static str,
    severity: &'static str,
    status: ScaStatus,
    evidence: String,
    rationale: &'static str,
    remediation: &'static str,
    impact: &'static str,
    verification: &'static str,
}

fn make_check(meta: CheckMeta, checked_at: DateTime<Utc>) -> ScaCheckResult {
    ScaCheckResult {
        check_id: meta.id.to_string(),
        title: meta.title.to_string(),
        category: meta.category.to_string(),
        severity: meta.severity.to_string(),
        status: meta.status,
        evidence_summary: meta.evidence,
        rationale: meta.rationale.to_string(),
        remediation: meta.remediation.to_string(),
        business_impact: meta.impact.to_string(),
        verification: meta.verification.to_string(),
        rule_version: "1".to_string(),
        applicable_distros: "debian,ubuntu,linux".to_string(),
        checked_at,
    }
}

fn read_ssh_effective_config(scan_root: &Path) -> ParsedSshConfig {
    let mut cfg = ParsedSshConfig::default();
    let main_path = resolve_under_root(scan_root, Path::new("/etc/ssh/sshd_config"));
    if !main_path.exists() {
        return cfg;
    }
    cfg.present = true;
    let Ok(content) = fs::read_to_string(&main_path) else {
        cfg.unreadable = true;
        return cfg;
    };

    let mut visited = BTreeSet::new();
    visited.insert(main_path.clone());
    parse_ssh_file(scan_root, &content, &mut visited, &mut cfg);
    cfg
}

fn parse_ssh_file(
    scan_root: &Path,
    content: &str,
    visited: &mut BTreeSet<PathBuf>,
    cfg: &mut ParsedSshConfig,
) {
    let mut in_match_block = false;
    for raw_line in content.lines() {
        let trimmed = raw_line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(key_raw) = parts.next() else {
            continue;
        };
        let key = key_raw.to_ascii_lowercase();
        let rest: Vec<&str> = parts.collect();
        if key == "match" {
            in_match_block = true;
            cfg.has_ambiguous_match = true;
            continue;
        }
        if key == "include" {
            for pat in rest {
                let resolved_pat = resolve_under_root(scan_root, Path::new(pat));
                let pat_str = resolved_pat.to_string_lossy().to_string();
                let Ok(entries) = glob::glob(&pat_str) else {
                    cfg.has_unresolved_include = true;
                    continue;
                };
                let mut matched_any = false;
                let mut paths: Vec<PathBuf> = entries.flatten().collect();
                paths.sort();
                for path in paths {
                    matched_any = true;
                    if visited.insert(path.clone()) {
                        match fs::read_to_string(&path) {
                            Ok(inc_text) => parse_ssh_file(scan_root, &inc_text, visited, cfg),
                            Err(_) => cfg.unreadable = true,
                        }
                    }
                }
                if !matched_any && !pat.contains('*') {
                    cfg.has_unresolved_include = true;
                }
            }
            continue;
        }
        if in_match_block {
            continue;
        }
        if let Some(val) = rest.first() {
            // OpenSSH uses the first obtained value for each directive.
            cfg.options
                .entry(key)
                .or_insert_with(|| val.to_ascii_lowercase());
        }
    }
}

fn eval_sca_001_ssh_password(cfg: &ParsedSshConfig, checked_at: DateTime<Utc>) -> ScaCheckResult {
    let (status, evidence) = if !cfg.present {
        (
            ScaStatus::NotApplicable,
            "/etc/ssh/sshd_config 未安装或不存在".to_string(),
        )
    } else if cfg.unreadable || cfg.has_unresolved_include {
        (
            ScaStatus::Unknown,
            "sshd_config 或其 Include 文件不可读/无法完整解析".to_string(),
        )
    } else if cfg.has_ambiguous_match {
        (
            ScaStatus::Unknown,
            format!(
                "检测到 Match 条件块，无法静态确认全局有效 PasswordAuthentication (主块值={})",
                cfg.options
                    .get("passwordauthentication")
                    .map(String::as_str)
                    .unwrap_or("default-yes")
            ),
        )
    } else {
        match cfg
            .options
            .get("passwordauthentication")
            .map(String::as_str)
        {
            Some("no") => (ScaStatus::Pass, "PasswordAuthentication no".to_string()),
            Some(other) => (ScaStatus::Fail, format!("PasswordAuthentication {other}")),
            None => (
                ScaStatus::Fail,
                "未显式设置 PasswordAuthentication no（OpenSSH 默认允许密码尝试）".to_string(),
            ),
        }
    };

    make_check(
        CheckMeta {
            id: "SCA-001",
            title: "SSH 密码认证策略 (PasswordAuthentication)",
            category: "ssh",
            severity: "high",
            status,
            evidence,
            rationale: "禁用 SSH 密码登录并仅使用密钥认证可消除绝大多数密码暴力破解入口。",
            remediation: "确认公钥登录可用后，在 /etc/ssh/sshd_config 中设置 PasswordAuthentication no 并校验 sshd -T。",
            impact: "关闭后未预先部署 SSH 公钥的运维连接将无法通过密码登录。",
            verification: "执行 sudo sshd -T | grep -i passwordauthentication 检查输出是否为 no。",
        },
        checked_at,
    )
}

fn eval_sca_002_ssh_root_login(cfg: &ParsedSshConfig, checked_at: DateTime<Utc>) -> ScaCheckResult {
    let (status, evidence) = if !cfg.present {
        (
            ScaStatus::NotApplicable,
            "/etc/ssh/sshd_config 未安装或不存在".to_string(),
        )
    } else if cfg.unreadable || cfg.has_unresolved_include || cfg.has_ambiguous_match {
        (
            ScaStatus::Unknown,
            "sshd_config 存在 Match/未解析 Include 或不可读，需人工使用 sshd -T 核验 PermitRootLogin"
                .to_string(),
        )
    } else {
        match cfg.options.get("permitrootlogin").map(String::as_str) {
            Some("no") => (ScaStatus::Pass, "PermitRootLogin no".to_string()),
            Some("prohibit-password") | Some("without-password") => (
                ScaStatus::Fail,
                "PermitRootLogin prohibit-password（仅禁止密码但仍允许 root 公钥直连）".to_string(),
            ),
            Some(other) => (ScaStatus::Fail, format!("PermitRootLogin {other}")),
            None => (
                ScaStatus::Fail,
                "未显式禁止 PermitRootLogin（部分发行版默认 prohibit-password）".to_string(),
            ),
        }
    };

    make_check(
        CheckMeta {
            id: "SCA-002",
            title: "Root SSH 远程登录控制 (PermitRootLogin)",
            category: "ssh",
            severity: "high",
            status,
            evidence,
            rationale: "直接使用 root 登录缺少操作人归属审计，一旦密钥泄露将直接获得最高权限。",
            remediation: "创建具有 sudo 权限的普通运维账号并验证登录后，设置 PermitRootLogin no。",
            impact: "若未提前准备可用 sudo 账号，禁止 root 登录将导致管理失联；请先在控制台保留救援会话。",
            verification: "执行 sudo sshd -T | grep -i permitrootlogin 确认为 no。",
        },
        checked_at,
    )
}

fn eval_sca_003_ssh_empty_passwords(
    cfg: &ParsedSshConfig,
    checked_at: DateTime<Utc>,
) -> ScaCheckResult {
    let (status, evidence) = if !cfg.present {
        (
            ScaStatus::NotApplicable,
            "/etc/ssh/sshd_config 未安装或不存在".to_string(),
        )
    } else if cfg.unreadable {
        (ScaStatus::Unknown, "sshd_config 无法读取".to_string())
    } else {
        match cfg.options.get("permitemptypasswords").map(String::as_str) {
            Some("yes") => (
                ScaStatus::Fail,
                "PermitEmptyPasswords yes（高危：允许空密码登录）".to_string(),
            ),
            Some("no") => (ScaStatus::Pass, "PermitEmptyPasswords no".to_string()),
            None => (
                ScaStatus::Pass,
                "PermitEmptyPasswords 未覆盖（OpenSSH 默认 no）".to_string(),
            ),
            Some(other) => (
                ScaStatus::Unknown,
                format!("非标准 PermitEmptyPasswords={other}"),
            ),
        }
    };

    make_check(
        CheckMeta {
            id: "SCA-003",
            title: "SSH 禁止空密码登录 (PermitEmptyPasswords)",
            category: "ssh",
            severity: "critical",
            status,
            evidence,
            rationale: "允许空密码会导致无口令账号可被直接远程登录。",
            remediation: "在 /etc/ssh/sshd_config 显式配置 PermitEmptyPasswords no 并重载 sshd。",
            impact: "正常受口令或公钥保护的用户连接不受影响。",
            verification: "sudo sshd -T | grep -i permitemptypasswords 应返回 no。",
        },
        checked_at,
    )
}

fn eval_sca_004_ssh_key_permissions(scan_root: &Path, checked_at: DateTime<Utc>) -> ScaCheckResult {
    let ssh_dir = resolve_under_root(scan_root, Path::new("/etc/ssh"));
    if !ssh_dir.exists() {
        return make_check(
            CheckMeta {
                id: "SCA-004",
                title: "SSH 密钥与 authorized_keys 文件权限",
                category: "ssh",
                severity: "high",
                status: ScaStatus::NotApplicable,
                evidence: "/etc/ssh 目录不存在".to_string(),
                rationale: "SSH 私钥或授权公钥文件权限过宽可能导致未授权用户伪造或窃取身份。",
                remediation: "确保私钥为 0600、.ssh 目录为 0700、authorized_keys 为 0600。",
                impact: "收紧过宽权限后 OpenSSH StrictModes 会恢复正常公钥校验。",
                verification:
                    "ls -ld /root/.ssh /root/.ssh/authorized_keys /etc/ssh/ssh_host_*_key",
            },
            checked_at,
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut issues = Vec::new();
        let mut checked_count = 0usize;
        if let Ok(entries) = fs::read_dir(&ssh_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with("ssh_host_") && name.ends_with("_key") {
                    if let Ok(meta) = fs::symlink_metadata(entry.path()) {
                        checked_count += 1;
                        let mode = meta.permissions().mode() & 0o777;
                        if (mode & 0o077) != 0 {
                            issues.push(format!("{name} mode={mode:04o}"));
                        }
                    }
                }
            }
        }
        let root_auth = resolve_under_root(scan_root, Path::new("/root/.ssh/authorized_keys"));
        if let Ok(meta) = fs::symlink_metadata(&root_auth) {
            checked_count += 1;
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o022) != 0 {
                issues.push(format!("/root/.ssh/authorized_keys mode={mode:04o}"));
            }
        }
        let (status, evidence) = if !issues.is_empty() {
            (
                ScaStatus::Fail,
                format!(
                    "仅元检查（未读私钥原文）发现过宽权限: {}",
                    issues.join(", ")
                ),
            )
        } else if checked_count == 0 {
            (
                ScaStatus::Unknown,
                "未发现可供元权限检查的主机密钥或 authorized_keys".to_string(),
            )
        } else {
            (
                ScaStatus::Pass,
                format!("已对 {checked_count} 个密钥路径做只读权限检查，均符合最小权限"),
            )
        };
        make_check(
            CheckMeta {
                id: "SCA-004",
                title: "SSH 密钥与 authorized_keys 文件权限",
                category: "ssh",
                severity: "high",
                status,
                evidence,
                rationale: "SSH 私钥或授权公钥文件权限过宽可能导致同机越权伪造或泄露风险；本检查绝不读取私钥内容。",
                remediation: "对过宽文件执行 chmod 600 与 chown root:root。",
                impact: "无业务影响；反而避免 StrictModes yes 时密钥被 sshd 拒绝。",
                verification: "stat -c '%a %U:%G %n' /etc/ssh/ssh_host_*_key /root/.ssh/authorized_keys",
            },
            checked_at,
        )
    }
    #[cfg(not(unix))]
    {
        make_check(
            CheckMeta {
                id: "SCA-004",
                title: "SSH 密钥与 authorized_keys 文件权限",
                category: "ssh",
                severity: "high",
                status: ScaStatus::Unknown,
                evidence: "当前运行平台非 POSIX，无法校验 Unix mode 位（未读取任何私钥内容）"
                    .to_string(),
                rationale: "SSH 私钥或授权公钥文件权限过宽可能导致越权风险。",
                remediation: "在目标 Linux 节点确认私钥权限为 0600、.ssh 为 0700。",
                impact: "收紧过宽权限可避免被他人读取。",
                verification: "stat -c '%a %n' /etc/ssh/ssh_host_*_key /root/.ssh/authorized_keys",
            },
            checked_at,
        )
    }
}

fn eval_sca_005_uid_zero_accounts(
    scan_root: &Path,
    events: &[RawEvent],
    checked_at: DateTime<Utc>,
) -> ScaCheckResult {
    let passwd_path = resolve_under_root(scan_root, Path::new("/etc/passwd"));
    let mut uid0_non_root = BTreeSet::new();
    let mut saw_passwd = false;

    if passwd_path.exists() {
        if let Ok(text) = fs::read_to_string(&passwd_path) {
            saw_passwd = true;
            for line in text.lines() {
                let parts: Vec<&str> = line.split(':').collect();
                if parts.len() >= 3 && parts[2].trim() == "0" && parts[0].trim() != "root" {
                    uid0_non_root.insert(parts[0].trim().to_string());
                }
            }
        }
    }
    for ev in events.iter().filter(|e| e.kind == "user_account") {
        saw_passwd = true;
        if ev.field("uid") == Some("0") {
            if let Some(name) = ev.field("name") {
                if name != "root" {
                    uid0_non_root.insert(name.to_string());
                }
            }
        }
    }

    let (status, evidence) = if !saw_passwd {
        (
            ScaStatus::Unknown,
            "/etc/passwd 不存在或不可读取（绝不读取 /etc/shadow）".to_string(),
        )
    } else if !uid0_non_root.is_empty() {
        let names: Vec<String> = uid0_non_root.into_iter().collect();
        (
            ScaStatus::Fail,
            format!("检测到非 root UID 0 账号: {}", names.join(", ")),
        )
    } else {
        (
            ScaStatus::Pass,
            "/etc/passwd 中仅 root 为 UID 0 账号".to_string(),
        )
    };

    make_check(
        CheckMeta {
            id: "SCA-005",
            title: "高权限 UID 0 账号排查",
            category: "account",
            severity: "critical",
            status,
            evidence,
            rationale:
                "任何非 root 的 UID 0 账号都拥有完整内核管理员等效权限，常被用于后门持久化。",
            remediation:
                "立即核实异常 UID 0 账号来源；非预期后门账号应锁定并审计其认证文件与进程。",
            impact: "删除/禁用后门账号不影响正常业务；禁用前需确认无自动化服务依赖该用户名。",
            verification: "awk -F: '$3 == 0 {print $1}' /etc/passwd 应仅输出 root。",
        },
        checked_at,
    )
}

fn eval_sca_006_sudoers(scan_root: &Path, checked_at: DateTime<Utc>) -> ScaCheckResult {
    let sudoers = resolve_under_root(scan_root, Path::new("/etc/sudoers"));
    let sudoers_d = resolve_under_root(scan_root, Path::new("/etc/sudoers.d"));
    if !sudoers.exists() && !sudoers_d.exists() {
        return make_check(
            CheckMeta {
                id: "SCA-006",
                title: "sudo 异常宽泛授权检查",
                category: "privilege",
                severity: "high",
                status: ScaStatus::NotApplicable,
                evidence: "/etc/sudoers 不存在".to_string(),
                rationale: "过于宽泛的 NOPASSWD: ALL 授权会放大普通账号沦陷后的影响面。",
                remediation: "使用最小特权命令白名单并要求认证密码。",
                impact: "去掉 NOPASSWD 后管理员执行 sudo 需输入密码，请预先确认凭据有效。",
                verification: "sudo grep -R 'NOPASSWD' /etc/sudoers /etc/sudoers.d/ 2>/dev/null",
            },
            checked_at,
        );
    }

    let mut candidate_files = Vec::new();
    if sudoers.exists() {
        candidate_files.push(sudoers);
    }
    if let Ok(entries) = fs::read_dir(&sudoers_d) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() {
                candidate_files.push(p);
            }
        }
    }

    let mut unreadable = false;
    let mut wide_hits = Vec::new();
    for file in &candidate_files {
        match fs::read_to_string(file) {
            Ok(text) => {
                for line in text.lines() {
                    let t = line.trim();
                    if t.is_empty() || t.starts_with('#') || t.starts_with("Defaults") {
                        continue;
                    }
                    if t.contains("NOPASSWD") && t.contains("ALL") {
                        wide_hits.push(format!(
                            "{}:{}",
                            file.file_name()
                                .map(|s| s.to_string_lossy().to_string())
                                .unwrap_or_default(),
                            t.chars().take(60).collect::<String>()
                        ));
                    }
                }
            }
            Err(_) => unreadable = true,
        }
    }

    let (status, evidence) = if unreadable && wide_hits.is_empty() {
        (
            ScaStatus::Unknown,
            "缺乏读取 /etc/sudoers 或 sudoers.d 的权限，无法判定".to_string(),
        )
    } else if !wide_hits.is_empty() {
        (
            ScaStatus::Fail,
            format!("发现宽泛 NOPASSWD ALL 授权: {}", wide_hits.join("; ")),
        )
    } else {
        (
            ScaStatus::Pass,
            format!(
                "已只读检查 {} 份 sudoers 配置，未见 NOPASSWD ALL 宽泛授权",
                candidate_files.len()
            ),
        )
    };

    make_check(
        CheckMeta {
            id: "SCA-006",
            title: "sudo 异常宽泛授权检查",
            category: "privilege",
            severity: "high",
            status,
            evidence,
            rationale: "NOPASSWD: ALL 使进程或被盗账号免口令提权。",
            remediation: "将通配授权收敛为特定维护命令，并保留受密码保护的 sudo 会话。",
            impact: "若自动化运维脚本依赖免密 sudo，收紧前需为其单独限定固定命令路径。",
            verification: "visudo -c && grep -rn 'NOPASSWD' /etc/sudoers /etc/sudoers.d/",
        },
        checked_at,
    )
}

fn eval_sca_007_firewall_state(
    events: &[RawEvent],
    collector_errors: &[String],
    checked_at: DateTime<Utc>,
) -> ScaCheckResult {
    let fw = events.iter().find(|e| e.kind == "firewall_state");
    let fw_error = collector_errors.iter().any(|e| e.starts_with("firewall:"));
    let (status, evidence) = match fw {
        Some(ev) if ev.field("status") == Some("active") => {
            let sources = ev.field("sources").unwrap_or("unknown");
            (
                ScaStatus::Pass,
                format!("检测到激活中的防火墙规则集 ({sources})"),
            )
        }
        Some(ev) if !fw_error => {
            let st = ev.field("status").unwrap_or("inactive");
            (
                ScaStatus::Fail,
                format!("主机防火墙状态为 {st}（LiteGuard 不直接清空或接管基础防火墙）"),
            )
        }
        _ => (
            ScaStatus::Unknown,
            "防火墙采集降级或权限不足，无法确认实际生效规则（未仅因存在软件包报通过）".to_string(),
        ),
    };

    make_check(
        CheckMeta {
            id: "SCA-007",
            title: "主机防火墙生效状态与规则核查",
            category: "network",
            severity: "high",
            status,
            evidence,
            rationale: "需验证实际内核表/后端活动状态而非仅安装软件包。",
            remediation: "结合业务端口清单启用 nftables 或 ufw 最小入站策略（LiteGuard 仅维护自有封禁集合）。",
            impact: "启用或收紧主机防火墙前必须确保当前 SSH/管理端与业务端口已明确放行。",
            verification: "nft list ruleset | head -n 40 或 ufw status verbose。",
        },
        checked_at,
    )
}

fn eval_sca_008_public_listeners(
    config: &SentinelConfig,
    events: &[RawEvent],
    checked_at: DateTime<Utc>,
) -> ScaCheckResult {
    let mut public_ports = BTreeSet::new();
    let mut unexpected_ports = BTreeSet::new();
    for ev in events.iter().filter(|e| e.kind == "listening_socket") {
        let local_addr = ev.field("local_addr").unwrap_or("");
        let is_public_bind = local_addr == "0.0.0.0"
            || local_addr == "::"
            || local_addr == "*"
            || local_addr.starts_with("0.0.0.0:")
            || local_addr.starts_with("[::]:")
            || local_addr.starts_with("*:")
            || local_addr.starts_with(":::");
        if is_public_bind {
            if let Some(port) = ev
                .field("local_port")
                .or_else(|| ev.field("port"))
                .and_then(|p| p.parse::<u16>().ok())
            {
                public_ports.insert(port);
                let is_known_standard = !config.network.high_risk_public_ports.contains(&port)
                    && sentinel_core::known_ports::is_standard_public_service_port(port);
                let is_expected = config.allowlist.listening_ports.contains(&port)
                    || config.network.expected_public_ports.contains(&port)
                    || config.network.public_listen_allowlist.contains(&port)
                    || is_known_standard;
                if !is_expected {
                    unexpected_ports.insert(port);
                }
            }
        }
    }

    let (status, evidence) = if events.iter().all(|e| e.kind != "listening_socket") {
        (
            ScaStatus::Unknown,
            "本次扫描未采集到监听套接字快照（非 Linux 宿主机或采集降级）".to_string(),
        )
    } else if !unexpected_ports.is_empty() {
        let list: Vec<String> = unexpected_ports
            .iter()
            .map(|p| {
                if let Some(info) = sentinel_core::known_ports::lookup_known_port(*p) {
                    format!("{p}({})", info.service)
                } else {
                    p.to_string()
                }
            })
            .collect();
        (
            ScaStatus::Fail,
            format!(
                "发现未在业务预期清单中的公网绑定端口: {}（已自动识别标准网站/邮箱/DNS/组网端口，不主动关闭业务端口）",
                list.join(", ")
            ),
        )
    } else {
        let recognized_summary: Vec<String> = public_ports
            .iter()
            .filter_map(|p| {
                sentinel_core::known_ports::lookup_known_port(*p)
                    .map(|info| format!("{p} {}", info.service))
            })
            .take(12)
            .collect();
        let suffix = if recognized_summary.is_empty() {
            String::new()
        } else {
            format!("，已智能识别：{}", recognized_summary.join(", "))
        };
        (
            ScaStatus::Pass,
            format!(
                "所有公网监听端口均在标准业务或预期清单中（共 {} 个{}）",
                public_ports.len(),
                suffix
            ),
        )
    };

    make_check(
        CheckMeta {
            id: "SCA-008",
            title: "公网监听端口暴露与预期清单比对",
            category: "network",
            severity: "medium",
            status,
            evidence,
            rationale: "及时识别意外绑定在 0.0.0.0 / :: 上的内部数据库或调试服务。",
            remediation: "核实是否为正当业务端口；若为合法业务请加入 allowlist.listening_ports，若为内部服务建议改为 127.0.0.1 绑定。",
            impact: "盲目关闭公网监听会中断在线业务，需与业务端口白名单逐一核对。",
            verification: "ss -tunlp | grep -E '0\\.0\\.0\\.0|\\[::\\]:'。",
        },
        checked_at,
    )
}

fn eval_sca_009_security_updates(scan_root: &Path, checked_at: DateTime<Utc>) -> ScaCheckResult {
    let apt_stamp = resolve_under_root(
        scan_root,
        Path::new("/var/lib/apt/periodic/update-success-stamp"),
    );
    let apt_history = resolve_under_root(scan_root, Path::new("/var/log/apt/history.log"));
    let unattended_cfg =
        resolve_under_root(scan_root, Path::new("/etc/apt/apt.conf.d/20auto-upgrades"));
    let (status, evidence) =
        if apt_stamp.exists() || apt_history.exists() || unattended_cfg.exists() {
            if unattended_cfg.exists() {
                (
                    ScaStatus::Pass,
                    "检测到 Debian/Ubuntu 自动安全更新配置及包管理记录".to_string(),
                )
            } else {
                (
                    ScaStatus::Fail,
                    "存在 APT 包管理目录但未启用 20auto-upgrades 自动安全更新策略".to_string(),
                )
            }
        } else {
            (
                ScaStatus::Unknown,
                "未检测到本地 Debian/Ubuntu APT 安全更新元数据（无法离线确定更新状态）".to_string(),
            )
        };

    make_check(
        CheckMeta {
            id: "SCA-009",
            title: "系统安全更新与无人值守补丁策略",
            category: "system",
            severity: "medium",
            status,
            evidence,
            rationale: "及时修复公开高危内核与 OpenSSH/OpenSSL 漏洞可减小已知漏洞攻击窗口。",
            remediation: "在确认维护窗口与回滚方案后，按需配置 unattended-upgrades 仅追踪安全源（LiteGuard 绝不自动升级业务软件包）。",
            impact: "部分核心组件更新后可能需要人工安排服务或内核重启窗口。",
            verification: "apt-get -s upgrade | grep -i security || cat /etc/apt/apt.conf.d/20auto-upgrades。",
        },
        checked_at,
    )
}

fn eval_sca_010_time_sync(scan_root: &Path, checked_at: DateTime<Utc>) -> ScaCheckResult {
    let timesync = resolve_under_root(scan_root, Path::new("/run/systemd/timesync/synchronized"));
    let chrony_drift = resolve_under_root(scan_root, Path::new("/var/lib/chrony/drift"));
    let chrony_conf = resolve_under_root(scan_root, Path::new("/etc/chrony/chrony.conf"));
    let timedatectl_synced = scan_root == Path::new("/")
        && successful_stdout(
            "timedatectl",
            &["show", "-p", "NTPSynchronized", "--value"],
            Duration::from_secs(1),
        )
        .is_some_and(|out| out.trim().eq_ignore_ascii_case("yes"));
    let (status, evidence) = if timesync.exists() || chrony_drift.exists() {
        (
            ScaStatus::Pass,
            "检测到系统时间同步状态文件（timesyncd / chrony）".to_string(),
        )
    } else if timedatectl_synced {
        (
            ScaStatus::Pass,
            "检测到系统时钟已保持同步（timedatectl: NTPSynchronized=yes）".to_string(),
        )
    } else if chrony_conf.exists() {
        (
            ScaStatus::Fail,
            "检测到 chrony 配置但未观察到活跃时钟同步证据（偏差 > 120s 将影响 HMAC 上报）"
                .to_string(),
        )
    } else {
        (
            ScaStatus::Unknown,
            "无法在当前运行环境确认 NTP/timesyncd 时钟同步状态".to_string(),
        )
    };

    make_check(
        CheckMeta {
            id: "SCA-010",
            title: "系统时钟同步状态 (NTP / Chrony)",
            category: "system",
            severity: "low",
            status,
            evidence,
            rationale: "Agent 与中心通过 ±120s 防重放窗口校验签名时间戳，大幅时钟漂移会导致上报被拒与日志顺序失真。",
            remediation: "启用 systemd-timesyncd 或 chrony 保持 NTP 校准。",
            impact: "校时过程几乎无业务影响（大跨度校时建议平滑步进）。",
            verification: "timedatectl status 或 chronyc tracking。",
        },
        checked_at,
    )
}

fn eval_sca_011_log_availability(
    config: &SentinelConfig,
    scan_root: &Path,
    collector_errors: &[String],
    checked_at: DateTime<Utc>,
) -> ScaCheckResult {
    let ssh_err = collector_errors
        .iter()
        .any(|e| e.starts_with("ssh") || e.starts_with("ssh_log"));
    let mut readable = 0usize;
    let mut missing_or_unreadable = Vec::new();
    for path in &config.ssh.auth_log_paths {
        let resolved = resolve_under_root(scan_root, path);
        if fs::File::open(&resolved).is_ok() {
            readable += 1;
        } else {
            missing_or_unreadable.push(path.display().to_string());
        }
    }

    let journald_readable = readable == 0
        && !ssh_err
        && scan_root == Path::new("/")
        && (successful_stdout(
            "journalctl",
            &[
                "-q",
                "-n",
                "1",
                "-u",
                "ssh.service",
                "-u",
                "sshd.service",
                "--no-pager",
            ],
            Duration::from_secs(2),
        )
        .is_some()
            || successful_stdout(
                "journalctl",
                &["-q", "-n", "1", "--no-pager"],
                Duration::from_secs(2),
            )
            .is_some());

    let disabled_web_access_logs = find_disabled_web_access_log_configs(scan_root);

    let (status, evidence) = if ssh_err {
        (
            ScaStatus::Fail,
            "SSH 日志采集器发生错误（权限不足或路径损坏）".to_string(),
        )
    } else if !disabled_web_access_logs.is_empty() {
        (
            ScaStatus::Fail,
            format!(
                "检测到 Web 站点配置关闭了访问日志 (access_log off)，将导致 Web 漏洞利用与 Webshell 落地无法溯源：{}",
                disabled_web_access_logs
                    .into_iter()
                    .take(6)
                    .collect::<Vec<_>>()
                    .join("、")
            ),
        )
    } else if readable > 0 {
        (
            ScaStatus::Pass,
            format!("核心安全日志源可读 ({readable} 路有效)，未发现关闭 Web access_log 的站点配置"),
        )
    } else if journald_readable {
        (
            ScaStatus::Pass,
            "未配置传统 auth.log，当前通过可读的 systemd-journald (journalctl) 连续采集 SSH 安全日志".to_string(),
        )
    } else {
        (
            ScaStatus::Unknown,
            format!(
                "配置的认证日志路径均不可读或未挂载（{}），严禁误报为通过",
                missing_or_unreadable.join(", ")
            ),
        )
    };

    make_check(
        CheckMeta {
            id: "SCA-011",
            title: "核心安全日志可读性与 Web 访问日志开启检查",
            category: "system",
            severity: "high",
            status,
            evidence,
            rationale: "若 SSH 日志不可读或 Nginx/Apache 站点配置了 access_log off，Web 漏洞利用与入侵溯源将出现彻底盲区。",
            remediation: "1) 确保 SSH 日志或 journald 可读；2) 移除 Nginx/Apache/AMH/宝塔 站点配置中的 `access_log off` 并重载 Web 服务。",
            impact: "开启 Web 访问日志并恢复只读采集不改变业务行为，但会立即恢复入侵信号与来源 IP 溯源。",
            verification: "grep -rn 'access_log[[:space:]]\\+off' /etc/nginx /www/server/panel/vhost/nginx 2>/dev/null; vps-sentinel doctor",
        },
        checked_at,
    )
}

fn find_disabled_web_access_log_configs(scan_root: &Path) -> Vec<String> {
    let search_dirs = [
        "/etc/nginx",
        "/etc/openresty",
        "/usr/local/nginx/conf",
        "/www/server/panel/vhost/nginx",
        "/home/wwwroot",
        "/etc/apache2/sites-enabled",
        "/etc/httpd/conf.d",
    ];
    let mut hits = BTreeSet::new();
    let mut scanned = 0usize;
    for dir in search_dirs {
        let resolved = resolve_under_root(scan_root, Path::new(dir));
        if !resolved.is_dir() {
            continue;
        }
        for entry in walkdir::WalkDir::new(&resolved)
            .max_depth(4)
            .follow_links(false)
            .into_iter()
            .filter_map(Result::ok)
        {
            if !entry.file_type().is_file() {
                continue;
            }
            scanned += 1;
            if scanned > 1024 {
                break;
            }
            let path = entry.path();
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let looks_like_web_conf = name.ends_with(".conf")
                || name == "nginx.conf"
                || name.ends_with(".vhost")
                || path.to_string_lossy().contains("sites-enabled");
            if !looks_like_web_conf {
                continue;
            }
            let Ok(meta) = fs::metadata(path) else {
                continue;
            };
            if meta.len() > 256 * 1024 {
                continue;
            }
            let Ok(content) = fs::read_to_string(path) else {
                continue;
            };
            let has_access_log_off = content.lines().any(|line| {
                let code = line.split('#').next().unwrap_or("").trim();
                let mut parts = code.split_whitespace();
                let Some(directive) = parts.next() else {
                    return false;
                };
                if !directive.eq_ignore_ascii_case("access_log") {
                    return false;
                }
                let Some(val) = parts.next() else {
                    return false;
                };
                val.trim_end_matches(';').eq_ignore_ascii_case("off")
            });
            if has_access_log_off {
                hits.insert(path.display().to_string());
            }
        }
    }
    hits.into_iter().collect()
}

fn eval_sca_012_agent_protection_status(
    config: &SentinelConfig,
    collector_errors: &[String],
    store: Option<&SqliteStore>,
    checked_at: DateTime<Utc>,
) -> ScaCheckResult {
    let outbox_pending = store
        .and_then(|s| crate::panel::outbox_summary(s).ok())
        .map(|o| o.pending)
        .unwrap_or(0);
    let (status, evidence) = if !collector_errors.is_empty() {
        (
            ScaStatus::Fail,
            format!(
                "Agent 采集出现降级 ({} 项采集器错误)，本地防御策略={:?}",
                collector_errors.len(),
                config.active_response.strategy
            ),
        )
    } else if outbox_pending > 0 {
        (
            ScaStatus::Fail,
            format!("存在 {outbox_pending} 批待补报数据在本地有界队列中（中心暂未确认回执）"),
        )
    } else {
        (
            ScaStatus::Pass,
            format!(
                "Agent v{} 运行健康，主动防御={}, outbox=0",
                env!("CARGO_PKG_VERSION"),
                config.active_response.enabled
            ),
        )
    };

    make_check(
        CheckMeta {
            id: "SCA-012",
            title: "LiteGuard Agent 防护组件运行健康度",
            category: "system",
            severity: "medium",
            status,
            evidence,
            rationale: "确保采集器、检测管道、主动防御状态与面板补报队列持续健康。",
            remediation:
                "运行 vps-sentinel doctor 与 vps-sentinel panel outbox 排查失败采集项或中心连通性。",
            impact: "仅影响安全监控可见性与联动上报，不影响业务运行。",
            verification: "vps-sentinel status --json && vps-sentinel doctor。",
        },
        checked_at,
    )
}

fn eval_sca_013_sensitive_file_permissions(
    scan_root: &Path,
    checked_at: DateTime<Utc>,
) -> ScaCheckResult {
    let targets = [
        "/etc/passwd",
        "/etc/group",
        "/etc/crontab",
        "/etc/ssh/sshd_config",
    ];
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut world_writable = Vec::new();
        let mut checked = 0usize;
        for rel in targets {
            let full = resolve_under_root(scan_root, Path::new(rel));
            if let Ok(meta) = fs::symlink_metadata(&full) {
                checked += 1;
                let mode = meta.permissions().mode() & 0o777;
                if (mode & 0o002) != 0 {
                    world_writable.push(format!("{rel} mode={mode:04o}"));
                }
            }
        }
        let (status, evidence) = if !world_writable.is_empty() {
            (
                ScaStatus::Fail,
                format!("存在全局可写敏感路径: {}", world_writable.join(", ")),
            )
        } else if checked == 0 {
            (
                ScaStatus::Unknown,
                "目标敏感系统文件在当前 scan_root 下未找到".to_string(),
            )
        } else {
            (
                ScaStatus::Pass,
                format!("已对 {checked} 个固定敏感路径执行元数据权限检查（未读任何口令摘要）"),
            )
        };
        make_check(
            CheckMeta {
                id: "SCA-013",
                title: "固定敏感系统文件权限检查",
                category: "integrity",
                severity: "high",
                status,
                evidence,
                rationale: "全局可写的账号或计划任务文件可被任意低权进程篡改从而直接提权。",
                remediation: "对可写异常文件恢复 chmod go-w 与 root:root 属主。",
                impact: "收紧系统级敏感文件权限无正常业务副作用。",
                verification: "stat -c '%a %U:%G %n' /etc/passwd /etc/group /etc/crontab /etc/ssh/sshd_config。",
            },
            checked_at,
        )
    }
    #[cfg(not(unix))]
    {
        let exists_any = targets
            .iter()
            .any(|p| resolve_under_root(scan_root, Path::new(p)).exists());
        make_check(
            CheckMeta {
                id: "SCA-013",
                title: "固定敏感系统文件权限检查",
                category: "integrity",
                severity: "high",
                status: if exists_any {
                    ScaStatus::Unknown
                } else {
                    ScaStatus::NotApplicable
                },
                evidence: "当前运行平台非 POSIX，无法校验 Unix 权限位（绝不读取 /etc/shadow 内容）"
                    .to_string(),
                rationale: "全局可写的账号或计划任务文件可被低权进程提权利用。",
                remediation: "在 Linux 宿主机确保上述路径不可被全局写入。",
                impact: "无业务影响。",
                verification: "stat -c '%a %n' /etc/passwd /etc/crontab /etc/ssh/sshd_config。",
            },
            checked_at,
        )
    }
}

fn eval_sca_014_disk_and_storage_headroom(
    config: &SentinelConfig,
    store: Option<&SqliteStore>,
    checked_at: DateTime<Utc>,
) -> ScaCheckResult {
    let max_mb = config.storage.max_database_size_mb.max(16);
    let max_bytes = max_mb * 1024 * 1024;
    if let Some(s) = store {
        if let Ok(stats) = s.stats() {
            let db_bytes = stats.database_bytes;
            let warn_bytes = (max_bytes * 85) / 100;
            let (status, evidence) = if db_bytes >= max_bytes {
                (
                    ScaStatus::Fail,
                    format!(
                        "Agent SQLite ({} MiB) 已达到上限 {} MiB，将启用旧事件清理保留高危与基线",
                        db_bytes / (1024 * 1024),
                        max_mb
                    ),
                )
            } else if db_bytes >= warn_bytes {
                (
                    ScaStatus::Fail,
                    format!(
                        "Agent SQLite ({} MiB) 已超过 85% 警戒水位 (上限 {} MiB)",
                        db_bytes / (1024 * 1024),
                        max_mb
                    ),
                )
            } else {
                (
                    ScaStatus::Pass,
                    format!(
                        "Agent SQLite 占用 {} KiB / 上限 {} MiB（保留预算健康）",
                        db_bytes / 1024,
                        max_mb
                    ),
                )
            };
            return make_check(
                CheckMeta {
                    id: "SCA-014",
                    title: "本地存储空间与数据库容量水位",
                    category: "system",
                    severity: "medium",
                    status,
                    evidence,
                    rationale: "防止安全日志或 SQLite WAL 无边界增长挤爆小规格 VPS 根分区。",
                    remediation: "运行 vps-sentinel storage stats 查看占用，必要时执行 prune-old 并检查 journald 轮转上限。",
                    impact: "过期原始事件裁剪后保留最新基线与高危证据。",
                    verification: "vps-sentinel storage stats && df -h /var/lib/vps-sentinel。",
                },
                checked_at,
            );
        }
    }

    make_check(
        CheckMeta {
            id: "SCA-014",
            title: "本地存储空间与数据库容量水位",
            category: "system",
            severity: "medium",
            status: ScaStatus::Unknown,
            evidence: "无法读取当前 SQLite 存储统计（只读无持久化扫描或存储未初始化）".to_string(),
            rationale: "防止安全日志或 SQLite 无边界增长占满小盘 VPS。",
            remediation: "初始化本地存储后复查存储统计。",
            impact: "无。",
            verification: "vps-sentinel storage stats。",
        },
        checked_at,
    )
}

fn eval_sca_015_backup_and_recovery(
    config: &SentinelConfig,
    scan_root: &Path,
    checked_at: DateTime<Utc>,
) -> ScaCheckResult {
    let mut candidate_dirs = vec![
        resolve_under_root(scan_root, Path::new("/var/lib/liteguard/backups")),
        resolve_under_root(scan_root, Path::new("/var/backups/liteguard")),
        resolve_under_root(scan_root, Path::new("/var/backups/vps-sentinel")),
    ];
    if let Some(parent) = config.storage.path.parent() {
        candidate_dirs.push(parent.join("backups"));
    }

    let mut found_backup: Option<String> = None;
    for dir in candidate_dirs {
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_file() {
                    if let Ok(meta) = fs::metadata(&p) {
                        if meta.len() > 0 {
                            found_backup = Some(p.display().to_string());
                            break;
                        }
                    }
                }
            }
        }
        if found_backup.is_some() {
            break;
        }
    }

    let (status, evidence) = if let Some(path) = found_backup {
        (
            ScaStatus::Pass,
            format!("检测到本地非空备份文件证据: {path}"),
        )
    } else {
        (
            ScaStatus::Fail,
            "未发现可验证的 LiteGuard SQLite 备份归档（无可信备份证据时绝不假报通过）".to_string(),
        )
    };

    make_check(
        CheckMeta {
            id: "SCA-015",
            title: "配置与数据库可恢复性备份检查",
            category: "system",
            severity: "medium",
            status,
            evidence,
            rationale: "没有近期已验证备份时，数据库损坏、误删或主机迁移将导致审计链路和节点凭据丢失。",
            remediation: "使用 liteguard/vps-sentinel 在线备份命令定期将 SQLite 与加密配置导出至隔离位置并演练恢复。",
            impact: "离线只读备份对线上服务几乎零阻塞；恢复操作前需停止服务并留存原数据副本。",
            verification: "ls -lh /var/lib/liteguard/backups 并执行校验性恢复测试。",
        },
        checked_at,
    )
}

fn eval_sca_016_mesh_lateral_isolation(
    scan_root: &Path,
    events: &[RawEvent],
    checked_at: DateTime<Utc>,
) -> ScaCheckResult {
    let tailscale_iface = resolve_under_root(scan_root, Path::new("/sys/class/net/tailscale0"))
        .exists()
        || resolve_under_root(scan_root, Path::new("/var/lib/tailscale")).exists();
    let mesh_socket_seen = events.iter().any(|ev| {
        ev.field("remote_mesh") == Some("true")
            || ev
                .field("local_addr")
                .and_then(|s| s.parse::<std::net::IpAddr>().ok())
                .is_some_and(sentinel_core::control_plane::is_tailscale_or_mesh_ip)
            || ev
                .field("remote_addr")
                .and_then(|s| s.parse::<std::net::IpAddr>().ok())
                .is_some_and(sentinel_core::control_plane::is_tailscale_or_mesh_ip)
    });
    let mesh_present = tailscale_iface || mesh_socket_seen;
    let ip_forward_path = resolve_under_root(scan_root, Path::new("/proc/sys/net/ipv4/ip_forward"));
    let ip_forward = fs::read_to_string(&ip_forward_path)
        .ok()
        .map(|s| s.trim() == "1")
        .unwrap_or(false);

    let (status, evidence) = if !mesh_present {
        (
            ScaStatus::Pass,
            "未检测到活跃 Tailscale/Mesh 组网接口，当前不存在组网横向穿透暴露面。".to_string(),
        )
    } else if ip_forward {
        (
            ScaStatus::Fail,
            "检测到 Tailscale 组网环境且 net.ipv4.ip_forward=1（路由转发已开启），被控节点可能充当跳板横向探测内网 NAS 或其它网段。".to_string(),
        )
    } else {
        (
            ScaStatus::Pass,
            "检测到 Tailscale 组网环境，当前 ip_forward=0（未开启内网子网路由转发）；仍建议配合 Tailscale ACL 标签隔离 VPS 与家庭 NAS。".to_string(),
        )
    };

    make_check(
        CheckMeta {
            id: "SCA-016",
            title: "Tailscale / Mesh 组网防连锁隔离检查",
            category: "network",
            severity: "high",
            status,
            evidence,
            rationale: "若公网 VPS 与家庭 NAS/内网服务器加入同一个扁平 Tailscale 组网且未设 ACL 隔离或开启子网路由，一旦 VPS 被攻破就可能引发连锁入侵。",
            remediation: "1) 在 Tailscale 控制台用 tag:vps 与 tag:nas 分组，拒绝 tag:vps 主动访问 tag:nas；2) 若无需子网路由，关闭 net.ipv4.ip_forward=0 并撤销 --advertise-routes。",
            impact: "收紧 Tailscale ACL 后需按需显式放行维护者设备到 NAS 的管理端口，可彻底阻断 VPS 被黑后的内网连锁横向扩散。",
            verification: "tailscale status && sysctl net.ipv4.ip_forward",
        },
        checked_at,
    )
}

fn eval_sca_017_internal_service_mesh_exposure(
    config: &SentinelConfig,
    events: &[RawEvent],
    checked_at: DateTime<Utc>,
) -> ScaCheckResult {
    let listeners: Vec<&RawEvent> = events
        .iter()
        .filter(|ev| ev.kind == "listening_socket")
        .collect();
    if listeners.is_empty() {
        return make_check(
            CheckMeta {
                id: "SCA-017",
                title: "NAS / 数据库 / Docker 组网与通配端口暴露检查",
                category: "network",
                severity: "high",
                status: ScaStatus::Unknown,
                evidence: "当前扫描未包含监听端口快照，无法核查内部端口绑定情况。".to_string(),
                rationale: "SMB(445)、NFS(2049)、群晖(5000/5001)、Docker API(2375) 或数据库若绑定 0.0.0.0 或组网 IP，会被同组网被控机器直接接管。",
                remediation: "将仅需本机使用的数据库与 Docker Socket 绑定在 127.0.0.1，并用防火墙屏蔽外部及非必要组网端口。",
                impact: "仅影响非必要对外/组网开放的高危内部端口；合法集群服务可按需收敛至指定专有 IP。",
                verification: "ss -tlnp",
            },
            checked_at,
        );
    }

    let mesh_active = listeners.iter().any(|ev| {
        ev.field("local_addr")
            .and_then(|s| s.parse::<std::net::IpAddr>().ok())
            .is_some_and(sentinel_core::control_plane::is_tailscale_or_mesh_ip)
    });
    let sensitive_ports = [
        139u16, 445, 2049, 2375, 2376, 3306, 3389, 5000, 5001, 5432, 6379, 8006, 9200, 27017,
    ];
    let mut exposed = Vec::new();
    for ev in &listeners {
        let addr = ev.field("local_addr").unwrap_or("");
        let Some(port) = ev.field("local_port").and_then(|p| p.parse::<u16>().ok()) else {
            continue;
        };
        if !sensitive_ports.contains(&port)
            || config.network.public_listen_allowlist.contains(&port)
        {
            continue;
        }
        let is_mesh = addr
            .parse::<std::net::IpAddr>()
            .ok()
            .is_some_and(sentinel_core::control_plane::is_tailscale_or_mesh_ip);
        let is_wildcard = matches!(addr, "0.0.0.0" | "::" | "[::]");
        if is_mesh
            || (mesh_active && is_wildcard)
            || matches!(port, 2375 | 445 | 5000 | 5001 if is_wildcard)
        {
            let proc_name = ev.field("process_name").unwrap_or("unknown");
            exposed.push(format!("{addr}:{port} ({proc_name})"));
        }
    }

    let (status, evidence) = if exposed.is_empty() {
        (
            ScaStatus::Pass,
            format!(
                "已核查 {} 个监听端口，未发现向组网或公网无防护暴露的 NAS/Docker/数据库高危端口。",
                listeners.len()
            ),
        )
    } else {
        (
            ScaStatus::Fail,
            format!(
                "发现以下内部高危服务端口向组网或通配地址暴露：{}",
                exposed.join("、")
            ),
        )
    };

    make_check(
        CheckMeta {
            id: "SCA-017",
            title: "NAS / 数据库 / Docker 组网与通配端口暴露检查",
            category: "network",
            severity: "high",
            status,
            evidence,
            rationale: "SMB(445)、NFS(2049)、群晖(5000/5001)、Docker API(2375) 或数据库若绑定 0.0.0.0 或组网 IP，会被同组网被控机器直接接管。",
            remediation: "将数据库/Redis/Docker API 监听地址收敛到 127.0.0.1；必须供组网访问的 NAS 服务务必启用强鉴权和 Tailscale ACL 白名单。",
            impact: "收敛后外部扫描器与非授权组网节点将无法触达这些管理/数据端口。",
            verification: "ss -tlnp | grep -E ':(445|2049|2375|3306|5000|5001|6379|27017)'",
        },
        checked_at,
    )
}

fn eval_sca_018_anti_lockout_readiness(
    config: &SentinelConfig,
    scan_root: &Path,
    checked_at: DateTime<Utc>,
) -> ScaCheckResult {
    let auth = crate::control::load_control_auth_snapshot(config);
    let protected = crate::anti_lockout::collect_protected_entries_with_rescue(
        config,
        &auth.rescue_ips,
        scan_root,
    );
    let has_static_backup_allowlist =
        !auth.rescue_ips.is_empty() || !config.allowlist.ips.is_empty();
    let dynamic_protected_count = protected.active_ssh_peers.len()
        + protected.panel_hosts.len()
        + protected.default_gateways.len();

    let (status, evidence) = if !config.active_response.enabled
        || has_static_backup_allowlist
        || dynamic_protected_count > 0
    {
        (
            ScaStatus::Pass,
            format!(
                "防失联底线保护已就绪：SSH端口={:?}，动态识别SSH会话={}，面板地址={}，逃生/白名单条数={}，总保护条目={}。",
                protected.ssh_listen_ports,
                protected.active_ssh_peers.len(),
                protected.panel_hosts.len(),
                auth.rescue_ips.len() + config.allowlist.ips.len(),
                protected.entries.len(),
            ),
        )
    } else {
        (
            ScaStatus::Fail,
            format!(
                "已启用主动防御封禁，但尚未配置静态逃生白名单(rescue_ips / allowlist.ips)，且当前未检测到活跃管理连接(SSH端口={:?})；虽然内核级动态防失联兜底仍生效，但强烈建议预留固定运维/跳板机白名单 IP。",
                protected.ssh_listen_ports,
            ),
        )
    };

    make_check(
        CheckMeta {
            id: "SCA-018",
            title: "防失联底线与管理入口永久豁免检查",
            category: "system",
            severity: "high",
            status,
            evidence,
            rationale: "主动封禁策略或远程处置若误伤管理员当前 SSH IP、管理面板通信 IP 或默认网关，会导致彻底失联。",
            remediation: "在策略或本地配置中添加常用运维固定 IP/网段到白名单/逃生 IP 列表；LiteGuard 亦会自动实时豁免所有活跃 SSH 对端、面板主机与默认网关。",
            impact: "配置永久白名单不会放行其他陌生攻击者，反而确保任何误操作都无法封死管理入口。",
            verification: "检查「AI 与情报 -> Tailscale 与防失联底线」或 agent active_response_blocks / control-auth 配置。",
        },
        checked_at,
    )
}

fn eval_sca_019_docker_runtime_posture(
    scan_root: &Path,
    events: &[RawEvent],
    checked_at: DateTime<Utc>,
) -> ScaCheckResult {
    let containers: Vec<&RawEvent> = events
        .iter()
        .filter(|e| e.kind == "docker_container")
        .collect();
    let has_docker_sock = events.iter().any(|e| e.kind == "docker_socket")
        || resolve_under_root(scan_root, Path::new("/var/run/docker.sock")).exists();

    let (status, evidence) = if !has_docker_sock && containers.is_empty() {
        (
            ScaStatus::NotApplicable,
            "宿主机未发现 Docker socket 或运行中容器，跳过 Docker 运行时越权与挂载基线检查。"
                .to_string(),
        )
    } else if containers.is_empty() {
        (
            ScaStatus::Unknown,
            "检测到 /var/run/docker.sock，但未能枚举运行中容器（可能当前无运行中容器或尚无访问权限）。".to_string(),
        )
    } else {
        let mut risky = Vec::new();
        for ev in &containers {
            let name = ev.field("name").unwrap_or("unknown");
            let mut flags = Vec::new();
            if ev.field("privileged") == Some("true") {
                flags.push("privileged");
            }
            if ev.field("mounts_docker_sock") == Some("true") {
                flags.push("mounts_docker_sock");
            }
            if ev.field("sensitive_mounts").is_some_and(|s| !s.is_empty()) {
                flags.push("sensitive_mounts");
            }
            if ev.field("network_mode") == Some("host") {
                flags.push("host_network");
            }
            if ev.field("pid_mode") == Some("host") {
                flags.push("host_pid");
            }
            if !flags.is_empty() {
                risky.push(format!("{name} [{}]", flags.join(", ")));
            }
        }
        if risky.is_empty() {
            (
                ScaStatus::Pass,
                format!(
                    "已审计 {} 个运行中容器，未发现特权模式、docker.sock 挂载或高危宿主机目录挂载。",
                    containers.len()
                ),
            )
        } else {
            (
                ScaStatus::Fail,
                format!(
                    "审计 {} 个运行中容器，发现 {} 个存在逃逸/越权配置风险：{}",
                    containers.len(),
                    risky.len(),
                    risky.into_iter().take(6).collect::<Vec<_>>().join("；")
                ),
            )
        }
    };

    make_check(
        CheckMeta {
            id: "SCA-019",
            title: "Docker 容器特权、挂载与宿主机命名空间安全检查",
            category: "docker",
            severity: "high",
            status,
            evidence,
            rationale: "挂载 /var/run/docker.sock、启用 --privileged 或共享 host 命名空间的容器一旦出现 Web 漏洞，攻击者可直接逃逸接管宿主机 root。",
            remediation: "避免使用 --privileged；对管理面板类挂载 docker.sock 的容器严禁直接公网暴露，并改用反代鉴权或只读 socket 代理。",
            impact: "降低单个容器服务漏洞演变为整台宿主机沦陷的风险。",
            verification: "执行 docker ps -q | xargs -r docker inspect --format '{{.Name}} {{.HostConfig.Privileged}} {{.HostConfig.NetworkMode}}' 检查。",
        },
        checked_at,
    )
}

fn eval_sca_020_credential_and_key_exposure(
    #[cfg_attr(not(unix), allow(unused_variables))] scan_root: &Path,
    events: &[RawEvent],
    checked_at: DateTime<Utc>,
) -> ScaCheckResult {
    let mut exposures = BTreeSet::new();
    for ev in events
        .iter()
        .filter(|e| e.kind == "credential_file_exposure")
    {
        if let Some(p) = ev.field("path") {
            let kind = ev.field("exposure_kind").unwrap_or("exposed");
            exposures.insert(format!("{p} ({kind})"));
        }
    }

    {
        let mut ssh_dirs = vec![resolve_under_root(scan_root, Path::new("/root/.ssh"))];
        let home_dir = resolve_under_root(scan_root, Path::new("/home"));
        if let Ok(entries) = fs::read_dir(home_dir) {
            for entry in entries.flatten() {
                let candidate = entry.path().join(".ssh");
                if candidate.is_dir() {
                    ssh_dirs.push(candidate);
                }
            }
        }
        for dir in ssh_dirs {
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
                if crate::collectors::file_integrity::is_ssh_private_key_filename(name) {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let mode = meta.permissions().mode() & 0o7777;
                        if (mode & 0o077) != 0 {
                            exposures.insert(format!("{} (mode={:04o})", p.display(), mode));
                        }
                    }
                    if crate::collectors::file_integrity::is_unencrypted_ssh_private_key(&p) {
                        exposures.insert(format!("{} (ssh_private_key_unencrypted)", p.display()));
                    }
                }
            }
        }
    }

    let (status, evidence) = if exposures.is_empty() {
        (
            ScaStatus::Pass,
            "私钥与凭据审计完成：SSH 私钥权限最小化且未发现无口令明文私钥，受监控 Web 根目录未发现裸露 .env/.pem/.key/.git 凭据路径。"
                .to_string(),
        )
    } else {
        (
            ScaStatus::Fail,
            format!(
                "发现 {} 项私钥无口令/权限过宽或 Web 凭据暴露风险：{}",
                exposures.len(),
                exposures.into_iter().take(8).collect::<Vec<_>>().join("；")
            ),
        )
    };

    make_check(
        CheckMeta {
            id: "SCA-020",
            title: "SSH 私钥口令/权限与 Web 敏感凭据暴露检查",
            category: "files",
            severity: "high",
            status,
            evidence,
            rationale: "无口令加密或权限过宽的 SSH 私钥一旦单机失守即可被直接拿去撞库横向接管其他服务器；网站根目录的 .env/.pem/.key/.git 同样会导致密钥直泄。",
            remediation: "1) 为无口令私钥加口令 (`ssh-keygen -p -f <key>`) 并避免在线上服务器留存跨机私钥；2) 执行 fix_ssh_key_permissions 收紧权限；3) 将 .env/私钥移出 Web 根目录并轮换。",
            impact: "收紧权限与给私钥加口令可有效阻断单机失守后的私钥批量撞库横向渗透。",
            verification: "检查 ls -la ~/.ssh、私钥是否加密以及网站根目录是否存在 .env/.pem/.key/.git 暴露。",
        },
        checked_at,
    )
}

fn eval_sca_021_mysql_secure_file_priv(
    scan_root: &Path,
    events: &[RawEvent],
    checked_at: DateTime<Utc>,
) -> ScaCheckResult {
    let mysql_listening = events.iter().any(|ev| {
        ev.kind == "listening_socket"
            && ev.field("local_port") == Some("3306")
    });
    let conf_paths = [
        "/etc/my.cnf",
        "/etc/mysql/my.cnf",
        "/etc/mysql/mysql.conf.d",
        "/etc/mysql/mariadb.conf.d",
        "/etc/my.cnf.d",
    ];
    let mut conf_files = Vec::new();
    for raw in conf_paths {
        let p = resolve_under_root(scan_root, Path::new(raw));
        if p.is_file() {
            conf_files.push(p);
        } else if p.is_dir() {
            if let Ok(entries) = fs::read_dir(&p) {
                for entry in entries.flatten() {
                    let fp = entry.path();
                    if fp.is_file()
                        && fp
                            .extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("cnf"))
                    {
                        conf_files.push(fp);
                    }
                }
            }
        }
    }

    if !mysql_listening && conf_files.is_empty() {
        return make_check(
            CheckMeta {
                id: "SCA-021",
                title: "MySQL / MariaDB secure_file_priv 防写 Webshell 检查",
                category: "database",
                severity: "high",
                status: ScaStatus::NotApplicable,
                evidence: "未检测到本机 MySQL/MariaDB 配置或 3306 监听，跳过 secure_file_priv 检查。"
                    .to_string(),
                rationale: "若 MySQL 未限制 secure_file_priv，攻击者可利用 SQL 注入或弱口令执行 INTO OUTFILE 直接向网站目录写入 PHP Webshell。",
                remediation: "在 [mysqld] 段配置 secure_file_priv = NULL 或受限目录，并收回业务账号的 FILE 权限。",
                impact: "仅禁用数据库向任意目录导出文件，不影响常规业务 SQL 查询。",
                verification: "mysql -e \"SHOW VARIABLES LIKE 'secure_file_priv';\"",
            },
            checked_at,
        );
    }

    let mut found_setting: Option<(String, String)> = None;
    for path in &conf_files {
        let Ok(content) = fs::read_to_string(path) else {
            continue;
        };
        for line in content.lines() {
            let trimmed = line.split('#').next().unwrap_or("").trim();
            let trimmed = trimmed.split(';').next().unwrap_or("").trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                let key = k.trim().to_ascii_lowercase().replace('-', "_");
                if key == "secure_file_priv" {
                    let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
                    found_setting = Some((path.display().to_string(), val));
                }
            }
        }
    }

    let (status, evidence) = match found_setting {
        Some((path, val)) => {
            let lower = val.to_ascii_lowercase();
            if lower.is_empty() || lower == "/" || lower.contains("/www") || lower.contains("/var/www") {
                (
                    ScaStatus::Fail,
                    format!("MySQL 配置 {path} 中 secure_file_priv='{val}' 过于宽松，允许 INTO OUTFILE 写入 Webshell。"),
                )
            } else {
                (
                    ScaStatus::Pass,
                    format!("MySQL 配置 {path} 已限制 secure_file_priv='{val}'。"),
                )
            }
        }
        None => (
            ScaStatus::Fail,
            "检测到 MySQL/MariaDB 服务或配置文件，但未显式配置 secure_file_priv（建议设为 NULL 或 /var/lib/mysql-files 以防 INTO OUTFILE 写 Webshell）。"
                .to_string(),
        ),
    };

    make_check(
        CheckMeta {
            id: "SCA-021",
            title: "MySQL / MariaDB secure_file_priv 防写 Webshell 检查",
            category: "database",
            severity: "high",
            status,
            evidence,
            rationale: "未限制 secure_file_priv 且赋予 FILE 权限时，攻击者可通过 INTO OUTFILE 直接向网站目录落盘 PHP Webshell。",
            remediation: "在 /etc/mysql/mysql.conf.d/mysqld.cnf 的 [mysqld] 段加入 `secure_file_priv = NULL` 并重启 MySQL，同时收回业务账号的 FILE 权限。",
            impact: "禁止 MySQL 向磁盘任意目录写文件，彻底封堵 INTO OUTFILE 写马通道。",
            verification: "mysql -e \"SHOW VARIABLES LIKE 'secure_file_priv';\"",
        },
        checked_at,
    )
}

fn eval_sca_022_short_lived_exec_telemetry(
    config: &SentinelConfig,
    scan_root: &Path,
    checked_at: DateTime<Utc>,
) -> ScaCheckResult {
    let audit_readable = config.advanced_collectors.auditd_enabled
        && config
            .advanced_collectors
            .audit_log_paths
            .iter()
            .any(|p| fs::File::open(resolve_under_root(scan_root, p)).is_ok());
    let ebpf_enabled = config.advanced_collectors.ebpf_runtime_probe_enabled;

    let (status, evidence) = if audit_readable || ebpf_enabled {
        (
            ScaStatus::Pass,
            format!(
                "短命进程执行采集已就绪：auditd可读={audit_readable}，eBPF运行时探针={ebpf_enabled}。"
            ),
        )
    } else {
        (
            ScaStatus::Fail,
            "未检测到可读的 auditd 执行日志 (/var/log/audit/audit.log)，且 ebpf_runtime_probe_enabled=false；仅靠 60 秒轮询可能漏掉几秒即退出的扫描/拖库/撞库脚本。"
                .to_string(),
        )
    };

    make_check(
        CheckMeta {
            id: "SCA-022",
            title: "短生命周期进程与命令执行审计 (auditd / eBPF) 就绪检查",
            category: "system",
            severity: "medium",
            status,
            evidence,
            rationale: "攻击者常在 /tmp 下执行仅存活数秒的扫描、私钥撞库与拖库脚本，仅依赖周期性 /proc 轮询容易漏采。",
            remediation: "安装并启用 auditd（添加 `-a always,exit -F arch=b64 -S execve -k exec_audit`），或在配置中开启 `advanced_collectors.ebpf_runtime_probe_enabled = true`。",
            impact: "开启 auditd execve 审计或轻量 bpftrace 探针开销极低，可显著提升短命攻击脚本的捕获率。",
            verification: "systemctl is-active auditd && auditctl -l | grep execve",
        },
        checked_at,
    )
}

fn eval_sca_023_ssh_loglevel_verbose(ssh: &ParsedSshConfig, checked_at: DateTime<Utc>) -> ScaCheckResult {
    let (status, evidence) = if !ssh.present {
        (
            ScaStatus::NotApplicable,
            "未检测到 /etc/ssh/sshd_config。".to_string(),
        )
    } else if ssh.unreadable || ssh.has_unresolved_include || ssh.has_ambiguous_match {
        (
            ScaStatus::Unknown,
            "无法完整解析 sshd_config（存在受限 Include 或 Match 块）。".to_string(),
        )
    } else {
        let level = ssh
            .options
            .get("loglevel")
            .map(|v| v.trim().to_ascii_uppercase())
            .unwrap_or_else(|| "INFO (default)".to_string());
        if level == "VERBOSE" || level.starts_with("DEBUG") {
            (
                ScaStatus::Pass,
                format!("sshd_config 已启用详细认证审计级别：LogLevel {level}。"),
            )
        } else {
            (
                ScaStatus::Fail,
                format!(
                    "当前 sshd_config LogLevel={level}；默认 INFO 级别在遭遇多私钥撞库时可能遗漏部分公钥指纹与 Failed publickey 明细。"
                ),
            )
        }
    };

    make_check(
        CheckMeta {
            id: "SCA-023",
            title: "OpenSSH 认证审计日志级别 (LogLevel VERBOSE) 检查",
            category: "ssh",
            severity: "medium",
            status,
            evidence,
            rationale: "开启 LogLevel VERBOSE 可记录每次 SSH 登录及失败尝试使用的公钥 SHA256 指纹，是识别被盗私钥撞库与陌生密钥登录的关键依据。",
            remediation: "在 /etc/ssh/sshd_config 中配置 `LogLevel VERBOSE`，执行 `sshd -t && systemctl reload sshd` 生效。",
            impact: "日志增量极小，不影响任何现有 SSH 连接或密钥认证流程。",
            verification: "sshd -T | grep -i '^loglevel'",
        },
        checked_at,
    )
}

fn eval_sca_024_pve_virtualization_audit(
    config: &SentinelConfig,
    scan_root: &Path,
    checked_at: DateTime<Utc>,
) -> ScaCheckResult {
    let pve_dir = resolve_under_root(scan_root, Path::new("/etc/pve"));
    let qm_bin = resolve_under_root(scan_root, Path::new("/usr/sbin/qm"));
    if !pve_dir.is_dir() && !qm_bin.exists() {
        return make_check(
            CheckMeta {
                id: "SCA-024",
                title: "PVE 宿主机虚拟化执行与磁盘快照审计就绪检查",
                category: "system",
                severity: "high",
                status: ScaStatus::NotApplicable,
                evidence: "当前主机未检测到 Proxmox VE (/etc/pve 或 /usr/sbin/qm)，不适用。".to_string(),
                rationale: "PVE 宿主机 root 权限可直接通过 qm guest exec 或 LVM 快照无痕读取虚拟机磁盘。",
                remediation: "无需处理（非 PVE 宿主机）。",
                impact: "无。",
                verification: "test -d /etc/pve",
            },
            checked_at,
        );
    }

    let audit_readable = config.advanced_collectors.auditd_enabled
        && config
            .advanced_collectors
            .audit_log_paths
            .iter()
            .any(|p| fs::File::open(resolve_under_root(scan_root, p)).is_ok());

    let qemu_dir = pve_dir.join("qemu-server");
    let mut agent_enabled_vms = Vec::new();
    if let Ok(entries) = fs::read_dir(&qemu_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("conf") {
                continue;
            }
            if let Ok(text) = fs::read_to_string(&path) {
                // Only inspect top-level active VM config (stop at first `[snapshot]` section)
                let enabled = text
                    .lines()
                    .take_while(|line| !line.trim_start().starts_with('['))
                    .any(|line| {
                        let t = line.trim().to_ascii_lowercase();
                        let Some(rest) = t.strip_prefix("agent:") else {
                            return false;
                        };
                        let first_part = rest.trim().split(',').next().unwrap_or("").trim();
                        first_part == "1"
                            || first_part == "enabled=1"
                            || rest
                                .split(',')
                                .any(|p| p.trim() == "enabled=1")
                    });
                if enabled {
                    if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                        agent_enabled_vms.push(stem.to_string());
                    }
                }
            }
        }
    }
    agent_enabled_vms.sort();

    let (status, evidence) = if !audit_readable {
        (
            ScaStatus::Fail,
            format!(
                "检测到 PVE 宿主机，但未开启可读的 auditd 审计日志（启用 qemu-guest-agent 的 VM 数: {} [{}]）；无法捕获 qm guest exec 与 LVM 快照窃密行为。",
                agent_enabled_vms.len(),
                agent_enabled_vms.join(",")
            ),
        )
    } else if !agent_enabled_vms.is_empty() {
        (
            ScaStatus::Pass,
            format!(
                "PVE 宿主机已就绪 auditd 审计；提醒：发现 {} 台启用 qemu-guest-agent 的虚拟机 [{}]，建议对非必要 VM 关闭 guest-exec 并开启 PVE 管理 2FA。",
                agent_enabled_vms.len(),
                agent_enabled_vms.join(",")
            ),
        )
    } else {
        (
            ScaStatus::Pass,
            "PVE 宿主机已就绪 auditd 审计，且未发现启用 qemu-guest-agent 的虚拟机配置。".to_string(),
        )
    };

    make_check(
        CheckMeta {
            id: "SCA-024",
            title: "PVE 宿主机虚拟化执行与磁盘快照审计就绪检查",
            category: "system",
            severity: "high",
            status,
            evidence,
            rationale: "攻击者控制 PVE 宿主机后，可通过 `qm guest exec` 免凭据操作虚拟机，或用 `lvcreate -s + kpartx` 只读快照离线拷贝虚拟机磁盘且虚拟机内零痕迹。",
            remediation: "在 PVE 宿主机部署 auditd 并加载 LiteGuard 虚拟化审计规则（监控 qm/pct/lvcreate/kpartx），开启 PVE 2FA，并对不需要宿主机执行命令的 VM 禁用 guest-exec。",
            impact: "仅增加宿主机侧只读审计，不影响现有虚拟机运行。",
            verification: "systemctl is-active auditd && auditctl -l | grep -E 'qm|lvcreate|kpartx'",
        },
        checked_at,
    )
}

fn eval_sca_025_cloud_init_ssh_key_overwrite(
    scan_root: &Path,
    checked_at: DateTime<Utc>,
) -> ScaCheckResult {
    let services = crate::remediate::detect_cloud_init_authkeys_overwrite_services(scan_root);
    let (status, evidence) = if services.is_empty() {
        (
            ScaStatus::Pass,
            "未发现开机覆写 SSH authorized_keys 的 cloud-init 风险服务。".to_string(),
        )
    } else {
        (
            ScaStatus::Fail,
            format!(
                "检测到已启用的开机覆写公钥服务 [{}]：服务器重启时可能强行覆盖 /root/.ssh/authorized_keys，导致您手动添加的常用 SSH 密钥被清空而失联！",
                services.join(", ")
            ),
        )
    };
    make_check(
        CheckMeta {
            id: "SCA-025",
            title: "云镜像开机覆写 SSH 公钥失联风险检查",
            category: "ssh",
            severity: "high",
            status,
            evidence,
            rationale: "部分云厂商镜像预装了 cloud-init-replace-authkeys 等开机覆写服务，每次重启都会用控制台初始密钥覆盖 /root/.ssh/authorized_keys，清除管理员后续新增的公钥，在纯公钥模式下极易造成重启后失联。",
            remediation: "前往「主机安全 -> 安全 SSH 与防火墙 -> 应急 SSH 救援」一键禁用该开机覆写服务，或在终端执行 systemctl disable cloud-init-replace-authkeys.service。",
            impact: "禁用后仅停止每次重启强制覆盖公钥，不影响网络初始化或现有 SSH 登录。",
            verification: "systemctl is-enabled cloud-init-replace-authkeys.service",
        },
        checked_at,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sca_never_false_passes_on_ambiguous_match_or_missing_backup() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        fs::create_dir_all(root.join("etc/ssh")).expect("mkdir ssh");
        fs::write(
            root.join("etc/ssh/sshd_config"),
            "PasswordAuthentication no\nMatch User deploy\nPasswordAuthentication yes\n",
        )
        .expect("write sshd_config");

        let cfg = SentinelConfig::default();
        let checks = evaluate_sca(&cfg, root, &[], &[], None);
        assert_eq!(checks.len(), 25);

        let sca1 = checks
            .iter()
            .find(|c| c.check_id == "SCA-001")
            .expect("sca1");
        assert_eq!(sca1.status, ScaStatus::Unknown);

        let sca11 = checks
            .iter()
            .find(|c| c.check_id == "SCA-011")
            .expect("sca11");
        assert_ne!(sca11.status, ScaStatus::Pass);

        let sca15 = checks
            .iter()
            .find(|c| c.check_id == "SCA-015")
            .expect("sca15");
        assert_eq!(sca15.status, ScaStatus::Fail);
    }

    #[test]
    fn sca_detects_hardened_and_vulnerable_fixtures_and_computes_weighted_score() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        fs::create_dir_all(root.join("etc/ssh")).expect("mkdir ssh");
        fs::create_dir_all(root.join("var/lib/liteguard/backups")).expect("mkdir backups");
        fs::create_dir_all(root.join("etc/apt/apt.conf.d")).expect("mkdir apt");
        fs::create_dir_all(root.join("run/systemd/timesync")).expect("mkdir sync");

        fs::write(
            root.join("etc/ssh/sshd_config"),
            "PasswordAuthentication no\nPermitRootLogin no\nPermitEmptyPasswords no\n",
        )
        .expect("write sshd");
        fs::write(
            root.join("etc/passwd"),
            "root:x:0:0:root:/root:/bin/bash\nbackdoor:x:0:0::/root:/bin/sh\n",
        )
        .expect("write passwd");
        fs::write(
            root.join("etc/apt/apt.conf.d/20auto-upgrades"),
            "APT::Periodic::Update-Package-Lists \"1\";\n",
        )
        .expect("apt");
        fs::write(root.join("run/systemd/timesync/synchronized"), "").expect("sync");
        fs::write(
            root.join("var/lib/liteguard/backups/panel.db.bak"),
            b"sqlite-backup",
        )
        .expect("bak");

        let cfg = SentinelConfig::default();
        let checks = evaluate_sca(&cfg, root, &[], &[], None);
        assert_eq!(
            checks
                .iter()
                .find(|c| c.check_id == "SCA-001")
                .unwrap()
                .status,
            ScaStatus::Pass
        );
        assert_eq!(
            checks
                .iter()
                .find(|c| c.check_id == "SCA-002")
                .unwrap()
                .status,
            ScaStatus::Pass
        );
        assert_eq!(
            checks
                .iter()
                .find(|c| c.check_id == "SCA-005")
                .unwrap()
                .status,
            ScaStatus::Fail
        );
        assert_eq!(
            checks
                .iter()
                .find(|c| c.check_id == "SCA-015")
                .unwrap()
                .status,
            ScaStatus::Pass
        );

        let summary = compute_sca_score(&checks);
        assert!(summary.score.is_some());
        assert!(summary.critical_or_high_failures >= 1);

        // When no checks are determined, score MUST be None
        let only_unknown = vec![make_check(
            CheckMeta {
                id: "SCA-001",
                title: "x",
                category: "ssh",
                severity: "high",
                status: ScaStatus::Unknown,
                evidence: "u".to_string(),
                rationale: "r",
                remediation: "m",
                impact: "i",
                verification: "v",
            },
            Utc::now(),
        )];
        assert_eq!(compute_sca_score(&only_unknown).score, None);
    }

    #[test]
    fn sca_016_017_018_detect_tailscale_forwarding_mesh_exposure_and_anti_lockout() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        fs::create_dir_all(root.join("var/lib/tailscale")).unwrap();
        fs::create_dir_all(root.join("proc/sys/net/ipv4")).unwrap();
        fs::write(root.join("proc/sys/net/ipv4/ip_forward"), "1\n").unwrap();

        let mut cfg = SentinelConfig::default();
        cfg.active_response.enabled = true;
        let events = vec![
            RawEvent::new("network", "listening_socket")
                .with_field("local_addr", "100.64.0.10")
                .with_field("local_port", "5000")
                .with_field("process_name", "synology-dsm"),
            RawEvent::new("network", "outbound_connection")
                .with_field("remote_addr", "100.64.0.22")
                .with_field("remote_port", "445")
                .with_field("remote_mesh", "true"),
        ];

        let checks = evaluate_sca(&cfg, root, &events, &[], None);
        assert_eq!(checks.len(), 25);
        assert_eq!(
            checks
                .iter()
                .find(|c| c.check_id == "SCA-016")
                .unwrap()
                .status,
            ScaStatus::Fail
        );
        assert_eq!(
            checks
                .iter()
                .find(|c| c.check_id == "SCA-017")
                .unwrap()
                .status,
            ScaStatus::Fail
        );
        assert_eq!(
            checks
                .iter()
                .find(|c| c.check_id == "SCA-018")
                .unwrap()
                .status,
            ScaStatus::Fail
        );

        // Hardened: ip_forward=0, loopback listener only, allowlist IP set
        fs::write(root.join("proc/sys/net/ipv4/ip_forward"), "0\n").unwrap();
        cfg.allowlist.ips.push("203.0.113.10/32".to_string());
        let safe_events = vec![RawEvent::new("network", "listening_socket")
            .with_field("local_addr", "127.0.0.1")
            .with_field("local_port", "6379")
            .with_field("process_name", "redis-server")];
        let checks2 = evaluate_sca(&cfg, root, &safe_events, &[], None);
        assert_eq!(
            checks2
                .iter()
                .find(|c| c.check_id == "SCA-016")
                .unwrap()
                .status,
            ScaStatus::Pass
        );
        assert_eq!(
            checks2
                .iter()
                .find(|c| c.check_id == "SCA-017")
                .unwrap()
                .status,
            ScaStatus::Pass
        );
        assert_eq!(
            checks2
                .iter()
                .find(|c| c.check_id == "SCA-018")
                .unwrap()
                .status,
            ScaStatus::Pass
        );
    }

    #[test]
    fn sca_019_and_020_audit_docker_posture_and_credential_metadata() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let cfg = SentinelConfig::default();

        let events = vec![
            RawEvent::new("docker", "docker_socket").with_field("path", "/var/run/docker.sock"),
            RawEvent::new("docker", "docker_container")
                .with_field("name", "portainer")
                .with_field("mounts_docker_sock", "true")
                .with_field("privileged", "false")
                .with_field("network_mode", "bridge"),
            RawEvent::new("file_integrity", "credential_file_exposure")
                .with_field("path", "/var/www/html/.env")
                .with_field("exposure_kind", "webroot_sensitive_credential"),
        ];

        let checks = evaluate_sca(&cfg, root, &events, &[], None);
        assert_eq!(
            checks
                .iter()
                .find(|c| c.check_id == "SCA-019")
                .unwrap()
                .status,
            ScaStatus::Fail
        );
        assert_eq!(
            checks
                .iter()
                .find(|c| c.check_id == "SCA-020")
                .unwrap()
                .status,
            ScaStatus::Fail
        );

        let safe_events = vec![
            RawEvent::new("docker", "docker_socket").with_field("path", "/var/run/docker.sock"),
            RawEvent::new("docker", "docker_container")
                .with_field("name", "nginx")
                .with_field("mounts_docker_sock", "false")
                .with_field("privileged", "false")
                .with_field("network_mode", "bridge"),
        ];
        let safe_checks = evaluate_sca(&cfg, root, &safe_events, &[], None);
        assert_eq!(
            safe_checks
                .iter()
                .find(|c| c.check_id == "SCA-019")
                .unwrap()
                .status,
            ScaStatus::Pass
        );
        assert_eq!(
            safe_checks
                .iter()
                .find(|c| c.check_id == "SCA-020")
                .unwrap()
                .status,
            ScaStatus::Pass
        );
    }

    #[test]
    fn sca_025_detects_cloud_init_authkeys_overwrite_service() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = SentinelConfig::default();

        // Clean host -> Pass
        let clean = evaluate_sca(&cfg, dir.path(), &[], &[], None);
        assert_eq!(
            clean.iter().find(|c| c.check_id == "SCA-025").unwrap().status,
            ScaStatus::Pass
        );

        // Enabled cloud-init-replace-authkeys.service -> Fail
        let wants_dir = dir
            .path()
            .join("etc/systemd/system/multi-user.target.wants");
        fs::create_dir_all(&wants_dir).unwrap();
        fs::write(
            wants_dir.join("cloud-init-replace-authkeys.service"),
            "[Unit]\nDescription=Mock cloud-init authkeys overwrite\n",
        )
        .unwrap();
        let flagged = evaluate_sca(&cfg, dir.path(), &[], &[], None);
        let sca25 = flagged.iter().find(|c| c.check_id == "SCA-025").unwrap();
        assert_eq!(sca25.status, ScaStatus::Fail);
        assert!(sca25
            .evidence_summary
            .contains("cloud-init-replace-authkeys.service"));
    }
}
