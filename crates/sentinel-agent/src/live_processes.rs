use chrono::{DateTime, Utc};
use sentinel_core::control_plane::is_protected_system_process;
use sentinel_core::{SentinelConfig, SentinelError, SentinelResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;

const LIVE_PROCESSES_RULE_ID: &str = "live_processes_latest";
pub const MAX_HEARTBEAT_PROCESSES: usize = 120;
const MAX_CMDLINE_CHARS: usize = 240;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LiveProcessItem {
    pub pid: u32,
    pub ppid: u32,
    pub user: String,
    pub uid: u32,
    pub state: String,
    pub name: String,
    pub cpu_percent: f64,
    pub mem_percent: f64,
    pub rss_bytes: u64,
    pub vsz_bytes: u64,
    pub threads: u32,
    pub uptime_seconds: u64,
    pub start_ticks: u64,
    pub exe: String,
    pub cmdline: String,
    pub cwd: String,
    pub container: String,
    pub protected: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub protected_reason: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct LiveProcessSummary {
    pub total_count: usize,
    pub running_count: usize,
    pub sleeping_count: usize,
    pub zombie_count: usize,
    pub total_cpu_percent: f64,
    pub total_rss_bytes: u64,
    pub sampled_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct LiveProcessSnapshot {
    pub summary: LiveProcessSummary,
    pub items: Vec<LiveProcessItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CpuSampleCache {
    sampled_at: DateTime<Utc>,
    /// pid -> (start_ticks, total_proc_ticks)
    samples: BTreeMap<u32, (u64, u64)>,
}

#[derive(Debug, Clone)]
struct ParsedProcStat {
    comm: String,
    state: String,
    ppid: u32,
    total_ticks: u64,
    threads: u32,
    start_ticks: u64,
    vsize_bytes: u64,
    rss_pages: u64,
}

pub fn save_latest_live_processes(store: &crate::storage::SqliteStore) -> SentinelResult<()> {
    use std::sync::{Mutex, OnceLock};
    static CPU_SAMPLES_MEM: OnceLock<Mutex<HashMap<std::path::PathBuf, CpuSampleCache>>> =
        OnceLock::new();
    let now = Utc::now();
    let key = store.path().to_path_buf();
    let prev = CPU_SAMPLES_MEM
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .ok()
        .and_then(|map| map.get(&key).cloned());
    let elapsed_secs = prev
        .as_ref()
        .map(|p| {
            let ms = now.signed_duration_since(p.sampled_at).num_milliseconds();
            if ms > 50 {
                (ms as f64) / 1000.0
            } else {
                0.0
            }
        })
        .unwrap_or(0.0);

    let (snapshot, next_samples) = collect_live_processes_from_proc(
        Path::new("/proc"),
        Path::new("/etc/passwd"),
        prev.as_ref().map(|p| &p.samples),
        elapsed_secs,
        "",
        "cpu",
        MAX_HEARTBEAT_PROCESSES,
    );
    if let Ok(mut map) = CPU_SAMPLES_MEM
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
    {
        map.insert(
            key.clone(),
            CpuSampleCache {
                sampled_at: now,
                samples: next_samples,
            },
        );
    }
    if let Ok(mut map) = live_processes_mem_cache().lock() {
        map.insert(key, snapshot);
    }
    Ok(())
}

fn live_processes_mem_cache()
-> &'static std::sync::Mutex<HashMap<std::path::PathBuf, LiveProcessSnapshot>> {
    use std::sync::{Mutex, OnceLock};
    static LIVE_PROCESSES_MEM: OnceLock<Mutex<HashMap<std::path::PathBuf, LiveProcessSnapshot>>> =
        OnceLock::new();
    LIVE_PROCESSES_MEM.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn load_latest_live_processes(
    store: &crate::storage::SqliteStore,
) -> SentinelResult<Option<LiveProcessSnapshot>> {
    if let Ok(map) = live_processes_mem_cache().lock() {
        if let Some(snap) = map.get(store.path()) {
            return Ok(Some(snap.clone()));
        }
    }
    store.load_rule_state::<LiveProcessSnapshot>(LIVE_PROCESSES_RULE_ID)
}

/// Read-only on-demand live process + resource probe executed via `inspect_forensics` (`mode = "live_processes"`).
/// Uses a short 180ms two-pass delta on Linux so CPU % matches real-time `top` accuracy immediately.
pub fn inspect_live_processes_forensic(
    _config: &SentinelConfig,
    args: &Value,
) -> SentinelResult<Value> {
    let query = args
        .get("query")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let sort = args
        .get("sort")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("cpu");
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(120)
        .clamp(1, 200) as usize;

    let proc_root = Path::new("/proc");
    let passwd_path = Path::new("/etc/passwd");

    let (snapshot, live_metrics) = if cfg!(target_os = "linux") && proc_root.exists() {
        let t0 = std::time::Instant::now();
        let (_, first_samples) = collect_live_processes_from_proc(
            proc_root,
            passwd_path,
            None,
            0.0,
            "",
            "cpu",
            1,
        );
        let cpu0 = read_host_cpu_ticks(proc_root);
        std::thread::sleep(std::time::Duration::from_millis(180));
        let elapsed = t0.elapsed().as_secs_f64();
        let cpu1 = read_host_cpu_ticks(proc_root);
        let (snap, _) = collect_live_processes_from_proc(
            proc_root,
            passwd_path,
            Some(&first_samples),
            elapsed,
            query,
            sort,
            limit,
        );
        let metrics = sample_quick_host_metrics(proc_root, cpu0, cpu1);
        (snap, Some(metrics))
    } else {
        let (snap, _) = collect_live_processes_from_proc(
            proc_root,
            passwd_path,
            None,
            0.0,
            query,
            sort,
            limit,
        );
        (snap, None)
    };

    Ok(json!({
        "mode": "live_processes",
        "sampled_at": snapshot.summary.sampled_at,
        "summary": snapshot.summary,
        "items": snapshot.items,
        "metrics": live_metrics,
    }))
}

pub fn collect_live_processes_from_proc(
    proc_root: &Path,
    passwd_path: &Path,
    prev_samples: Option<&BTreeMap<u32, (u64, u64)>>,
    elapsed_secs: f64,
    query: &str,
    sort_by: &str,
    limit: usize,
) -> (LiveProcessSnapshot, BTreeMap<u32, (u64, u64)>) {
    let sampled_at = Utc::now().to_rfc3339();
    let mut next_samples = BTreeMap::new();
    if !proc_root.exists() {
        return (
            LiveProcessSnapshot {
                summary: LiveProcessSummary {
                    sampled_at,
                    ..Default::default()
                },
                items: Vec::new(),
            },
            next_samples,
        );
    }

    let uid_map = load_uid_username_map(passwd_path);
    let mem_total_bytes = read_mem_total_bytes(proc_root).unwrap_or(0);
    let host_uptime_secs = read_uptime_seconds(proc_root).unwrap_or(0.0);
    let clock_ticks = clock_ticks_per_second();
    let page_size = host_page_size();
    let self_pid = std::process::id();
    let q_lc = query.trim().to_ascii_lowercase();

    let mut all_items: Vec<LiveProcessItem> = Vec::new();
    let mut summary = LiveProcessSummary {
        sampled_at,
        ..Default::default()
    };

    let Ok(entries) = fs::read_dir(proc_root) else {
        return (
            LiveProcessSnapshot {
                summary,
                items: Vec::new(),
            },
            next_samples,
        );
    };

    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(pid) = fname.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let pdir = entry.path();
        let Ok(stat_raw) = fs::read_to_string(pdir.join("stat")) else {
            continue;
        };
        let Some(parsed) = parse_proc_stat(&stat_raw) else {
            continue;
        };

        next_samples.insert(pid, (parsed.start_ticks, parsed.total_ticks));

        let status_raw = fs::read_to_string(pdir.join("status")).unwrap_or_default();
        let uid = parse_status_uid(&status_raw).unwrap_or(0);
        let user = uid_map
            .get(&uid)
            .cloned()
            .unwrap_or_else(|| uid.to_string());
        let rss_bytes = parse_status_vm_rss_bytes(&status_raw)
            .unwrap_or_else(|| parsed.rss_pages.saturating_mul(page_size));
        let mem_percent = if mem_total_bytes > 0 {
            round1((rss_bytes as f64 / mem_total_bytes as f64) * 100.0)
        } else {
            0.0
        };

        let start_secs = parsed.start_ticks as f64 / clock_ticks;
        let uptime_seconds = if host_uptime_secs >= start_secs {
            (host_uptime_secs - start_secs) as u64
        } else {
            0
        };

        let cpu_percent = if let Some(prev) = prev_samples {
            if elapsed_secs > 0.05 {
                if let Some(&(prev_start, prev_ticks)) = prev.get(&pid) {
                    if prev_start == parsed.start_ticks && parsed.total_ticks >= prev_ticks {
                        let dticks = (parsed.total_ticks - prev_ticks) as f64;
                        round1(((dticks / clock_ticks) / elapsed_secs) * 100.0)
                    } else {
                        0.0
                    }
                } else {
                    0.0
                }
            } else {
                lifetime_cpu_percent(parsed.total_ticks, clock_ticks, uptime_seconds)
            }
        } else {
            lifetime_cpu_percent(parsed.total_ticks, clock_ticks, uptime_seconds)
        };

        summary.total_count += 1;
        match parsed.state.as_str() {
            "R" => summary.running_count += 1,
            "Z" => summary.zombie_count += 1,
            _ => summary.sleeping_count += 1,
        }
        summary.total_cpu_percent += cpu_percent;
        summary.total_rss_bytes = summary.total_rss_bytes.saturating_add(rss_bytes);

        let exe = fs::read_link(pdir.join("exe"))
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        let cwd = fs::read_link(pdir.join("cwd"))
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        let raw_cmdline = read_cmdline(&pdir);
        let cmdline = sanitize_cmdline(&raw_cmdline);
        let cgroup = fs::read_to_string(pdir.join("cgroup")).unwrap_or_default();
        let container = extract_container_label(&cgroup);

        let protected_reason = if pid == self_pid {
            Some("LiteGuard Agent 自身安全守护进程受保护")
        } else {
            is_protected_system_process(pid, parsed.ppid, &parsed.comm, &exe)
        };
        let protected = protected_reason.is_some();

        if !q_lc.is_empty() {
            let pid_s = pid.to_string();
            let hit = pid_s == q_lc
                || pid_s.contains(&q_lc)
                || parsed.comm.to_ascii_lowercase().contains(&q_lc)
                || user.to_ascii_lowercase().contains(&q_lc)
                || exe.to_ascii_lowercase().contains(&q_lc)
                || cmdline.to_ascii_lowercase().contains(&q_lc)
                || container.to_ascii_lowercase().contains(&q_lc);
            if !hit {
                continue;
            }
        }

        all_items.push(LiveProcessItem {
            pid,
            ppid: parsed.ppid,
            user,
            uid,
            state: parsed.state,
            name: parsed.comm,
            cpu_percent,
            mem_percent,
            rss_bytes,
            vsz_bytes: parsed.vsize_bytes,
            threads: parsed.threads.max(1),
            uptime_seconds,
            start_ticks: parsed.start_ticks,
            exe: truncate_chars(&exe, 200),
            cmdline,
            cwd: truncate_chars(&cwd, 160),
            container,
            protected,
            protected_reason: protected_reason.unwrap_or("").to_string(),
        });
    }

    summary.total_cpu_percent = round1(summary.total_cpu_percent);

    match sort_by.trim().to_ascii_lowercase().as_str() {
        "mem" | "memory" | "rss" => {
            all_items.sort_by(|a, b| {
                b.rss_bytes
                    .cmp(&a.rss_bytes)
                    .then_with(|| b.cpu_percent.total_cmp(&a.cpu_percent))
                    .then_with(|| a.pid.cmp(&b.pid))
            });
        }
        "pid" => {
            all_items.sort_by_key(|a| a.pid);
        }
        "name" => {
            all_items.sort_by(|a, b| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
                    .then_with(|| a.pid.cmp(&b.pid))
            });
        }
        _ => {
            all_items.sort_by(|a, b| {
                b.cpu_percent
                    .total_cmp(&a.cpu_percent)
                    .then_with(|| b.rss_bytes.cmp(&a.rss_bytes))
                    .then_with(|| a.pid.cmp(&b.pid))
            });
        }
    }

    all_items.truncate(limit.clamp(1, 250));
    (
        LiveProcessSnapshot {
            summary,
            items: all_items,
        },
        next_samples,
    )
}

/// Execute `remediate_risk` action `"terminate_process"` with strict anti-lockout & PID-reuse guards.
pub fn execute_terminate_process_remediation(
    sys_root: &Path,
    args: &Value,
) -> SentinelResult<crate::remediate::RemediationOutcome> {
    let pid = args
        .get("pid")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| SentinelError::Config("缺少有效的进程 PID".to_string()))?;
    let signal = args
        .get("signal")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "TERM".to_string());
    if !matches!(signal.as_str(), "TERM" | "KILL") {
        return Err(SentinelError::Config(
            "signal 仅允许 TERM（优雅终止）或 KILL（强制结束）".to_string(),
        ));
    }
    let expected_name = args
        .get("expected_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let expected_start_ticks = args.get("expected_start_ticks").and_then(Value::as_u64);

    if pid <= 2 {
        return Err(SentinelError::Config(format!(
            "防失联底线拒绝终止系统核心 PID {pid}"
        )));
    }
    if pid == std::process::id() {
        return Err(SentinelError::Config(
            "防失联底线拒绝终止 LiteGuard Agent 自身进程".to_string(),
        ));
    }

    let proc_root = if sys_root == Path::new("/") {
        Path::new("/proc").to_path_buf()
    } else {
        sys_root.join("proc")
    };
    let pdir = proc_root.join(pid.to_string());
    let stat_raw = fs::read_to_string(pdir.join("stat")).map_err(|_| {
        SentinelError::Config(format!("进程 PID {pid} 已不存在或已退出，无需终止"))
    })?;
    let parsed = parse_proc_stat(&stat_raw).ok_or_else(|| {
        SentinelError::Config(format!("无法解析进程 PID {pid} 状态，已安全中止操作"))
    })?;
    let exe = fs::read_link(pdir.join("exe"))
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();

    if let Some(reason) = is_protected_system_process(pid, parsed.ppid, &parsed.comm, &exe) {
        return Err(SentinelError::Config(format!(
            "防失联底线拦截：禁止终止进程 {} (PID {}) — {reason}",
            parsed.comm, pid
        )));
    }

    if let Some(exp_name) = expected_name {
        if !parsed.comm.eq_ignore_ascii_case(exp_name) {
            return Err(SentinelError::Config(format!(
                "PID 复用防误杀保护：PID {pid} 当前进程为 '{}'，与预期 '{}' 不一致，已拒绝终止",
                parsed.comm, exp_name
            )));
        }
    }
    if let Some(exp_ticks) = expected_start_ticks.filter(|v| *v > 0) {
        if parsed.start_ticks != exp_ticks {
            return Err(SentinelError::Config(format!(
                "PID 复用防误杀保护：PID {pid} 启动时间戳已变更（原 {exp_ticks}，现 {}），已拒绝终止",
                parsed.start_ticks
            )));
        }
    }

    if sys_root != Path::new("/") {
        return Ok(crate::remediate::RemediationOutcome {
            action: "terminate_process".to_string(),
            status: "applied".to_string(),
            detail: format!(
                "dry-run validated: SIG{signal} -> {} (PID {pid})",
                parsed.comm
            ),
            changed_files: Vec::new(),
            backup_files: Vec::new(),
        });
    }

    #[cfg(unix)]
    {
        let sig_num = if signal == "KILL" {
            libc::SIGKILL
        } else {
            libc::SIGTERM
        };
        let rc = unsafe { libc::kill(pid as libc::pid_t, sig_num) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ESRCH) {
                return Ok(crate::remediate::RemediationOutcome {
                    action: "terminate_process".to_string(),
                    status: "noop".to_string(),
                    detail: format!("进程 {} (PID {pid}) 在发送信号前已退出", parsed.comm),
                    changed_files: Vec::new(),
                    backup_files: Vec::new(),
                });
            }
            return Err(SentinelError::Config(format!(
                "向进程 {} (PID {pid}) 发送 SIG{signal} 失败: {err}",
                parsed.comm
            )));
        }

        // Poll briefly up to 1.2s so UI gets instant confirmation whether process exited
        let mut exited = false;
        for _ in 0..12 {
            std::thread::sleep(std::time::Duration::from_millis(100));
            match fs::read_to_string(pdir.join("stat"))
                .ok()
                .and_then(|s| parse_proc_stat(&s))
            {
                None => {
                    exited = true;
                    break;
                }
                Some(cur) if cur.start_ticks != parsed.start_ticks || cur.state == "Z" => {
                    exited = true;
                    break;
                }
                Some(_) => {}
            }
        }

        let detail = if exited {
            format!("已成功结束进程 {} (PID {pid}，信号 SIG{signal})", parsed.comm)
        } else {
            format!(
                "已向进程 {} (PID {pid}) 发送 SIG{signal}，进程正在清理退出（若持续未退出可改用 SIGKILL）",
                parsed.comm
            )
        };
        Ok(crate::remediate::RemediationOutcome {
            action: "terminate_process".to_string(),
            status: "applied".to_string(),
            detail,
            changed_files: Vec::new(),
            backup_files: Vec::new(),
        })
    }

    #[cfg(not(unix))]
    {
        Err(SentinelError::Config(
            "terminate_process is only supported on Linux/Unix hosts".to_string(),
        ))
    }
}

fn parse_proc_stat(raw: &str) -> Option<ParsedProcStat> {
    let open = raw.find('(')?;
    let close = raw.rfind(')')?;
    if close <= open {
        return None;
    }
    let comm = raw[open + 1..close].trim().to_string();
    let rest = raw.get(close + 2..)?;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // fields[0] = state (field 3 in proc(5))
    // fields[1] = ppid (field 4)
    // fields[11] = utime (field 14)
    // fields[12] = stime (field 15)
    // fields[17] = num_threads (field 20)
    // fields[19] = starttime (field 22)
    // fields[20] = vsize (field 23)
    // fields[21] = rss (field 24)
    if fields.len() < 22 {
        return None;
    }
    let state = fields[0].to_string();
    let ppid = fields[1].parse::<u32>().unwrap_or(0);
    let utime = fields[11].parse::<u64>().unwrap_or(0);
    let stime = fields[12].parse::<u64>().unwrap_or(0);
    let threads = fields[17].parse::<u32>().unwrap_or(1);
    let start_ticks = fields[19].parse::<u64>().unwrap_or(0);
    let vsize_bytes = fields[20].parse::<u64>().unwrap_or(0);
    let rss_pages = fields[21].parse::<i64>().unwrap_or(0).max(0) as u64;
    Some(ParsedProcStat {
        comm,
        state,
        ppid,
        total_ticks: utime.saturating_add(stime),
        threads,
        start_ticks,
        vsize_bytes,
        rss_pages,
    })
}

fn parse_status_uid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|tok| tok.parse::<u32>().ok())
}

fn parse_status_vm_rss_bytes(status: &str) -> Option<u64> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|tok| tok.parse::<u64>().ok())
        .map(|kib| kib.saturating_mul(1024))
}

fn load_uid_username_map(passwd_path: &Path) -> BTreeMap<u32, String> {
    let mut map = BTreeMap::new();
    let Ok(raw) = fs::read_to_string(passwd_path) else {
        return map;
    };
    for line in raw.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 3 {
            if let Ok(uid) = parts[2].trim().parse::<u32>() {
                map.entry(uid).or_insert_with(|| parts[0].trim().to_string());
            }
        }
    }
    map
}

fn read_mem_total_bytes(proc_root: &Path) -> Option<u64> {
    let raw = fs::read_to_string(proc_root.join("meminfo")).ok()?;
    raw.lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|tok| tok.parse::<u64>().ok())
        .map(|kib| kib.saturating_mul(1024))
}

fn read_uptime_seconds(proc_root: &Path) -> Option<f64> {
    let raw = fs::read_to_string(proc_root.join("uptime")).ok()?;
    raw.split_whitespace().next()?.parse::<f64>().ok()
}

fn read_cmdline(pdir: &Path) -> String {
    let Ok(bytes) = fs::read(pdir.join("cmdline")) else {
        return String::new();
    };
    bytes
        .split(|b| *b == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

fn sanitize_cmdline(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let mut out = Vec::new();
    let mut mask_next = false;
    for tok in trimmed.split_whitespace() {
        if mask_next {
            out.push("[masked]".to_string());
            mask_next = false;
            continue;
        }
        let lower = tok.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "-p" | "--password" | "--passwd" | "--token" | "--secret" | "--api-key"
        ) {
            out.push(tok.to_string());
            mask_next = true;
            continue;
        }
        if let Some((k, _)) = tok.split_once('=') {
            let kl = k.to_ascii_lowercase();
            if kl.contains("pass")
                || kl.contains("secret")
                || kl.contains("token")
                || kl.contains("key")
            {
                out.push(format!("{k}=[masked]"));
                continue;
            }
        }
        out.push(tok.to_string());
    }
    truncate_chars(&out.join(" "), MAX_CMDLINE_CHARS)
}

fn extract_container_label(cgroup: &str) -> String {
    let lower = cgroup.to_ascii_lowercase();
    for marker in ["docker-", "docker/", "cri-containerd-", "containerd-"] {
        if let Some(idx) = lower.find(marker) {
            let rest = &cgroup[idx + marker.len()..];
            let id: String = rest
                .chars()
                .take_while(|c| c.is_ascii_hexdigit())
                .take(12)
                .collect();
            if id.len() >= 8 {
                return format!("docker:{id}");
            }
        }
    }
    for line in cgroup.lines() {
        if let Some(svc) = line
            .split('/')
            .rev()
            .find(|seg| seg.ends_with(".service"))
        {
            return svc.to_string();
        }
    }
    String::new()
}

fn read_host_cpu_ticks(proc_root: &Path) -> Option<(u64, u64)> {
    let raw = fs::read_to_string(proc_root.join("stat")).ok()?;
    let line = raw.lines().find(|l| l.starts_with("cpu "))?;
    let vals: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|s| s.parse::<u64>().ok())
        .collect();
    if vals.len() < 4 {
        return None;
    }
    let total: u64 = vals.iter().copied().sum();
    let idle = vals[3].saturating_add(*vals.get(4).unwrap_or(&0));
    Some((total, idle))
}

fn sample_quick_host_metrics(
    proc_root: &Path,
    cpu0: Option<(u64, u64)>,
    cpu1: Option<(u64, u64)>,
) -> Value {
    let cpu_percent = match (cpu0, cpu1) {
        (Some((t0, i0)), Some((t1, i1))) if t1 > t0 => {
            let dt = (t1 - t0) as f64;
            let di = i1.saturating_sub(i0) as f64;
            Some(round1((((dt - di).max(0.0)) / dt) * 100.0))
        }
        _ => None,
    };
    let meminfo = fs::read_to_string(proc_root.join("meminfo")).unwrap_or_default();
    let parse_kib = |key: &str| -> Option<u64> {
        meminfo
            .lines()
            .find_map(|l| l.strip_prefix(key))
            .and_then(|r| r.split_whitespace().next())
            .and_then(|s| s.parse::<u64>().ok())
            .map(|k| k.saturating_mul(1024))
    };
    let mem_total = parse_kib("MemTotal:");
    let mem_avail = parse_kib("MemAvailable:").or_else(|| parse_kib("MemFree:"));
    let mem_used = match (mem_total, mem_avail) {
        (Some(t), Some(a)) => Some(t.saturating_sub(a)),
        _ => None,
    };
    let mem_pct = match (mem_total, mem_used) {
        (Some(t), Some(u)) if t > 0 => Some(round1((u as f64 / t as f64) * 100.0)),
        _ => None,
    };
    let swap_total = parse_kib("SwapTotal:");
    let swap_free = parse_kib("SwapFree:");
    let swap_used = match (swap_total, swap_free) {
        (Some(t), Some(f)) => Some(t.saturating_sub(f)),
        _ => None,
    };
    let load_raw = fs::read_to_string(proc_root.join("loadavg")).unwrap_or_default();
    let mut load_iter = load_raw.split_whitespace();
    let load1 = load_iter.next().and_then(|s| s.parse::<f64>().ok());
    let load5 = load_iter.next().and_then(|s| s.parse::<f64>().ok());
    let load15 = load_iter.next().and_then(|s| s.parse::<f64>().ok());
    let uptime_seconds = read_uptime_seconds(proc_root).map(|v| v as u64);
    json!({
        "sampled_at": Utc::now().to_rfc3339(),
        "cpu_percent": cpu_percent,
        "load1": load1,
        "load5": load5,
        "load15": load15,
        "memory_total_bytes": mem_total,
        "memory_used_bytes": mem_used,
        "memory_used_percent": mem_pct,
        "swap_total_bytes": swap_total,
        "swap_used_bytes": swap_used,
        "uptime_seconds": uptime_seconds,
        "agent_rss_kb": crate::utils::memory::current_rss_kb(),
    })
}

fn lifetime_cpu_percent(total_ticks: u64, clock_ticks: f64, uptime_seconds: u64) -> f64 {
    if uptime_seconds == 0 || clock_ticks <= 0.0 {
        return 0.0;
    }
    round1(((total_ticks as f64 / clock_ticks) / uptime_seconds as f64) * 100.0)
}

fn clock_ticks_per_second() -> f64 {
    #[cfg(unix)]
    {
        let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        if ticks > 0 {
            return ticks as f64;
        }
    }
    100.0
}

fn host_page_size() -> u64 {
    #[cfg(unix)]
    {
        let sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if sz > 0 {
            return sz as u64;
        }
    }
    4096
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push('…');
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_stat_with_spaces_and_parentheses_in_comm() {
        let stat = "1234 (Web Content (1)) R 100 1234 1234 0 -1 4194304 10 0 0 0 150 50 0 0 20 0 4 0 5000 104857600 2048 18446744073709551615";
        let parsed = parse_proc_stat(stat).expect("parse stat");
        assert_eq!(parsed.comm, "Web Content (1)");
        assert_eq!(parsed.state, "R");
        assert_eq!(parsed.ppid, 100);
        assert_eq!(parsed.total_ticks, 200);
        assert_eq!(parsed.threads, 4);
        assert_eq!(parsed.start_ticks, 5000);
        assert_eq!(parsed.vsize_bytes, 104_857_600);
        assert_eq!(parsed.rss_pages, 2048);
    }

    #[test]
    fn masks_inline_credentials_in_cmdline() {
        let masked = sanitize_cmdline("mysql --user=root --password=supersecret --token mytok123");
        assert!(!masked.contains("supersecret"));
        assert!(!masked.contains("mytok123"));
        assert!(masked.contains("--password=[masked]"));
        assert!(masked.contains("--token [masked]"));
    }

    #[test]
    fn collect_and_safe_terminate_guards_work_on_fixture_proc() {
        let dir = tempfile::tempdir().unwrap();
        let proc_root = dir.path().join("proc");
        let etc_dir = dir.path().join("etc");
        fs::create_dir_all(&etc_dir).unwrap();
        fs::write(etc_dir.join("passwd"), "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n").unwrap();
        fs::create_dir_all(&proc_root).unwrap();
        fs::write(proc_root.join("meminfo"), "MemTotal:       1048576 kB\nMemAvailable:    524288 kB\n").unwrap();
        fs::write(proc_root.join("uptime"), "1000.00 500.00\n").unwrap();

        // Protected sshd (PID 800)
        let p800 = proc_root.join("800");
        fs::create_dir_all(&p800).unwrap();
        fs::write(
            p800.join("stat"),
            "800 (sshd) S 1 800 800 0 -1 4194304 0 0 0 0 10 5 0 0 20 0 1 0 100 10485760 512 0",
        )
        .unwrap();
        fs::write(p800.join("status"), "Name:\tsshd\nPPid:\t1\nUid:\t0\t0\t0\t0\nVmRSS:\t2048 kB\n").unwrap();
        fs::write(p800.join("cmdline"), b"sshd: /usr/sbin/sshd -D\0").unwrap();

        // Normal worker (PID 4200)
        let p4200 = proc_root.join("4200");
        fs::create_dir_all(&p4200).unwrap();
        fs::write(
            p4200.join("stat"),
            "4200 (python3) R 1 4200 4200 0 -1 4194304 0 0 0 0 500 100 0 0 20 0 2 0 200 52428800 8192 0",
        )
        .unwrap();
        fs::write(p4200.join("status"), "Name:\tpython3\nPPid:\t1\nUid:\t33\t33\t33\t33\nVmRSS:\t32768 kB\n").unwrap();
        fs::write(p4200.join("cmdline"), b"python3\0worker.py\0--api-key=secret123\0").unwrap();

        let (snap, samples) = collect_live_processes_from_proc(
            &proc_root,
            &etc_dir.join("passwd"),
            None,
            0.0,
            "",
            "mem",
            50,
        );
        assert_eq!(snap.summary.total_count, 2);
        assert_eq!(snap.items.len(), 2);
        assert_eq!(snap.items[0].pid, 4200);
        assert_eq!(snap.items[0].user, "www-data");
        assert!(!snap.items[0].protected);
        assert!(!snap.items[0].cmdline.contains("secret123"));
        assert_eq!(snap.items[1].pid, 800);
        assert!(snap.items[1].protected);
        assert!(samples.contains_key(&4200));

        // Refuses killing protected sshd
        let err = execute_terminate_process_remediation(
            dir.path(),
            &json!({ "pid": 800, "signal": "TERM", "expected_name": "sshd" }),
        )
        .unwrap_err();
        assert!(err.to_string().contains("防失联底线拦截"));

        // Refuses PID reuse mismatch
        let err2 = execute_terminate_process_remediation(
            dir.path(),
            &json!({ "pid": 4200, "signal": "TERM", "expected_name": "nginx" }),
        )
        .unwrap_err();
        assert!(err2.to_string().contains("PID 复用防误杀保护"));

        // Dry-run succeeds for matching normal worker
        let ok = execute_terminate_process_remediation(
            dir.path(),
            &json!({ "pid": 4200, "signal": "TERM", "expected_name": "python3", "expected_start_ticks": 200 }),
        )
        .expect("dry-run terminate succeeds");
        assert_eq!(ok.status, "applied");
    }
}
