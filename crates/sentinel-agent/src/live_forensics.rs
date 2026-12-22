//! Constrained, read-only on-node forensic inspection executed via signed `inspect_forensics`
//! commands. Strictly read-only, bounded in RAM/CPU/output, and blocks sensitive secret paths.

use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use chrono::{DateTime, Duration, Local, Utc};
use sentinel_core::control_plane::is_forbidden_forensic_file_path;
use sentinel_core::{SentinelConfig, SentinelError, SentinelResult};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

const MAX_LOG_TAIL_BYTES: u64 = 16 * 1024 * 1024;
const MAX_FILE_READ_BYTES: u64 = 512 * 1024;
const MAX_LINE_CHARS: usize = 260;

pub fn execute_live_forensic_inspection(
    config: &SentinelConfig,
    args: &Value,
) -> SentinelResult<Value> {
    let mode = args
        .get("mode")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    match mode {
        "web_logs" => inspect_web_logs(config, args),
        "process_context" => inspect_process_context(args),
        "file_summary" => inspect_file_summary(args),
        "network_docker" => inspect_network_docker(args),
        "service_auth" => inspect_service_auth(args),
        "tailscale_mesh" => inspect_tailscale_mesh(),
        "live_processes" => crate::live_processes::inspect_live_processes_forensic(config, args),
        _ => Err(SentinelError::Config(format!(
            "unsupported forensic inspection mode: {mode}"
        ))),
    }
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push_str("...");
        out
    }
}

fn discover_web_log_files(config: &SentinelConfig) -> Vec<PathBuf> {
    let mut found = BTreeSet::new();
    for p in &config.web.log_paths {
        if p.is_file() {
            found.insert(p.clone());
        }
    }

    let candidate_dirs = [
        "/var/log/nginx",
        "/var/log/apache2",
        "/var/log/httpd",
        "/var/log/caddy",
        "/www/wwwlogs",
    ];
    for dir in candidate_dirs {
        collect_log_files_in_dir(Path::new(dir), &mut found);
    }

    // AMH / LNMP / Oneinstack / custom nginx directories
    if let Ok(entries) = fs::read_dir("/home/wwwroot") {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                collect_log_files_in_dir(&p.join("logs"), &mut found);
                collect_log_files_in_dir(&p.join("log"), &mut found);
            }
        }
    }
    if let Ok(entries) = fs::read_dir("/usr/local") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if name.starts_with("nginx") || name.starts_with("openresty") || name.starts_with("tengine")
            {
                collect_log_files_in_dir(&entry.path().join("logs"), &mut found);
            }
        }
    }

    let mut list: Vec<PathBuf> = found.into_iter().collect();
    // Sort most recently modified first so active site logs are always inspected first
    list.sort_by(|a, b| {
        let ma = fs::metadata(a).and_then(|m| m.modified()).ok();
        let mb = fs::metadata(b).and_then(|m| m.modified()).ok();
        mb.cmp(&ma)
    });
    list.truncate(24);
    list
}

fn collect_log_files_in_dir(dir: &Path, out: &mut BTreeSet<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let name = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if name.ends_with(".log") && !name.ends_with(".gz") {
            out.insert(p);
        }
    }
}

fn build_timestamp_tokens(raw_ts: &str, window_minutes: i64) -> Vec<String> {
    let trimmed = raw_ts.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut tokens = BTreeSet::new();
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        let utc = dt.with_timezone(&Utc);
        let local = dt.with_timezone(&Local);
        let span = window_minutes.clamp(1, 60);
        for offset in -span..=span {
            let u = utc + Duration::minutes(offset);
            let l = local + Duration::minutes(offset);
            // Nginx/Apache CLF: 18/Dec/2026:02:42
            tokens.insert(u.format("%d/%b/%Y:%H:%M").to_string());
            tokens.insert(l.format("%d/%b/%Y:%H:%M").to_string());
            // ISO/error log: 2026-12-18 02:42 or 2026/12/18 02:42
            tokens.insert(u.format("%Y-%m-%d %H:%M").to_string());
            tokens.insert(l.format("%Y-%m-%d %H:%M").to_string());
            tokens.insert(u.format("%Y-%m-%dT%H:%M").to_string());
            tokens.insert(l.format("%Y-%m-%dT%H:%M").to_string());
            tokens.insert(u.format("%Y/%m/%d %H:%M").to_string());
            tokens.insert(l.format("%Y/%m/%d %H:%M").to_string());
        }
    } else {
        // Fallback literal date/time fragment provided by caller
        tokens.insert(trimmed.chars().take(24).collect());
    }
    tokens.into_iter().collect()
}

fn read_tail_text(path: &Path, max_bytes: u64) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    if len == 0 {
        return Some(String::new());
    }
    let start = len.saturating_sub(max_bytes);
    file.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = Vec::with_capacity((len - start).min(max_bytes) as usize);
    file.read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn inspect_web_logs(config: &SentinelConfig, args: &Value) -> SentinelResult<Value> {
    let raw_ts = args
        .get("timestamp")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let query = args
        .get("query")
        .or_else(|| args.get("keyword"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let window_minutes = args
        .get("window_minutes")
        .and_then(Value::as_i64)
        .unwrap_or(5)
        .clamp(1, 60);
    let max_lines = args
        .get("max_lines")
        .and_then(Value::as_u64)
        .unwrap_or(40)
        .clamp(1, 80) as usize;

    let ts_tokens = build_timestamp_tokens(raw_ts, window_minutes);
    let log_files = discover_web_log_files(config);
    let mut scanned_files = Vec::new();
    let mut matches = Vec::new();

    for path in &log_files {
        let Some(content) = read_tail_text(path, MAX_LOG_TAIL_BYTES) else {
            continue;
        };
        let path_str = path.display().to_string();
        scanned_files.push(path_str.clone());
        let mut file_hits = Vec::new();
        for line in content.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let ts_ok = ts_tokens.is_empty() || ts_tokens.iter().any(|t| line.contains(t));
            if !ts_ok {
                continue;
            }
            let q_ok = query.is_empty() || line.to_ascii_lowercase().contains(&query);
            if !q_ok {
                continue;
            }
            file_hits.push(truncate_chars(line.trim(), MAX_LINE_CHARS));
        }
        if !file_hits.is_empty() {
            // Prioritize the most recent / relevant lines up to per-file cap
            let take_n = file_hits.len().min(max_lines.saturating_sub(matches.len()));
            let start = file_hits.len().saturating_sub(take_n);
            for line in file_hits.into_iter().skip(start) {
                matches.push(json!({
                    "file": path_str,
                    "line": line,
                }));
                if matches.len() >= max_lines {
                    break;
                }
            }
        }
        if matches.len() >= max_lines {
            break;
        }
    }

    Ok(json!({
        "mode": "web_logs",
        "timestamp": raw_ts,
        "query": query,
        "window_minutes": window_minutes,
        "scanned_files_count": scanned_files.len(),
        "scanned_files": scanned_files.into_iter().take(12).collect::<Vec<_>>(),
        "matched_count": matches.len(),
        "matches": matches,
    }))
}

fn inspect_process_context(args: &Value) -> SentinelResult<Value> {
    let proc_filter = args
        .get("process_name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let pid_filter = args.get("pid").and_then(Value::as_u64);

    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut processes: Vec<Value> = Vec::new();
    #[cfg(target_os = "linux")]
    {
        if let Ok(entries) = fs::read_dir("/proc") {
            for entry in entries.flatten() {
                let fname = entry.file_name();
                let Ok(pid) = fname.to_string_lossy().parse::<u64>() else {
                    continue;
                };
                if let Some(target_pid) = pid_filter {
                    if pid != target_pid {
                        continue;
                    }
                }
                let base = entry.path();
                let comm = fs::read_to_string(base.join("comm"))
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                let cmdline_raw = fs::read(base.join("cmdline")).unwrap_or_default();
                let cmdline = cmdline_raw
                    .split(|b| *b == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .collect::<Vec<_>>()
                    .join(" ");
                let exe = fs::read_link(base.join("exe"))
                    .map(|p| p.display().to_string())
                    .unwrap_or_default();
                if !proc_filter.is_empty()
                    && !comm.to_ascii_lowercase().contains(&proc_filter)
                    && !cmdline.to_ascii_lowercase().contains(&proc_filter)
                    && !exe.to_ascii_lowercase().contains(&proc_filter)
                {
                    continue;
                }
                let cwd = fs::read_link(base.join("cwd"))
                    .map(|p| p.display().to_string())
                    .unwrap_or_default();
                let status = fs::read_to_string(base.join("status")).unwrap_or_default();
                let ppid = status
                    .lines()
                    .find_map(|l| l.strip_prefix("PPid:"))
                    .map(str::trim)
                    .unwrap_or("");
                let uid = status
                    .lines()
                    .find_map(|l| l.strip_prefix("Uid:"))
                    .and_then(|s| s.split_whitespace().next())
                    .unwrap_or("");
                processes.push(json!({
                    "pid": pid,
                    "ppid": ppid,
                    "uid": uid,
                    "name": comm,
                    "exe": exe,
                    "cwd": cwd,
                    "cmdline": truncate_chars(&cmdline, 220),
                }));
                if processes.len() >= 20 {
                    break;
                }
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (&proc_filter, pid_filter);
    }

    // Discover hosted web domains / PHP-FPM pools so AI can map `php-fpm` / `nginx` to real sites
    let mut web_sites = Vec::new();
    for root in ["/home/wwwroot", "/var/www", "/www/wwwroot"] {
        let p = Path::new(root);
        if let Ok(entries) = fs::read_dir(p) {
            for entry in entries.flatten() {
                let ep = entry.path();
                if !ep.is_dir() {
                    continue;
                }
                let dom_dir = ep.join("domain");
                if dom_dir.is_dir() {
                    if let Ok(doms) = fs::read_dir(&dom_dir) {
                        for d in doms.flatten() {
                            if d.path().is_dir() {
                                web_sites.push(d.path().display().to_string());
                            }
                        }
                    }
                } else {
                    web_sites.push(ep.display().to_string());
                }
                if web_sites.len() >= 25 {
                    break;
                }
            }
        }
    }

    Ok(json!({
        "mode": "process_context",
        "process_name": proc_filter,
        "pid": pid_filter,
        "matched_processes": processes,
        "discovered_web_sites": web_sites,
    }))
}

fn mask_inline_secrets(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    if lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("secret")
        || lower.contains("token")
    {
        return "[line masked: contains credential/secret keyword]".to_string();
    }
    truncate_chars(line, MAX_LINE_CHARS)
}

fn inspect_file_summary(args: &Value) -> SentinelResult<Value> {
    let raw_path = args
        .get("path")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if is_forbidden_forensic_file_path(raw_path) {
        return Err(SentinelError::Config(format!(
            "refused to inspect forbidden or sensitive path: {raw_path}"
        )));
    }
    let path = Path::new(raw_path);
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => {
            return Ok(json!({
                "mode": "file_summary",
                "path": raw_path,
                "exists": false,
            }));
        }
    };
    if !meta.file_type().is_file() {
        return Ok(json!({
            "mode": "file_summary",
            "path": raw_path,
            "exists": true,
            "is_file": false,
        }));
    }
    // Canonicalize to block parent-directory symlink traversal (e.g. /tmp/link_to_etc/shadow).
    let canonical = fs::canonicalize(path).map_err(|e| SentinelError::io(path, e))?;
    let canonical_str = canonical.to_string_lossy();
    let check_canonical = canonical_str
        .strip_prefix(r"\\?\")
        .unwrap_or(canonical_str.as_ref());
    if is_forbidden_forensic_file_path(check_canonical) {
        return Err(SentinelError::Config(format!(
            "refused to inspect forbidden or sensitive canonical path: {raw_path}"
        )));
    }
    let path = canonical.as_path();

    let size_bytes = meta.len();
    let mtime = meta
        .modified()
        .ok()
        .map(|t| DateTime::<Utc>::from(t).to_rfc3339())
        .unwrap_or_default();

    #[cfg(unix)]
    let (mode_octal, uid, gid) = {
        use std::os::unix::fs::MetadataExt;
        (format!("{:04o}", meta.mode() & 0o7777), meta.uid(), meta.gid())
    };
    #[cfg(not(unix))]
    let (mode_octal, uid, gid) = ("n/a".to_string(), 0u32, 0u32);

    // Collect sibling files in the same directory to compare mtime/provenance
    let mut sibling_files = Vec::new();
    if let Some(parent) = path.parent() {
        if let Ok(entries) = fs::read_dir(parent) {
            for entry in entries.flatten().take(16) {
                let ep = entry.path();
                if let Ok(sm) = fs::symlink_metadata(&ep) {
                    if sm.is_file() {
                        let smt = sm
                            .modified()
                            .ok()
                            .map(|t| DateTime::<Utc>::from(t).to_rfc3339())
                            .unwrap_or_default();
                        sibling_files.push(json!({
                            "name": entry.file_name().to_string_lossy(),
                            "size": sm.len(),
                            "mtime": smt,
                        }));
                    }
                }
            }
        }
    }

    // Read bounded content for safe static analysis
    let mut file = File::open(path).map_err(|e| SentinelError::io(path, e))?;
    let mut buf = Vec::new();
    file.by_ref()
        .take(MAX_FILE_READ_BYTES)
        .read_to_end(&mut buf)
        .map_err(|e| SentinelError::io(path, e))?;

    let sha256 = {
        let mut hasher = Sha256::new();
        hasher.update(&buf);
        hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };

    let text = String::from_utf8_lossy(&buf);
    if text.contains("PRIVATE KEY") {
        return Err(SentinelError::Config(
            "refused to inspect file containing private key material".to_string(),
        ));
    }

    let exec_needles = [
        "eval(",
        "assert(",
        "system(",
        "shell_exec(",
        "passthru(",
        "popen(",
        "proc_open(",
        "pcntl_exec(",
        "create_function(",
        "gzinflate(",
        "gzuncompress(",
        "str_rot13(",
    ];
    let write_needles = [
        "file_put_contents(",
        "base64_decode(",
        "move_uploaded_file(",
    ];

    let shell_needles = [
        "curl ",
        "wget ",
        "/dev/tcp/",
        "bash -i",
        "sh -i",
        "nc -e",
        "ncat ",
        "python -c",
        "python3 -c",
        "chmod +x /tmp",
        "nohup /tmp",
    ];
    let liteguard_needles = [
        "# liteguard dangerous command guard",
        "99-liteguard-cmd-guard.sh",
        "managed by liteguard",
        "liteguard-agent",
        "liteguard-panel",
    ];

    let mut dangerous_exec_matches = Vec::new();
    let mut file_write_matches = Vec::new();
    let mut shell_suspicious_matches = Vec::new();
    let mut liteguard_managed_markers = Vec::new();
    let mut decoded_base64_previews = Vec::new();
    let mut head_lines = Vec::new();
    let all_lines: Vec<&str> = text.lines().collect();
    let total_lines = all_lines.len();

    for (idx, line) in all_lines.iter().enumerate() {
        let line_no = idx + 1;
        if line_no <= 20 {
            head_lines.push(format!("{line_no}: {}", mask_inline_secrets(line)));
        }
        let lower = line.to_ascii_lowercase();
        if dangerous_exec_matches.len() < 15
            && exec_needles.iter().any(|needle| lower.contains(needle))
        {
            dangerous_exec_matches.push(format!("{line_no}: {}", mask_inline_secrets(line.trim())));
        }
        if file_write_matches.len() < 15
            && write_needles.iter().any(|needle| lower.contains(needle))
        {
            file_write_matches.push(format!("{line_no}: {}", mask_inline_secrets(line.trim())));
        }
        if shell_suspicious_matches.len() < 12
            && !lower.trim_start().starts_with('#')
            && shell_needles.iter().any(|needle| lower.contains(needle))
        {
            shell_suspicious_matches.push(format!("{line_no}: {}", mask_inline_secrets(line.trim())));
        }
        if liteguard_managed_markers.len() < 6
            && liteguard_needles.iter().any(|needle| lower.contains(needle))
        {
            liteguard_managed_markers.push(format!("{line_no}: {}", truncate_chars(line.trim(), 160)));
        }
        if decoded_base64_previews.len() < 5 {
            if let Some(preview) = extract_decoded_base64_preview(line) {
                decoded_base64_previews.push(json!({
                    "line": line_no,
                    "decoded_preview": preview,
                }));
            }
        }
    }

    let mut tail_lines = Vec::new();
    if total_lines > 20 {
        let tail_start = total_lines.saturating_sub(25).max(20);
        for (offset, line) in all_lines[tail_start..].iter().enumerate() {
            let line_no = tail_start + offset + 1;
            tail_lines.push(format!("{line_no}: {}", mask_inline_secrets(line)));
        }
    }

    Ok(json!({
        "mode": "file_summary",
        "path": raw_path,
        "exists": true,
        "is_file": true,
        "size_bytes": size_bytes,
        "total_lines": total_lines,
        "mode_octal": mode_octal,
        "uid": uid,
        "gid": gid,
        "mtime": mtime,
        "sha256_prefix": &sha256[..sha256.len().min(24)],
        "truncated_read": size_bytes > MAX_FILE_READ_BYTES,
        "liteguard_managed_markers": liteguard_managed_markers,
        "sibling_files": sibling_files,
        "dangerous_exec_matches": dangerous_exec_matches,
        "shell_suspicious_matches": shell_suspicious_matches,
        "file_write_matches": file_write_matches,
        "decoded_base64_previews": decoded_base64_previews,
        "head_lines": head_lines,
        "tail_lines": tail_lines,
    }))
}

fn extract_decoded_base64_preview(line: &str) -> Option<String> {
    let mut run_start = None;
    for (idx, ch) in line.char_indices() {
        let is_b64 = ch.is_ascii_alphanumeric() || matches!(ch, '+' | '/' | '=');
        if is_b64 {
            if run_start.is_none() {
                run_start = Some(idx);
            }
        } else if let Some(start) = run_start.take() {
            if idx - start >= 64 {
                if let Some(decoded) = try_decode_printable_b64(&line[start..idx]) {
                    return Some(decoded);
                }
            }
        }
    }
    if let Some(start) = run_start {
        if line.len() - start >= 64 {
            return try_decode_printable_b64(&line[start..]);
        }
    }
    None
}

fn try_decode_printable_b64(token: &str) -> Option<String> {
    let bytes = BASE64_STANDARD.decode(token.as_bytes()).ok()?;
    if bytes.is_empty() {
        return None;
    }
    let printable = bytes
        .iter()
        .filter(|b| b.is_ascii_graphic() || b.is_ascii_whitespace())
        .count();
    if printable * 100 / bytes.len() < 70 {
        return None;
    }
    let s = String::from_utf8_lossy(&bytes);
    Some(truncate_chars(s.trim(), 220))
}

fn run_readonly_cmd(program: &str, args: &[&str], max_bytes: usize) -> Option<String> {
    use std::process::Stdio;
    let mut child = std::process::Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let stdout_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_pipe.take() {
            let _ = r.by_ref().take(max_bytes as u64).read_to_end(&mut buf);
        }
        buf
    });
    let stderr_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stderr_pipe.take() {
            let _ = r.by_ref().take((max_bytes.min(16 * 1024)) as u64).read_to_end(&mut buf);
        }
        buf
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(_) => break None,
        }
    };
    let stdout = stdout_handle.join().unwrap_or_default();
    let stderr = stderr_handle.join().unwrap_or_default();
    let st = status?;
    if !st.success() && stdout.is_empty() {
        return None;
    }
    let combined = if stdout.is_empty() { stderr } else { stdout };
    Some(String::from_utf8_lossy(&combined).into_owned())
}

fn inspect_network_docker(args: &Value) -> SentinelResult<Value> {
    let port_filter = args.get("port").and_then(Value::as_u64).map(|p| format!(":{p}"));
    let container_filter = args
        .get("container")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    let mut listeners: Vec<String> = Vec::new();
    if let Some(out) = run_readonly_cmd("ss", &["-tulnp"], 256 * 1024) {
        for line in out.lines().skip(1) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(ref pf) = port_filter {
                if !trimmed.contains(pf) {
                    continue;
                }
            }
            listeners.push(truncate_chars(trimmed, 160));
            if listeners.len() >= 30 {
                break;
            }
        }
    }

    let mut active_conns: Vec<String> = Vec::new();
    if let Some(out) = run_readonly_cmd("ss", &["-tnp", "state", "established"], 256 * 1024) {
        for line in out.lines().skip(1) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(ref pf) = port_filter {
                if !trimmed.contains(pf) {
                    continue;
                }
            }
            active_conns.push(truncate_chars(trimmed, 160));
            if active_conns.len() >= 18 {
                break;
            }
        }
    }

    let mut matched_rows: Vec<(String, String, String, String, String)> = Vec::new();
    if let Some(ps_out) = run_readonly_cmd(
        "docker",
        &[
            "ps",
            "-a",
            "--format",
            "{{.ID}}|{{.Names}}|{{.Image}}|{{.Status}}|{{.Ports}}",
        ],
        128 * 1024,
    ) {
        for line in ps_out.lines() {
            let parts: Vec<&str> = line.split('|').collect();
            if parts.len() < 5 {
                continue;
            }
            let cid = parts[0].trim();
            let name = parts[1].trim();
            let image = parts[2].trim();
            let status = parts[3].trim();
            let ports = parts[4].trim();
            if !container_filter.is_empty()
                && !name.to_ascii_lowercase().contains(&container_filter)
                && !image.to_ascii_lowercase().contains(&container_filter)
            {
                continue;
            }
            if let Some(ref pf) = port_filter {
                let port_num = pf.trim_start_matches(':');
                if !ports.contains(port_num) && !name.to_ascii_lowercase().contains(port_num) {
                    continue;
                }
            }
            matched_rows.push((
                cid.to_string(),
                name.to_string(),
                image.to_string(),
                status.to_string(),
                ports.to_string(),
            ));
            if matched_rows.len() >= 30 {
                break;
            }
        }
    }

    // Batch-inspect all matched containers in a single `docker inspect` call so 20+ containers
    // never hit the live forensic timeout.
    let mut inspect_by_id: std::collections::BTreeMap<String, (String, bool, bool)> =
        std::collections::BTreeMap::new();
    if !matched_rows.is_empty() {
        let mut inspect_args: Vec<&str> = vec![
            "inspect",
            "--format",
            "{{.Id}}|{{.HostConfig.NetworkMode}}|{{.HostConfig.Privileged}}|{{json .HostConfig.Binds}}",
        ];
        for (cid, _, _, _, _) in &matched_rows {
            inspect_args.push(cid.as_str());
        }
        if let Some(ins_out) = run_readonly_cmd("docker", &inspect_args, 256 * 1024) {
            for line in ins_out.lines() {
                let iparts: Vec<&str> = line.trim().splitn(4, '|').collect();
                if iparts.len() < 3 {
                    continue;
                }
                let full_id = iparts[0].trim();
                let nm = iparts[1].trim().to_string();
                let priv_flag = iparts[2].trim() == "true";
                let sock_flag = iparts.get(3).map(|b| b.contains("docker.sock")).unwrap_or(false);
                let short_id = &full_id[..full_id.len().min(12)];
                inspect_by_id.insert(short_id.to_string(), (nm.clone(), priv_flag, sock_flag));
                inspect_by_id.insert(full_id.to_string(), (nm, priv_flag, sock_flag));
            }
        }
    }

    let mut containers: Vec<Value> = Vec::with_capacity(matched_rows.len());
    for (cid, name, image, status, ports) in matched_rows {
        let key = &cid[..cid.len().min(12)];
        let (network_mode, privileged, docker_sock_mounted) = inspect_by_id
            .get(key)
            .or_else(|| inspect_by_id.get(&cid))
            .cloned()
            .unwrap_or_default();
        containers.push(json!({
            "name": name,
            "image": truncate_chars(&image, 80),
            "status": truncate_chars(&status, 48),
            "ports": truncate_chars(&ports, 140),
            "network_mode": network_mode,
            "privileged": privileged,
            "docker_sock_mounted": docker_sock_mounted,
        }));
    }

    Ok(json!({
        "mode": "network_docker",
        "port_filter": args.get("port").and_then(Value::as_u64),
        "container_filter": container_filter,
        "docker_containers_count": containers.len(),
        "docker_containers": containers,
        "listeners": listeners,
        "active_connections": active_conns,
    }))
}

fn inspect_service_auth(args: &Value) -> SentinelResult<Value> {
    let service = args
        .get("service")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let keyword = args
        .get("keyword")
        .or_else(|| args.get("query"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let max_lines = args
        .get("max_lines")
        .and_then(Value::as_u64)
        .unwrap_or(40)
        .clamp(5, 80) as usize;

    let mut service_status: Vec<String> = Vec::new();
    let mut service_unit_preview: Vec<String> = Vec::new();
    if !service.is_empty() && !service.starts_with('-') {
        if let Some(out) = run_readonly_cmd(
            "systemctl",
            &["status", "--no-pager", "-n", "25", "--", service],
            64 * 1024,
        ) {
            for line in out.lines().take(35) {
                service_status.push(mask_inline_secrets(line));
            }
        }
        if let Some(out) = run_readonly_cmd("systemctl", &["cat", "--no-pager", "--", service], 32 * 1024)
        {
            for line in out.lines().take(45) {
                let lower = line.trim_start().to_ascii_lowercase();
                if lower.starts_with("environment=") || lower.contains("environmentfile") {
                    service_unit_preview
                        .push("[line masked: systemd Environment config]".to_string());
                } else {
                    service_unit_preview.push(mask_inline_secrets(line));
                }
            }
        }
    }

    let mut auth_lines: Vec<String> = Vec::new();
    let auth_raw = run_readonly_cmd(
        "journalctl",
        &["-u", "ssh", "-u", "sshd", "-n", "120", "--no-pager"],
        128 * 1024,
    )
    .filter(|s| {
        let t = s.trim();
        !t.is_empty() && !t.eq_ignore_ascii_case("-- no entries --")
    })
    .or_else(|| read_tail_text(Path::new("/var/log/auth.log"), 512 * 1024))
    .or_else(|| read_tail_text(Path::new("/var/log/secure"), 512 * 1024));
    if let Some(raw) = auth_raw {
        for line in raw.lines().rev() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !keyword.is_empty() && !trimmed.to_ascii_lowercase().contains(&keyword) {
                continue;
            }
            auth_lines.push(mask_inline_secrets(trimmed));
            if auth_lines.len() >= max_lines {
                break;
            }
        }
        auth_lines.reverse();
    }

    let mut cron_entries: Vec<String> = Vec::new();
    for dir in ["/etc/cron.d", "/var/spool/cron/crontabs"] {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten().take(20) {
                let p = entry.path();
                if !p.is_file() {
                    continue;
                }
                if let Ok(text) = fs::read_to_string(&p) {
                    for line in text.lines() {
                        let t = line.trim();
                        if t.is_empty() || t.starts_with('#') {
                            continue;
                        }
                        if !keyword.is_empty()
                            && !t.to_ascii_lowercase().contains(&keyword)
                            && !p.display().to_string().to_ascii_lowercase().contains(&keyword)
                        {
                            continue;
                        }
                        cron_entries.push(format!("{}: {}", p.display(), mask_inline_secrets(t)));
                        if cron_entries.len() >= 30 {
                            break;
                        }
                    }
                }
            }
        }
    }

    Ok(json!({
        "mode": "service_auth",
        "service": service,
        "keyword": keyword,
        "service_status": service_status,
        "service_unit_preview": service_unit_preview,
        "recent_auth_logs": auth_lines,
        "cron_entries": cron_entries,
    }))
}

fn inspect_tailscale_mesh() -> SentinelResult<Value> {
    let ip_forward = fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
        .ok()
        .map(|s| s.trim() == "1");

    let mut ts_self = Value::Null;
    let mut ts_peers: Vec<Value> = Vec::new();
    let mut ts_available = false;
    if let Some(raw) = run_readonly_cmd("tailscale", &["status", "--json"], 256 * 1024) {
        if let Ok(v) = serde_json::from_str::<Value>(&raw) {
            ts_available = true;
            if let Some(s) = v.get("Self") {
                ts_self = json!({
                    "hostname": s["HostName"],
                    "dns_name": s["DNSName"],
                    "os": s["OS"],
                    "tailscale_ips": s["TailscaleIPs"],
                    "online": s["Online"],
                    "exit_node_option": s["ExitNodeOption"],
                    "primary_routes": s["PrimaryRoutes"],
                });
            }
            if let Some(peers) = v.get("Peer").and_then(Value::as_object) {
                for (_, p) in peers.iter().take(40) {
                    ts_peers.push(json!({
                        "hostname": p["HostName"],
                        "os": p["OS"],
                        "tailscale_ips": p["TailscaleIPs"],
                        "online": p["Online"],
                        "active": p["Active"],
                        "relay": p["Relay"],
                        "exit_node": p["ExitNode"],
                    }));
                }
            }
        }
    }

    let sensitive_ports = [
        ":22 ", ":445 ", ":2049 ", ":2375 ", ":3306 ", ":5000 ", ":5001 ", ":5244 ", ":5432 ",
        ":5700 ", ":6379 ", ":8006 ", ":9000 ",
    ];
    let mut mesh_exposed_listeners: Vec<String> = Vec::new();
    if let Some(out) = run_readonly_cmd("ss", &["-tulnp"], 128 * 1024) {
        for line in out.lines().skip(1) {
            let t = line.trim();
            let local_col = t.split_whitespace().nth(4).unwrap_or("");
            let local_ip = local_col
                .rsplit_once(':')
                .map(|(h, _)| h.trim_matches(|c| c == '[' || c == ']').split('%').next().unwrap_or(""))
                .unwrap_or("");
            let on_wildcard_or_mesh = matches!(local_ip, "0.0.0.0" | "::" | "*")
                || local_ip
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(sentinel_core::control_plane::is_tailscale_or_mesh_ip);
            if on_wildcard_or_mesh && sensitive_ports.iter().any(|p| t.contains(p)) {
                mesh_exposed_listeners.push(truncate_chars(t, MAX_LINE_CHARS));
                if mesh_exposed_listeners.len() >= 35 {
                    break;
                }
            }
        }
    }

    let mut active_ssh_sessions: Vec<String> = Vec::new();
    if let Some(out) = run_readonly_cmd("who", &[], 16 * 1024) {
        for line in out.lines().take(15) {
            let t = line.trim();
            if !t.is_empty() {
                active_ssh_sessions.push(truncate_chars(t, 120));
            }
        }
    }

    let mut non_root_ssh_key_users: Vec<Value> = Vec::new();
    if let Ok(entries) = fs::read_dir("/home") {
        for entry in entries.flatten().take(20) {
            let ak = entry.path().join(".ssh/authorized_keys");
            if let Ok(text) = fs::read_to_string(&ak) {
                let count = text
                    .lines()
                    .filter(|l| {
                        let t = l.trim();
                        !t.is_empty() && !t.starts_with('#')
                    })
                    .count();
                if count > 0 {
                    non_root_ssh_key_users.push(json!({
                        "user": entry.file_name().to_string_lossy(),
                        "authorized_key_count": count,
                    }));
                }
            }
        }
    }

    Ok(json!({
        "mode": "tailscale_mesh",
        "tailscale_available": ts_available,
        "ip_forward_enabled": ip_forward,
        "self": ts_self,
        "peers": ts_peers,
        "sensitive_wildcard_or_mesh_listeners": mesh_exposed_listeners,
        "active_ssh_sessions": active_ssh_sessions,
        "non_root_ssh_key_users": non_root_ssh_key_users,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn file_summary_decodes_benign_base64_and_rejects_secrets() {
        let dir = TempDir::new().unwrap();
        let php = dir.path().join("api.php");
        let b64 = BASE64_STANDARD.encode("<!DOCTYPE NETSCAPE-Bookmark-file-1><TITLE>OneNav Extend Bookmarks</TITLE>");
        fs::write(
            &php,
            format!(
                "<?php\n// Official bookmark exporter\necho base64_decode(\"{b64}\");\nfile_put_contents($p, $data);\n"
            ),
        )
        .unwrap();
        let env_file = dir.path().join(".env");
        fs::write(&env_file, "DB_PASSWORD=supersecret").unwrap();

        // Legitimate PHP summary succeeds and reveals decoded base64 + zero dangerous exec
        let res = inspect_file_summary(&json!({ "path": php.display().to_string() })).unwrap();
        assert_eq!(res["exists"], true);
        assert!(res["dangerous_exec_matches"].as_array().unwrap().is_empty());
        assert_eq!(res["file_write_matches"].as_array().unwrap().len(), 2);
        let preview = res["decoded_base64_previews"][0]["decoded_preview"]
            .as_str()
            .unwrap();
        assert!(preview.contains("OneNav Extend Bookmarks"));

        // Secret .env file MUST be refused
        assert!(inspect_file_summary(&json!({ "path": env_file.display().to_string() })).is_err());
        assert!(inspect_file_summary(&json!({ "path": "/etc/shadow" })).is_err());

        // Tail lines & LiteGuard marker detection on >20 line shell profile
        let bashrc = dir.path().join("bash.bashrc");
        let mut lines = Vec::new();
        for n in 1..=35 {
            lines.push(format!("# stock line {n}"));
        }
        lines.push("# LiteGuard Dangerous Command Guard".to_string());
        lines.push("[ -r /etc/profile.d/99-liteguard-cmd-guard.sh ] && . /etc/profile.d/99-liteguard-cmd-guard.sh".to_string());
        fs::write(&bashrc, lines.join("\n")).unwrap();
        let bres = inspect_file_summary(&json!({ "path": bashrc.display().to_string() })).unwrap();
        assert_eq!(bres["total_lines"], json!(37));
        assert!(!bres["tail_lines"].as_array().unwrap().is_empty());
        assert!(bres["liteguard_managed_markers"].as_array().unwrap().len() >= 2);
        assert!(bres["shell_suspicious_matches"].as_array().unwrap().is_empty());
    }

    #[test]
    fn web_logs_finds_exact_timestamp_and_query_lines() {
        let dir = TempDir::new().unwrap();
        let log_path = dir.path().join("hao-https-access.log");
        fs::write(
            &log_path,
            "139.226.130.153 - - [18/Dec/2026:02:42:37 +0800] \"GET /favicon/index2.php?url=http://192.168.3.8:5244/ HTTP/2.0\" 200 903\n\
             1.2.3.4 - - [18/Dec/2026:09:00:00 +0800] \"GET /other HTTP/2.0\" 200 10\n",
        )
        .unwrap();
        let mut cfg = SentinelConfig::default();
        cfg.web.log_paths = vec![log_path];
        let res = inspect_web_logs(
            &cfg,
            &json!({
                "timestamp": "18/Dec/2026:02:42",
                "query": "5244",
                "window_minutes": 5
            }),
        )
        .unwrap();
        assert_eq!(res["matched_count"], 1);
        assert!(res["matches"][0]["line"]
            .as_str()
            .unwrap()
            .contains("192.168.3.8:5244"));
    }
}
