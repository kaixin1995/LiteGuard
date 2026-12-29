use crate::collectors::{CollectContext, Collector};
use crate::utils::fs::path_string;
use async_trait::async_trait;
use sentinel_core::{RawEvent, SentinelResult};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

/// Boot-time kernel taint baseline (captured once on first live host scan) so legitimate
/// pre-existing cloud/PVE/ZFS boot taint bits (e.g. Aliyun `12288`, PVE `16384`) never false-alarm,
/// while runtime additions of out-of-tree/unsigned/forced-load taint bits ARE detected.
static INITIAL_KERNEL_TAINT: OnceLock<u64> = OnceLock::new();

pub struct RootkitSignalCollector;

#[async_trait]
impl Collector for RootkitSignalCollector {
    fn name(&self) -> &'static str {
        "rootkit_signal"
    }

    async fn collect(&self, ctx: &CollectContext) -> SentinelResult<Vec<RawEvent>> {
        let mut events = Vec::new();
        let is_live_host = ctx.scan_root == Path::new("/");

        // 1. /etc/ld.so.preload check (ROOTKIT-003)
        let preload = ctx.resolve(Path::new("/etc/ld.so.preload"));
        if preload.exists() {
            let content = fs::read_to_string(&preload)
                .map_err(|err| sentinel_core::SentinelError::io(&preload, err))?;
            events.push(
                RawEvent::new("rootkit", "ld_preload_present")
                    .with_field("path", path_string(&preload))
                    .with_field("entries", active_lines(&content).join(",")),
            );
        }

        // 2. Hidden LKM cross-check: /sys/module/*/initstate vs /proc/modules (ROOTKIT-002)
        let proc_modules_path = ctx.resolve(Path::new("/proc/modules"));
        let sys_module_dir = ctx.resolve(Path::new("/sys/module"));
        if proc_modules_path.exists() && sys_module_dir.exists() {
            let hidden_first = find_hidden_lkms(&proc_modules_path, &sys_module_dir);
            if !hidden_first.is_empty() {
                // Double-check 50ms later on live host to eliminate transient modprobe/rmmod race
                let hidden_confirmed = if is_live_host {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    let second = find_hidden_lkms(&proc_modules_path, &sys_module_dir);
                    hidden_first
                        .intersection(&second)
                        .cloned()
                        .collect::<Vec<_>>()
                } else {
                    hidden_first.into_iter().collect::<Vec<_>>()
                };
                if !hidden_confirmed.is_empty() {
                    events.push(
                        RawEvent::new("rootkit", "hidden_lkm_module")
                            .with_field("modules", hidden_confirmed.join(","))
                            .with_field("count", hidden_confirmed.len().to_string()),
                    );
                }
            }
        }

        // 3. Runtime kernel taint drift check (ROOTKIT-002)
        let taint_path = ctx.resolve(Path::new("/proc/sys/kernel/tainted"));
        if is_live_host && taint_path.exists() {
            if let Ok(raw) = fs::read_to_string(&taint_path) {
                if let Ok(current) = raw.trim().parse::<u64>() {
                    let initial = *INITIAL_KERNEL_TAINT.get_or_init(|| current);
                    let newly_set = current & !initial;
                    // Suspicious runtime taint bits:
                    // bit 0 (1): proprietary module, bit 1 (2): force-loaded module,
                    // bit 12 (4096): out-of-tree module, bit 13 (8192): unsigned module
                    const SUSPICIOUS_TAINT_MASK: u64 = (1 << 0) | (1 << 1) | (1 << 12) | (1 << 13);
                    let suspicious_new = newly_set & SUSPICIOUS_TAINT_MASK;
                    if suspicious_new != 0 {
                        events.push(
                            RawEvent::new("rootkit", "kernel_taint_drift")
                                .with_field("initial_taint", initial.to_string())
                                .with_field("current_taint", current.to_string())
                                .with_field("new_suspicious_bits", suspicious_new.to_string())
                                .with_field("flags", describe_taint_bits(suspicious_new)),
                        );
                    }
                }
            }
        }

        // 4. Hidden PID cross-check (readdir("/proc") vs direct stat on recent Netlink PIDs) (ROOTKIT-001)
        if is_live_host {
            let candidate_pids = crate::fast_sensor::recent_exec_pids();
            if !candidate_pids.is_empty() {
                let proc_root = Path::new("/proc");
                let first_hidden = find_hidden_pids(proc_root, &candidate_pids);
                if !first_hidden.is_empty() {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    let second_hidden = find_hidden_pids(proc_root, &first_hidden);
                    if !second_hidden.is_empty() {
                        let pids_str = second_hidden
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(",");
                        events.push(
                            RawEvent::new("rootkit", "hidden_pid_detected")
                                .with_field("pids", pids_str)
                                .with_field("count", second_hidden.len().to_string()),
                        );
                    }
                }
            }
        }

        // 5. Orphan hidden listening TCP socket cross-check (/proc/net/tcp* vs /proc/<pid>/fd) (ROOTKIT-004)
        let proc_root = ctx.resolve(Path::new("/proc"));
        if is_live_host && proc_root.join("net/tcp").exists() {
            let first_orphans = find_orphan_listening_sockets(&proc_root);
            if !first_orphans.is_empty() {
                tokio::time::sleep(Duration::from_millis(50)).await;
                let second_orphans = find_orphan_listening_sockets(&proc_root);
                let confirmed: Vec<(String, String)> = first_orphans
                    .intersection(&second_orphans)
                    .cloned()
                    .collect();
                if !confirmed.is_empty() {
                    let addrs = confirmed
                        .iter()
                        .map(|(addr, inode)| format!("{addr}(inode={inode})"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    events.push(
                        RawEvent::new("rootkit", "orphan_listening_socket")
                            .with_field("sockets", addrs)
                            .with_field("count", confirmed.len().to_string()),
                    );
                }
            }
        }

        Ok(events)
    }
}

fn active_lines(content: &str) -> Vec<String> {
    content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(ToString::to_string)
        .collect()
}

/// Compare dynamically loaded kernel modules in `/sys/module/<name>/initstate` against `/proc/modules`.
/// Built-in compiled modules do NOT have an `initstate` file, ensuring 0 false positives.
pub fn find_hidden_lkms(proc_modules_path: &Path, sys_module_dir: &Path) -> BTreeSet<String> {
    let mut visible = BTreeSet::new();
    if let Ok(content) = fs::read_to_string(proc_modules_path) {
        for line in content.lines() {
            if let Some(name) = line.split_whitespace().next() {
                if !name.is_empty() {
                    visible.insert(name.replace('-', "_"));
                }
            }
        }
    } else {
        return BTreeSet::new();
    }
    // Safety guard: if /proc/modules is empty (e.g. minimal non-LKM kernel), skip diff
    if visible.is_empty() {
        return BTreeSet::new();
    }

    let mut hidden = BTreeSet::new();
    if let Ok(entries) = fs::read_dir(sys_module_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.is_empty() {
                continue;
            }
            let initstate = entry.path().join("initstate");
            if initstate.exists() && !visible.contains(&name.replace('-', "_")) {
                // Only flag modules whose initstate is "live" (ignore transient "coming"/"going")
                if let Ok(state) = fs::read_to_string(&initstate) {
                    if state.trim() == "live" {
                        hidden.insert(name);
                    }
                }
            }
        }
    }
    hidden
}

/// Detect PIDs whose `/proc/<pid>/status` is directly readable (alive) yet hidden from `readdir("/proc")`.
pub fn find_hidden_pids(proc_root: &Path, candidate_pids: &[u32]) -> Vec<u32> {
    let mut visible_pids = BTreeSet::new();
    let Ok(entries) = fs::read_dir(proc_root) else {
        return Vec::new();
    };
    for entry in entries.flatten() {
        if let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        {
            visible_pids.insert(pid);
        }
    }
    let mut hidden = Vec::new();
    for &pid in candidate_pids {
        if visible_pids.contains(&pid) {
            continue;
        }
        if proc_root.join(pid.to_string()).join("status").exists() {
            hidden.push(pid);
        }
    }
    hidden
}

/// Detect TCP/TCP6 `LISTEN` sockets in `/proc/net/tcp{,6}` whose non-zero socket inode is not owned
/// by any visible `/proc/<pid>/fd/*` symlink (indicative of a hidden process listening on a port).
pub fn find_orphan_listening_sockets(proc_root: &Path) -> BTreeSet<(String, String)> {
    let mut listen_sockets: Vec<(String, String)> = Vec::new();
    for (rel, is_v6) in [("net/tcp", false), ("net/tcp6", true)] {
        let path = proc_root.join(rel);
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 10 && cols[3] == "0A" {
                let inode = cols[9];
                if inode != "0" && inode.chars().all(|c| c.is_ascii_digit()) {
                    let local_ep = decode_proc_net_endpoint(cols[1], is_v6);
                    listen_sockets.push((local_ep, inode.to_string()));
                }
            }
        }
    }
    if listen_sockets.is_empty() {
        return BTreeSet::new();
    }

    let mut owned_inodes = BTreeSet::new();
    let Ok(entries) = fs::read_dir(proc_root) else {
        return BTreeSet::new();
    };
    for entry in entries.flatten() {
        if !entry
            .file_name()
            .to_str()
            .is_some_and(|s| s.chars().all(|c| c.is_ascii_digit()))
        {
            continue;
        }
        let fd_dir = entry.path().join("fd");
        let Ok(fds) = fs::read_dir(fd_dir) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Ok(target) = fs::read_link(fd.path()) {
                if let Some(s) = target.to_str() {
                    if let Some(rest) = s.strip_prefix("socket:[") {
                        if let Some(inode) = rest.strip_suffix(']') {
                            owned_inodes.insert(inode.to_string());
                        }
                    }
                }
            }
        }
    }

    // Safety guard: if we lacked root permission to read /proc/*/fd, owned_inodes will be empty
    if owned_inodes.is_empty() {
        return BTreeSet::new();
    }

    listen_sockets
        .into_iter()
        .filter(|(_, inode)| !owned_inodes.contains(inode))
        .collect()
}

fn decode_proc_net_endpoint(hex_addr_port: &str, is_v6: bool) -> String {
    let Some((addr_hex, port_hex)) = hex_addr_port.split_once(':') else {
        return hex_addr_port.to_string();
    };
    let port = u16::from_str_radix(port_hex, 16).unwrap_or(0);
    if !is_v6 && addr_hex.len() == 8 {
        if let Ok(v) = u32::from_str_radix(addr_hex, 16) {
            let [a, b, c, d] = v.to_le_bytes();
            return format!("{a}.{b}.{c}.{d}:{port}");
        }
    }
    format!("[v6]:{port}")
}

fn describe_taint_bits(mask: u64) -> String {
    let mut flags = Vec::new();
    if (mask & (1 << 0)) != 0 {
        flags.push("proprietary(P)");
    }
    if (mask & (1 << 1)) != 0 {
        flags.push("forced_load(F)");
    }
    if (mask & (1 << 12)) != 0 {
        flags.push("out_of_tree(O)");
    }
    if (mask & (1 << 13)) != 0 {
        flags.push("unsigned_module(E)");
    }
    flags.join(",")
}

#[cfg(test)]
mod tests {
    use super::find_hidden_lkms;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn detects_live_sysfs_lkm_missing_from_proc_modules_without_false_positives() {
        let dir = TempDir::new().unwrap();
        let proc_mods = dir.path().join("modules");
        fs::write(&proc_mods, "ext4 1024 1 - Live 0x0\nnf_tables 2048 2 - Live 0x0\n").unwrap();

        let sys_mod = dir.path().join("sys_module");
        // Visible LKM (exact match + hyphen/underscore normalized match)
        fs::create_dir_all(sys_mod.join("ext4")).unwrap();
        fs::write(sys_mod.join("ext4/initstate"), "live\n").unwrap();
        fs::create_dir_all(sys_mod.join("nf-tables")).unwrap();
        fs::write(sys_mod.join("nf-tables/initstate"), "live\n").unwrap();
        // Built-in kernel module (NO initstate -> must NOT alert!)
        fs::create_dir_all(sys_mod.join("tcp_cubic")).unwrap();
        // Hidden LKM rootkit (initstate == live, NOT in /proc/modules -> MUST alert!)
        fs::create_dir_all(sys_mod.join("diamorphine")).unwrap();
        fs::write(sys_mod.join("diamorphine/initstate"), "live\n").unwrap();

        let hidden = find_hidden_lkms(&proc_mods, &sys_mod);
        assert_eq!(hidden.len(), 1);
        assert!(hidden.contains("diamorphine"));
    }
}
