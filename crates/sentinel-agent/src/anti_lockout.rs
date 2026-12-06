use crate::collectors::network::parse_proc_address;
use crate::control::load_control_auth_snapshot;
use crate::utils::ip::ip_matches_patterns;
use crate::utils::ssh_config::discover_ssh_listen_ports;
use sentinel_core::control_plane::unwrap_mapped_ip;
use sentinel_core::SentinelConfig;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const PANEL_DNS_CACHE_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProtectedEntry {
    pub ip: String,
    pub reason: String,
    pub source: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProtectedEntriesSnapshot {
    pub entries: Vec<ProtectedEntry>,
    pub patterns: Vec<String>,
    pub ssh_listen_ports: Vec<u16>,
    pub active_ssh_peers: Vec<String>,
    pub panel_hosts: Vec<String>,
    pub default_gateways: Vec<String>,
    pub local_interfaces: Vec<String>,
}

impl ProtectedEntriesSnapshot {
    pub fn summary_json(&self) -> serde_json::Value {
        serde_json::json!({
            "protected_count": self.entries.len(),
            "ssh_listen_ports": self.ssh_listen_ports,
            "active_ssh_peers": self.active_ssh_peers,
            "panel_hosts": self.panel_hosts,
            "default_gateways": self.default_gateways,
            "local_interfaces": self.local_interfaces,
            "entries": self.entries.iter().take(64).collect::<Vec<_>>(),
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct CollectOptions {
    pub include_process_env: bool,
    pub resolve_panel_dns: bool,
}

impl Default for CollectOptions {
    fn default() -> Self {
        Self {
            include_process_env: true,
            resolve_panel_dns: true,
        }
    }
}

/// Collect management-critical IPs/CIDRs that must never be blocked by automated
/// active response or signed remote control commands (anti-lockout shield).
pub fn collect_protected_entries_for_config(config: &SentinelConfig) -> ProtectedEntriesSnapshot {
    let auth = load_control_auth_snapshot(config);
    collect_protected_entry_ips_with_options(
        config,
        &auth.rescue_ips,
        Path::new("/"),
        CollectOptions::default(),
    )
}

/// Collect protected entry IPs with explicit rescue list against host `/`.
pub fn collect_protected_entries_with_rescue(
    config: &SentinelConfig,
    rescue_ips: &[String],
    sys_root: &Path,
) -> ProtectedEntriesSnapshot {
    collect_protected_entry_ips_with_options(
        config,
        rescue_ips,
        sys_root,
        CollectOptions {
            include_process_env: sys_root == Path::new("/"),
            resolve_panel_dns: sys_root == Path::new("/"),
        },
    )
}

pub fn collect_protected_entry_ips_with_options(
    config: &SentinelConfig,
    rescue_ips: &[String],
    sys_root: &Path,
    options: CollectOptions,
) -> ProtectedEntriesSnapshot {
    let ssh_listen_ports = discover_ssh_listen_ports(sys_root);
    let mut snapshot = ProtectedEntriesSnapshot {
        ssh_listen_ports: ssh_listen_ports.clone(),
        ..Default::default()
    };

    let mut pattern_set = BTreeSet::<String>::new();
    let mut entry_map = BTreeMap::<String, ProtectedEntry>::new();
    let mut record = |raw_ip_or_cidr: String, reason: &str, source: &str| {
        let trimmed = raw_ip_or_cidr.trim();
        if trimmed.is_empty() {
            return;
        }
        let normalized = if let Ok(ip) = trimmed.parse::<IpAddr>() {
            unwrap_mapped_ip(ip).to_string()
        } else {
            trimmed.to_string()
        };
        pattern_set.insert(normalized.clone());
        entry_map
            .entry(normalized.clone())
            .or_insert_with(|| ProtectedEntry {
                ip: normalized,
                reason: reason.to_string(),
                source: source.to_string(),
            });
    };

    for item in &config.allowlist.ips {
        record(item.clone(), "allowlist", "config.allowlist.ips");
    }
    for item in rescue_ips {
        record(item.clone(), "rescue_ip", "control_auth.rescue_ips");
    }

    let mut active_ssh_set = BTreeSet::<String>::new();
    if options.include_process_env {
        for var in ["SSH_CLIENT", "SSH_CONNECTION"] {
            if let Ok(val) = std::env::var(var) {
                if let Some(ip) = val
                    .split_whitespace()
                    .next()
                    .and_then(|tok| tok.parse::<IpAddr>().ok())
                {
                    let norm = unwrap_mapped_ip(ip);
                    if !norm.is_unspecified() {
                        let s = norm.to_string();
                        active_ssh_set.insert(s.clone());
                        record(s, "active_ssh_peer", var);
                    }
                }
            }
        }
    }

    let mut local_iface_set = BTreeSet::<String>::new();
    for proc_file in ["proc/net/tcp", "proc/net/tcp6"] {
        let path = sys_root.join(proc_file);
        if let Ok(text) = fs::read_to_string(&path) {
            for (local_ip, local_port, remote_ip, state) in parse_proc_socket_endpoints(&text) {
                let norm_local = unwrap_mapped_ip(local_ip);
                if !norm_local.is_unspecified() && !norm_local.is_loopback() {
                    let ls = norm_local.to_string();
                    local_iface_set.insert(ls.clone());
                    record(ls, "local_interface", proc_file);
                }
                if state == "01" && ssh_listen_ports.contains(&local_port) {
                    let norm_remote = unwrap_mapped_ip(remote_ip);
                    if !norm_remote.is_unspecified() {
                        let rs = norm_remote.to_string();
                        active_ssh_set.insert(rs.clone());
                        record(rs, "active_ssh_peer", proc_file);
                    }
                }
            }
        }
    }

    let mut gw_set = BTreeSet::<String>::new();
    let route_path = sys_root.join("proc/net/route");
    if let Ok(route_text) = fs::read_to_string(&route_path) {
        for gw in parse_proc_net_route_gateways(&route_text) {
            let s = gw.to_string();
            gw_set.insert(s.clone());
            record(s, "default_gateway", "proc/net/route");
        }
    }

    let mut panel_host_set = BTreeSet::<String>::new();
    for (host_label, ip_opt) in
        extract_panel_endpoints(&config.panel.url, options.resolve_panel_dns)
    {
        panel_host_set.insert(host_label);
        if let Some(ip) = ip_opt {
            record(ip.to_string(), "panel_control_host", "panel.url");
        }
    }

    snapshot.patterns = pattern_set.into_iter().collect();
    snapshot.entries = entry_map.into_values().collect();
    snapshot.active_ssh_peers = active_ssh_set.into_iter().collect();
    snapshot.panel_hosts = panel_host_set.into_iter().collect();
    snapshot.default_gateways = gw_set.into_iter().collect();
    snapshot.local_interfaces = local_iface_set.into_iter().collect();
    snapshot
}

/// Check whether `ip` must never be blocked due to anti-lockout rules.
/// Returns `Some(reason)` when protected.
pub fn ip_is_lockout_protected(ip: IpAddr, snapshot: &ProtectedEntriesSnapshot) -> Option<String> {
    let normalized = unwrap_mapped_ip(ip);
    if normalized.is_loopback() || normalized.is_unspecified() {
        return Some("loopback_or_unspecified".to_string());
    }
    let ip_text = normalized.to_string();
    for entry in &snapshot.entries {
        if entry.ip == ip_text {
            return Some(entry.reason.clone());
        }
    }
    if ip_matches_patterns(&ip_text, &snapshot.patterns) {
        return Some("protected_cidr_or_allowlist".to_string());
    }
    None
}

fn parse_proc_socket_endpoints(text: &str) -> Vec<(IpAddr, u16, IpAddr, String)> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let Some((local_hex, local_port_hex)) = cols[1].split_once(':') else {
            continue;
        };
        let Some((rem_hex, _rem_port_hex)) = cols[2].split_once(':') else {
            continue;
        };
        let Ok(local_port) = u16::from_str_radix(local_port_hex, 16) else {
            continue;
        };
        let Ok(local_ip) = parse_proc_address(local_hex).parse::<IpAddr>() else {
            continue;
        };
        let Ok(rem_ip) = parse_proc_address(rem_hex).parse::<IpAddr>() else {
            continue;
        };
        out.push((local_ip, local_port, rem_ip, cols[3].to_string()));
    }
    out
}

fn parse_proc_net_route_gateways(text: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        let dest = cols[1].trim();
        let gw = cols[2].trim();
        if (dest == "00000000" || dest == "0000000000000000")
            && gw != "00000000"
            && gw != "0000000000000000"
        {
            if let Ok(ip) = parse_proc_address(gw).parse::<IpAddr>() {
                let norm = unwrap_mapped_ip(ip);
                if !norm.is_unspecified() {
                    out.push(norm);
                }
            }
        }
    }
    out
}

fn extract_panel_endpoints(panel_url: &str, resolve_dns: bool) -> Vec<(String, Option<IpAddr>)> {
    let trimmed = panel_url.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let Ok(parsed) = reqwest::Url::parse(trimmed) else {
        return Vec::new();
    };
    let Some(host) = parsed.host_str().map(|s| s.trim_matches(['[', ']'])) else {
        return Vec::new();
    };
    if host.is_empty() {
        return Vec::new();
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return vec![(host.to_string(), Some(unwrap_mapped_ip(ip)))];
    }

    let mut out = vec![(host.to_string(), None)];
    let lower = host.to_ascii_lowercase();
    if !resolve_dns
        || lower == "localhost"
        || lower.ends_with(".invalid")
        || lower.ends_with(".test")
        || lower.ends_with(".example")
    {
        return out;
    }

    let port = parsed.port_or_known_default().unwrap_or(443);
    for ip in resolve_host_cached(host, port) {
        out.push((host.to_string(), Some(ip)));
    }
    out
}

type DnsCacheMap = Mutex<HashMap<String, (Instant, Vec<IpAddr>)>>;

fn resolve_host_cached(host: &str, port: u16) -> Vec<IpAddr> {
    static CACHE: OnceLock<DnsCacheMap> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = format!("{host}:{port}");
    if let Ok(guard) = cache.lock() {
        if let Some((ts, ips)) = guard.get(&key) {
            if ts.elapsed() < PANEL_DNS_CACHE_TTL {
                return ips.clone();
            }
        }
    }
    let resolved: Vec<IpAddr> = match (host, port).to_socket_addrs() {
        Ok(addrs) => addrs.map(|a| unwrap_mapped_ip(a.ip())).collect(),
        Err(_) => Vec::new(),
    };
    if let Ok(mut guard) = cache.lock() {
        guard.insert(key, (Instant::now(), resolved.clone()));
    }
    resolved
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn shields_ssh_peer_panel_gateway_rescue_and_allows_unrelated_attacker() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("etc/ssh")).unwrap();
        fs::create_dir_all(root.join("proc/net")).unwrap();
        fs::write(root.join("etc/ssh/sshd_config"), "Port 2222\n").unwrap();
        // 0101A8C0 = 192.168.1.1 (local server), 057100CB = 203.0.113.5 (active SSH peer)
        // port 2222 = 0x08AE, port 54321 = 0xD431
        fs::write(
            root.join("proc/net/tcp"),
            "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n\
             0: 0101A8C0:08AE 057100CB:D431 01 00000000:00000000 00:00000000 00000000 0 0 100\n",
        )
        .unwrap();
        // Gateway 192.168.1.254 -> FE01A8C0
        fs::write(
            root.join("proc/net/route"),
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
             eth0\t00000000\tFE01A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n",
        )
        .unwrap();

        let mut cfg = SentinelConfig::default();
        cfg.panel.url = "https://198.51.100.50:8443".to_string();
        cfg.allowlist.ips = vec!["192.0.2.0/24".to_string()];

        let snap = collect_protected_entry_ips_with_options(
            &cfg,
            &["100.100.1.10".to_string()],
            root,
            CollectOptions {
                include_process_env: false,
                resolve_panel_dns: false,
            },
        );

        assert_eq!(snap.ssh_listen_ports, vec![2222]);
        assert!(snap.active_ssh_peers.contains(&"203.0.113.5".to_string()));
        assert!(snap.default_gateways.contains(&"192.168.1.254".to_string()));
        assert!(snap.local_interfaces.contains(&"192.168.1.1".to_string()));

        assert_eq!(
            ip_is_lockout_protected("203.0.113.5".parse().unwrap(), &snap).as_deref(),
            Some("active_ssh_peer")
        );
        assert_eq!(
            ip_is_lockout_protected("::ffff:203.0.113.5".parse().unwrap(), &snap).as_deref(),
            Some("active_ssh_peer")
        );
        assert_eq!(
            ip_is_lockout_protected("198.51.100.50".parse().unwrap(), &snap).as_deref(),
            Some("panel_control_host")
        );
        assert_eq!(
            ip_is_lockout_protected("192.168.1.254".parse().unwrap(), &snap).as_deref(),
            Some("default_gateway")
        );
        assert_eq!(
            ip_is_lockout_protected("192.0.2.44".parse().unwrap(), &snap).as_deref(),
            Some("protected_cidr_or_allowlist")
        );
        assert_eq!(
            ip_is_lockout_protected("100.100.1.10".parse().unwrap(), &snap).as_deref(),
            Some("rescue_ip")
        );
        assert_eq!(
            ip_is_lockout_protected("127.0.0.1".parse().unwrap(), &snap).as_deref(),
            Some("loopback_or_unspecified")
        );
        assert!(ip_is_lockout_protected("198.51.100.99".parse().unwrap(), &snap).is_none());
    }
}
