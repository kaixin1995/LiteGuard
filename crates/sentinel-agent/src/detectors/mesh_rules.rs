use crate::detectors::{
    evidence, push_event_evidence_if_present, DetectContext, Detector, EventIndex,
};
use crate::rules::model::RuleMetadata;
use sentinel_core::control_plane::{is_tailscale_or_mesh_ip, unwrap_mapped_ip};
use sentinel_core::{Category, Finding, RawEvent, Severity};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

/// Ports commonly associated with home/office NAS, internal management, DBs, and Docker sockets.
const NAS_OR_LATERAL_PORTS: &[(u16, &str)] = &[
    (22, "SSH"),
    (111, "RPC/NFS"),
    (139, "NetBIOS/SMB"),
    (445, "SMB/NAS"),
    (2049, "NFS"),
    (2375, "Docker API (Unauthenticated)"),
    (2376, "Docker TLS"),
    (3306, "MySQL"),
    (3389, "RDP"),
    (5000, "Synology DSM HTTP"),
    (5001, "Synology DSM HTTPS"),
    (5244, "AList / Internal File Panel"),
    (5432, "PostgreSQL"),
    (5666, "fnOS / Feiniu NAS HTTP"),
    (5667, "fnOS / Feiniu NAS HTTPS"),
    (5700, "QingLong / Internal Task Panel"),
    (5900, "VNC"),
    (6379, "Redis"),
    (8006, "Proxmox VE"),
    (8008, "Internal Monitor / Admin Panel"),
    (8888, "Internal Web Panel"),
    (9000, "Portainer/Internal Admin"),
    (9200, "Elasticsearch"),
    (27017, "MongoDB"),
];

pub struct MeshDetector;

impl Detector for MeshDetector {
    fn name(&self) -> &'static str {
        "mesh_rules"
    }

    fn rules(&self) -> Vec<RuleMetadata> {
        vec![
            RuleMetadata::new(
                "MESH-001",
                "Tailscale/Mesh VPN lateral probing detected",
                Category::Network,
                Severity::High,
                "A local process initiated outbound scan or NAS-port connections across Tailscale/mesh peers.",
            ),
            RuleMetadata::new(
                "MESH-002",
                "Internal NAS/DB/Docker port exposed on Tailscale/Mesh network",
                Category::Network,
                Severity::High,
                "An internal database, NAS management, SMB, or Docker daemon port is exposed on the mesh network.",
            ),
            RuleMetadata::new(
                "MESH-003",
                "Inbound SSH brute force originating across Tailscale/Mesh peer",
                Category::Ssh,
                Severity::High,
                "Repeated failed SSH logins came from a peer inside your private mesh VPN.",
            ),
        ]
    }

    fn detect(&self, events: &[RawEvent], ctx: &DetectContext) -> Vec<Finding> {
        let index = EventIndex::new(events);
        self.detect_indexed(events, &index, ctx)
    }

    fn detect_indexed(
        &self,
        _events: &[RawEvent],
        index: &EventIndex<'_>,
        ctx: &DetectContext,
    ) -> Vec<Finding> {
        let mut findings = Vec::new();
        findings.extend(detect_outbound_lateral_probing(index, ctx));
        findings.extend(detect_mesh_exposed_listeners(index, ctx));
        findings.extend(detect_inbound_mesh_ssh_bruteforce(index, ctx));
        findings
    }
}

fn service_label_for_port(port: u16) -> Option<&'static str> {
    NAS_OR_LATERAL_PORTS
        .iter()
        .find(|(p, _)| *p == port)
        .map(|(_, label)| *label)
}

fn is_high_risk_nas_lateral_port(port: u16) -> bool {
    matches!(
        port,
        139 | 445
            | 2049
            | 2375
            | 2376
            | 3389
            | 5000
            | 5001
            | 5244
            | 5666
            | 5667
            | 5700
            | 5900
            | 8006
            | 8008
            | 8888
            | 9200
    )
}

fn is_trusted_system_binary_path(exe: Option<&str>) -> bool {
    let Some(raw) = exe.map(str::trim).filter(|s| !s.is_empty()) else {
        // Short-lived / unresolvable /proc/<pid>/exe falls back to process_name only
        return true;
    };
    if raw.contains(" (deleted)") || raw.contains("..") {
        return false;
    }
    let trusted_prefixes = ["/usr/", "/bin/", "/sbin/", "/opt/", "/lib/", "/snap/"];
    trusted_prefixes.iter().any(|p| raw.starts_with(p))
}

fn is_known_mesh_vpn_daemon(proc_name: &str, exe: Option<&str>) -> bool {
    if !is_trusted_system_binary_path(exe) {
        return false;
    }
    let norm = proc_name.trim().trim_end_matches('.').to_ascii_lowercase();
    matches!(
        norm.as_str(),
        "tailscaled"
            | "easytier-core"
            | "easytier"
            | "zerotier-one"
            | "headscale"
            | "nebula"
            | "wireguard-go"
            | "boringtun"
            | "tincd"
            | "netbird"
            | "wg-quick"
            | "frpc"
            | "frps"
    )
}

/// Official cloud host agents communicating with their provider's VPC internal metadata / DNS /
/// assist subnet (e.g. Alibaba Cloud `100.100.100.0/24` or standard cloud IMDS `169.254.169.254`)
/// on standard DNS/HTTP/HTTPS ports only. Web/script runtimes (`php-fpm`, `python3`, `curl`, etc.)
/// and binaries running out of `/tmp`, `/var/tmp`, `/dev/shm`, `/home`, or webroots are NEVER
/// exempted here so SSRF or process-name spoofing is still detected at Critical severity.
fn is_official_cloud_agent_metadata_access(
    proc_name: &str,
    exe: Option<&str>,
    remote_ip: IpAddr,
    port: u16,
) -> bool {
    if !matches!(port, 53 | 80 | 443) || !is_trusted_system_binary_path(exe) {
        return false;
    }
    let is_cloud_service_ip = match remote_ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            // Alibaba Cloud internal DNS / metadata / Cloud Assist (100.100.100.0/24)
            // or standard cloud IMDS (169.254.169.254)
            (o[0] == 100 && o[1] == 100 && o[2] == 100) || o == [169, 254, 169, 254]
        }
        IpAddr::V6(_) => false,
    };
    if !is_cloud_service_ip {
        return false;
    }
    let norm = proc_name.trim().trim_end_matches('.').to_ascii_lowercase();
    matches!(
        norm.as_str(),
        "aliyun-service"
            | "aliyundun"
            | "aliyundunupdate"
            | "aegis"
            | "assist_daemon"
            | "cloudmonitor"
            | "cloud-init"
            | "waagent"
            | "google_guest_ag"
            | "amazon-ssm-agen"
            | "tat_agent"
            | "uniagent"
            | "hostguard"
    )
}

fn is_benign_internal_infra_daemon(proc_name: &str, exe: Option<&str>) -> bool {
    if !is_trusted_system_binary_path(exe) {
        return false;
    }
    let norm = proc_name.trim().trim_end_matches('.').to_ascii_lowercase();
    is_known_mesh_vpn_daemon(&norm, exe)
        || matches!(
            norm.as_str(),
            "dockerd"
                | "containerd"
                | "coredns"
                | "systemd-resolved"
                | "kubelet"
                | "nginx"
                | "caddy"
                | "haproxy"
                | "traefik"
        )
}

fn parse_ip(raw: Option<&str>) -> Option<IpAddr> {
    raw.and_then(|s| s.trim().parse::<IpAddr>().ok())
        .map(unwrap_mapped_ip)
}

fn is_wildcard_addr(raw: &str) -> bool {
    matches!(raw.trim(), "0.0.0.0" | "::" | "[::]" | "::ffff:0.0.0.0")
}

#[derive(Default)]
struct OutboundProbeBucket<'a> {
    targets: BTreeSet<String>,
    mesh_targets: BTreeSet<String>,
    endpoints: BTreeSet<(String, u16)>,
    ports: BTreeSet<u16>,
    nas_ports: BTreeSet<u16>,
    syn_sent_count: usize,
    mesh_syn_sent_count: usize,
    total_count: usize,
    sample: Option<&'a RawEvent>,
}

fn detect_outbound_lateral_probing(index: &EventIndex<'_>, ctx: &DetectContext) -> Vec<Finding> {
    let listening_ports: BTreeSet<u16> = index
        .kind("listening_socket")
        .filter_map(|e| e.field("local_port").and_then(|p| p.parse::<u16>().ok()))
        .collect();
    let mut by_actor: BTreeMap<String, OutboundProbeBucket<'_>> = BTreeMap::new();

    for event in index
        .kind("outbound_connection")
        .chain(index.kind("tcp_connection"))
    {
        let is_syn_sent = event.field("socket_state") == Some("syn_sent");
        if !is_syn_sent {
            if let Some(local_port) = event
                .field("local_port")
                .and_then(|p| p.parse::<u16>().ok())
            {
                // Accepted inbound client sockets share the server's listening local_port;
                // never confuse inbound traffic into mysqld/nginx/pveproxy/sshd with outbound lateral probing.
                if listening_ports.contains(&local_port) {
                    continue;
                }
            }
        }
        let Some(remote_ip) = parse_ip(event.field("remote_addr")).map(crate::utils::ip::canonical_ip)
        else {
            continue;
        };
        if remote_ip.is_loopback() || remote_ip.is_unspecified() {
            continue;
        }
        let remote_mesh =
            is_tailscale_or_mesh_ip(remote_ip) || event.field("remote_mesh") == Some("true");
        let port = event
            .field("remote_port")
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(0);
        let nas_port = is_high_risk_nas_lateral_port(port);

        let remote_private = match remote_ip {
            IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
            IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
        };

        if !remote_mesh && !remote_private {
            continue;
        }

        let proc_name = event
            .field("process_name")
            .or_else(|| event.field("comm"))
            .unwrap_or("unknown");
        let exe = event.field("executable");
        // Exclude known Mesh/Overlay VPN daemons (tailscaled, easytier-core, zerotier-one, etc.)
        // performing normal peer/tunnel discovery from trusted system paths, unless they probe NAS/DB/RDP ports.
        if is_known_mesh_vpn_daemon(proc_name, exe) && !nas_port {
            continue;
        }
        // Exclude official cloud host agents talking to cloud metadata/assist endpoints on 53/80/443
        // (web/script processes or spoofed binaries in /tmp /dev/shm are NEVER exempted).
        if !nas_port && is_official_cloud_agent_metadata_access(proc_name, exe, remote_ip, port) {
            continue;
        }
        if !is_syn_sent && is_benign_internal_infra_daemon(proc_name, exe) {
            continue;
        }
        let pid = event.field("pid").unwrap_or("0");
        let actor_key = format!("{proc_name}:{pid}");

        let bucket = by_actor.entry(actor_key).or_default();
        bucket.targets.insert(remote_ip.to_string());
        if remote_mesh {
            bucket.mesh_targets.insert(remote_ip.to_string());
        }
        if port > 0 {
            bucket.ports.insert(port);
            bucket.endpoints.insert((remote_ip.to_string(), port));
        }
        if nas_port {
            bucket.nas_ports.insert(port);
        }
        if is_syn_sent {
            bucket.syn_sent_count = bucket.syn_sent_count.saturating_add(1);
            if remote_mesh {
                bucket.mesh_syn_sent_count = bucket.mesh_syn_sent_count.saturating_add(1);
            }
        }
        bucket.total_count = bucket.total_count.saturating_add(1);
        if bucket.sample.is_none() {
            bucket.sample = Some(event);
        }
    }

    let mut findings = Vec::new();
    for (actor_key, bucket) in by_actor {
        let is_unattributed = actor_key == "unknown:0" || actor_key.ends_with(":0");
        let multi_target_mesh_scan = bucket.mesh_targets.len() >= 3;
        let multi_target_private_scan =
            bucket.targets.len() >= 4 && (bucket.ports.len() >= 2 || bucket.syn_sent_count >= 2);
        let any_port_private_fanout =
            !is_unattributed && (bucket.targets.len() >= 5 || bucket.endpoints.len() >= 15);
        let syn_probe =
            bucket.mesh_syn_sent_count >= 2 || (bucket.syn_sent_count >= 4 && bucket.targets.len() >= 2);
        let explicit_nas_pivot = !bucket.nas_ports.is_empty()
            && (bucket.syn_sent_count >= 1 || bucket.targets.len() >= 2 || bucket.total_count >= 2);
        if !(multi_target_mesh_scan
            || multi_target_private_scan
            || any_port_private_fanout
            || syn_probe
            || explicit_nas_pivot)
        {
            continue;
        }

        let Some(sample) = bucket.sample else {
            continue;
        };
        let proc_name = sample
            .field("process_name")
            .or_else(|| sample.field("comm"))
            .unwrap_or("unknown");
        let severity = if !bucket.nas_ports.is_empty() || bucket.targets.len() >= 4 {
            Severity::Critical
        } else {
            Severity::High
        };
        let targets_csv = bucket
            .targets
            .iter()
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        let ports_csv = bucket
            .ports
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");

        let mut ev = vec![
            evidence("process_name", proc_name),
            evidence("actor_key", &actor_key),
            evidence("mesh_targets", targets_csv.clone()),
            evidence("mesh_target_count", bucket.targets.len().to_string()),
            evidence("target_ports", ports_csv),
            evidence("syn_sent_count", bucket.syn_sent_count.to_string()),
            evidence("mesh_lateral_movement", "true"),
        ];
        if !bucket.nas_ports.is_empty() {
            let nas_services = bucket
                .nas_ports
                .iter()
                .map(|p| {
                    let lbl = service_label_for_port(*p).unwrap_or("Internal");
                    format!("{p} ({lbl})")
                })
                .collect::<Vec<_>>()
                .join(", ");
            ev.push(evidence("nas_ports_probed", nas_services));
        }
        push_event_evidence_if_present(&mut ev, sample, "executable");
        push_event_evidence_if_present(&mut ev, sample, "pid");
        push_event_evidence_if_present(&mut ev, sample, "remote_addr");

        findings.push(
            Finding::new(
                &ctx.host_id,
                "Suspected Tailscale/Mesh lateral probing toward NAS or internal peers",
                "A local process initiated outbound scan or NAS-port connections across Tailscale/mesh peers.",
                severity,
                Category::Network,
                "MESH-001",
                format!("{proc_name} -> {targets_csv}"),
            )
            .with_evidence(ev)
            .with_recommendations(vec![
                "Isolate this node immediately in Tailscale ACLs (restrict tag:vps access to tag:nas / home subnets)."
                    .to_string(),
                "Inspect the originating process binary and cmdline before restarting services.".to_string(),
            ]),
        );
    }
    findings
}

fn detect_mesh_exposed_listeners(index: &EventIndex<'_>, ctx: &DetectContext) -> Vec<Finding> {
    let listeners: Vec<&RawEvent> = index.kind("listening_socket").collect();
    if listeners.is_empty() {
        return Vec::new();
    }

    let mesh_active = listeners.iter().any(|ev| {
        ev.field("mesh_active") == Some("true")
            || parse_ip(ev.field("local_addr")).is_some_and(is_tailscale_or_mesh_ip)
    }) || index.kind("outbound_connection").any(|ev| {
        parse_ip(ev.field("local_addr")).is_some_and(is_tailscale_or_mesh_ip)
            || parse_ip(ev.field("remote_addr")).is_some_and(is_tailscale_or_mesh_ip)
    });

    let mut seen = BTreeSet::new();
    let mut findings = Vec::new();

    for event in listeners {
        let local_addr_raw = event.field("local_addr").unwrap_or("");
        let parsed_local = parse_ip(Some(local_addr_raw));
        let bound_on_mesh = parsed_local.is_some_and(is_tailscale_or_mesh_ip);
        let bound_wildcard = is_wildcard_addr(local_addr_raw);
        if !(bound_on_mesh || (mesh_active && bound_wildcard)) {
            continue;
        }
        let Some(port) = event
            .field("local_port")
            .and_then(|p| p.parse::<u16>().ok())
        else {
            continue;
        };
        if ctx.config.network.public_listen_allowlist.contains(&port) {
            continue;
        }
        let Some(service_name) = service_label_for_port(port) else {
            continue;
        };
        if port == 22 {
            // SSH listening is normal; SSH security has dedicated SSH/SCA rules.
            continue;
        }
        if !seen.insert((local_addr_raw.to_string(), port)) {
            continue;
        }

        let severity = if matches!(port, 2375 | 445 | 2049 | 5000 | 5001 | 6379) {
            Severity::Critical
        } else {
            Severity::High
        };
        let mut ev = vec![
            evidence("local_addr", local_addr_raw),
            evidence("local_port", port.to_string()),
            evidence("service_name", service_name),
            evidence("mesh_exposed", "true"),
        ];
        push_event_evidence_if_present(&mut ev, event, "process_name");
        push_event_evidence_if_present(&mut ev, event, "executable");

        findings.push(
            Finding::new(
                &ctx.host_id,
                format!("Sensitive service {service_name} exposed to Tailscale/Mesh network"),
                "An internal database, NAS management, SMB, or Docker daemon port is reachable from any peer on your Tailscale mesh.",
                severity,
                Category::Network,
                "MESH-002",
                format!("{local_addr_raw}:{port}"),
            )
            .with_evidence(ev)
            .with_recommendations(vec![
                format!(
                    "Bind {service_name} to 127.0.0.1 instead of wildcard or tailscale0 unless peer access is strictly required."
                ),
                "Enforce Tailscale ACL port restrictions so compromised siblings cannot reach this port."
                    .to_string(),
            ]),
        );
    }
    findings
}

fn detect_inbound_mesh_ssh_bruteforce(index: &EventIndex<'_>, ctx: &DetectContext) -> Vec<Finding> {
    let mut by_ip: BTreeMap<String, (usize, BTreeSet<String>, Option<&RawEvent>)> = BTreeMap::new();
    for event in index
        .kind("ssh_auth")
        .chain(index.kind("ssh_auth_aggregate"))
    {
        if event.field("outcome") != Some("failure") {
            continue;
        }
        let Some(ip) = parse_ip(event.field("source_ip")) else {
            continue;
        };
        if !is_tailscale_or_mesh_ip(ip) {
            continue;
        }
        let key = ip.to_string();
        let entry = by_ip
            .entry(key)
            .or_insert_with(|| (0, BTreeSet::new(), None));
        let count = if event.kind == "ssh_auth_aggregate" {
            event
                .field("failure_count")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(1)
        } else {
            1
        };
        entry.0 = entry.0.saturating_add(count);
        if let Some(users_csv) = event.field("users").filter(|u| !u.trim().is_empty()) {
            for user in users_csv.split(',').map(str::trim).filter(|u| !u.is_empty()) {
                entry.1.insert(user.to_string());
            }
        } else if let Some(user) = event.field("user").filter(|u| !u.trim().is_empty()) {
            entry.1.insert(user.to_string());
        }
        if entry.2.is_none() {
            entry.2 = Some(event);
        }
    }

    let mut findings = Vec::new();
    for (ip, (failures, users, sample)) in by_ip {
        if failures < 3 {
            continue;
        }
        let mut ev = vec![
            evidence("source_ip", &ip),
            evidence("failure_count", failures.to_string()),
            evidence("unique_users", users.len().to_string()),
            evidence("source_mesh", "true"),
        ];
        if let Some(s) = sample {
            push_event_evidence_if_present(&mut ev, s, "log_source");
        }
        findings.push(
            Finding::new(
                &ctx.host_id,
                "SSH brute-force detected from Tailscale/Mesh peer",
                "Repeated failed SSH logins came from a peer inside your private mesh VPN, indicating a compromised sibling node.",
                Severity::High,
                Category::Ssh,
                "MESH-003",
                ip,
            )
            .with_evidence(ev)
            .with_recommendations(vec![
                "Check the sibling Tailscale node immediately for compromise and revoke its key in the Tailscale Admin Console."
                    .to_string(),
                "Isolate servers via Tailscale ACLs so nodes cannot freely SSH into each other or your home NAS."
                    .to_string(),
            ]),
        );
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    fn make_outbound(proc_name: &str, pid: &str, remote_ip: &str, remote_port: u16, syn_sent: bool) -> RawEvent {
        let mut fields = BTreeMap::new();
        fields.insert("process_name".to_string(), proc_name.to_string());
        fields.insert("pid".to_string(), pid.to_string());
        fields.insert("remote_addr".to_string(), remote_ip.to_string());
        fields.insert("remote_port".to_string(), remote_port.to_string());
        fields.insert(
            "socket_state".to_string(),
            if syn_sent { "syn_sent" } else { "established" }.to_string(),
        );
        RawEvent {
            id: "ev-test".to_string(),
            timestamp: Utc::now(),
            source: "net".to_string(),
            kind: "outbound_connection".to_string(),
            fields,
        }
    }

    #[test]
    fn easytier_tunnel_and_aliyun_agent_exempted_while_nas_and_ssrf_still_detected() {
        let detector = MeshDetector;
        let ctx = DetectContext::new(std::sync::Arc::new(sentinel_core::SentinelConfig::default()));

        // 1. easytier-core normal peer discovery on port 11010 -> 0 findings
        let easytier_benign = vec![
            make_outbound("easytier-core", "514334", "169.254.1.106", 11010, true),
            make_outbound("easytier-core", "514334", "169.254.117.7", 11010, true),
            make_outbound("easytier-core", "514334", "192.168.21.1", 11010, true),
            make_outbound("easytier-core", "514334", "192.168.32.2", 11010, true),
            make_outbound("easytier-core", "514334", "169.254.211.241", 11010, true),
        ];
        assert!(detector.detect(&easytier_benign, &ctx).is_empty());

        // 2. easytier-core probing NAS/RDP port (445/3389) -> MUST STILL TRIGGER MESH-001!
        let easytier_malicious = vec![
            make_outbound("easytier-core", "514334", "192.168.3.110", 445, true),
        ];
        let mal_findings = detector.detect(&easytier_malicious, &ctx);
        assert!(mal_findings.iter().any(|f| f.rule_id == "MESH-001"));

        // 3. aliyun-service. talking to Alibaba VPC metadata/assist 100.100.100.x:80/443 -> 0 findings
        let aliyun_benign = vec![
            make_outbound("aliyun-service.", "2895750", "100.100.100.10", 80, true),
            make_outbound("aliyun-service.", "2895750", "100.100.100.66", 443, true),
            make_outbound("aliyun-service.", "2895750", "100.100.100.200", 80, true),
        ];
        assert!(detector.detect(&aliyun_benign, &ctx).is_empty());

        // 4. php-fpm SSRF probing Alibaba metadata 100.100.100.200 or python3 probing RDP 3389 -> MUST TRIGGER!
        let ssrf_events = vec![
            make_outbound("php-fpm", "9001", "100.100.100.200", 80, true),
            make_outbound("php-fpm", "9001", "100.100.100.10", 80, true),
            make_outbound("python3", "507208", "192.168.3.110", 3389, true),
        ];
        let ssrf_findings = detector.detect(&ssrf_events, &ctx);
        assert!(ssrf_findings.iter().any(|f| f.rule_id == "MESH-001" && f.subject.starts_with("php-fpm")));
        assert!(ssrf_findings.iter().any(|f| f.rule_id == "MESH-001" && f.subject.starts_with("python3")));

        // 5. Anti-spoofing: attacker drops a scanner as /tmp/easytier-core or /dev/shm/aliyun-service -> MUST TRIGGER!
        let mut spoof1 = make_outbound("easytier-core", "7777", "169.254.1.106", 11010, true);
        spoof1.fields.insert("executable".to_string(), "/tmp/easytier-core".to_string());
        let mut spoof2 = make_outbound("easytier-core", "7777", "192.168.21.1", 11010, true);
        spoof2.fields.insert("executable".to_string(), "/tmp/easytier-core".to_string());
        let mut spoof3 = make_outbound("easytier-core", "7777", "192.168.21.2", 11010, true);
        spoof3.fields.insert("executable".to_string(), "/tmp/easytier-core".to_string());
        let mut spoof4 = make_outbound("easytier-core", "7777", "192.168.21.3", 11010, true);
        spoof4.fields.insert("executable".to_string(), "/tmp/easytier-core".to_string());
        let mut spoof_cloud1 = make_outbound("aliyun-service", "8888", "100.100.100.200", 80, true);
        spoof_cloud1.fields.insert("executable".to_string(), "/dev/shm/aliyun-service".to_string());
        let mut spoof_cloud2 = make_outbound("aliyun-service", "8888", "100.100.100.10", 80, true);
        spoof_cloud2.fields.insert("executable".to_string(), "/dev/shm/aliyun-service".to_string());
        let spoof_findings = detector.detect(
            &[spoof1, spoof2, spoof3, spoof4, spoof_cloud1, spoof_cloud2],
            &ctx,
        );
        assert!(spoof_findings.iter().any(|f| f.rule_id == "MESH-001" && f.subject.starts_with("easytier-core")));
        assert!(spoof_findings.iter().any(|f| f.rule_id == "MESH-001" && f.subject.starts_with("aliyun-service")));
    }
}
