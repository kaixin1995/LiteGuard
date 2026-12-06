use crate::detectors::{evidence, push_event_evidence_if_present, DetectContext, Detector};
use crate::rules::model::RuleMetadata;
use sentinel_core::{Category, Finding, RawEvent, Severity};

const HIGH_RISK_CAPS: &[&str] = &[
    "SYS_ADMIN",
    "SYS_MODULE",
    "SYS_PTRACE",
    "DAC_READ_SEARCH",
    "ALL",
    "CAP_SYS_ADMIN",
    "CAP_SYS_MODULE",
];

pub struct DockerDetector;

impl Detector for DockerDetector {
    fn name(&self) -> &'static str {
        "docker_rules"
    }

    fn rules(&self) -> Vec<RuleMetadata> {
        vec![
            RuleMetadata::new(
                "DOCKER-001",
                "Docker socket present",
                Category::Docker,
                Severity::Info,
                "Docker socket detected; surfaced as host exposure context.",
            ),
            RuleMetadata::new(
                "DOCKER-002",
                "Privileged container or sensitive host mount",
                Category::Docker,
                Severity::High,
                "A running container uses --privileged, dangerous kernel capabilities, or mounts sensitive host paths read-write.",
            ),
            RuleMetadata::new(
                "DOCKER-003",
                "Container mounts Docker socket",
                Category::Docker,
                Severity::Critical,
                "A running container mounts /var/run/docker.sock, giving any compromise inside the container full host root control via Docker.",
            ),
            RuleMetadata::new(
                "DOCKER-004",
                "Container shares host network or PID namespace",
                Category::Docker,
                Severity::Medium,
                "A running container shares the host network or PID namespace, reducing network/process isolation.",
            ),
        ]
    }

    fn detect(&self, events: &[RawEvent], ctx: &DetectContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for event in events {
            match event.kind.as_str() {
                "docker_socket" => {
                    let path = event.field("path").unwrap_or("/var/run/docker.sock");
                    findings.push(
                        Finding::new(
                            &ctx.host_id,
                            "Docker socket present",
                            "Docker socket detected; privileged or socket-mounted containers can control the host.",
                            Severity::Info,
                            Category::Docker,
                            "DOCKER-001",
                            path,
                        )
                        .with_evidence(vec![evidence("path", path)])
                        .with_recommendations(vec![
                            "Ensure containers do not run privileged or mount docker.sock unnecessarily.".to_string(),
                        ]),
                    );
                }
                "docker_container" => {
                    let name = event.field("name").unwrap_or("unknown-container");
                    let privileged = event.field("privileged") == Some("true");
                    let sensitive_mounts = event.field("sensitive_mounts").unwrap_or("");
                    let caps_raw = event.field("caps_add").unwrap_or("");
                    let dangerous_caps: Vec<&str> = caps_raw
                        .split(',')
                        .map(str::trim)
                        .filter(|cap| {
                            HIGH_RISK_CAPS
                                .iter()
                                .any(|bad| cap.eq_ignore_ascii_case(bad))
                        })
                        .collect();

                    if ctx.config.docker.alert_on_privileged_container
                        && (privileged
                            || !sensitive_mounts.is_empty()
                            || !dangerous_caps.is_empty())
                    {
                        let mut ev = vec![
                            evidence("container", name),
                            evidence("privileged", if privileged { "true" } else { "false" }),
                        ];
                        push_event_evidence_if_present(&mut ev, event, "image");
                        if !dangerous_caps.is_empty() {
                            ev.push(evidence("dangerous_caps", dangerous_caps.join(",")));
                        }
                        if !sensitive_mounts.is_empty() {
                            ev.push(evidence("sensitive_mounts", sensitive_mounts));
                        }
                        findings.push(
                            Finding::new(
                                &ctx.host_id,
                                "Privileged container or sensitive host mount",
                                "Container runs in privileged mode, grants high-risk kernel capabilities, or mounts sensitive host directories.",
                                Severity::High,
                                Category::Docker,
                                "DOCKER-002",
                                name,
                            )
                            .with_evidence(ev)
                            .with_recommendations(vec![
                                "Drop --privileged and high-risk CapAdd flags; mount only least-privilege application subdirectories.".to_string(),
                            ]),
                        );
                    }

                    if ctx.config.docker.alert_on_docker_socket_mount
                        && event.field("mounts_docker_sock") == Some("true")
                    {
                        let mut ev = vec![
                            evidence("container", name),
                            evidence("mounts_docker_sock", "true"),
                        ];
                        push_event_evidence_if_present(&mut ev, event, "image");
                        let lowered = name.to_ascii_lowercase();
                        let known_infra_manager = lowered.contains("portainer")
                            || lowered.contains("watchtower")
                            || lowered.contains("traefik")
                            || lowered.contains("dozzle")
                            || lowered.contains("cadvisor")
                            || lowered.contains("beszel");
                        let sev = if privileged || !known_infra_manager {
                            Severity::Critical
                        } else {
                            Severity::High
                        };
                        findings.push(
                            Finding::new(
                                &ctx.host_id,
                                "Container mounts host Docker socket",
                                "A container mounts /var/run/docker.sock, enabling immediate host root escape if the container is breached.",
                                sev,
                                Category::Docker,
                                "DOCKER-003",
                                name,
                            )
                            .with_evidence(ev)
                            .with_recommendations(vec![
                                "Restrict this container UI/API carefully or move it behind a read-only docker-socket-proxy; avoid exposing its port directly to the public Internet.".to_string(),
                            ]),
                        );
                    }

                    if ctx.config.docker.alert_on_host_network {
                        let net = event.field("network_mode").unwrap_or("");
                        let pid = event.field("pid_mode").unwrap_or("");
                        if net.eq_ignore_ascii_case("host") || pid.eq_ignore_ascii_case("host") {
                            let mut ev = vec![
                                evidence("container", name),
                                evidence("network_mode", net),
                                evidence("pid_mode", pid),
                            ];
                            push_event_evidence_if_present(&mut ev, event, "image");
                            findings.push(
                                Finding::new(
                                    &ctx.host_id,
                                    "Container shares host network or PID namespace",
                                    "Container shares host network or PID namespace, weakening container network and process isolation.",
                                    Severity::Medium,
                                    Category::Docker,
                                    "DOCKER-004",
                                    name,
                                )
                                .with_evidence(ev)
                                .with_recommendations(vec![
                                    "Prefer bridge networking with explicit port mapping and isolated PID namespace unless host mode is strictly required.".to_string(),
                                ]),
                            );
                        }
                    }
                }
                _ => {}
            }
        }
        findings
    }
}

#[cfg(test)]
mod tests {
    use super::DockerDetector;
    use crate::detectors::{DetectContext, Detector};
    use sentinel_core::{RawEvent, SentinelConfig, Severity};
    use std::sync::Arc;

    #[test]
    fn emits_docker_002_003_004_for_risky_container_and_respects_safe_container() {
        let ctx = DetectContext::new(Arc::new(SentinelConfig::default()));
        let risky = RawEvent::new("docker", "docker_container")
            .with_field("name", "risky-app")
            .with_field("image", "example/app:latest")
            .with_field("privileged", "true")
            .with_field("network_mode", "host")
            .with_field("pid_mode", "bridge")
            .with_field("caps_add", "SYS_ADMIN")
            .with_field("mounts_docker_sock", "true")
            .with_field("sensitive_mounts", "/etc->/host-etc:rw=true");
        let safe = RawEvent::new("docker", "docker_container")
            .with_field("name", "safe-nginx")
            .with_field("image", "nginx:alpine")
            .with_field("privileged", "false")
            .with_field("network_mode", "bridge")
            .with_field("pid_mode", "")
            .with_field("caps_add", "")
            .with_field("mounts_docker_sock", "false")
            .with_field("sensitive_mounts", "");

        let findings = DockerDetector.detect(&[risky, safe], &ctx);
        assert_eq!(findings.len(), 3);
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "DOCKER-002" && f.severity == Severity::High));
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "DOCKER-003" && f.severity == Severity::Critical));
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "DOCKER-004" && f.severity == Severity::Medium));
    }
}
