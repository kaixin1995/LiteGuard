use crate::collectors::{CollectContext, Collector};
use crate::utils::command::command_output;
use async_trait::async_trait;
use sentinel_core::{RawEvent, SentinelResult};
use serde::Deserialize;
use std::path::Path;
use std::time::Duration;

const MAX_INSPECTED_CONTAINERS: usize = 64;
const DOCKER_INSPECT_FORMAT: &str = "{{.Name}}\t{{.Config.Image}}\t{{.HostConfig.Privileged}}\t{{.HostConfig.NetworkMode}}\t{{.HostConfig.PidMode}}\t{{json .HostConfig.CapAdd}}\t{{json .Mounts}}";

pub struct DockerCollector;

#[async_trait]
impl Collector for DockerCollector {
    fn name(&self) -> &'static str {
        "docker"
    }

    async fn collect(&self, ctx: &CollectContext) -> SentinelResult<Vec<RawEvent>> {
        if !ctx.config.docker.enabled {
            return Ok(Vec::new());
        }

        let mut events = Vec::new();
        let sock = ctx.resolve(Path::new("/var/run/docker.sock"));
        if sock.exists() {
            events.push(
                RawEvent::new("docker", "docker_socket")
                    .with_field("path", "/var/run/docker.sock")
                    .with_field("exists", "true"),
            );
        }

        if ctx.scan_root == Path::new("/") && sock.exists() {
            if let Some(ps_out) = command_output("docker", &["ps", "-q"], Duration::from_secs(4)) {
                if ps_out.status_success {
                    let ids = ps_out
                        .stdout
                        .lines()
                        .map(str::trim)
                        .filter(|line| !line.is_empty())
                        .take(MAX_INSPECTED_CONTAINERS)
                        .collect::<Vec<_>>();
                    if !ids.is_empty() {
                        let mut args = vec!["inspect", "--format", DOCKER_INSPECT_FORMAT];
                        args.extend(ids);
                        if let Some(inspect_out) =
                            command_output("docker", &args, Duration::from_secs(6))
                        {
                            if inspect_out.status_success {
                                for line in inspect_out.stdout.lines() {
                                    if let Some(ev) = parse_docker_inspect_line(line) {
                                        events.push(ev);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        Ok(events)
    }
}

#[derive(Debug, Deserialize)]
struct DockerMountEntry {
    #[serde(rename = "Source", default)]
    source: String,
    #[serde(rename = "Destination", default)]
    destination: String,
    #[serde(rename = "RW", default)]
    rw: bool,
}

/// Parse one line emitted by `docker inspect --format DOCKER_INSPECT_FORMAT`.
/// Deliberately excludes environment variables (`Config.Env`) to prevent collecting secrets.
pub fn parse_docker_inspect_line(line: &str) -> Option<RawEvent> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let cols: Vec<&str> = trimmed.split('\t').collect();
    if cols.len() < 7 {
        return None;
    }

    let name = cols[0].trim().trim_start_matches('/').to_string();
    if name.is_empty() {
        return None;
    }
    let image = cols[1].trim().to_string();
    let privileged = cols[2].trim().eq_ignore_ascii_case("true");
    let network_mode = cols[3].trim().to_ascii_lowercase();
    let pid_mode = cols[4].trim().to_ascii_lowercase();

    let caps: Vec<String> = serde_json::from_str::<Option<Vec<String>>>(cols[5])
        .ok()
        .flatten()
        .unwrap_or_default()
        .into_iter()
        .map(|cap| cap.trim().to_ascii_uppercase())
        .filter(|cap| !cap.is_empty())
        .collect();

    let mounts: Vec<DockerMountEntry> =
        serde_json::from_str::<Option<Vec<DockerMountEntry>>>(cols[6])
            .ok()
            .flatten()
            .unwrap_or_default();

    let mut mounts_docker_sock = false;
    let mut sensitive_mounts = Vec::new();
    for mount in mounts {
        let src = mount.source.trim().trim_end_matches('/');
        let src_norm = if src.is_empty() { "/" } else { src };
        if src.ends_with("/docker.sock") || mount.destination.trim().ends_with("/docker.sock") {
            mounts_docker_sock = true;
            continue;
        }
        if is_sensitive_host_mount(src_norm, mount.rw) {
            sensitive_mounts.push(format!(
                "{src_norm}->{}:rw={}",
                mount.destination.trim(),
                mount.rw
            ));
        }
    }

    Some(
        RawEvent::new("docker", "docker_container")
            .with_field("name", name)
            .with_field("image", image)
            .with_field("privileged", if privileged { "true" } else { "false" })
            .with_field("network_mode", network_mode)
            .with_field("pid_mode", pid_mode)
            .with_field("caps_add", caps.join(","))
            .with_field(
                "mounts_docker_sock",
                if mounts_docker_sock { "true" } else { "false" },
            )
            .with_field("sensitive_mounts", sensitive_mounts.join(",")),
    )
}

fn is_sensitive_host_mount(source: &str, rw: bool) -> bool {
    let critical_read_targets = ["/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/root/.ssh"];
    if critical_read_targets
        .iter()
        .any(|prefix| source == *prefix || source.starts_with(&format!("{prefix}/")))
    {
        return true;
    }
    if !rw {
        return false;
    }
    matches!(
        source,
        "/" | "/etc" | "/root" | "/boot" | "/proc" | "/sys" | "/var/run" | "/run" | "/usr" | "/lib"
    ) || source.starts_with("/etc/ssh")
}

#[cfg(test)]
mod tests {
    use super::parse_docker_inspect_line;

    #[test]
    fn parses_privileged_socket_and_host_network_containers_without_env() {
        let line = "/portainer\tportainer/portainer-ce:latest\tfalse\thost\thost\t[\"SYS_ADMIN\"]\t[{\"Source\":\"/var/run/docker.sock\",\"Destination\":\"/var/run/docker.sock\",\"RW\":true},{\"Source\":\"/etc\",\"Destination\":\"/host-etc\",\"RW\":true}]";
        let ev = parse_docker_inspect_line(line).expect("parsed container");
        assert_eq!(ev.field("name"), Some("portainer"));
        assert_eq!(ev.field("privileged"), Some("false"));
        assert_eq!(ev.field("network_mode"), Some("host"));
        assert_eq!(ev.field("pid_mode"), Some("host"));
        assert_eq!(ev.field("caps_add"), Some("SYS_ADMIN"));
        assert_eq!(ev.field("mounts_docker_sock"), Some("true"));
        assert_eq!(
            ev.field("sensitive_mounts"),
            Some("/etc->/host-etc:rw=true")
        );
    }

    #[test]
    fn ignores_normal_non_privileged_data_mounts() {
        let line = "/web\tnginx:alpine\tfalse\tbridge\t\tnull\t[{\"Source\":\"/data/www\",\"Destination\":\"/usr/share/nginx/html\",\"RW\":false}]";
        let ev = parse_docker_inspect_line(line).expect("parsed normal container");
        assert_eq!(ev.field("mounts_docker_sock"), Some("false"));
        assert_eq!(ev.field("sensitive_mounts"), Some(""));
    }
}
