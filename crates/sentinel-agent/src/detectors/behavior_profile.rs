use crate::detectors::string_field;
use sentinel_core::RawEvent;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Default)]
pub(crate) struct OutboundProfile {
    pub total: usize,
    pub public: usize,
    pub remote_ports: Vec<String>,
    pub public_remote_addrs: Vec<String>,
    pub remote_addr_sample_truncated: bool,
}

pub(crate) fn outbound_profiles_by_pid<'a>(
    events: impl IntoIterator<Item = &'a RawEvent>,
    remote_addr_sample_limit: usize,
) -> BTreeMap<String, OutboundProfile> {
    let mut by_pid = BTreeMap::<String, OutboundProfile>::new();
    let mut public_addr_sets = BTreeMap::<String, BTreeSet<String>>::new();
    for event in events {
        let Some(pid) = event.field("pid").filter(|pid| !pid.trim().is_empty()) else {
            continue;
        };
        let context = by_pid.entry(pid.to_string()).or_default();
        context.total += 1;
        if event.field("remote_public") == Some("true") {
            context.public += 1;
            if let Some(addr) = event
                .field("remote_addr")
                .filter(|addr| !addr.trim().is_empty())
            {
                let addrs = public_addr_sets.entry(pid.to_string()).or_default();
                if addrs.len() < remote_addr_sample_limit {
                    addrs.insert(addr.to_string());
                } else if !addrs.contains(addr) {
                    context.remote_addr_sample_truncated = true;
                }
            }
        }
        if let Some(port) = event
            .field("remote_port")
            .filter(|port| !port.trim().is_empty())
        {
            push_unique_sorted(&mut context.remote_ports, port);
        }
    }
    for (pid, addrs) in public_addr_sets {
        if let Some(context) = by_pid.get_mut(&pid) {
            context.public_remote_addrs = addrs.into_iter().collect();
        }
    }
    by_pid
}

pub(crate) fn attach_outbound_profile(event: RawEvent, profile: &OutboundProfile) -> RawEvent {
    let mut event = event
        .with_field("outbound_connection_count", profile.total.to_string())
        .with_field("public_outbound_count", profile.public.to_string())
        .with_field("outbound_remote_ports", profile.remote_ports.join(", "));
    if !profile.public_remote_addrs.is_empty() {
        event = event.with_field(
            "public_outbound_remote_addrs",
            profile.public_remote_addrs.join(", "),
        );
    }
    if profile.remote_addr_sample_truncated {
        event = event.with_field("outbound_remote_addr_sample_truncated", "true");
    }
    event
}

pub(crate) fn is_shell_or_scheduler_parent(parent_name: &str) -> bool {
    matches!(
        parent_name.trim().to_ascii_lowercase().as_str(),
        "sh" | "bash" | "dash" | "zsh" | "fish" | "cron" | "crond" | "atd"
    )
}

pub(crate) fn hidden_basename(path: &str) -> bool {
    path.rsplit('/')
        .next()
        .map(|name| name.starts_with('.') && name.len() > 1)
        .unwrap_or(false)
}

pub(crate) fn execstart_mismatch(event: &RawEvent) -> bool {
    let execstart = string_field(event, "systemd_execstart");
    if execstart.trim().is_empty() {
        return false;
    }
    let exe_path = string_field(event, "exe_path");
    let name = string_field(event, "name");
    let executable = string_field(event, "executable");
    let process_name = string_field(event, "process_name");
    let has_primary = !exe_path.trim().is_empty() || !name.trim().is_empty();
    let has_secondary = !executable.trim().is_empty() || !process_name.trim().is_empty();
    if !has_primary && !has_secondary {
        return false;
    }
    let matches_primary = has_primary && execstart_matches_process(&execstart, &exe_path, &name);
    let matches_secondary =
        has_secondary && execstart_matches_process(&execstart, &executable, &process_name);
    if matches_primary || matches_secondary {
        return false;
    }
    if supervisor_execstart_child_matches(
        &execstart,
        &string_field(event, "parent_name"),
        &string_field(event, "process_ancestry"),
    ) {
        return false;
    }
    !owned_service_helper_matches(
        &execstart,
        &string_field(event, "systemd_unit"),
        &string_field(event, "package_owner_state"),
        &string_field(event, "package_owner"),
        if has_primary { &exe_path } else { &executable },
        if has_primary { &name } else { &process_name },
    )
}

pub(crate) fn owned_service_helper_matches(
    execstart: &str,
    systemd_unit: &str,
    package_owner_state: &str,
    package_owner: &str,
    exe_path: &str,
    process_name: &str,
) -> bool {
    let clean_exe = exe_path.trim();
    if clean_exe.is_empty()
        || clean_exe.starts_with("/tmp/")
        || clean_exe.starts_with("/var/tmp/")
        || clean_exe.starts_with("/dev/shm/")
        || clean_exe.starts_with("/run/")
        || clean_exe.contains(" (deleted)")
        || hidden_basename(clean_exe)
    {
        return false;
    }
    let unit_stem = systemd_unit
        .trim()
        .strip_suffix(".service")
        .unwrap_or(systemd_unit.trim())
        .to_ascii_lowercase();
    if !unit_stem.is_empty() && unit_stem.len() >= 4 {
        let service_roots = [
            format!("/var/lib/{unit_stem}/"),
            format!("/opt/{unit_stem}/"),
            format!("/srv/{unit_stem}/"),
            format!("/usr/local/{unit_stem}/"),
            format!("/data/{unit_stem}/"),
        ];
        let lower_exe = clean_exe.to_ascii_lowercase();
        if service_roots.iter().any(|root| lower_exe.starts_with(root)) {
            return true;
        }
    }
    let is_owned = package_owner_state.trim() == "owned"
        || (!package_owner.trim().is_empty() && package_owner_state.trim() != "unowned");
    if !is_owned {
        return false;
    }
    let exe_base = command_basename(clean_exe).to_ascii_lowercase();
    let proc_lower = process_name.trim().to_ascii_lowercase();
    let pkg_lower = package_owner.to_ascii_lowercase();
    let exec_tokens: Vec<String> = execstart
        .split_whitespace()
        .map(|tok| command_basename(tok).to_ascii_lowercase())
        .filter(|tok| !tok.is_empty() && !is_generic_supervisor_token(tok))
        .collect();

    if !unit_stem.is_empty()
        && unit_stem.len() >= 4
        && (exe_base.starts_with(&unit_stem)
            || proc_lower.starts_with(&unit_stem)
            || pkg_lower.contains(&unit_stem))
    {
        return true;
    }
    exec_tokens.iter().any(|tok| {
        tok.len() >= 4
            && (exe_base.starts_with(tok) || proc_lower.starts_with(tok) || pkg_lower.contains(tok))
    })
}

pub(crate) fn supervisor_execstart_child_matches(
    execstart: &str,
    parent_name: &str,
    ancestry: &str,
) -> bool {
    let exec_tokens: Vec<&str> = execstart
        .split_whitespace()
        .map(command_basename)
        .filter(|name| !name.is_empty() && !is_generic_supervisor_token(name))
        .collect();
    if exec_tokens.is_empty() {
        return false;
    }
    let mut ancestors = Vec::new();
    let parent = command_basename(parent_name);
    if !parent.is_empty() {
        ancestors.push(parent);
    }
    for segment in ancestry.split("<-") {
        let name = segment
            .trim()
            .split('(')
            .next()
            .map(command_basename)
            .unwrap_or("");
        if !name.is_empty() {
            ancestors.push(name);
        }
    }
    ancestors.into_iter().any(|ancestor| {
        !is_generic_supervisor_token(ancestor)
            && exec_tokens.iter().any(|token| {
                *token == ancestor || (ancestor.len() >= 14 && token.starts_with(ancestor))
            })
    })
}

fn is_generic_supervisor_token(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "sh" | "bash"
            | "dash"
            | "zsh"
            | "fish"
            | "ksh"
            | "busybox"
            | "env"
            | "sudo"
            | "su"
            | "systemd"
            | "init"
            | "cron"
            | "crond"
            | "atd"
            | "unknown"
    )
}

pub(crate) fn execstart_matches_process(
    execstart: &str,
    executable: &str,
    process_name: &str,
) -> bool {
    if executable.trim().is_empty() && process_name.trim().is_empty() {
        return true;
    }
    let executable = executable.trim();
    if !executable.is_empty() && execstart.contains(executable) {
        return true;
    }
    let executable_name = command_basename(executable);
    execstart.split_whitespace().any(|token| {
        let token_name = command_basename(token);
        (!executable_name.is_empty() && token_name == executable_name)
            || (!process_name.trim().is_empty() && token_name == process_name)
    })
}

fn command_basename(token: &str) -> &str {
    let trimmed = token.trim_matches(|ch: char| {
        ch.is_ascii_whitespace()
            || matches!(
                ch,
                '"' | '\'' | '`' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}'
            )
    });
    trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed)
}

fn push_unique_sorted(values: &mut Vec<String>, value: &str) {
    let value = value.trim();
    if value.is_empty() || values.iter().any(|item| item == value) {
        return;
    }
    values.push(value.to_string());
    values.sort();
}

#[cfg(test)]
mod tests {
    use super::{execstart_matches_process, execstart_mismatch, outbound_profiles_by_pid};
    use sentinel_core::RawEvent;

    #[test]
    fn outbound_profile_counts_public_connections_and_caps_address_sample() {
        let events = vec![
            outbound("42", "8.8.8.8", "443", "true"),
            outbound("42", "1.1.1.1", "3333", "true"),
            outbound("42", "9.9.9.9", "3333", "true"),
            outbound("42", "10.0.0.1", "8080", "false"),
        ];

        let profiles = outbound_profiles_by_pid(&events, 2);
        let profile = profiles.get("42").expect("profile");

        assert_eq!(profile.total, 4);
        assert_eq!(profile.public, 3);
        assert_eq!(profile.remote_ports, vec!["3333", "443", "8080"]);
        assert_eq!(profile.public_remote_addrs.len(), 2);
        assert!(profile.remote_addr_sample_truncated);
    }

    #[test]
    fn execstart_matching_uses_executable_or_process_basename() {
        assert!(execstart_matches_process(
            "/usr/sbin/nginx -g 'daemon off;'",
            "/usr/sbin/nginx",
            "nginx"
        ));
        assert!(!execstart_matches_process(
            "/usr/sbin/nginx -g 'daemon off;'",
            "/tmp/.x/kworker",
            "kworker"
        ));
    }

    #[test]
    fn supervisor_child_execstart_mismatch_ignores_managed_apps_but_not_generic_shells() {
        let managed_child = RawEvent::new("process", "process_snapshot")
            .with_field("exe_path", "/root/dotnet/8.0.100/dotnet")
            .with_field("name", "dotnet")
            .with_field("parent_name", "PanelManagement")
            .with_field("systemd_execstart", "/data/PanelManagement/PanelManagement");
        assert!(!execstart_mismatch(&managed_child));

        let shell_spawned = RawEvent::new("process", "process_snapshot")
            .with_field("exe_path", "/tmp/evil")
            .with_field("name", "evil")
            .with_field("parent_name", "sh")
            .with_field("systemd_execstart", "/bin/sh -c /usr/local/bin/app");
        assert!(execstart_mismatch(&shell_spawned));

        let containerd_shim = RawEvent::new("process", "process_snapshot")
            .with_field("exe_path", "/usr/bin/containerd-shim-runc-v2")
            .with_field("name", "containerd-shim")
            .with_field("parent_name", "systemd")
            .with_field("systemd_unit", "containerd.service")
            .with_field("systemd_execstart", "/usr/bin/containerd")
            .with_field(
                "package_owner",
                "dpkg-query: containerd.io: /usr/bin/containerd-shim-runc-v2",
            );
        assert!(!execstart_mismatch(&containerd_shim));

        let bundled_helper = RawEvent::new("process", "process_snapshot")
            .with_field(
                "exe_path",
                "/var/lib/openmausbot/.agent-browser/browsers/chrome-158/chrome",
            )
            .with_field("name", "chrome")
            .with_field("systemd_unit", "openmausbot.service")
            .with_field(
                "systemd_execstart",
                "/opt/openmausbot/node_modules/.bin/openmausbot serve",
            )
            .with_field("package_owner_state", "unowned");
        assert!(!execstart_mismatch(&bundled_helper));

        let tmp_under_service = RawEvent::new("process", "process_snapshot")
            .with_field("exe_path", "/tmp/evil")
            .with_field("name", "evil")
            .with_field("systemd_unit", "openmausbot.service")
            .with_field(
                "systemd_execstart",
                "/opt/openmausbot/node_modules/.bin/openmausbot serve",
            )
            .with_field("package_owner_state", "unowned");
        assert!(execstart_mismatch(&tmp_under_service));
    }

    fn outbound(pid: &str, addr: &str, port: &str, public: &str) -> RawEvent {
        RawEvent::new("network", "outbound_connection")
            .with_field("pid", pid)
            .with_field("remote_addr", addr)
            .with_field("remote_port", port)
            .with_field("remote_public", public)
    }
}
