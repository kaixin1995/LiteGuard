# Threat Model

LiteGuard focuses on early detection of host compromise signals on small Linux VPS hosts.

## Protected Assets

- SSH access and authorized keys.
- Local users, groups, sudo configuration, and UID 0 accounts.
- cron, systemd, shell profile, and dynamic linker persistence points.
- Running processes and public listening ports.
- Web roots and web access logs.
- Local event history in SQLite.

## In Scope

- Detecting suspicious SSH authentication patterns.
- Detecting baseline drift in key files, users, startup entries, and listening ports.
- Detecting suspicious process command lines and temporary-path executables.
- Detecting WebShell-like file markers under configured size limits.
- Sending local-summary notifications through explicitly configured channels.
- TTL-based firewall blocking for strict, high-confidence public-source Web and SSH brute-force findings when active response is enabled. New default configs enable it, while existing explicit user settings are preserved on upgrade.

## Out of Scope

- Exploit development or vulnerability scanning of third-party hosts.
- Password brute force or credential collection.
- Kernel-level Rootkit certainty.
- Arbitrary remote shell, process termination, file deletion, or rewriting user accounts. Explicitly authorized remediation is limited to supported actions such as SSH hardening and scoped firewall changes.
- Mandatory cloud upload.

## Trust Boundaries

The agent reads local host metadata and stores summaries in SQLite. Notification providers are external trust boundaries and must be explicitly enabled by configuration.

The panel, browser, Agent and optional external providers are separate trust boundaries. A compromised node must be revocable without sharing its v2 credential across the fleet. Treat compromise of the panel, signing key, or privileged account as a fleet incident: access scopes, reauthentication, local allowlists and rescue access limit impact but do not replace recovery. See [panel architecture](panel-architecture.md) and [privacy](privacy.md).
