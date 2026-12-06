# LiteGuard

[简体中文](docs/README.zh-CN.md)

LiteGuard is a lightweight Linux VPS security monitor and fleet console, independently maintained from `vps-sentinel v0.3.1`. The Agent binary is still named `vps-sentinel` (installed alias: `vs`); the panel binary is `vps-sentinel-panel`.

- **One VPS:** The Agent can run on its own. It watches SSH, processes, network exposure, critical files and persistence, compares baselines, records evidence, and sends notifications. Configured response rules can apply firewall blocks.
- **Multiple VPS hosts:** The self-hosted panel brings node health, events, blocks and security configuration assessments (SCA) together. It supports accounts, TOTP, roles, node-scoped access and audit logs.
- **Central response:** Publish layered policies and, with local opt-in, issue signed commands for bounded actions such as temporary blocking, checks, specific remediation or upgrades. There is no general-purpose remote shell. AI can explain events, analyze fleet data and suggest policies; it does not replace review or authorization.

## Quick start

On Linux, download and inspect the installer before running it. For production, prefer a selected release or revision.

```sh
curl -fsSLo liteguard-install.sh https://raw.githubusercontent.com/kaixin1995/LiteGuard/develop/install.sh
sudo sh liteguard-install.sh
sudo vs doctor
```

For central management, follow the [panel deployment guide](docs/panel-deployment.md): deploy the Rust service with SQLite, initialize the first admin, then enroll each Agent with a one-time token. The panel is private by default. Prefer v2 enrollment for new nodes; signed `/api/v1/ingest` remains available for older Agents, without v2 node management. Worker/D1, PostgreSQL and MySQL panel backends are not supported.

## Documentation

| Task | Guide |
| --- | --- |
| Install, configure or upgrade the Agent | [Agent deployment](docs/deployment.md) · [Configuration](docs/config-reference.md) |
| Deploy or use the panel | [Panel deployment](docs/panel-deployment.md) · [User guide](docs/panel.md) · [Architecture](docs/panel-architecture.md) · [v2 API (中文)](docs/api-v2-reference.zh-CN.md) |
| Maintain and troubleshoot | [Backup and recovery (中文)](docs/backup-restore-and-rescue.zh-CN.md) · [False positives](docs/false-positive.md) · [Releases](docs/RELEASE.md) |
| Understand or extend the system | [Privacy](docs/privacy.md) · [Threat model](docs/threat-model.md) · [Rules](docs/rule-writing.md) · [Notifiers](docs/notifier-plugin.md) · [Themes](docs/panel-themes.md) |

LiteGuard is defensive software, not an exploit framework or a guarantee that a host is uncompromised. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](docs/THIRD_PARTY_NOTICES.md) for licensing and attribution.
