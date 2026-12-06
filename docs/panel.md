# LiteGuard console user guide

[简体中文](panel.zh-CN.md) · [Deployment](panel-deployment.md) · [API v2 (中文)](api-v2-reference.zh-CN.md)

1. **Initialize and sign in.** Create the first administrator with `vps-sentinel-panel init-token` on the panel host. Sign in over HTTPS, enable TOTP and store your recovery codes. Administrators can create operators and viewers and scope access to particular nodes.
2. **Connect nodes.** In Nodes, generate a one-time enrollment token and use `vps-sentinel panel enroll` on the Agent host. Check node freshness and health after the first push. Rotate or revoke credentials if a node is decommissioned or compromised.
3. **Review events.** Filter findings, incidents and baseline changes by node, severity, status or time. Review evidence before marking an event as confirmed, false positive, accepted risk or closed. Use configuration assessments to distinguish failed checks from unknown or inaccessible checks.
4. **Respond.** Review active blocks and allowlists. Central policies can be scoped globally, to a group or to a node, with local safety limits. To execute a remote action, enable the local command gate and meet the authorization and recent authentication requirements for that action. The panel does not provide a remote shell.
5. **Maintain the system.** Review audit and delivery history, configure notifications and display time zone, and back up the database and master key. Administrators can publish Agent binaries; signed release metadata and checksum verification protect upgrades, and a boot guard can roll back a failed daemon upgrade.

Optional features include network inventory with GeoIP/ASN, threat-intelligence feeds, and AI event explanations, fleet analysis and policy suggestions. Configure AI providers in System Settings only after reviewing the [privacy implications](privacy.md). Treat AI output as advice; verify evidence, scope and proposed changes before taking action.
