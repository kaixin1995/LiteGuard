# LiteGuard panel architecture

[简体中文](panel-architecture.zh-CN.md)

| Component | Responsibility |
| --- | --- |
| `sentinel-core` | Shared event, finding, signing and policy types |
| `sentinel-agent` / `sentinel-cli` | Collect, detect, respond locally and optionally synchronize with the panel; local SQLite remains independent |
| `sentinel-panel` | Rust/Axum API, browser sessions and node-scoped authorization, SQLite persistence, notifications and WebSocket refresh |
| `panel/ui` → `panel/web` | Next.js static export served on the same origin as the API |

## Data and control

1. A v2 Agent enrolls with a one-time token, then signs heartbeats and events with its own HMAC credential. The panel verifies identity, timing and nonces before persistence. Signed v1 ingest remains for compatibility; it is not v2 enrollment.
2. Browser users authenticate with accounts and cookie sessions. Management reads are scoped by role and nodes; authenticated writes apply origin and CSRF checks. Public pages and legacy browser tokens are opt-in. WebSocket uses short-lived, single-use tickets and signals refresh; the browser fetches records over HTTP under the corresponding permissions.
3. The Agent pulls layered policies and, if locally enabled, may poll for signed commands. Commands are bound to the node and validated against expiry, replay protection, allowed actions and local safety checks. There is no arbitrary remote shell. Agent release manifests are signed and downloaded binaries are verified before replacement.
4. Optional AI and threat-intelligence providers are separate trust boundaries. Analysis and policy drafts are separate from privileged actions, which must pass the corresponding authorization path.

## Contract and storage

Run `node scripts/generate-panel-contract.mjs` after editing `panel/shared/contract.json` to regenerate the Rust, TypeScript and environment contract files. `--check` verifies the generated outputs. The panel uses `panel/self-host/schema.sqlite.sql`; it does not support Worker/D1 or external SQL servers. Back up the SQLite database, master key and separately stored release files as described in [backup and rescue](backup-restore-and-rescue.zh-CN.md).
