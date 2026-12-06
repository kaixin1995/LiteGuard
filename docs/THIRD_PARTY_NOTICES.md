# Third-Party Notices and Attribution

## Upstream Attribution

LiteGuard is independently maintained and built upon the security detection,
baseline diffing, privacy redaction, and telemetry architecture of **vps-sentinel**,
originally licensed under the **MIT License**:

- Project: `vps-sentinel` (`https://github.com/cryptoli/vps-sentinel`)
- License: MIT License (see [`LICENSE`](LICENSE))

## Architecture & Scope Note

LiteGuard removes upstream Cloudflare Worker (`panel/cloudflare`) and PostgreSQL/MySQL
(`sqlx`) integrations in favor of a standalone, default-private Rust + SQLite deployment model,
while keeping original MIT license headers, detection concepts, and backwards-compatible
agent telemetry support where applicable.

## Software Bill of Materials (SBOM)

Run `node scripts/generate-sbom.mjs` to generate a CycloneDX 1.5 JSON inventory of all
pinned Rust crates (`Cargo.lock`) and frontend packages (`panel/ui/package-lock.json`)
into `dist/liteguard-sbom.cdx.json`.

### Key Open-Source Dependencies

- **Rust Backend & Agent**: `tokio` (MIT), `axum` (MIT), `rusqlite` / bundled SQLite (MIT / Public Domain), `argon2` (MIT/Apache-2.0), `chacha20poly1305` (MIT/Apache-2.0), `ring` (ISC/OpenSSL), `reqwest` (MIT/Apache-2.0), `lettre` (MIT), `serde` (MIT/Apache-2.0), `clap` (MIT/Apache-2.0).
- **Web Console**: `next` (MIT), `react` / `react-dom` (MIT), `lucide-react` (ISC), TypeScript (Apache-2.0).
