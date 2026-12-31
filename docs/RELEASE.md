# Release Guide

## Tag-Driven GitHub Actions Release (Recommended)

CI/CD publishing is **strictly tag-driven**:

- Normal branch pushes and pull requests do **not** trigger GitHub Actions (`ci.yml` is manual-only via `workflow_dispatch`).
- Pushing a version tag matching `v*` automatically triggers `.github/workflows/release.yml`, verifies Rust + SQLCipher + Panel UI, compiles all Linux targets, and publishes the artifacts directly to the GitHub Releases page:

```bash
git tag -a v0.14.5 -m "Release v0.14.5"
git push origin v0.14.5
```

Tags containing a hyphen (for example `v0.15.0-rc.1`) are automatically marked as GitHub Pre-releases and do not replace `releases/latest`.

### Published Release Artifacts

Each `v*` release automatically publishes:

- **Full install/update bundles** (consumed by `install.sh` and `update.sh`):
  - `vps-sentinel-x86_64-unknown-linux-gnu.tar.gz` (+ `.sha256`) — Debian 12+/13, Ubuntu 24.04+ (glibc 2.36+, Panel with SQLCipher 4)
  - `vps-sentinel-aarch64-unknown-linux-gnu.tar.gz` (+ `.sha256`) — ARM64 Debian/Ubuntu (glibc 2.36+, Panel with SQLCipher 4)
  - `vps-sentinel-x86_64-unknown-linux-musl.tar.gz` (+ `.sha256`) — Static musl x86_64 (Alpine / older glibc Linux)
  - `vps-sentinel-aarch64-unknown-linux-musl.tar.gz` (+ `.sha256`) — Static musl ARM64
- **Direct standalone binaries & Panel Web bundle** (no extraction required for single-component upgrades or Panel Agent distribution):
  - `vps-sentinel-linux-x86_64` / `vps-sentinel-linux-aarch64`
  - `vps-sentinel-linux-x86_64-musl` / `vps-sentinel-linux-aarch64-musl`
  - `vps-sentinel-panel-linux-x86_64` / `vps-sentinel-panel-linux-aarch64` (built with `--features sqlcipher`)
  - `liteguard-panel-web.tar.gz` (fresh Next.js static export for `panel/web`)
- **Linux system packages**:
  - `vps-sentinel_<version>_amd64.deb`
  - `vps-sentinel-<version>-<iter>.x86_64.rpm`
- **Unified checksums**:
  - `SHA256SUMS.txt`

The installer defaults to `INSTALL_METHOD=auto`, which downloads the matching release tarball first and falls back to a source build when no artifact exists.

## Local Release Verification

```bash
node scripts/generate-panel-contract.mjs --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
cargo test -p sentinel-panel --features sqlcipher --locked
npm --prefix panel/ui run typecheck
npm --prefix panel/ui run build:web
```

## Linux Install Smoke Test

```bash
sudo ./target/release/vps-sentinel config validate --config config/config.example.toml
sudo ./target/release/vps-sentinel doctor --config config/config.example.toml
```

Create a baseline before enabling daemon mode on a real server:

```bash
sudo vps-sentinel baseline create --config /etc/vps-sentinel/config.toml
sudo systemctl enable --now vps-sentinel
```

## Panel Release and Compatibility

GNU builds of `vps-sentinel-panel` are compiled inside Debian 12 (`rust:1-bookworm`, glibc 2.36 + OpenSSL 3) with `--features sqlcipher`, ensuring drop-in compatibility with ZeroGate full-database SQLCipher 4 encryption on Debian 12/13 and Ubuntu 24.04+. Back up SQLite and its master key before replacing a running panel. Panel-hosted Agent publishing is separate from GitHub release packaging; you can upload the standalone `vps-sentinel-linux-x86_64` / `vps-sentinel-linux-aarch64` binaries directly from a GitHub Release into the Panel to distribute signed upgrades to enrolled nodes.
