# Deploy the LiteGuard panel

[简体中文](panel-deployment.zh-CN.md)

The supported panel is a native Rust/Axum service serving a Next.js static export and SQLite. It is private by default. Browser authentication requires HTTPS by default; the example binds the service to loopback behind a TLS reverse proxy.

## 1. Build

From the repository root on Linux:

```sh
(cd panel/ui && npm ci && npm run typecheck && npm run build:web)
cargo build --release --workspace --locked
```

`panel/ui` is the frontend source; `panel/web` is the export. If using a release archive, use the panel binary and web assets from the same build.

## 2. Install the systemd service

```sh
getent passwd liteguard >/dev/null || sudo useradd --system --home-dir /var/lib/liteguard --shell /usr/sbin/nologin liteguard
sudo install -d -m 0750 -o liteguard -g liteguard /var/lib/liteguard /var/lib/liteguard/backups
sudo install -d -m 0755 /usr/local/share/vps-sentinel/panel/web
sudo cp -R panel/web/. /usr/local/share/vps-sentinel/panel/web/
sudo install -m 0755 target/release/vps-sentinel-panel /usr/local/bin/vps-sentinel-panel
sudo install -m 0644 packaging/systemd/liteguard-panel.service /etc/systemd/system/liteguard-panel.service
sudo env PANEL_TRUSTED_PROXIES=127.0.0.1/32,::1/128 sh scripts/create-panel-env.sh
sudo chgrp liteguard /etc/liteguard
sudo chmod 0750 /etc/liteguard
sudo chown liteguard:liteguard /etc/liteguard/master.key
sudo chmod 0600 /etc/liteguard/master.key
sudo systemctl daemon-reload
sudo systemctl enable --now liteguard-panel
```

This example assumes the proxy connects only over loopback. Use the actual proxy addresses if different, overwrite incoming forwarded headers at the proxy, preserve the external host, set `X-Forwarded-Proto: https`, and forward WebSocket upgrades. Do not make the backend port publicly reachable. Keep the root-owned `panel.env` and service-owned master key at mode `0600`. Back up the master key separately from the SQLite backup; do not regenerate it during upgrades.

## 3. Initialize the first admin

```sh
sudo -u liteguard /usr/local/bin/vps-sentinel-panel \
  --database-url sqlite:///var/lib/liteguard/panel.db init-token
```

Open the panel over HTTPS using the management path configured in `/etc/liteguard/panel.env`. Use the one-time token within 15 minutes and choose a strong password of at least 12 characters. Enable TOTP and store the recovery codes securely. Check `systemctl status liteguard-panel` and `journalctl -u liteguard-panel` if the service fails to start.

## 4. Enroll an Agent

Install the [Agent](deployment.md), generate a one-time enrollment token in **Nodes**, then run on the node:

```sh
sudo vps-sentinel panel enroll --panel-url https://panel.example.com --name prod-edge-01
sudo vps-sentinel panel push
sudo vps-sentinel doctor
```

Paste the token at the prompt, or use `--token-file` with a protected file. Enrollment uses the panel base URL (not `/api/v1/ingest`), does not require a legacy shared secret, and does not itself enable remote commands. For legacy Agents only, configure `PANEL_SHARED_SECRET` or `PANEL_NODE_SECRETS` and point the node to `/api/v1/ingest`.

## 5. Operate the service

- `PANEL_PUBLIC_ENABLED=false` and `PANEL_LEGACY_TOKEN_ENABLED=false` are defaults. Do not enable public access or legacy browser tokens unless needed.
- `PANEL_TIMEZONE` defaults to `Asia/Shanghai`; administrators can set the display time zone in System Settings. The Agent's notification time zone is separate.
- Optional local GeoIP databases use `PANEL_GEOIP_CITY_DB` and `PANEL_GEOIP_ASN_DB`.
- Before upgrading, back up SQLite, the master key and any separately stored Agent release files. See [backup and rescue](backup-restore-and-rescue.zh-CN.md).
- For migration from an unsupported backend, do not point LiteGuard at the old database or assume an automatic migration. Keep an independent backup and plan the cutover to a fresh SQLite panel.
