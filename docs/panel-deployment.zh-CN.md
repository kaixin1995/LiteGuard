# LiteGuard 中心端部署与运维

[English](panel-deployment.md)

中心端由 Rust/Axum 提供 API 和 Next.js 静态页面，数据存放在 SQLite。面板默认私有，浏览器登录默认要求 HTTPS。以下以 Linux/systemd 和同机 TLS 反向代理为例。

## 1. 构建

在仓库根目录执行：

```sh
(cd panel/ui && npm ci && npm run typecheck && npm run build:web)
cargo build --release --workspace --locked
```

`panel/ui` 是前端源码，`panel/web` 是导出产物。使用发布包时，面板二进制与静态文件应来自同一次构建。

## 2. 安装 systemd 服务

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

将 HTTPS 反代到默认的 `127.0.0.1:8858`；保留外部 Host、覆盖来自客户端的转发头、设置 `X-Forwarded-Proto: https` 并支持 WebSocket 升级。若代理不走回环地址，只信任实际的代理地址，不要把后端端口直接暴露到公网。保持 root 所有的 `panel.env` 与服务用户所有的 `master.key` 权限为 `0600`；主密钥应与数据库分开备份，升级时不要重建。

## 3. 初始化首个管理员

```sh
sudo -u liteguard /usr/local/bin/vps-sentinel-panel \
  --database-url sqlite:///var/lib/liteguard/panel.db init-token
```

使用 `/etc/liteguard/panel.env` 中的管理路径，通过 HTTPS 打开面板，在 15 分钟内使用一次性口令创建管理员，密码至少 12 字符。建议开启 TOTP 并妥善保存恢复码。启动失败时检查 `systemctl status liteguard-panel` 和 `journalctl -u liteguard-panel`。

## 4. 节点端接入中心

先安装 [Agent](deployment.zh-CN.md)，在面板「节点」生成一次性注册口令，再在节点上执行：

```sh
sudo vps-sentinel panel enroll --panel-url https://panel.example.com --name prod-edge-01
sudo vps-sentinel panel push
sudo vps-sentinel doctor
```

按交互提示粘贴口令，或以 `--token-file` 读取受保护的文件。注册使用面板根地址，不带 `/api/v1/ingest`，无需旧共享密钥，也不会自动开启远控。只有兼容旧 Agent 时才配置 `PANEL_SHARED_SECRET` 或 `PANEL_NODE_SECRETS` 与 `/api/v1/ingest`。

## 5. 运行维护

- `PANEL_PUBLIC_ENABLED` 和 `PANEL_LEGACY_TOKEN_ENABLED` 默认均为 `false`。确有需求再启用公开访问或旧浏览器 Token。
- `PANEL_TIMEZONE` 默认 `Asia/Shanghai`；管理员也可在系统设置修改显示时区。它不会改变 Agent 通知时区。
- 可选的本地 GeoIP 数据库通过 `PANEL_GEOIP_CITY_DB`、`PANEL_GEOIP_ASN_DB` 指定。
- 升级前备份 SQLite、主密钥以及单独存储的 Agent 发布文件，见[备份与应急](backup-restore-and-rescue.zh-CN.md)。
- 从已移除的后端迁移时，请保留原系统独立备份，规划切换到新的 SQLite 实例；不要将旧数据库直接指给 LiteGuard 或假定存在自动迁移。
