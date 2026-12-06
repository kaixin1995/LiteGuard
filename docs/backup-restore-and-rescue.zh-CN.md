# LiteGuard 备份恢复与应急救援手册

## 1. 在线 SQLite 备份与校验 (AT-22)

支持在线从运行中的 WAL 模式 SQLite 数据库生成原子一致性快照，同时输出 `.sha256` 摘要校验文件，并可使用 `PANEL_MASTER_KEY_FILE` 执行 ChaCha20-Poly1305 AEAD 加密：

```bash
# 生成加密在线备份（推荐）
sudo -u liteguard vps-sentinel-panel \
  --database-url sqlite:///var/lib/liteguard/panel.db \
  --master-key-file /etc/liteguard/master.key \
  backup --output /var/lib/liteguard/backups/panel-$(date +%F).bak --encrypted

# 生成明文校验备份
sudo -u liteguard vps-sentinel-panel --database-url sqlite:///var/lib/liteguard/panel.db \
  backup --output /var/lib/liteguard/backups/panel-$(date +%F).db
```

数据库备份不含主密钥或独立存放的 Agent 发布文件，应另行保护和备份。以下命令适用于默认 systemd 部署，并以服务用户运行，避免恢复后文件归属不匹配。

## 2. 数据库恢复

恢复前会自动验证 AEAD 标签、明文 SHA-256 摘要、`PRAGMA integrity_check` 以及核心表结构；校验失败时**绝不覆盖现网数据库**；校验通过时会自动把旧库留存为 `.pre-restore.<timestamp>.bak`：

```bash
sudo systemctl stop liteguard-panel
sudo -u liteguard vps-sentinel-panel \
  --database-url sqlite:///var/lib/liteguard/panel.db \
  --master-key-file /etc/liteguard/master.key \
  restore --input /var/lib/liteguard/backups/panel-2026-12-01.bak
sudo systemctl start liteguard-panel
```

## 3. 容量清理与留存维护 (AT-21)

```bash
# 手动触发清理过期会话、重放 nonce、已完结历史投递记录及超过保留期的低危遥测
sudo -u liteguard vps-sentinel-panel --database-url sqlite:///var/lib/liteguard/panel.db prune --retention-days 30

# Agent 本地存储维护
sudo vps-sentinel storage stats
sudo vps-sentinel storage prune-old
```

## 4. 账户锁死与 TOTP 应急重置

```bash
sudo -u liteguard vps-sentinel-panel --database-url sqlite:///var/lib/liteguard/panel.db \
  reset-totp --username admin
```

## 5. 节点端紧急止损、远控关停与安全卸载 (AT-28)

- **立即撤销远控能力**（不影响本地入侵检测和现有封禁保护）：

```bash
sudo vps-sentinel control disable
```

- **紧急放行误封 IP / 清理 LiteGuard 自有封禁规则**（绝不清空用户既有防火墙策略）：

```bash
sudo vps-sentinel blocks unblock 203.0.113.10  # 换为需解封的实际 IP
# 或清空仅由 LiteGuard/Sentinel 创建的规则
sudo vps-sentinel blocks unblock-all --yes
```

- **安全卸载**：

```bash
sudo sh packaging/uninstall.sh
```

卸载脚本会尝试清理其管理的封禁，但不保证成功；如需确保清理，请先显式执行上述命令并核对结果。默认停止服务、清理二进制与 systemd 单元，同时 **保留 `/var/lib/liteguard` 备份与原有 SSH / 云安全组 / iptables 规则**；如需连同历史数据一并删除，请显式传入 `PURGE_DATA=yes`。

数据库备份不含主密钥或单独存放的 Agent 发布文件，应另行保护与备份。以上面板命令假设采用默认 systemd 服务用户 `liteguard`，以避免恢复后的文件归属不匹配。
