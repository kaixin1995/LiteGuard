# LiteGuard 测试验证与性能基线报告

> 本文保留当时的测试与性能观察，不代表对当前分支重新执行了测试。现行检查入口见 [贡献指南](../CONTRIBUTING.md)。

> 本报告严格依据本工作环境（Windows 11 开发主机）实际运行的编译、静态检查、单元/集成测试以及压测输出整理。涉及 Linux 内核防火墙（`nftables`/`iptables`/`ufw`）、`systemd` 真实守护进程与 72 小时虚拟机长稳压测（`AT-24`、`AT-25`、`AT-28` 实机部分）已明确标注需在目标 Linux VM 环境完成最终实机验证。

## 1. 交付架构约束核查

- **独立项目**：独立维护项目 **LiteGuard**，保留上游 MIT 许可与署名说明（[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)）。
- **无 Cloudflare Worker / 无 Docker / 仅 SQLite**：已移除 `panel/cloudflare` 与 PostgreSQL/MySQL `sqlx` 支持，中心端与节点端全部采用 SQLite（WAL）持久化存储（[docs/adr/0001-liteguard-independent-architecture.md](adr/0001-liteguard-independent-architecture.md)）。

## 2. 自动化构建与测试矩阵（实际观测结果）

以下检查在最终代码与文档修改完成后实机运行验证：

1. **前端 TypeScript 类型检查 & Next.js 静态编译同步 (`panel/ui`)**
   - `npm run typecheck` (`tsc --noEmit`)：零错误通过。
   - `npm run build:web` (`next build && node scripts/sync-web.mjs`)：成功生成静态导出产物并同步至 `panel/web`。
2. **前后端共享契约一致性校验**
   - `node scripts/generate-panel-contract.mjs --check`：校验通过。
3. **软件物料清单 (SBOM) 生成**
   - `node scripts/generate-sbom.mjs`：输出 CycloneDX 1.5 清单至 `dist/liteguard-sbom.cdx.json`（含 `Cargo.lock` 277 个 Cargo 组件与 `package-lock.json` 59 个 NPM 组件）。
4. **Rust 代码格式、严格 Lint 与全工作区测试**
   - `cargo fmt --check`：通过。
   - `cargo clippy --workspace --all-targets -- -D warnings`：四核心 crate（`sentinel-core`、`sentinel-agent`、`sentinel-cli`、`sentinel-panel`）零警告通过。
   - `cargo test --workspace`：以各 crate 最终一次执行输出的全部测试计数为准：
     - `sentinel-agent`：433 个单元测试与场景测试全部通过
     - `sentinel-cli`：27 个测试全部通过
     - `sentinel-core`：37 个测试（包含 `control_plane` Ed25519 签名与四层策略）全部通过
     - `sentinel-panel`：43 个测试（包含 M1-M6 安全、注册、通知、策略、备份与 10 万条压测）全部通过

## 3. V3.0 §22 验收项 (`AT-01`–`AT-28`) 状态映射

| 编号 | 验证覆盖范围 | 当前环境状态 | 说明与关联测试 |
|---|---|---|---|
| `AT-01` | 上游检测/防误报原版套件回归 | **已通过** | `sentinel-agent` + `sentinel-core` + `sentinel-cli` 原有全套测试全部保留并通过 |
| `AT-02` | 默认私有、未登录拒绝所有私有端与 WS | **已通过** | `tests::at02_unauthenticated_access_is_denied_across_private_endpoints` |
| `AT-03` | 首次 `init-token` 消费与一次性凭证重用拒绝 | **已通过** | `tests::at03_and_at04_init_login_totp_recovery_csrf_and_rotation_flow` |
| `AT-04` | 双重限流、会话固定防护、CSRF 与 TOTP 恢复码 | **已通过** | `auth_v2::tests::*` 与 `tests::at03_and_at04_...` |
| `AT-05` | Viewer 越权与跨节点隔离 | **已通过** | `tests::at05_viewer_rbac_and_node_scope_prevent_cross_node_access` |
| `AT-06` | 恶意 HTML / SQL `LIKE` 注入防护与错误隔离 | **已通过** | `tests::at06_malicious_inputs_and_admin_available_nodes_are_handled_safely` |
| `AT-07`–`AT-11` | SSH 失败/轮转、白名单免封、IPv6/过期、UID0 密钥保护、包更新非自动信任 | **已通过（单元测试与夹具）** | `scenario_tests::*`、`active_response::tests::*`、`sca::tests::*` |
| `AT-12` | 日志无权限/缺失产生 `unknown` 与 `DET-11` 降级事件，绝不假报通过 | **已通过（夹具验证）** | `scenario_tests::at12_unreadable_ssh_logs_and_missing_root_never_false_pass`、`sca::tests::sca_never_false_passes...` |
| `AT-13` | 代理伪造 XFF 不误封代理节点 | **已通过（夹具验证）** | `scenario_tests::at13_unresolved_trusted_proxy_xff_does_not_block_proxy_ip` |
| `AT-14` | 中心断联后有界队列缓冲、恢复后自动补报 | **已通过（本地模拟服务端）** | `panel::tests::at14_at15_v2_enroll_and_offline_outbox_recovery` |
| `AT-15`–`AT-16` | 每节点 HMAC、±120s 窗口、重放 nonce 拦截、`512 KiB` 超限、事件去重 | **已通过** | `tests::at15_at16_and_at20_enrollment_hmac_replay_dedup_rotation_and_notifications` |
| `AT-17`–`AT-18` | 远控默认关闭、TOTP/5m 复核门控、Ed25519 验签、防救援 IP 与永久封禁否决 | **已通过** | `control::tests::*`、`control_plane::tests::*`、`tests::at17_at18_at19_...` |
| `AT-19` | 四层策略拒绝未知字段、差异/导出、无效配置保留 last-known-good | **已通过** | `control::tests::invalid_policy_keeps_last_known_good_config_intact`、`tests::at17_at18_at19_...` |
| `AT-20` | 通知通道凭据加密、5 分钟同规则去重、SSRF 防护 | **已通过** | `notify_v2::tests::ssrf_blocker_rejects_loopback_private_link_local_and_metadata`、`tests::at15_at16_and_at20_...` |
| `AT-21`–`AT-22` | 在线 `VACUUM INTO` 备份、ChaCha20 加密防篡改校验、受限裁剪保留审计 | **已通过** | `tests::at21_and_at22_online_backup_restore_tamper_rejection_and_retention_prune` |
| `AT-23` | Web 控制台 9 大功能页面与交互契约构建 | **静态编译通过** | Next.js 静态编译 + TypeScript 类型严格模式通过（浏览器端交互待联调巡检） |
| `AT-24`–`AT-25` | 512 MiB 真实 Linux VM Agent/Panel 72h 稳定性与真实 `nftables` | **待 Linux 实机验证** | Windows 主机环境不具备 Linux 内核 `nftables`/cgroup/systemd，需在 Debian 12 / Ubuntu 24.04 实机压测 |
| `AT-26` | 10 万条 SQLite 事件查询、总览聚合与受限 CSV 导出性能 | **已通过（见第 4 节实测）** | `tests::at26_100k_events_query_and_csv_export_performance` |
| `AT-27`–`AT-28` | 兼容 v1 上报迁移与不毁伤原防火墙/数据的安全卸载脚本 | **逻辑测试与脚本交付** | v1/v2 双栈共存及 `packaging/uninstall.sh`（Linux 实机卸载待目标 VM 实测） |

## 4. `AT-26` 10 万条事件性能实测记录

- **测试条件**：开发调试模式（未开 Release LTO 优化），SQLite WAL/内存库单库预填充 1 节点与 100,000 条 `findings` 记录。
- **实测耗时 (`at26_100k_events_query_and_csv_export_performance`)**：
  - 高危事件第 11 页深度分页查询 (`offset=500, limit=50`)：**1224 ms**
  - 24h 总览卡片与节点健康聚合查询 (`GET /api/v2/overview`)：**515 ms**
  - 受限流式 CSV 导出（带 BOM + 换行公式中和，受限导出上限内 1001 行）：**1213 ms**
- **优化建议**：在生产 `--release` 编译环境下查询耗时还会显著下降；若单实例历史数据增长至 `512 MiB` 以上，建议结合 `vps-sentinel-panel prune` 与按节点定期清理旧低危记录。
