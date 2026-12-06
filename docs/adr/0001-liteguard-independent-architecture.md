# ADR-0001：LiteGuard 独立演进与首版技术范围裁定

- **状态**：已采纳
- **日期**：2026-12-01
- **背景**：项目基于 `vps-sentinel v0.3.1`（`54569b2`）开展二次开发。现明确后续按完全独立项目维护，正式定名为 **LiteGuard**。

## 决策

1. **完全独立维护（项目名 LiteGuard）**
   - 不再长期与上游 `cryptoli/vps-sentinel` 保持双向分支同步；上游基线快照仅本地留存，不随仓库发布。
   - 完整保留原项目 MIT 许可声明及第三方参考项目的许可隔离原则（不引入 AGPL/GPL 代码到产品源码中）。
2. **移除 Cloudflare Worker/D1 支持**
   - 删除 `panel/cloudflare/`、`scripts/deploy-cloudflare-panel.sh` 及契约生成器中的 Worker 目标。
   - 解除前端与后端认证设计对无状态 Worker 的约束，全部聚焦自建 Rust 服务端（`sentinel-panel`）。
3. **面板端初始仅支持 SQLite**
   - 移除 `sqlx-core`、`sqlx-mysql`、`sqlx-postgres` 依赖以及 Postgres/MySQL schema，统一使用 `rusqlite`（开启 `WAL`、`foreign_keys`、`busy_timeout`）。
   - 同时移除原 `.cargo/audit.toml` 中因 `sqlx-mysql` 引入的 RSA 传递依赖豁免项。
4. **暂不考虑 Docker 部署与容器化交付**
   - 首版部署与验收聚焦原生 Linux 二进制与 `systemd` 运行方式，暂不交付 Dockerfile / `compose.yaml` 或容器转发链扩展。

## 影响与后续约束

- 编译速度、二进制体积、内存基线和数据库迁移复杂度显著降低，更契合 512 MiB VPS 目标。
- 面板前端静态产物路径（`panel/ui` -> `panel/web`）继续保留，由自建 Rust 服务端托管同源静态资源与 API。
- 如未来确需支持外部数据库或容器化部署，须新增 ADR 评估对内存预算与安全边界的影响。
