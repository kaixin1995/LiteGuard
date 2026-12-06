# LiteGuard 面板架构

[English](panel-architecture.md)

| 组件 | 职责 |
| --- | --- |
| `sentinel-core` | 共享事件、告警、签名和策略类型 |
| `sentinel-agent` / `sentinel-cli` | 本地采集、检测与响应，按需接入面板；本地 SQLite 独立运行 |
| `sentinel-panel` | Rust/Axum API、会话与节点范围授权、SQLite 存储、通知任务和 WebSocket 刷新 |
| `panel/ui` → `panel/web` | Next.js 静态导出，由面板与 API 同源托管 |

## 数据与控制流

1. Agent 消费一次性口令注册，之后使用独立 HMAC 凭据签名心跳和事件。面板验证身份、时间窗口与 nonce 后入库。保留 v1 签名上报，但它不等同于 v2 注册。
2. 浏览器通过账号和 Cookie 会话登录，读取受角色和节点范围约束，已登录写操作另有同源和 CSRF 检查。公开访问和旧浏览器 Token 默认关闭。WebSocket 用短期单次票据，仅通知刷新；浏览器再通过 HTTP 按权限读取数据。
3. Agent 主动拉取分层策略；本地显式开启远控后才轮询签名指令。指令校验目标节点、有效期、防重放、动作白名单和本地安全限制，不提供任意 Shell。Agent 发布清单签名，替换二进制前验证下载内容。
4. AI 与情报服务属于独立信任边界。分析和策略草案与高权限操作分开，实际动作仍须通过对应的授权流程。

## 契约与存储

修改 `panel/shared/contract.json` 后，运行 `node scripts/generate-panel-contract.mjs` 生成 Rust、TypeScript 和环境变量契约；用 `--check` 检查漂移。中心端使用 `panel/self-host/schema.sqlite.sql`，不支持 Worker/D1 或外部 SQL 服务。备份范围应包括 SQLite、主密钥及独立存储的发布文件，见[备份与应急](backup-restore-and-rescue.zh-CN.md)。
