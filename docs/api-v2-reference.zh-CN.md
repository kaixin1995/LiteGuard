# LiteGuard API v2 接口参考

管理接口按角色及节点范围授权。需要会话的写请求校验同源 `Origin`/`Referer` 与 `X-CSRF-Token`；初始化和登录等入口不需要现有会话。Agent 节点注册使用一次性口令，后续签名请求使用每节点 HMAC-SHA256（±120 秒、SQLite nonce 防重放）。心跳和事件请求体上限为 512 KiB。

## 1. 认证与用户 (`/api/v2/auth/*`, `/api/v2/users*`)

| 方法 | 路径 | 用途 |
|---|---|---|
| `GET` | `/api/v2/auth/status` | 返回系统是否已初始化与登录态 |
| `POST` | `/api/v2/auth/init` | 消费一次性 `init_token` 创建首个管理员 |
| `POST` | `/api/v2/auth/login` | 口令认证，若开启 TOTP 则返回短期 MFA challenge |
| `POST` | `/api/v2/auth/totp/verify` | 提交 TOTP 或 8 组恢复码之一完成登录并轮换会话 |
| `POST` | `/api/v2/auth/logout` | 撤销当前会话 |
| `GET` | `/api/v2/auth/me` | 查询当前账号、角色、TOTP 状态及 5 分钟复核有效期 |
| `POST` | `/api/v2/auth/password` | 校验原口令并更新为 >=12 位新口令 |
| `POST` | `/api/v2/auth/totp/{setup,enable,disable,recovery-codes}` | TOTP 绑定、停用及恢复码重生成 |
| `GET/POST/PATCH` | `/api/v2/users*` | Admin 用户、角色 (`admin/operator/viewer`) 与节点范围管理 |

## 2. 节点注册、遥测与健康 (`/api/v2/enrollments*`, `/api/v2/agent/*`)

| 方法 | 路径 | 鉴权与用途 |
|---|---|---|
| `GET/POST` | `/api/v2/enrollments` | Admin 查看/创建 15 分钟一次性注册凭据 |
| `DELETE` | `/api/v2/enrollments/:id` | Admin 作废未消费凭据 |
| `POST` | `/api/v2/agent/enroll` | 消费一次性口令并返回随机 UUID 与独立密钥 |
| `POST` | `/api/v2/agent/heartbeat` | HMAC v2 签名心跳、模块状态与远控门控能力上报 |
| `POST` | `/api/v2/agent/events` | HMAC v2 签名有界批量上报（`<=100` 事件/批，`node_id+event_id` 唯一去重） |
| `POST` | `/api/v2/nodes/:id/rotate-key` | 24 小时平滑过渡密钥轮换 |
| `POST` | `/api/v2/nodes/:id/revoke` | 立即吊销节点全部认证凭据 |

## 3. 安全观测、检查与通知

- `GET /api/v2/overview`、`GET /api/v2/nodes`、`GET /api/v2/nodes/:id`、`PATCH /api/v2/nodes/:id`
- `GET/POST /api/v2/groups`
- `GET /api/v2/events`、`GET /api/v2/events/export`（含 CSV 公式注入中和）、`GET /api/v2/events/:id`、`POST /api/v2/events/:id/review`
- `GET /api/v2/bans`、`GET/POST /api/v2/whitelist`、`DELETE /api/v2/whitelist/:id`
- `GET /api/v2/host/summary`、`GET /api/v2/checks`
- `GET/POST /api/v2/notification-channels`、`PATCH/DELETE /api/v2/notification-channels/:id`、`POST /api/v2/notification-channels/:id/test`、`GET /api/v2/notification-jobs`
- `GET /api/v2/audit`、`GET /api/v2/audit/export`、`GET /api/v2/system/health`

## 4. 集中策略与受限远控 (`/api/v2/policies*`, `/api/v2/commands*`)

- `GET/POST /api/v2/policies`、`POST /api/v2/policies/:id/publish`、`GET /api/v2/policies/:id/diff`
- `GET /api/v2/agent/policy`、`POST /api/v2/agent/policy/result`
- `GET/POST /api/v2/commands`（强校验 Admin/可封禁授权 + TOTP 开启 + 5m 二次认证 + 目标节点 `remote_control_enabled=1` + 仅限当前构建允许的命令；节点本地白名单还可进一步收紧）
- `GET /api/v2/commands/:id`、`POST /api/v2/commands/:id/cancel`
- `POST /api/v2/agent/commands/poll`、`POST /api/v2/agent/commands/:id/result`

## 5. 会话、网络和系统设置

- `POST /api/v2/auth/reauth`、`GET /api/v2/auth/sessions`、`DELETE /api/v2/auth/sessions/:id`
- `GET /api/v2/network/inventory`、`GET /api/v2/network/geoip/status`、`POST /api/v2/network/geoip/enrich`、`POST /api/v2/network/geoip/sync-mmdb`
- `GET /api/v2/report/summary`、`GET /api/v2/report/export`、`GET/PUT /api/v2/system/settings`、`GET /api/v2/healthz`

## 6. Agent 发布、AI 和威胁情报

- `GET/POST /api/v2/releases/agents`、`DELETE /api/v2/releases/agents/:id`；发布写操作需要管理员及近期复核。
- `GET /api/v2/agent/releases/:os/:arch/manifest`、`GET /api/v2/agent/releases/:os/:arch/download`、`GET /api/v2/agent/bootstrap.sh`；制品鉴权不同于浏览器会话。
- `GET/POST /api/v2/ai/providers`、`POST /api/v2/ai/providers/models`、`PUT/PATCH/DELETE /api/v2/ai/providers/:id`、`POST /api/v2/ai/providers/:id/default`、`POST /api/v2/ai/providers/:id/test`。
- `POST /api/v2/ai/analyze-event`、`POST /api/v2/ai/analyze-fleet`、`POST /api/v2/ai/recommend-policy`、`GET /api/v2/ai/analyses`、`POST /api/v2/ai/execute-action`。执行操作仍受权限、动作范围及适用的二次认证限制。
- `GET /api/v2/intel/summary`、`GET/POST /api/v2/intel/feeds`、`DELETE /api/v2/intel/feeds/:id`、`POST /api/v2/intel/feeds/:id/sync`、`GET /api/v2/intel/lookup`、`GET /api/v2/mesh/summary`。

当前受限命令包括 `temp_ban_ip`、`contain_ip`、`unban_ip`、`apply_policy`、`run_checks`、`remediate_risk`、`upgrade_agent`，不支持任意 Shell。路由及方法以 [`build_router`](../crates/sentinel-panel/src/main.rs) 为准。
