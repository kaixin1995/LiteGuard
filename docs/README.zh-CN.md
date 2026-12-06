# LiteGuard

[English](../README.md)

LiteGuard 是面向 Linux VPS 的轻量级安全监控与集中管理工具，基于 `vps-sentinel v0.3.1` 独立维护。节点端二进制仍叫 `vps-sentinel`，安装后可使用 `vs`；中心端二进制叫 `vps-sentinel-panel`。

- **单台 VPS**：Agent 可以独立运行，监控 SSH 登录、进程与网络、关键文件和持久化项，比较基线，记录证据并发送通知。按配置可执行防火墙封禁。
- **多台 VPS**：自建面板集中查看节点、事件、封禁和主机安全检查（SCA）。使用独立账号、TOTP、角色及节点范围授权，并记录审计日志。
- **集中处置**：可发布分层策略。显式启用节点远控后，可下发签名的受限指令，例如临时封禁、解封、检查、有限修复或升级；不提供任意 Shell。AI 可解释事件、分析节点与建议策略，不替代人工复核和授权。

## 快速开始

先在 Linux 上安装 Agent。建议先下载、检查脚本，再执行；生产部署可从选定版本安装。

```sh
curl -fsSLo liteguard-install.sh https://raw.githubusercontent.com/kaixin1995/LiteGuard/develop/install.sh
sudo sh liteguard-install.sh
sudo vs doctor
```

如需中央管理，按[自建面板部署](panel-deployment.zh-CN.md)启动 Rust 面板和 SQLite，初始化管理员，再用一次性口令注册节点。面板默认私有；新部署推荐 v2 节点凭据。旧 Agent 可继续使用签名 `/api/v1/ingest`，但不提供 v2 节点管理能力。当前不支持 Worker/D1、PostgreSQL 或 MySQL 面板后端。

## 文档

| 我想了解 | 文档 |
| --- | --- |
| 安装、配置、升级 Agent | [Agent 部署](deployment.zh-CN.md) · [配置参考](config-reference.zh-CN.md) |
| 部署和使用控制台 | [面板部署](panel-deployment.zh-CN.md) · [使用手册](panel.zh-CN.md) · [架构](panel-architecture.zh-CN.md) · [API v2](api-v2-reference.zh-CN.md) |
| 运维和故障处理 | [备份与应急](backup-restore-and-rescue.zh-CN.md) · [误报处理](false-positive.zh-CN.md) · [发布](RELEASE.md) |
| 安全和扩展 | [隐私](privacy.zh-CN.md) · [威胁模型](threat-model.zh-CN.md) · [规则编写](rule-writing.zh-CN.md) · [通知扩展](notifier-plugin.zh-CN.md) · [主题](panel-themes.zh-CN.md) |

LiteGuard 是防御工具，不是漏洞利用框架，也不能保证主机未被入侵。许可证见 [LICENSE](../LICENSE)，第三方归属见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
