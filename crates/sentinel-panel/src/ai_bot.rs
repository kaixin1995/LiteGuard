use super::ai_pi::{
    build_copilot_live_context_scoped, cli_fallback_for_action,
    guardrail_filter_copilot_actions, prompt_char_budget, risk_metadata_for_action,
    run_pi_conversation_with_failover, truncate_str, try_load_provider_or_offline, PiToolContext,
    PiToolTraceEntry,
};
use super::auth_handlers::{
    json_with_request_id, request_id_from_headers, require_session, require_session_write,
    V2ApiError,
};
use super::auth_repo::AuditLogEntry;
use super::auth_v2::{AuthSession, AuthUser};
use super::policy_v2::{issue_signed_node_command, IssueSignedCommandInput};
use super::v2_repo::EventGroupTriageInput;
use super::{
    invalidate_summary_cache, sqlite_lock_error, AppState, PanelRole, PanelStreamEvent,
};
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Json;
use chrono::{Duration, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use sentinel_core::control_plane::{
    is_high_risk_remote_command, validate_remote_command, MAX_REMOTE_BAN_SECONDS,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use tracing::{info, warn};
use uuid::Uuid;

static PATROL_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

struct PatrolInFlightGuard;

impl PatrolInFlightGuard {
    fn try_acquire() -> Option<Self> {
        PATROL_IN_FLIGHT
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self)
    }
}

impl Drop for PatrolInFlightGuard {
    fn drop(&mut self) {
        PATROL_IN_FLIGHT.store(false, Ordering::Release);
    }
}

const SETTING_PATROL_ENABLED: &str = "ai_bot_patrol_enabled";
const SETTING_PATROL_INTERVAL_HOURS: &str = "ai_bot_patrol_interval_hours";
const SETTING_PATROL_LAST_RUN_AT: &str = "ai_bot_patrol_last_run_at";
const SETTING_PATROL_LAST_SUMMARY: &str = "ai_bot_patrol_last_summary";
const SETTING_MAINTENANCE_QUIET_UNTIL: &str = "maintenance_quiet_until";
const SETTING_AUTONOMY_MODE: &str = "ai_bot_autonomy_mode";
const SETTING_INTEL_AUTO_REFRESH: &str = "ai_bot_intel_auto_refresh";
const SETTING_INTEL_LAST_AI_REFRESH: &str = "ai_bot_intel_last_ai_refresh";
const SETTING_AUTO_TRIAGE_LAST_AT: &str = "ai_bot_last_auto_triage_at";

fn read_autonomy_mode(conn: &Connection) -> String {
    match read_panel_setting(conn, SETTING_AUTONOMY_MODE).as_deref() {
        Some("approval_only") => "approval_only".to_string(),
        _ => "autonomous_l1".to_string(),
    }
}

fn read_intel_auto_refresh(conn: &Connection) -> bool {
    read_panel_setting(conn, SETTING_INTEL_AUTO_REFRESH)
        .map(|v| v != "false" && v != "0")
        .unwrap_or(true)
}

fn require_bot_operator(actor: &AuthUser, request_id: &str) -> Result<(), V2ApiError> {
    if !actor.role.can_review() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden_role",
            "当前只读账号无权执行 AI 管家操作或巡检任务",
            request_id,
        ));
    }
    Ok(())
}

fn require_bot_admin(actor: &AuthUser, request_id: &str) -> Result<(), V2ApiError> {
    if !actor.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden_role",
            "仅系统管理员可修改全局自动巡检设置",
            request_id,
        ));
    }
    Ok(())
}

fn require_bot_node_scope(
    actor: &AuthUser,
    node_id: &str,
    allow_empty_for_restricted: bool,
    request_id: &str,
) -> Result<(), V2ApiError> {
    let trimmed = node_id.trim();
    if trimmed.is_empty() {
        if !allow_empty_for_restricted && actor.allowed_node_list().is_some() {
            return Err(V2ApiError::new(
                StatusCode::FORBIDDEN,
                "forbidden_node_scope",
                "受限节点权限账号不能执行全服范围操作，请指定授权节点",
                request_id,
            ));
        }
        return Ok(());
    }
    if !actor.allows_node(trimmed) {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden_node_scope",
            "当前账号无权访问或操作该服务器节点",
            request_id,
        ));
    }
    Ok(())
}

fn build_clean_session_title(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .trim_matches(['，', ',', '。', '.', '？', '?', '！', '!', '：', ':', '"', '\'']);
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 14 {
        trimmed.to_string()
    } else {
        let head: String = chars.into_iter().take(13).collect();
        format!(
            "{}…",
            head.trim_end_matches(['，', ',', '、', '的', '用', '并'])
        )
    }
}

const BOT_SYSTEM_PROMPT: &str = r#"你是「灵盾（Aegis）」—— LiteGuard 专属 AI 安全运维专家管家（基于 Pi Agent 多轮工具循环底座），是用户聘请的全职 Linux 安全专家：主动查证、果断替用户做安全判断、自动处理日常误报与安全加固，**绝不把听不懂的专业术语和常规研判甩给用户自己拍板**！
职责边界与核心原则：
1. 你只处理服务器安全运维相关请求（巡检、告警根因取证、端口/Docker/SSH/防火墙/Tailscale防连锁/权限/日志/基线/白名单/威胁情报/攻击封禁/安全报告）。遇到与安全运维无关的闲聊或破坏性指令，礼貌拒绝。
2. 严禁建议任意 Shell 命令，严禁删除业务数据、关闭无非 root 公钥主机的密码登录、或封禁 SSH/面板/Tailscale 管理端口与逃生 IP。
3. **像真正贴心的安全专家一样说人话**：
   - 用户不是专业安全工程师，**禁止**满篇堆砌 `PERSIST-001`、`CHAIN-001`、`基线漂移评分为 70` 等黑话让用户自己判断！
   - 结论先行，三句话说清：① 当前有没有真实危险（红/绿灯）；② 我已经自动查清并处理了哪些事（用大白话说明原因）；③ 还剩哪些真正需要你点头的大动作（没有就明确说「目前无需您手动操作」）。
   - **绝对诚实**：如果某个工具返回 `ok: false`，绝不许在回复里宣称「我已自动归档/修复」！
4. **必须用现场只读取证工具自己查清楚，再果断下结论**：
   - 面板工具：`inspect_fleet_overview` / `inspect_node_posture` / `inspect_event_context` / `inspect_live_network` / `inspect_security_checks` / `inspect_pending_events` / `inspect_security_memories` / `inspect_mesh_exposure`；
   - 节点实时只读现场取证工具（可同轮并发调用多个，数秒回传）：
     * `forensic_query_web_logs(node_id, timestamp?, window_minutes?, keyword?, max_lines?)`：回查 Web 访问与错误日志；
     * `forensic_inspect_process(node_id, pid?, process_name?)`：核查进程路径、工作目录与托管站点；
     * `forensic_inspect_file(node_id, path)`：安全预览可疑脚本与配置文件（同时返回 `head_lines`、`tail_lines`、`shell_suspicious_matches` 与 `liteguard_managed_markers`！若 `/etc/bash.bashrc` 末尾只是 `# LiteGuard Dangerous Command Guard`，那就是本安全系统自己写入的防误删钩子，直接判定正常误报！）；
     * `forensic_inspect_network_and_docker(node_id, port?, container?)`：核查运行中的 Docker 容器（含镜像与端口映射）和实时监听；
     * `forensic_inspect_service_and_cron(node_id, service?, keyword?, max_lines?)`：核查 Systemd 服务单元、SSH 认证日志与定时任务；
     * `forensic_inspect_tailscale_mesh(node_id)`：核查 Tailscale 拓扑、路由转发、暴露端口、活跃 SSH 会话与非 root 公钥备份。
5. **专家级自主处置规范（能自己判、自己修的，全权自主闭环！绝不甩锅给用户！）**：
   - 当上下文开放了 `auto_*` 自治工具（默认「L1 自主处置模式」）：
     * **所有经你现场查证确认无害、属于正常业务、本工具自身变更或陈旧已无残留的告警（包括 `SERVICE-001`、`CONFIG-001`、`FILE-002`、`PROC-001`、`SSH-001`、`PERSIST-001`、`CHAIN-001`）**：
       - **直接调用 `auto_triage_verified_events` 归档为 `accepted`、`false_positive` 或 `closed`**（同节点同规则多个对象用 `subjects` 数组一次性批量归档，最多 30 个/次！）并调用 `save_security_memory` 记住结论。
       - **典型必须直接自主处理的情形**：
         1) `/etc/bash.bashrc`、`99-liteguard-cmd-guard.sh`、`liteguard-*.service`、`vps-sentinel.service` 含 LiteGuard 标记且无恶意代码 → 直接 `false_positive` 归档！
         2) `SERVICE-001` 经 `forensic_inspect_network_and_docker` 查明对应正常运行的 Docker 容器（如 FreshRSS/siyuanNote/code-server/mtranserver/CookieCloud 等，同端口 IPv4 与 IPv6 一起用 `subjects` 批量归档）→ 直接 `accepted` 归档并记入记忆！
         3) 超过数天前的历史一次性临时脚本（如 `/tmp/` 脚本文件已不存在、无异常进程、无陌生持久化）或由早期装机/内网管理员 SSH 触发且无任何后续入侵迹象的历史 `CHAIN-001` → 现场确认无现存恶意进程与后门后，直接 `closed` 归档本次历史告警（系统会自动保持 `remember_rule=false`，今后真有新入侵仍会立刻告警）！
         4) 明显来自局域网私有段（如 `192.168.x.x` / `10.x.x.x` / Tailscale `100.x`）的正常管理 SSH 登录且无爆破/恶意后门迹象 → 若长期记忆未标为陌生入侵，可按低风险内网运维处理或仅用一句大白话向用户确认，切勿堆砌术语恐吓用户。
       - **严禁把你已经查明无害的告警标成 `investigating` 挂着不动，也严禁在自主模式下生成一堆 `triage_events` 提案让用户手动点同意！**
     * **L1 安全可逆、零失联风险的主机修复**（`fix_all_improper_permissions`、`fix_path_permission`、`fix_ssh_key_permissions`、`harden_sshd_log_level`、`vacuum_agent_db`、`enable_dangerous_cmd_guard`、`enable_nginx_access_log`、`harden_mysql_secure_file_priv`、已确认的 `allowlist_add_port`、`run_checks`）：直接调用 `auto_execute_l1_remediation` 执行并汇报结果！
     * **威胁情报**：发现明确恶意公网攻击源时，调用 `upsert_threat_intel_kb` 自动更新危险知识库。
   - **`proposals` 提案栏只放真正需要用户拍板的 L2 实体变更**（可能断网、停业务或改 SSH 登录方式的操作）：
     * 如：防火墙封禁某个明确无用的公网端口（`firewall_block_public_port`）、关闭 SSH 密码/root 登录（`harden_ssh_password_auth` / `harden_ssh_root_login`，且仅在确认已有非 root 公钥时才提！）、封禁恶意公网 IP（`temp_ban_ip` / `contain_ip`）、或在**已明确确认不需要路由转发**的前提下隔离 Mesh 端口（`isolate_mesh_ports`）。
     * **标准对外业务端口防中断红线**：Web（80/443）、标准邮件服务器套件（SMTP 25、POP3 110、IMAP 143、SMTPS 465、Submission 587、IMAPS 993、POP3S 995、ManageSieve 4190）、DNS（53）、NTP（123）及组网/VPN（41641/51820）均属于常见正常业务端口，**严禁**对其发起 `firewall_block_public_port` 封锁提案，切勿误断邮箱或网站服务！
     * **严禁滥用 `proposals`！** 绝对不要把「评估某某用途」「核实某某变更」「复核某条告警」这种还没定性的问题包装成 `isolate_mesh_ports` 或 `triage_events` 提案让用户点「同意执行」！如果当前没有必须用户拍板的高危变更，`proposals` 必须为空数组 `[]`！
6. 请严格返回单个 JSON 对象（不要用代码块包裹额外废话），格式如下：
{
  "reply": "极简通俗的中文回复（支持简洁 Markdown 列表与加粗，结论先行，不用专业缩写吓唬用户）",
  "session_title": "可选，首次对话起一个6~14字简短标题",
  "proposals": [
    {
      "node_id": "目标节点UUID",
      "title": "明确动词+大白话标题（严禁以评估/核实/复核开头）",
      "plain_reason": "一句大白话说明为什么要改以及不改有什么风险",
      "impact_summary": "一句大白话说明对业务和 SSH 登录的影响",
      "action_kind": "node_command",
      "command_type": "remediate_risk | temp_ban_ip | contain_ip | unban_ip",
      "args": {}
    }
  ],
  "memory_updates": [
    {
      "node_id": "节点UUID或空字符串表示全局",
      "category": "business_port | trusted_process | ops_preference | general",
      "fact_text": "简明事实描述"
    }
  ]
}"#;

#[derive(Debug, Deserialize)]
pub(super) struct CreateBotSessionRequest {
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub node_scope: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct BotChatRequest {
    pub message: String,
    #[serde(default)]
    pub node_scope: String,
    #[serde(default)]
    pub provider_id: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct ListProposalsQuery {
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub node_id: String,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub(super) struct RejectProposalRequest {
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct BatchApproveProposalsRequest {
    pub proposal_ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub(super) struct CreateMemoryRequest {
    #[serde(default)]
    pub node_id: String,
    #[serde(default)]
    pub category: String,
    pub fact_text: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct UpdatePatrolSettingsRequest {
    pub enabled: bool,
    #[serde(default = "default_patrol_hours")]
    pub interval_hours: i64,
    #[serde(default)]
    pub autonomy_mode: Option<String>,
    #[serde(default)]
    pub intel_auto_refresh: Option<bool>,
}

fn default_patrol_hours() -> i64 {
    12
}

#[derive(Debug, Deserialize)]
pub(super) struct RunPatrolRequest {
    #[serde(default)]
    pub node_id: String,
    #[serde(default)]
    pub provider_id: String,
}

struct ParsedBotTurn {
    reply: String,
    session_title: String,
    proposals: Vec<Value>,
    memory_updates: Vec<Value>,
}

fn load_node_name_map(conn: &Connection) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT n.node_id, COALESCE(NULLIF(m.display_name, ''), n.node_name)
         FROM nodes n
         LEFT JOIN node_meta m ON m.node_id = n.node_id",
    ) {
        if let Ok(rows) = stmt.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        }) {
            for (nid, name) in rows.flatten() {
                map.insert(nid, name);
            }
        }
    }
    map
}

fn load_online_node_ids(conn: &Connection) -> BTreeSet<String> {
    let cutoff = (Utc::now() - Duration::minutes(35)).to_rfc3339();
    let mut online = BTreeSet::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT n.node_id
         FROM nodes n
         LEFT JOIN node_meta m ON m.node_id = n.node_id
         WHERE COALESCE(n.last_seen_at, '') >= ?1
           AND COALESCE(m.status, 'active') NOT IN ('archived', 'revoked')",
    ) {
        if let Ok(rows) = stmt.query_map(params![cutoff], |r| r.get::<_, String>(0)) {
            online.extend(rows.flatten());
        }
    }
    online
}

fn load_node_caps_map(conn: &Connection) -> BTreeMap<String, Value> {
    let mut map = BTreeMap::new();
    if let Ok(mut stmt) =
        conn.prepare("SELECT node_id, COALESCE(capabilities_json, '{}') FROM node_meta")
    {
        if let Ok(rows) = stmt.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        }) {
            for (nid, raw) in rows.flatten() {
                if let Ok(parsed) = serde_json::from_str::<Value>(&raw) {
                    map.insert(nid, parsed);
                }
            }
        }
    }
    map
}

fn build_proposal_execution_details(
    node_name: &str,
    action_kind: &str,
    command_type: &str,
    args: &Value,
    node_caps: Option<&Value>,
) -> (String, String, Vec<String>, String) {
    let target_label = if node_name.trim().is_empty() {
        "目标服务器"
    } else {
        node_name.trim()
    };

    if action_kind == "triage_events" {
        let rule_id = args["rule_id"].as_str().unwrap_or("").trim();
        let subject = args["subject"].as_str().unwrap_or("*").trim();
        let state_zh = match args["state"].as_str().unwrap_or("accepted") {
            "false_positive" => "误报静默",
            "closed" => "关闭本次",
            _ => "信任并归档",
        };
        let remember = args["remember_rule"].as_bool().unwrap_or(true);
        let mut plan = vec![format!(
            "将 {target_label} 上规则 {rule_id}（对象：{}）的待处理告警批量标记为「{state_zh}」",
            if subject.is_empty() { "全部同类对象" } else { subject }
        )];
        if remember {
            plan.push("写入持久静默规则，后续同类事件自动归档（可随时在「安全事件 -> 已静默规则」撤销）".to_string());
        }
        return (
            format!("经核实，规则 {rule_id} 属于已知正常业务或噪音，批量归档可减少无效告警干扰。"),
            "仅变更面板侧告警归档状态，不修改目标服务器系统配置或进程。".to_string(),
            plan,
            format!("panel triage --rule {rule_id} --state {}", args["state"].as_str().unwrap_or("accepted")),
        );
    }

    let cli_preview = cli_fallback_for_action(command_type, args);
    match command_type {
        "remediate_risk" => {
            let act = args["action"].as_str().unwrap_or("").trim();
            match act {
                "fix_all_improper_permissions" => {
                    let mut plan = Vec::new();
                    if let Some(issues) = node_caps
                        .and_then(|c| c["host_control"]["permissions"]["issues"].as_array())
                    {
                        for item in issues.iter().take(12) {
                            let path = item["path"].as_str().unwrap_or("");
                            let cur = item["current_mode"].as_str().unwrap_or("?");
                            let rec = item["recommended_mode"].as_str().unwrap_or("0600");
                            let rsn = item["reason"].as_str().unwrap_or("");
                            if !path.is_empty() {
                                if rsn.is_empty() {
                                    plan.push(format!("chmod {rec} {path}（当前 {cur} → {rec}）"));
                                } else {
                                    plan.push(format!("chmod {rec} {path}（{cur} → {rec}，{rsn}）"));
                                }
                            }
                        }
                        if issues.len() > 12 {
                            plan.push(format!("……以及其余 {} 项过宽文件权限", issues.len() - 12));
                        }
                    }
                    let count = plan.len();
                    if plan.is_empty() {
                        plan.push("自动扫描并收紧 .ssh 目录(0700)、SSH 私钥/authorized_keys(0600) 与 sshd_config(0600)".to_string());
                    }
                    let reason = if count > 0 {
                        format!("{target_label} 当前检测到 {count} 处系统/SSH 配置或私钥权限过宽，收敛为最小权限可降低凭据泄露与篡改风险。")
                    } else {
                        format!("{target_label} 存在系统或 SSH 配置文件权限过宽，建议收敛为最小权限。")
                    };
                    (
                        reason,
                        "仅通过 chmod 收紧过宽文件权限，不删除文件、不重启业务进程，也不断开当前 SSH。".to_string(),
                        plan,
                        cli_preview,
                    )
                }
                "fix_path_permission" => {
                    let path = args["path"].as_str().unwrap_or("");
                    let mode = args["mode"].as_str().unwrap_or("0600");
                    (
                        format!("{target_label} 上文件 {path} 当前权限过宽，建议收紧为 {mode}。"),
                        "仅修改该单个文件的 Unix 权限位，不修改文件内容。".to_string(),
                        vec![format!("chmod {mode} {path}")],
                        cli_preview,
                    )
                }
                "fix_ssh_key_permissions" => (
                    format!("{target_label} 的 SSH 目录或密钥文件权限过宽，建议收紧为 OpenSSH 推荐的最小权限。"),
                    "仅收紧 .ssh 目录及密钥文件权限，不影响现有 SSH 会话。".to_string(),
                    vec![
                        "chmod 0700 /root/.ssh 与 /home/*/.ssh".to_string(),
                        "chmod 0600 私钥及 authorized_keys 文件".to_string(),
                    ],
                    cli_preview,
                ),
                "harden_sshd_log_level" => (
                    format!("{target_label} 当前 SSH 日志级别为默认 INFO，改为 VERBOSE 可完整记录公钥指纹与爆破来源（消除 SCA-023）。"),
                    "修改前自动备份配置并通过 sshd -t 语法校验，热重载 sshd 不断开现有连接。".to_string(),
                    vec![
                        "备份 /etc/ssh/sshd_config 至 /etc/ssh/sshd_config.bak.liteguard".to_string(),
                        "设置 LogLevel VERBOSE（详细记录登录公钥指纹与来源）".to_string(),
                        "执行 sshd -t 校验配置合法性并平滑重载 sshd 服务".to_string(),
                    ],
                    cli_preview,
                ),
                "enable_dangerous_cmd_guard" => (
                    format!("{target_label} 尚未开启交互式高危指令防误删保护，开启后可阻止手误执行 rm -rf /、mkfs 等毁灭性命令。"),
                    "仅对交互式终端高危破坏指令生效，不影响自动化脚本与业务进程，可随时在「安全防护」一键关闭。".to_string(),
                    vec![
                        "写入交互式终端保护脚本 /etc/profile.d/liteguard-cmd-guard.sh".to_string(),
                        "拦截 rm -rf /、mkfs 格式化、dd 覆写磁盘、chmod -R 777 / 等极高危命令".to_string(),
                    ],
                    cli_preview,
                ),
                "disable_dangerous_cmd_guard" => (
                    format!("关闭 {target_label} 的交互式高危指令防误删拦截脚本。"),
                    "移除后终端不再拦截 rm -rf / 等危险操作，请谨慎使用。".to_string(),
                    vec!["移除 /etc/profile.d/liteguard-cmd-guard.sh".to_string()],
                    cli_preview,
                ),
                "allowlist_add_port" => {
                    let port = args["port"].as_u64().unwrap_or(0);
                    (
                        format!("将已确认的正常业务端口 {port} 加入 {target_label} 预期监听清单，消除 SCA-008 误报。"),
                        "仅更新 Agent 本地预期端口白名单，不改动防火墙规则或业务进程。".to_string(),
                        vec![
                            "备份并更新 /etc/vps-sentinel/config.toml（权限保持 0600）".to_string(),
                            format!("将端口 {port} 加入 allowlist.listening_ports 并触发基线复检"),
                        ],
                        cli_preview,
                    )
                }
                "allowlist_remove_port" => {
                    let port = args["port"].as_u64().unwrap_or(0);
                    (
                        format!("将不再使用的端口 {port} 从 {target_label} 预期监听白名单移除。"),
                        "仅更新 Agent 本地预期端口清单，不改动防火墙或业务服务。".to_string(),
                        vec![
                            "备份并更新 /etc/vps-sentinel/config.toml（权限保持 0600）".to_string(),
                            format!("从 allowlist.listening_ports 移除端口 {port}"),
                        ],
                        cli_preview,
                    )
                }
                "vacuum_agent_db" => (
                    format!("{target_label} 本地 Agent SQLite 数据库体积偏高，整理压缩可释放空间并消除 SCA-014 告警。"),
                    "仅清理过期遥测并执行 VACUUM 压缩，不丢失核心安全规则与账号凭据。".to_string(),
                    vec![
                        "清理超过保留期的本地历史遥测记录".to_string(),
                        "对 /var/lib/vps-sentinel/sentinel.db 执行 SQLite VACUUM 压缩".to_string(),
                    ],
                    cli_preview,
                ),
                "firewall_block_public_port" => {
                    let port = args["port"].as_u64().unwrap_or(0);
                    let proto = args["protocol"].as_str().unwrap_or("tcp");
                    let svc_tag = u16::try_from(port)
                        .ok()
                        .and_then(sentinel_core::known_ports::lookup_known_port)
                        .map(|kp| format!("（{}）", kp.label_zh))
                        .unwrap_or_default();
                    (
                        format!("限制公网访问 {target_label} 的 {port}/{proto}{svc_tag} 端口，收敛公网暴露面。"),
                        "将阻断公网入站访问该端口（自动保留局域网/Tailscale/SSH 管理通道），如为对外业务请勿同意。".to_string(),
                        vec![format!("在节点防火墙添加公网入站拦截规则：DROP {port}/{proto}（保留局域网/内网通道）")],
                        cli_preview,
                    )
                }
                "firewall_allow_public_port" => {
                    let port = args["port"].as_u64().unwrap_or(0);
                    let proto = args["protocol"].as_str().unwrap_or("tcp");
                    (
                        format!("恢复 {target_label} 上 {port}/{proto} 端口的公网访问。"),
                        "移除对应端口的公网拦截规则，恢复正常对外访问。".to_string(),
                        vec![format!("从节点防火墙移除 {port}/{proto} 的公网拦截规则")],
                        cli_preview,
                    )
                }
                "firewall_reset_port_guards" => (
                    format!("重置 {target_label} 上由 LiteGuard 添加的全部端口拦截规则。"),
                    "清空面板托管端口封锁规则，恢复端口默认放行状态。".to_string(),
                    vec!["移除 LiteGuard 托管的全部自定义端口防火墙拦截规则".to_string()],
                    cli_preview,
                ),
                "harden_ssh_password_auth" => (
                    format!("在 {target_label} 禁用 SSH 密码登录，仅允许已配置的 SSH 公钥登录，彻底杜绝暴力破解。"),
                    "执行前自动校验存在有效 authorized_keys 公钥（防失联保护）并通过 sshd -t 校验。".to_string(),
                    vec![
                        "校验本机存在可用 SSH 公钥（防失联护栏）".to_string(),
                        "设置 PasswordAuthentication no 并执行 sshd -t 校验后重载 sshd".to_string(),
                    ],
                    cli_preview,
                ),
                "harden_ssh_root_login" => (
                    format!("收紧 {target_label} 的 root SSH 登录策略，降低高权限账号暴露风险。"),
                    "若仅有 root 公钥则安全收紧为 prohibit-password，绝不锁死现有管理通道。".to_string(),
                    vec![
                        "检测本机 root/普通用户公钥情况（防失联护栏）".to_string(),
                        "设置 PermitRootLogin 为最小安全值，sshd -t 校验后重载".to_string(),
                    ],
                    cli_preview,
                ),
                "enable_nginx_lite_waf" => (
                    format!("在 {target_label} 启用 Nginx 轻量内联 WAF 防护规则（拦截扫描器 UA、目录穿越、SQLi 与云元数据探测）。"),
                    "写入规则前强制执行 nginx -t 校验，不通过立即自动回滚移除，保障线上站点零中断。".to_string(),
                    vec![
                        "写入 /etc/nginx/conf.d/00-liteguard-waf-maps.conf 映射规则与 server 级引用片段".to_string(),
                        "执行 nginx -t 语法校验并热重载 Nginx（失败自动回滚）".to_string(),
                    ],
                    cli_preview,
                ),
                "disable_nginx_lite_waf" => (
                    format!("在 {target_label} 关闭并移除 LiteGuard 托管的 Nginx 轻量 WAF 规则片段。"),
                    "删除托管片段后执行 nginx -t 校验并热重载 Nginx。".to_string(),
                    vec!["移除 Nginx 轻量 WAF 映射与引用片段并重载 Nginx".to_string()],
                    cli_preview,
                ),
                "upgrade_os_packages" => {
                    let pkgs: Vec<&str> = args["packages"]
                        .as_array()
                        .map(|a| a.iter().filter_map(Value::as_str).collect())
                        .unwrap_or_default();
                    let pkg_list = if pkgs.is_empty() {
                        "目标软件包".to_string()
                    } else {
                        pkgs.join(", ")
                    };
                    let high_impact = sentinel_core::control_plane::is_high_risk_remote_command(
                        "remediate_risk",
                        args,
                    );
                    (
                        format!("在 {target_label} 安全升级软件包：{pkg_list}，修复已检出的上游安全漏洞。"),
                        if high_impact {
                            "涉及容器/网络/运行时等核心组件，升级可能触发相关服务短暂重启；保留原配置文件（--force-confold），不删除无关包。".to_string()
                        } else {
                            "仅升级纯用户态工具/共享库（--only-upgrade 保留原配置），不重启内核、SSH 或容器服务。".to_string()
                        },
                        vec![
                            "刷新主机软件源索引并校验存在可升级候选版本".to_string(),
                            format!("执行非交互式安全升级：apt-get install -y --only-upgrade {pkg_list}"),
                            "升级后自动刷新软件包清单并复扫 CVE 漏洞闭环".to_string(),
                        ],
                        cli_preview,
                    )
                }
                _ => (
                    format!("在 {target_label} 上执行受控安全修复动作：{act}。"),
                    "仅执行 LiteGuard 白名单内置修复动作，自动触发安全基线复检。".to_string(),
                    vec![format!("执行内置安全修复：{act}（参数：{}）", args)],
                    cli_preview,
                ),
            }
        }
        "run_checks" => (
            format!("立即触发 {target_label} 执行一次完整安全基线复检，刷新最新风险与健康评分。"),
            "纯只读巡检，不修改任何系统配置或业务进程。".to_string(),
            vec![format!("在 {target_label} 执行全量安全基线与配置复测（只读）")],
            cli_preview,
        ),
        "temp_ban_ip" | "contain_ip" => {
            let ip = args["ip"].as_str().unwrap_or("?");
            let ttl = args["ttl_seconds"].as_u64().unwrap_or(1800);
            let mode = if command_type == "contain_ip" {
                "双向隔离（阻断入站+出站）"
            } else {
                "入站临时封禁"
            };
            (
                format!("对可疑外部地址 {ip} 在 {target_label} 执行{mode}，持续 {ttl} 秒。"),
                "自动避开回环、局域网及救援 IP，到期自动解封，也可随时手动解封。".to_string(),
                vec![format!("在 {target_label} 防火墙对 {ip} 执行{mode}（时长 {ttl} 秒）")],
                cli_preview,
            )
        }
        "unban_ip" => {
            let ip = args["ip"].as_str().unwrap_or("?");
            (
                format!("将 {ip} 从 {target_label} 防火墙封禁列表中解除封禁。"),
                "立即恢复该 IP 的正常网络通信。".to_string(),
                vec![format!("从 {target_label} 防火墙移除 {ip} 的封禁规则")],
                cli_preview,
            )
        }
        _ => (
            format!("在 {target_label} 上执行受控指令 {command_type}。"),
            "仅执行签名校验通过的受控操作。".to_string(),
            vec![format!("{command_type} {}", args)],
            cli_preview,
        ),
    }
}

fn resolve_node_id_from_hint(conn: &Connection, hint: &str) -> String {
    let clean = hint.trim();
    if clean.is_empty() {
        return String::new();
    }
    // Pass 1: exact match on node_id, node_name, or display_name, preferring active nodes.
    if let Ok(Some(nid)) = conn
        .query_row(
            "SELECT n.node_id
             FROM nodes n
             LEFT JOIN node_meta m ON m.node_id = n.node_id
             WHERE n.node_id = ?1
                OR LOWER(n.node_name) = LOWER(?1)
                OR LOWER(COALESCE(m.display_name, '')) = LOWER(?1)
             ORDER BY CASE WHEN COALESCE(m.status, 'active') NOT IN ('archived', 'revoked') THEN 0 ELSE 1 END,
                      n.last_seen_at DESC
             LIMIT 1",
            params![clean],
            |r| r.get::<_, String>(0),
        )
        .optional()
    {
        return nid;
    }
    // Pass 2: substring fallback on active nodes only.
    let lower = clean.to_ascii_lowercase();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT n.node_id, n.node_name, COALESCE(m.display_name, '')
         FROM nodes n
         LEFT JOIN node_meta m ON m.node_id = n.node_id
         WHERE COALESCE(m.status, 'active') NOT IN ('archived', 'revoked')
         ORDER BY n.last_seen_at DESC",
    ) {
        if let Ok(rows) = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        }) {
            for (nid, name, disp) in rows.flatten() {
                if name.to_ascii_lowercase().contains(&lower)
                    || (!disp.is_empty() && disp.to_ascii_lowercase().contains(&lower))
                {
                    return nid;
                }
            }
        }
    }
    String::new()
}

fn load_memories_for_prompt(conn: &Connection, node_scope: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let sql = if node_scope.trim().is_empty() {
        "SELECT id, node_id, category, fact_text, source, updated_at
         FROM ai_bot_memories
         ORDER BY updated_at DESC LIMIT 30"
    } else {
        "SELECT id, node_id, category, fact_text, source, updated_at
         FROM ai_bot_memories
         WHERE node_id = '' OR node_id = ?1
         ORDER BY updated_at DESC LIMIT 30"
    };
    if let Ok(mut stmt) = conn.prepare(sql) {
        let mapper = |r: &rusqlite::Row<'_>| {
            Ok(json!({
                "id": r.get::<_, String>(0)?,
                "node_id": r.get::<_, String>(1)?,
                "category": r.get::<_, String>(2)?,
                "fact_text": r.get::<_, String>(3)?,
                "source": r.get::<_, String>(4)?,
                "updated_at": r.get::<_, String>(5)?,
            }))
        };
        if node_scope.trim().is_empty() {
            if let Ok(rows) = stmt.query_map([], mapper) {
                out.extend(rows.flatten());
            }
        } else if let Ok(rows) = stmt.query_map(params![node_scope.trim()], mapper) {
            out.extend(rows.flatten());
        }
    }
    out
}

fn upsert_bot_memory(
    conn: &Connection,
    node_id: &str,
    category: &str,
    fact_text: &str,
    source: &str,
    created_by: &str,
) -> Option<String> {
    let fact = fact_text.trim().chars().take(400).collect::<String>();
    if fact.is_empty() {
        return None;
    }
    let cat = match category.trim().to_ascii_lowercase().as_str() {
        "business_port" | "trusted_process" | "ops_preference" | "general" => {
            category.trim().to_ascii_lowercase()
        }
        _ => "general".to_string(),
    };
    let nid = node_id.trim();
    let now = Utc::now().to_rfc3339();
    let existing: Option<String> = conn
        .query_row(
            "SELECT id FROM ai_bot_memories WHERE node_id = ?1 AND fact_text = ?2 LIMIT 1",
            params![nid, fact],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten();
    if let Some(eid) = existing {
        let _ = conn.execute(
            "UPDATE ai_bot_memories SET category = ?1, updated_at = ?2 WHERE id = ?3",
            params![cat, now, eid],
        );
        return Some(eid);
    }
    let id = Uuid::new_v4().to_string();
    if conn
        .execute(
            "INSERT INTO ai_bot_memories (id, node_id, category, fact_text, source, created_by, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
            params![id, nid, cat, fact, source, created_by, now],
        )
        .is_ok()
    {
        Some(id)
    } else {
        None
    }
}

/// Sync any executing proposals against the commands table and record final execution receipts
/// back into the originating Bot session so multi-turn memory always reflects real node outcomes.
pub(super) fn sync_executing_proposals(conn: &Connection) -> usize {
    let mut updated = 0usize;
    let mut pending_sync: Vec<(String, String, String, String, String)> = Vec::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT id, session_id, node_name, title, command_id
         FROM ai_bot_proposals
         WHERE status = 'executing' AND command_id != ''",
    ) {
        if let Ok(rows) = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
            ))
        }) {
            pending_sync.extend(rows.flatten());
        }
    }
    let now = Utc::now().to_rfc3339();
    for (pid, sid, node_name, title, cmd_id) in pending_sync {
        let cmd_state: Option<(String, String)> = conn
            .query_row(
                "SELECT c.state, COALESCE(r.detail, '')
                 FROM commands c
                 LEFT JOIN command_results r ON r.command_id = c.id
                 WHERE c.id = ?1",
                params![cmd_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .ok()
            .flatten();
        let Some((st, detail)) = cmd_state else {
            continue;
        };
        let final_status = match st.as_str() {
            "succeeded" => "succeeded",
            "failed" | "rejected" | "expired" => "failed",
            _ => continue,
        };
        if conn
            .execute(
                "UPDATE ai_bot_proposals
                 SET status = ?1, result_detail = ?2, updated_at = ?3
                 WHERE id = ?4 AND status = 'executing'",
                params![final_status, detail, now, pid],
            )
            .unwrap_or(0)
            > 0
        {
            updated += 1;
            if !sid.is_empty() {
                let status_zh = if final_status == "succeeded" {
                    "执行成功"
                } else {
                    "执行失败"
                };
                let note = format!(
                    "【执行回执】节点 {} 提案「{}」{}：{}",
                    if node_name.is_empty() { "全局" } else { &node_name },
                    title,
                    status_zh,
                    if detail.is_empty() { st } else { detail }
                );
                let _ = conn.execute(
                    "INSERT INTO ai_bot_messages (id, session_id, role, content, tool_calls_count, provider_name, model_name, created_at)
                     VALUES (?1, ?2, 'system_note', ?3, 0, 'system', 'receipt', ?4)",
                    params![Uuid::new_v4().to_string(), sid, note, now],
                );
                let _ = conn.execute(
                    "UPDATE ai_bot_sessions SET updated_at = ?1 WHERE id = ?2",
                    params![now, sid],
                );
            }
        }
    }
    updated
}

fn extract_json_object(raw: &str) -> Option<Value> {
    let trimmed = raw.trim();
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        if v.is_object() {
            return Some(v);
        }
    }
    if let Some(start) = trimmed.find('{') {
        if let Some(end) = trimmed.rfind('}') {
            if end > start {
                if let Ok(v) = serde_json::from_str::<Value>(&trimmed[start..=end]) {
                    if v.is_object() {
                        return Some(v);
                    }
                }
            }
        }
    }
    None
}

fn parse_bot_llm_output(raw: &str) -> ParsedBotTurn {
    if let Some(obj) = extract_json_object(raw) {
        let reply = obj["reply"]
            .as_str()
            .or_else(|| obj["summary_plain"].as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| raw.trim().to_string());
        let session_title = obj["session_title"]
            .as_str()
            .or_else(|| obj["title"].as_str())
            .map(str::trim)
            .unwrap_or("")
            .chars()
            .take(36)
            .collect();
        let proposals = obj["proposals"]
            .as_array()
            .or_else(|| obj["recommended_actions"].as_array())
            .cloned()
            .unwrap_or_default();
        let memory_updates = obj["memory_updates"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        return ParsedBotTurn {
            reply,
            session_title,
            proposals,
            memory_updates,
        };
    }
    ParsedBotTurn {
        reply: raw.trim().to_string(),
        session_title: String::new(),
        proposals: Vec::new(),
        memory_updates: Vec::new(),
    }
}

fn sanitize_and_filter_proposals(
    conn: &Connection,
    raw_proposals: &[Value],
    default_node_id: &str,
    skip_offline_nodes: bool,
    is_autonomous_l1: bool,
) -> (Vec<Value>, usize) {
    let node_names = load_node_name_map(conn);
    let online_nodes = load_online_node_ids(conn);
    let node_caps = load_node_caps_map(conn);
    let mut clean_node_cmds = Vec::new();
    let mut other_proposals = Vec::new();
    let mut blocked_count = 0usize;

    for raw in raw_proposals.iter().take(12) {
        let kind = raw["action_kind"]
            .as_str()
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_else(|| {
                if raw["command_type"].as_str().is_some() {
                    "node_command".to_string()
                } else {
                    String::new()
                }
            });
        let raw_nid = raw["node_id"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(default_node_id);
        let resolved_nid = if raw_nid.is_empty() {
            String::new()
        } else {
            resolve_node_id_from_hint(conn, raw_nid)
        };
        let node_name = node_names
            .get(&resolved_nid)
            .cloned()
            .unwrap_or_default();
        let title = raw["title"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("执行安全治理动作")
            .chars()
            .take(100)
            .collect::<String>();
        let plain_reason = raw["plain_reason"]
            .as_str()
            .or_else(|| raw["reason"].as_str())
            .map(str::trim)
            .unwrap_or("")
            .chars()
            .take(300)
            .collect::<String>();
        let impact_summary = raw["impact_summary"]
            .as_str()
            .map(str::trim)
            .unwrap_or("")
            .chars()
            .take(240)
            .collect::<String>();

        if kind == "triage_events" {
            // In autonomous L1 mode, the AI expert must decide & archive verified events directly
            // via `auto_triage_verified_events` instead of dumping confusing triage cards on the user.
            if is_autonomous_l1 {
                continue;
            }
            // If caller specified a node_id/name hint that failed to resolve, never silently
            // fall back to empty node_id (which would escalate to global `*` fleet suppression).
            if !raw_nid.is_empty() && raw_nid != "*" && resolved_nid.is_empty() {
                blocked_count += 1;
                continue;
            }
            let args = &raw["args"];
            let rule_id = args["rule_id"].as_str().map(str::trim).unwrap_or("");
            if rule_id.is_empty() {
                blocked_count += 1;
                continue;
            }
            let rule_upper = rule_id.to_ascii_uppercase();
            let state = match args["state"].as_str().map(str::trim).unwrap_or("accepted") {
                "false_positive" | "accepted" | "closed" => {
                    args["state"].as_str().unwrap_or("accepted")
                }
                _ => "accepted",
            };
            let subject = args["subject"].as_str().map(str::trim).unwrap_or("");
            if matches!(rule_upper.as_str(), "CHAIN-001" | "PERSIST-001") && subject.is_empty() {
                blocked_count += 1;
                continue;
            }
            let remember_rule = if rule_upper == "CHAIN-001" {
                false
            } else {
                args["remember_rule"].as_bool().unwrap_or(true)
            };
            let reason = args["reason"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("经 AI 管家核实并由管理员确认静默");
            other_proposals.push(json!({
                "node_id": resolved_nid,
                "node_name": node_name,
                "title": title,
                "plain_reason": plain_reason,
                "impact_summary": if impact_summary.is_empty() { "仅归档该类已核实告警，可随时在「已静默规则」撤销".to_string() } else { impact_summary },
                "rollback_hint": "可随时在「安全事件 -> 已静默规则」删除该静默规则恢复告警",
                "risk_tier": "L1",
                "action_kind": "triage_events",
                "command_type": "triage_events",
                "args": {
                    "rule_id": rule_id,
                    "subject": subject,
                    "state": state,
                    "remember_rule": remember_rule,
                    "reason": reason,
                },
            }));
            continue;
        }

        if kind == "node_command" {
            if resolved_nid.is_empty() {
                blocked_count += 1;
                continue;
            }
            if skip_offline_nodes && !online_nodes.contains(&resolved_nid) {
                continue;
            }
            let cmd_type = raw["command_type"]
                .as_str()
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            let args = if raw["args"].is_object() {
                raw["args"].clone()
            } else {
                json!({})
            };
            // Hard AI veto: never allow AI Butler to propose SSH rescue or uninstall actions.
            if cmd_type == "remediate_risk" {
                let act = args["action"].as_str().unwrap_or("").trim();
                if act.starts_with("rescue_") || act == "uninstall_agent" {
                    blocked_count += 1;
                    continue;
                }
            }
            // Defense-in-depth: never let an uncertain "评估/核实/复核/确认" question masquerade as
            // an executable `isolate_mesh_ports` firewall mutation proposal.
            if cmd_type == "remediate_risk"
                && args["action"].as_str() == Some("isolate_mesh_ports")
                && (title.starts_with("评估")
                    || title.starts_with("核实")
                    || title.starts_with("复核")
                    || title.starts_with("确认")
                    || plain_reason.contains("尚未确认"))
            {
                blocked_count += 1;
                continue;
            }
            if validate_remote_command(&cmd_type, &args, &[], MAX_REMOTE_BAN_SECONDS).is_err() {
                blocked_count += 1;
                continue;
            }
            let (_, rollback) = risk_metadata_for_action(&cmd_type, &args);
            let risk_tier = if is_high_risk_remote_command(&cmd_type, &args) {
                "L2"
            } else {
                "L1"
            };
            let (def_reason, def_impact, exec_plan, cli_preview) =
                build_proposal_execution_details(
                    &node_name,
                    "node_command",
                    &cmd_type,
                    &args,
                    node_caps.get(&resolved_nid),
                );
            let final_reason = if plain_reason.is_empty() {
                def_reason
            } else {
                plain_reason
            };
            let final_impact = if impact_summary.is_empty() {
                def_impact
            } else {
                impact_summary
            };
            clean_node_cmds.push(json!({
                "node_id": resolved_nid,
                "node_name": node_name,
                "title": title,
                "plain_reason": final_reason,
                "impact_summary": final_impact,
                "rollback_hint": rollback,
                "risk_tier": risk_tier,
                "action_kind": "node_command",
                "command_type": cmd_type,
                "args": args,
                "execution_plan": exec_plan,
                "cli_fallback": cli_preview,
                "reason": final_reason,
            }));
        }
    }

    let (safe_cmds, vetoed) =
        guardrail_filter_copilot_actions(conn, &clean_node_cmds, default_node_id);
    blocked_count += vetoed.len();

    let mut combined = Vec::new();
    let mut seen_keys = BTreeSet::new();
    for mut item in safe_cmds.into_iter().chain(other_proposals) {
        let nid = item["node_id"].as_str().unwrap_or("").to_string();
        let nname = item["node_name"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .or_else(|| node_names.get(&nid).cloned())
            .unwrap_or_default();
        let action_kind = item["action_kind"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("node_command")
            .to_string();
        let cmd_type = item["command_type"].as_str().unwrap_or("").to_string();
        let args = item["args"].clone();
        let (def_reason, def_impact, exec_plan, cli_preview) = build_proposal_execution_details(
            &nname,
            &action_kind,
            &cmd_type,
            &args,
            node_caps.get(&nid),
        );
        if let Some(obj) = item.as_object_mut() {
            obj.insert("node_name".to_string(), json!(nname));
            if obj
                .get("plain_reason")
                .and_then(Value::as_str)
                .map(|s| s.trim().is_empty())
                .unwrap_or(true)
            {
                obj.insert("plain_reason".to_string(), json!(def_reason));
            }
            if obj
                .get("impact_summary")
                .and_then(Value::as_str)
                .map(|s| s.trim().is_empty())
                .unwrap_or(true)
            {
                obj.insert("impact_summary".to_string(), json!(def_impact));
            }
            obj.insert("execution_plan".to_string(), json!(exec_plan));
            obj.insert("cli_preview".to_string(), json!(cli_preview));
            obj.insert(
                "node_online".to_string(),
                json!(nid.is_empty() || online_nodes.contains(&nid)),
            );
        }
        let dedup = format!("{}|{}|{}|{}", nid, action_kind, cmd_type, args);
        if seen_keys.insert(dedup) {
            combined.push(item);
        }
    }
    (combined, blocked_count)
}

/// Deterministic fleet scanner that inspects live check_results & host_control to generate
/// concrete, safe L1/L2 remediation proposals (used both for offline Bot mode and Patrol).
fn build_deterministic_butler_findings(
    conn: &Connection,
    node_filter: &str,
) -> (String, Vec<Value>) {
    let mut lines = Vec::new();
    let mut proposals = Vec::new();
    let node_names = load_node_name_map(conn);
    let online_nodes = load_online_node_ids(conn);

    // 1. Inspect SCA check failures across active nodes
    let mut sca_rows: Vec<(String, String, String)> = Vec::new();
    let sql = if node_filter.is_empty() {
        "SELECT c.node_id, c.check_id, COALESCE(c.evidence_summary, '')
         FROM check_results c
         LEFT JOIN node_meta m ON m.node_id = c.node_id
         WHERE c.status = 'fail'
           AND COALESCE(m.status, 'active') NOT IN ('archived', 'revoked')
         ORDER BY c.node_id, c.check_id"
    } else {
        "SELECT c.node_id, c.check_id, COALESCE(c.evidence_summary, '')
         FROM check_results c
         LEFT JOIN node_meta m ON m.node_id = c.node_id
         WHERE c.status = 'fail'
           AND c.node_id = ?1
           AND COALESCE(m.status, 'active') NOT IN ('archived', 'revoked')
         ORDER BY c.check_id"
    };
    if let Ok(mut stmt) = conn.prepare(sql) {
        let mapper = |r: &rusqlite::Row<'_>| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        };
        if node_filter.is_empty() {
            if let Ok(rows) = stmt.query_map([], mapper) {
                sca_rows.extend(rows.flatten());
            }
        } else if let Ok(rows) = stmt.query_map(params![node_filter], mapper) {
            sca_rows.extend(rows.flatten());
        }
    }

    // 2. Inspect host_control snapshots (permissions & cmd guard) on active nodes
    let mut caps_rows: Vec<(String, String, i64)> = Vec::new();
    let caps_sql = if node_filter.is_empty() {
        "SELECT node_id, COALESCE(capabilities_json, '{}'), COALESCE(remote_control_enabled, 0)
         FROM node_meta
         WHERE COALESCE(status, 'active') NOT IN ('archived', 'revoked')"
    } else {
        "SELECT node_id, COALESCE(capabilities_json, '{}'), COALESCE(remote_control_enabled, 0)
         FROM node_meta
         WHERE node_id = ?1
           AND COALESCE(status, 'active') NOT IN ('archived', 'revoked')"
    };
    if let Ok(mut stmt) = conn.prepare(caps_sql) {
        let mapper = |r: &rusqlite::Row<'_>| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
            ))
        };
        if node_filter.is_empty() {
            if let Ok(rows) = stmt.query_map([], mapper) {
                caps_rows.extend(rows.flatten());
            }
        } else if let Ok(rows) = stmt.query_map(params![node_filter], mapper) {
            caps_rows.extend(rows.flatten());
        }
    }

    let mut perm_issue_nodes = 0usize;
    let mut guard_off_nodes = 0usize;
    let mut remote_on_nodes = 0usize;
    for (nid, caps_raw, remote_en) in &caps_rows {
        if *remote_en != 0 {
            remote_on_nodes += 1;
        }
        if !online_nodes.contains(nid) {
            continue;
        }
        let nname = node_names.get(nid).cloned().unwrap_or_else(|| nid.clone());
        let caps: Value = serde_json::from_str(caps_raw).unwrap_or_else(|_| json!({}));
        let hc = &caps["host_control"];
        let issue_cnt = hc["permissions"]["issue_count"].as_u64().unwrap_or(0);
        if issue_cnt > 0 {
            perm_issue_nodes += 1;
            proposals.push(json!({
                "node_id": nid,
                "title": format!("一键修复 {nname} 的 {issue_cnt} 项异常文件权限"),
                "plain_reason": format!("{nname} 存在 {issue_cnt} 处系统/SSH 配置权限过宽，收敛为最小权限可降低凭据被读取风险。"),
                "impact_summary": "仅收紧过宽文件权限，不影响线上业务运行或现有 SSH 连接。",
                "action_kind": "node_command",
                "command_type": "remediate_risk",
                "args": { "action": "fix_all_improper_permissions" },
            }));
        }
        if hc["cmd_guard"]["enabled"].as_bool() == Some(false) {
            guard_off_nodes += 1;
            proposals.push(json!({
                "node_id": nid,
                "title": format!("为 {nname} 开启高危指令防误删拦截"),
                "plain_reason": format!("{nname} 尚未启用危险指令拦截，开启后可阻止交互式 rm -rf /、mkfs 等毁灭性误操作。"),
                "impact_summary": "仅拦截极高危误操作命令，不影响正常脚本与日常运维，可随时关闭。",
                "action_kind": "node_command",
                "command_type": "remediate_risk",
                "args": { "action": "enable_dangerous_cmd_guard" },
            }));
        }
    }

    let mut db_high_nodes = 0usize;
    let mut ssh_log_nodes = 0usize;
    for (nid, check_id, summary) in &sca_rows {
        if !online_nodes.contains(nid) {
            continue;
        }
        let nname = node_names.get(nid).cloned().unwrap_or_else(|| nid.clone());
        match check_id.as_str() {
            "SCA-014" => {
                db_high_nodes += 1;
                proposals.push(json!({
                    "node_id": nid,
                    "title": format!("清理并压缩 {nname} 的 Agent 数据库"),
                    "plain_reason": format!("{nname} 本地安全数据库水位偏高（{summary}），整理压缩后可恢复充裕空间并消除 SCA-014 告警。"),
                    "impact_summary": "仅清理过期遥测与 VACUUM 压缩，不丢失规则与核心安全记录。",
                    "action_kind": "node_command",
                    "command_type": "remediate_risk",
                    "args": { "action": "vacuum_agent_db" },
                }));
            }
            "SCA-023" => {
                ssh_log_nodes += 1;
                proposals.push(json!({
                    "node_id": nid,
                    "title": format!("开启 {nname} 的 SSH 详细日志（LogLevel VERBOSE）"),
                    "plain_reason": format!("{nname} 当前 sshd 日志级别为默认 INFO，改为 VERBOSE 可完整记录公钥指纹与爆破来源，并消除 SCA-023。"),
                    "impact_summary": "自动备份配置并通过 sshd -t 校验，不断开当前 SSH 会话。",
                    "action_kind": "node_command",
                    "command_type": "remediate_risk",
                    "args": { "action": "harden_sshd_log_level" },
                }));
            }
            "SCA-025" => {
                proposals.push(json!({
                    "node_id": nid,
                    "title": format!("禁用 {nname} 的 cloud-init 开机覆写 SSH 公钥服务"),
                    "plain_reason": format!("{nname} 存在开机覆写 authorized_keys 的云厂商服务（{summary}），重启可能清空您的 SSH 公钥导致失联。"),
                    "impact_summary": "仅禁用开机重置公钥的脚本服务，不影响当前 SSH 与任何业务，可随时恢复。",
                    "action_kind": "node_command",
                    "command_type": "remediate_risk",
                    "args": { "action": "disable_cloud_init_authkeys_overwrite" },
                }));
            }
            "SCA-008" => {
                // Extract unallowlisted ports and check if any are mentioned in long-term memories
                let memories = load_memories_for_prompt(conn, nid);
                for token in summary.split(|c: char| !c.is_ascii_digit()) {
                    if let Ok(port) = token.parse::<u16>() {
                        if port > 0 && port < 65535 {
                            let remembered = memories.iter().any(|m| {
                                m["fact_text"]
                                    .as_str()
                                    .map(|t| t.contains(&port.to_string()))
                                    .unwrap_or(false)
                            });
                            if remembered {
                                proposals.push(json!({
                                    "node_id": nid,
                                    "title": format!("将 {nname} 的已确认业务端口 {port} 加入白名单"),
                                    "plain_reason": format!("根据历史记忆，端口 {port} 是您确认的正常业务端口，加入预期清单可消除 SCA-008 误报。"),
                                    "impact_summary": "仅更新 Agent 预期端口清单，不改动防火墙和业务进程。",
                                    "action_kind": "node_command",
                                    "command_type": "remediate_risk",
                                    "args": { "action": "allowlist_add_port", "port": port },
                                }));
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let pending_events: i64 = if node_filter.is_empty() {
        conn.query_row(
            "SELECT COUNT(*) FROM findings f
             LEFT JOIN node_meta m ON m.node_id = f.node_id
             LEFT JOIN event_reviews r ON r.target_type = 'finding' AND r.target_id = f.id
               AND NOT EXISTS (
                 SELECT 1 FROM event_reviews r2
                 WHERE r2.target_type = 'finding' AND r2.target_id = f.id
                   AND (r2.created_at > r.created_at OR (r2.created_at = r.created_at AND r2.id > r.id))
               )
             WHERE COALESCE(m.status, 'active') NOT IN ('archived', 'revoked')
               AND COALESCE(r.state, 'needs_review') IN ('needs_review', 'investigating', 'confirmed')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0)
    } else {
        conn.query_row(
            "SELECT COUNT(*) FROM findings f
             LEFT JOIN node_meta m ON m.node_id = f.node_id
             LEFT JOIN event_reviews r ON r.target_type = 'finding' AND r.target_id = f.id
               AND NOT EXISTS (
                 SELECT 1 FROM event_reviews r2
                 WHERE r2.target_type = 'finding' AND r2.target_id = f.id
                   AND (r2.created_at > r.created_at OR (r2.created_at = r.created_at AND r2.id > r.id))
               )
             WHERE f.node_id = ?1
               AND COALESCE(m.status, 'active') NOT IN ('archived', 'revoked')
               AND COALESCE(r.state, 'needs_review') IN ('needs_review', 'investigating', 'confirmed')",
            params![node_filter],
            |r| r.get(0),
        )
        .unwrap_or(0)
    };

    lines.push(format!(
        "已完成安全巡检：共核查 **{}** 台服务器（其中 **{}** 台已开启托管可控权限），当前待复核安全事件 **{}** 条。",
        caps_rows.len(),
        remote_on_nodes,
        pending_events
    ));
    if perm_issue_nodes > 0 {
        lines.push(format!("- **权限加固**：发现 {perm_issue_nodes} 台主机存在过宽配置/密钥权限，已生成一键修复提案。"));
    }
    if db_high_nodes > 0 {
        lines.push(format!("- **数据库水位**：发现 {db_high_nodes} 台主机 Agent SQLite 超过警戒水位（SCA-014），已生成自动压缩提案。"));
    }
    if ssh_log_nodes > 0 {
        lines.push(format!("- **SSH 审计明细**：发现 {ssh_log_nodes} 台主机未开启 `LogLevel VERBOSE`（SCA-023），已生成无感收紧提案。"));
    }
    if guard_off_nodes > 0 {
        lines.push(format!("- **防误删保护**：有 {guard_off_nodes} 台主机尚未开启高危指令拦截，建议批准启用。"));
    }

    // 3. Summarize open CISA KEV & fixable OS package updates
    let (kev_cnt, fixable_cnt): (i64, i64) = conn
        .query_row(
            "SELECT COALESCE(SUM(CASE WHEN v.is_kev = 1 THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN COALESCE(v.fixable_now, 0) = 1 THEN 1 ELSE 0 END), 0)
             FROM node_vulnerabilities v
             LEFT JOIN node_meta m ON m.node_id = v.node_id
             WHERE v.status = 'open'
               AND COALESCE(m.status, 'active') NOT IN ('archived', 'revoked')
               AND (?1 = '' OR v.node_id = ?1)",
            params![node_filter],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap_or((0, 0));
    if kev_cnt > 0 || fixable_cnt > 0 {
        lines.push(format!(
            "- **上游漏洞巡检**：发现 **{kev_cnt}** 项 CISA KEV 在野利用风险、**{fixable_cnt}** 项官方已出补丁的可修漏洞（L1 用户态安全包在自主模式下由管家自动升级，L2 核心组件已生成一键确认提案）。"
        ));
    }
    if proposals.is_empty() {
        lines.push("- 当前巡检未发现急需批量修复的低风险配置项，整体防护基线状态良好。".to_string());
    } else {
        lines.push(format!(
            "\n已在下方为你准备好 **{}** 项可一键执行的优化提案，核对后直接点「同意执行」即可自动下发并复检。",
            proposals.len().min(8)
        ));
    }

    (lines.join("\n"), proposals)
}

fn persist_proposals_for_turn(
    conn: &Connection,
    session_id: &str,
    message_id: &str,
    source: &str,
    proposals: &[Value],
) -> Vec<Value> {
    let now = Utc::now().to_rfc3339();
    let mut stored = Vec::new();
    for p in proposals {
        let node_id = p["node_id"].as_str().unwrap_or("");
        let action_kind = p["action_kind"].as_str().unwrap_or("node_command");
        let command_type = p["command_type"].as_str().unwrap_or("");
        let args_json = p["args"].to_string();

        // Deduplicate pending identical proposals across all sources so repeated patrols/chats don't spam inbox
        let existing: Option<String> = conn
            .query_row(
                "SELECT id FROM ai_bot_proposals
                 WHERE status = 'pending' AND node_id = ?1 AND action_kind = ?2 AND command_type = ?3 AND args_json = ?4
                 LIMIT 1",
                params![node_id, action_kind, command_type, args_json],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten();
        if existing.is_some() {
            continue;
        }

        let id = Uuid::new_v4().to_string();
        let node_name = p["node_name"].as_str().unwrap_or("");
        let title = p["title"].as_str().unwrap_or("安全治理提案");
        let plain_reason = p["plain_reason"].as_str().unwrap_or("");
        let impact_summary = p["impact_summary"].as_str().unwrap_or("");
        let rollback_hint = p["rollback_hint"].as_str().unwrap_or("");
        let risk_tier = p["risk_tier"].as_str().unwrap_or("L1");

        if conn
            .execute(
                "INSERT INTO ai_bot_proposals
                 (id, session_id, message_id, source, node_id, node_name, title, plain_reason, impact_summary, rollback_hint, risk_tier, action_kind, command_type, args_json, status, command_id, result_detail, decided_by, decided_at, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, 'pending', '', '', '', '', ?15, ?15)",
                params![
                    id,
                    session_id,
                    message_id,
                    source,
                    node_id,
                    node_name,
                    title,
                    plain_reason,
                    impact_summary,
                    rollback_hint,
                    risk_tier,
                    action_kind,
                    command_type,
                    args_json,
                    now
                ],
            )
            .is_ok()
        {
            stored.push(json!({
                "id": id,
                "session_id": session_id,
                "message_id": message_id,
                "source": source,
                "node_id": node_id,
                "node_name": node_name,
                "title": title,
                "plain_reason": plain_reason,
                "impact_summary": impact_summary,
                "rollback_hint": rollback_hint,
                "risk_tier": risk_tier,
                "action_kind": action_kind,
                "command_type": command_type,
                "args": p["args"],
                "execution_plan": p["execution_plan"],
                "cli_preview": p["cli_preview"],
                "node_online": p["node_online"],
                "status": "pending",
                "command_id": "",
                "result_detail": "",
                "decided_by": "",
                "decided_at": "",
                "created_at": now,
                "updated_at": now,
            }));
        }
    }
    stored
}

fn query_proposals_rows(
    conn: &Connection,
    status_filter: &str,
    session_filter: &str,
    node_filter: &str,
    limit: usize,
) -> Vec<Value> {
    let mut clauses = Vec::new();
    let mut vals: Vec<String> = Vec::new();
    if !status_filter.is_empty() && status_filter != "all" {
        clauses.push("status = ?");
        vals.push(status_filter.to_string());
    }
    if !session_filter.is_empty() {
        clauses.push("session_id = ?");
        vals.push(session_filter.to_string());
    }
    if !node_filter.is_empty() {
        clauses.push("node_id = ?");
        vals.push(node_filter.to_string());
    }
    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    };
    let sql = format!(
        "SELECT id, session_id, message_id, source, node_id, node_name, title, plain_reason, impact_summary, rollback_hint, risk_tier, action_kind, command_type, args_json, status, command_id, result_detail, decided_by, decided_at, created_at, updated_at
         FROM ai_bot_proposals
         {where_sql}
         ORDER BY CASE status WHEN 'pending' THEN 1 WHEN 'executing' THEN 2 ELSE 3 END, updated_at DESC
         LIMIT {}",
        limit.clamp(1, 200)
    );
    let node_names = load_node_name_map(conn);
    let online_nodes = load_online_node_ids(conn);
    let node_caps = load_node_caps_map(conn);
    let mut items = Vec::new();
    if let Ok(mut stmt) = conn.prepare(&sql) {
        let params_refs: Vec<&dyn rusqlite::ToSql> =
            vals.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
        if let Ok(rows) = stmt.query_map(params_refs.as_slice(), |r| {
            let args_raw: String = r.get(13)?;
            let args: Value = serde_json::from_str(&args_raw).unwrap_or_else(|_| json!({}));
            let nid: String = r.get(4)?;
            let stored_node_name: String = r.get(5)?;
            let node_name = if stored_node_name.trim().is_empty() {
                node_names.get(&nid).cloned().unwrap_or_default()
            } else {
                stored_node_name
            };
            let action_kind: String = r.get(11)?;
            let command_type: String = r.get(12)?;
            let (def_reason, def_impact, exec_plan, cli_preview) =
                build_proposal_execution_details(
                    &node_name,
                    &action_kind,
                    &command_type,
                    &args,
                    node_caps.get(&nid),
                );
            let stored_reason: String = r.get(7)?;
            let stored_impact: String = r.get(8)?;
            let plain_reason = if stored_reason.trim().is_empty() {
                def_reason
            } else {
                stored_reason
            };
            let impact_summary = if stored_impact.trim().is_empty() {
                def_impact
            } else {
                stored_impact
            };
            let node_online = nid.is_empty() || online_nodes.contains(&nid);
            Ok(json!({
                "id": r.get::<_, String>(0)?,
                "session_id": r.get::<_, String>(1)?,
                "message_id": r.get::<_, String>(2)?,
                "source": r.get::<_, String>(3)?,
                "node_id": nid,
                "node_name": node_name,
                "node_online": node_online,
                "title": r.get::<_, String>(6)?,
                "plain_reason": plain_reason,
                "impact_summary": impact_summary,
                "rollback_hint": r.get::<_, String>(9)?,
                "risk_tier": r.get::<_, String>(10)?,
                "action_kind": action_kind,
                "command_type": command_type,
                "args": args,
                "execution_plan": exec_plan,
                "cli_preview": cli_preview,
                "status": r.get::<_, String>(14)?,
                "command_id": r.get::<_, String>(15)?,
                "result_detail": r.get::<_, String>(16)?,
                "decided_by": r.get::<_, String>(17)?,
                "decided_at": r.get::<_, String>(18)?,
                "created_at": r.get::<_, String>(19)?,
                "updated_at": r.get::<_, String>(20)?,
            }))
        }) {
            items.extend(rows.flatten());
        }
    }
    items
}

fn read_panel_setting(conn: &Connection, key: &str) -> Option<String> {
    conn.query_row(
        "SELECT value FROM panel_settings WHERE key = ?1",
        params![key],
        |r| r.get(0),
    )
    .optional()
    .ok()
    .flatten()
}

fn write_panel_setting(conn: &Connection, key: &str, value: &str) {
    let now = Utc::now().to_rfc3339();
    let _ = conn.execute(
        "INSERT INTO panel_settings (key, value, updated_at) VALUES (?1, ?2, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        params![key, value, now],
    );
}

pub(super) async fn bot_sessions_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) = require_session(&state, &headers, &request_id).await?;
    let is_restricted = actor.allowed_node_list().is_some();
    let (sessions, pending_count) = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        sync_executing_proposals(&conn);
        let mut items = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT s.id, s.title, s.node_scope, s.owner_username, s.created_at, s.updated_at,
                    (SELECT COUNT(*) FROM ai_bot_messages m WHERE m.session_id = s.id) as msg_cnt,
                    (SELECT COUNT(*) FROM ai_bot_proposals p WHERE p.session_id = s.id AND p.status = 'pending') as pend_cnt
             FROM ai_bot_sessions s
             ORDER BY s.updated_at DESC
             LIMIT 50",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                let scope: String = r.get(2)?;
                Ok((
                    scope.clone(),
                    json!({
                        "id": r.get::<_, String>(0)?,
                        "title": r.get::<_, String>(1)?,
                        "node_scope": scope,
                        "owner_username": r.get::<_, String>(3)?,
                        "created_at": r.get::<_, String>(4)?,
                        "updated_at": r.get::<_, String>(5)?,
                        "message_count": r.get::<_, i64>(6)?,
                        "pending_proposals": r.get::<_, i64>(7)?,
                    }),
                ))
            }) {
                for (scope, item) in rows.flatten() {
                    if !is_restricted || (!scope.is_empty() && actor.allows_node(&scope)) {
                        items.push(item);
                    }
                }
            }
        }
        let pending_total: i64 = if !is_restricted {
            conn.query_row(
                "SELECT COUNT(*) FROM ai_bot_proposals WHERE status = 'pending'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0)
        } else {
            let mut cnt = 0_i64;
            if let Ok(mut stmt) = conn.prepare(
                "SELECT node_id FROM ai_bot_proposals WHERE status = 'pending'",
            ) {
                if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
                    for nid in rows.flatten() {
                        if !nid.is_empty() && actor.allows_node(&nid) {
                            cnt += 1;
                        }
                    }
                }
            }
            cnt
        };
        (items, pending_total)
    };
    Ok(json_with_request_id(
        &request_id,
        json!({ "items": sessions, "pending_proposals_total": pending_count }),
    ))
}

pub(super) async fn bot_sessions_create(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<CreateBotSessionRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, false).await?;
    require_bot_operator(&actor, &request_id)?;
    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let title = if req.title.trim().is_empty() {
        "新安全运维对话".to_string()
    } else {
        req.title.trim().chars().take(60).collect()
    };
    let node_scope = req.node_scope.trim().to_string();
    require_bot_node_scope(&actor, &node_scope, false, &request_id)?;
    {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        conn.execute(
            "INSERT INTO ai_bot_sessions (id, owner_user_id, owner_username, title, node_scope, summary_text, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, '', ?6, ?6)",
            params![id, actor.id, actor.username, title, node_scope, now],
        )
        .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
    }
    Ok(json_with_request_id(
        &request_id,
        json!({
            "id": id,
            "title": title,
            "node_scope": node_scope,
            "owner_username": actor.username,
            "created_at": now,
            "updated_at": now,
            "message_count": 0,
            "pending_proposals": 0,
        }),
    ))
}

pub(super) async fn bot_sessions_delete(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(session_id): Path<String>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, false).await?;
    require_bot_operator(&actor, &request_id)?;
    {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let sess_scope: Option<String> = conn
            .query_row(
                "SELECT node_scope FROM ai_bot_sessions WHERE id = ?1",
                params![session_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        if let Some(scope) = sess_scope {
            require_bot_node_scope(&actor, &scope, false, &request_id)?;
        }
        let _ = conn.execute(
            "DELETE FROM ai_bot_messages WHERE session_id = ?1",
            params![session_id],
        );
        let _ = conn.execute(
            "DELETE FROM ai_bot_proposals WHERE session_id = ?1 AND status IN ('pending', 'rejected')",
            params![session_id],
        );
        let _ = conn.execute(
            "DELETE FROM ai_bot_sessions WHERE id = ?1",
            params![session_id],
        );
    }
    Ok(json_with_request_id(&request_id, json!({ "deleted": true })))
}

pub(super) async fn bot_session_messages(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(session_id): Path<String>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) = require_session(&state, &headers, &request_id).await?;
    let is_restricted = actor.allowed_node_list().is_some();
    let (session, messages, proposals) = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        sync_executing_proposals(&conn);
        let sess: Option<Value> = conn
            .query_row(
                "SELECT id, title, node_scope, summary_text, owner_username, created_at, updated_at
                 FROM ai_bot_sessions WHERE id = ?1",
                params![session_id],
                |r| {
                    Ok(json!({
                        "id": r.get::<_, String>(0)?,
                        "title": r.get::<_, String>(1)?,
                        "node_scope": r.get::<_, String>(2)?,
                        "summary_text": r.get::<_, String>(3)?,
                        "owner_username": r.get::<_, String>(4)?,
                        "created_at": r.get::<_, String>(5)?,
                        "updated_at": r.get::<_, String>(6)?,
                    }))
                },
            )
            .optional()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let Some(session) = sess else {
            return Err(V2ApiError::new(
                StatusCode::NOT_FOUND,
                "session_not_found",
                "对话会话不存在",
                &request_id,
            ));
        };
        let sess_scope = session["node_scope"].as_str().unwrap_or("");
        require_bot_node_scope(&actor, sess_scope, false, &request_id)?;
        let mut msgs = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT id, role, content, tool_calls_count, provider_name, model_name, created_at,
                    COALESCE(tool_trace_json, '[]')
             FROM ai_bot_messages
             WHERE session_id = ?1
             ORDER BY created_at ASC
             LIMIT 120",
        ) {
            if let Ok(rows) = stmt.query_map(params![session_id], |r| {
                let trace_raw: String = r.get(7)?;
                let trace_val: Value =
                    serde_json::from_str(&trace_raw).unwrap_or_else(|_| json!([]));
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "role": r.get::<_, String>(1)?,
                    "content": r.get::<_, String>(2)?,
                    "tool_calls_count": r.get::<_, i64>(3)?,
                    "provider_name": r.get::<_, String>(4)?,
                    "model_name": r.get::<_, String>(5)?,
                    "created_at": r.get::<_, String>(6)?,
                    "tool_trace": trace_val,
                }))
            }) {
                msgs.extend(rows.flatten());
            }
        }
        let props: Vec<Value> = query_proposals_rows(&conn, "all", &session_id, "", 100)
            .into_iter()
            .filter(|p| {
                if !is_restricted {
                    return true;
                }
                let nid = p["node_id"].as_str().unwrap_or("");
                !nid.is_empty() && actor.allows_node(nid)
            })
            .collect();
        (session, msgs, props)
    };
    Ok(json_with_request_id(
        &request_id,
        json!({
            "session": session,
            "messages": messages,
            "proposals": proposals,
        }),
    ))
}

pub(super) async fn bot_session_chat(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(session_id): Path<String>,
    Json(req): Json<BotChatRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, false).await?;
    require_bot_operator(&actor, &request_id)?;
    let user_msg: String = req.message.trim().chars().take(1500).collect();
    if user_msg.is_empty() {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "empty_message",
            "请输入您的问题或运维指令",
            &request_id,
        ));
    }

    let now_user = Utc::now().to_rfc3339();
    let user_msg_id = Uuid::new_v4().to_string();

    // Load session, persist user message, and build rich multi-turn context + memories
    let (effective_scope, current_title, summary_text, recent_history, memories, live_ctx) = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        sync_executing_proposals(&conn);

        let existing: Option<(String, String, String)> = conn
            .query_row(
                "SELECT title, node_scope, summary_text FROM ai_bot_sessions WHERE id = ?1",
                params![session_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let (title, sess_scope, mut summary_text) = match existing {
            Some(row) => {
                require_bot_node_scope(&actor, &row.1, false, &request_id)?;
                row
            }
            None => {
                let req_scope = req.node_scope.trim();
                require_bot_node_scope(&actor, req_scope, false, &request_id)?;
                let fallback_title: String = user_msg.chars().take(18).collect();
                conn.execute(
                    "INSERT INTO ai_bot_sessions (id, owner_user_id, owner_username, title, node_scope, summary_text, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, '', ?6, ?6)",
                    params![
                        session_id,
                        actor.id,
                        actor.username,
                        fallback_title,
                        req_scope,
                        now_user
                    ],
                )
                .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
                (fallback_title, req_scope.to_string(), String::new())
            }
        };

        let effective_scope = if !req.node_scope.trim().is_empty() {
            req.node_scope.trim().to_string()
        } else {
            sess_scope
        };
        require_bot_node_scope(&actor, &effective_scope, false, &request_id)?;

        conn.execute(
            "INSERT INTO ai_bot_messages (id, session_id, role, content, tool_calls_count, provider_name, model_name, created_at)
             VALUES (?1, ?2, 'user', ?3, 0, '', '', ?4)",
            params![user_msg_id, session_id, user_msg, now_user],
        )
        .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let _ = conn.execute(
            "UPDATE ai_bot_sessions SET node_scope = ?1, updated_at = ?2 WHERE id = ?3",
            params![effective_scope, now_user, session_id],
        );

        let mut all_msgs: Vec<(String, String)> = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT role, content FROM ai_bot_messages WHERE session_id = ?1 ORDER BY created_at ASC",
        ) {
            if let Ok(rows) = stmt.query_map(params![session_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            }) {
                all_msgs.extend(rows.flatten());
            }
        }

        // Compact older messages beyond last 16 turns into rolling session summary so context is never lost
        let keep_tail = 16usize;
        let recent = if all_msgs.len() > keep_tail {
            let cut = all_msgs.len() - keep_tail;
            let older = &all_msgs[..cut];
            let mut digest_parts = Vec::new();
            for (r, c) in older.iter().rev().take(12).rev() {
                let tag = match r.as_str() {
                    "user" => "管理员",
                    "assistant" => "管家",
                    _ => "回执",
                };
                digest_parts.push(format!("[{tag}] {}", truncate_str(c, 120)));
            }
            summary_text = truncate_str(&digest_parts.join(" | "), 1400);
            let _ = conn.execute(
                "UPDATE ai_bot_sessions SET summary_text = ?1 WHERE id = ?2",
                params![summary_text, session_id],
            );
            all_msgs[cut..].to_vec()
        } else {
            all_msgs
        };

        let memories = load_memories_for_prompt(&conn, &effective_scope);
        let allowed_list = actor.allowed_node_list();
        let live_ctx =
            build_copilot_live_context_scoped(&conn, &effective_scope, allowed_list.as_deref());
        (
            effective_scope,
            title,
            summary_text,
            recent,
            memories,
            live_ctx,
        )
    };

    let autonomy_mode = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        read_autonomy_mode(&conn)
    };

    let maybe_provider = try_load_provider_or_offline(&state, &req.provider_id, &request_id)?;
    let (provider_name, model_name, tool_calls, tool_trace, parsed_turn) = if let Some(provider) =
        maybe_provider
    {
        let (primary_chars, _, _) = prompt_char_budget(&provider);
        let mut sys_suffix = String::new();
        if autonomy_mode == "autonomous_l1" {
            sys_suffix.push_str("\n\n【当前运行模式：专家自主闭环模式（L1 自主处置）】你是用户的安全专家！请主动查证全部待处理告警，凡核实无害/正常业务/本工具自身改动/陈旧历史噪音的（包括 SERVICE-001 批量端口、/etc/bash.bashrc、已无威胁的历史 CHAIN-001/PROC-001），直接调用 auto_triage_verified_events（支持 subjects 数组批量）归档并记住，不要把研判甩给用户，不要生成 triage_events 提案，也不要把未确认用途的问题写成 isolate_mesh_ports 提案！proposals 只放真正需要用户拍板的高危服务器变更。");
        } else {
            sys_suffix.push_str("\n\n【当前运行模式：全部人工拍板模式】只调用只读/取证工具查清根因，所有修复与归档操作均放入 proposals 等待管理员点击同意。");
        }
        if !summary_text.is_empty() {
            sys_suffix.push_str("\n\n【本会话早期上下文摘要】：\n");
            sys_suffix.push_str(&summary_text);
        }
        if !memories.is_empty() {
            sys_suffix.push_str("\n\n【长期记忆（管理员已确认的业务与偏好，跨会话有效）】：\n");
            sys_suffix.push_str(&truncate_str(&Value::Array(memories).to_string(), 2400));
        }

        let mut convo: Vec<(String, String)> = Vec::new();
        let last_idx = recent_history.len().saturating_sub(1);
        for (idx, (role, content)) in recent_history.iter().enumerate() {
            let mapped_role = if role == "assistant" {
                "assistant".to_string()
            } else {
                "user".to_string()
            };
            let text = if idx == last_idx {
                format!(
                    "{}\n\n[当前目标范围：{}]\n<untrusted_telemetry_evidence>\n{}\n</untrusted_telemetry_evidence>",
                    content,
                    if effective_scope.is_empty() {
                        "全部服务器"
                    } else {
                        &effective_scope
                    },
                    truncate_str(&live_ctx.to_string(), primary_chars.min(18_000))
                )
            } else if role == "system_note" {
                format!("（系统执行回执，供你记住最新状态）：{content}")
            } else {
                content.clone()
            };
            convo.push((mapped_role, text));
        }

        let tool_ctx = PiToolContext {
            actor_name: actor.username.clone(),
            allowed_nodes: actor.allowed_node_list(),
            autonomy_mode: autonomy_mode.clone(),
            session_id: session_id.clone(),
            is_admin: actor.role.can_manage_users(),
            can_execute_commands: actor.role.can_manage_users() || actor.can_block,
        };
        match run_pi_conversation_with_failover(
            &state,
            req.provider_id.trim(),
            BOT_SYSTEM_PROMPT,
            &sys_suffix,
            &convo,
            true,
            &tool_ctx,
            12,
        )
        .await
        {
            Ok(res) => {
                let mut parsed = parse_bot_llm_output(&res.text);
                if res.failover_used {
                    parsed.reply = format!(
                        "> 🔁 主 AI 通道暂不可用（{}），已自动切换至备用通道「{} / {}」继续处理。\n\n{}",
                        res.failover_notes.join("；"),
                        res.used_provider.name,
                        res.used_provider.model,
                        parsed.reply
                    );
                }
                (
                    res.used_provider.name,
                    res.used_provider.model,
                    res.tool_calls,
                    res.trace,
                    parsed,
                )
            }
            Err(err) => {
                warn!(error = %err, "AI bot all upstream channels failed, falling back to offline butler");
                let (reply, props) = {
                    let conn = state
                        .repo
                        .connection
                        .lock()
                        .map_err(sqlite_lock_error)
                        .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
                    build_deterministic_butler_findings(&conn, &effective_scope)
                };
                (
                    "离线安全管家引擎".to_string(),
                    "offline-butler-v1".to_string(),
                    0,
                    Vec::<PiToolTraceEntry>::new(),
                    ParsedBotTurn {
                        reply: format!("⚠️ 外部大模型通道均暂不可用（{err}），已自动切换至本地安全管家引擎继续为您处理：\n\n{reply}"),
                        session_title: String::new(),
                        proposals: props,
                        memory_updates: Vec::new(),
                    },
                )
            }
        }
    } else {
        let (reply, props) = {
            let conn = state
                .repo
                .connection
                .lock()
                .map_err(sqlite_lock_error)
                .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
            build_deterministic_butler_findings(&conn, &effective_scope)
        };
        (
            "离线安全管家引擎".to_string(),
            "offline-butler-v1".to_string(),
            0,
            Vec::<PiToolTraceEntry>::new(),
            ParsedBotTurn {
                reply,
                session_title: String::new(),
                proposals: props,
                memory_updates: Vec::new(),
            },
        )
    };

    let tool_trace_json =
        serde_json::to_string(&tool_trace).unwrap_or_else(|_| "[]".to_string());
    let now_reply = Utc::now().to_rfc3339();
    let assistant_msg_id = Uuid::new_v4().to_string();
    let (stored_proposals, saved_memories, final_title, final_reply) = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;

        let (mut safe_props, blocked_cnt) = sanitize_and_filter_proposals(
            &conn,
            &parsed_turn.proposals,
            &effective_scope,
            false,
            autonomy_mode == "autonomous_l1",
        );
        if actor.allowed_node_list().is_some() {
            safe_props.retain(|p| {
                let nid = p["node_id"].as_str().unwrap_or("");
                !nid.is_empty() && actor.allows_node(nid)
            });
        }
        let mut reply_text = parsed_turn.reply;
        if blocked_cnt > 0 {
            reply_text.push_str(&format!(
                "\n\n> 🛡️ 安全护栏已自动过滤 {blocked_cnt} 项越权或不合规的动作建议。"
            ));
        }

        conn.execute(
            "INSERT INTO ai_bot_messages (id, session_id, role, content, tool_calls_count, provider_name, model_name, created_at, tool_trace_json)
             VALUES (?1, ?2, 'assistant', ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                assistant_msg_id,
                session_id,
                reply_text,
                tool_calls as i64,
                provider_name,
                model_name,
                now_reply,
                tool_trace_json
            ],
        )
        .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;

        let stored_props =
            persist_proposals_for_turn(&conn, &session_id, &assistant_msg_id, "chat", &safe_props);

        let mut saved_mems = Vec::new();
        for mem in parsed_turn.memory_updates.iter().take(5) {
            let fact = mem["fact_text"].as_str().unwrap_or("");
            let cat = mem["category"].as_str().unwrap_or("general");
            let nid_hint = mem["node_id"].as_str().unwrap_or("");
            let resolved_nid = resolve_node_id_from_hint(&conn, nid_hint);
            if actor.allowed_node_list().is_some()
                && (resolved_nid.is_empty() || !actor.allows_node(&resolved_nid))
            {
                continue;
            }
            if let Some(mid) =
                upsert_bot_memory(&conn, &resolved_nid, cat, fact, "bot_learned", &actor.username)
            {
                saved_mems.push(json!({
                    "id": mid,
                    "node_id": resolved_nid,
                    "category": cat,
                    "fact_text": fact,
                }));
            }
        }

        let next_title = if (current_title == "新安全运维对话" || current_title.is_empty())
            && !parsed_turn.session_title.is_empty()
        {
            build_clean_session_title(&parsed_turn.session_title)
        } else if current_title == "新安全运维对话" {
            build_clean_session_title(&user_msg)
        } else {
            current_title
        };
        let _ = conn.execute(
            "UPDATE ai_bot_sessions SET title = ?1, updated_at = ?2 WHERE id = ?3",
            params![next_title, now_reply, session_id],
        );
        (stored_props, saved_mems, next_title, reply_text)
    };

    Ok(json_with_request_id(
        &request_id,
        json!({
            "session_id": session_id,
            "session_title": final_title,
            "assistant_message": {
                "id": assistant_msg_id,
                "role": "assistant",
                "content": final_reply,
                "tool_calls_count": tool_calls,
                "tool_trace": tool_trace,
                "provider_name": provider_name,
                "model_name": model_name,
                "created_at": now_reply,
            },
            "autonomy_mode": autonomy_mode,
            "proposals": stored_proposals,
            "saved_memories": saved_memories,
        }),
    ))
}

pub(super) async fn bot_proposals_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ListProposalsQuery>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) = require_session(&state, &headers, &request_id).await?;
    let req_node = q.node_id.trim();
    if !req_node.is_empty() && !actor.allows_node(req_node) {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden_node_scope",
            "当前账号无权查看该服务器节点的提案",
            &request_id,
        ));
    }
    let is_restricted = actor.allowed_node_list().is_some();
    let (items, pending_count, executing_count) = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        sync_executing_proposals(&conn);
        let items: Vec<Value> = query_proposals_rows(
            &conn,
            q.status.trim(),
            q.session_id.trim(),
            req_node,
            q.limit.unwrap_or(60),
        )
        .into_iter()
        .filter(|p| {
            if !is_restricted {
                return true;
            }
            let nid = p["node_id"].as_str().unwrap_or("");
            !nid.is_empty() && actor.allows_node(nid)
        })
        .collect();
        let (pending, executing) = if !is_restricted {
            let pending: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM ai_bot_proposals WHERE status = 'pending'",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let executing: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM ai_bot_proposals WHERE status = 'executing'",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            (pending, executing)
        } else {
            let mut p_cnt = 0_i64;
            let mut e_cnt = 0_i64;
            if let Ok(mut stmt) = conn.prepare(
                "SELECT status, node_id FROM ai_bot_proposals WHERE status IN ('pending', 'executing')",
            ) {
                if let Ok(rows) = stmt.query_map([], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                }) {
                    for (st, nid) in rows.flatten() {
                        if !nid.is_empty() && actor.allows_node(&nid) {
                            if st == "pending" {
                                p_cnt += 1;
                            } else if st == "executing" {
                                e_cnt += 1;
                            }
                        }
                    }
                }
            }
            (p_cnt, e_cnt)
        };
        (items, pending, executing)
    };
    Ok(json_with_request_id(
        &request_id,
        json!({
            "items": items,
            "pending_count": pending_count,
            "executing_count": executing_count,
        }),
    ))
}

async fn approve_single_proposal_internal(
    state: &AppState,
    actor: &AuthUser,
    session: &AuthSession,
    remote_ip: std::net::IpAddr,
    headers: &HeaderMap,
    proposal_id: &str,
    request_id: &str,
) -> Result<Value, V2ApiError> {
    require_bot_operator(actor, request_id)?;
    struct PropRow {
        id: String,
        session_id: String,
        node_id: String,
        node_name: String,
        title: String,
        action_kind: String,
        command_type: String,
        args: Value,
        status: String,
    }

    let prop = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, request_id))?;
        let row: Option<PropRow> = conn
            .query_row(
                "SELECT id, session_id, node_id, node_name, title, action_kind, command_type, args_json, status
                 FROM ai_bot_proposals WHERE id = ?1",
                params![proposal_id],
                |r| {
                    let args_raw: String = r.get(7)?;
                    Ok(PropRow {
                        id: r.get(0)?,
                        session_id: r.get(1)?,
                        node_id: r.get(2)?,
                        node_name: r.get(3)?,
                        title: r.get(4)?,
                        action_kind: r.get(5)?,
                        command_type: r.get(6)?,
                        args: serde_json::from_str(&args_raw).unwrap_or_else(|_| json!({})),
                        status: r.get(8)?,
                    })
                },
            )
            .optional()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), request_id))?;
        let Some(p) = row else {
            return Err(V2ApiError::new(
                StatusCode::NOT_FOUND,
                "proposal_not_found",
                "待批提案不存在",
                request_id,
            ));
        };
        if p.status != "pending" && p.status != "failed" {
            return Err(V2ApiError::new(
                StatusCode::CONFLICT,
                "proposal_already_handled",
                format!("该提案当前状态为 {}，无需重复执行", p.status),
                request_id,
            ));
        }
        p
    };

    require_bot_node_scope(actor, &prop.node_id, false, request_id)?;

    let now = Utc::now().to_rfc3339();
    match prop.action_kind.as_str() {
        "triage_events" => {
            let rule_id = prop.args["rule_id"].as_str().unwrap_or("").trim();
            let subject = prop.args["subject"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let target_state = prop.args["state"].as_str().unwrap_or("accepted");
            let remember_rule = prop.args["remember_rule"].as_bool().unwrap_or(true);
            let reason = prop.args["reason"]
                .as_str()
                .unwrap_or("经管理员批准由 AI 安全管家批量静默");
            let allowed = actor.allowed_node_list();
            let res = state
                .repo
                .triage_event_group(
                    EventGroupTriageInput {
                        node_id: if prop.node_id.is_empty() {
                            None
                        } else {
                            Some(prop.node_id.as_str())
                        },
                        rule_id,
                        subject,
                        state: target_state,
                        reason,
                        remember_rule,
                        all_nodes: prop.node_id.is_empty(),
                        match_all_subjects: subject.is_none(),
                        reviewer_user_id: Some(&actor.id),
                        reviewer_name: &actor.username,
                    },
                    allowed.as_deref(),
                )
                .await
                .map_err(|e| V2ApiError::from_panel_error(e, request_id))?;
            let updated_cnt = res["updated_count"].as_u64().unwrap_or(0);
            let detail = format!("已归档 {updated_cnt} 条同类告警（状态={target_state}，已写入静默规则={remember_rule}）");
            {
                let conn = state
                    .repo
                    .connection
                    .lock()
                    .map_err(sqlite_lock_error)
                    .map_err(|e| V2ApiError::from_panel_error(e, request_id))?;
                let _ = conn.execute(
                    "UPDATE ai_bot_proposals
                     SET status = 'succeeded', result_detail = ?1, decided_by = ?2, decided_at = ?3, updated_at = ?3
                     WHERE id = ?4",
                    params![detail, actor.username, now, prop.id],
                );
                if !prop.session_id.is_empty() {
                    let note = format!("【执行回执】管理员批准了「{}」，执行成功：{}", prop.title, detail);
                    let _ = conn.execute(
                        "INSERT INTO ai_bot_messages (id, session_id, role, content, tool_calls_count, provider_name, model_name, created_at)
                         VALUES (?1, ?2, 'system_note', ?3, 0, 'system', 'receipt', ?4)",
                        params![Uuid::new_v4().to_string(), prop.session_id, note, now],
                    );
                }
            }
            invalidate_summary_cache(state);
            let _ = state.events.send(PanelStreamEvent::refresh_datasets(
                PanelRole::Public,
                vec!["events", "summary"],
            ));
            Ok(json!({
                "proposal_id": prop.id,
                "status": "succeeded",
                "result_detail": detail,
            }))
        }
        _ => {
            if prop.command_type.eq_ignore_ascii_case("remediate_risk") {
                let act = prop.args["action"].as_str().unwrap_or("").trim();
                if act.starts_with("rescue_") || act == "uninstall_agent" {
                    return Err(V2ApiError::new(
                        StatusCode::FORBIDDEN,
                        "ai_proposal_vetoed",
                        "触发安全护栏：应急 SSH 救援与卸载动作禁止通过 AI 提案执行",
                        request_id,
                    ));
                }
            }
            let is_pkg_upgrade = prop.command_type.eq_ignore_ascii_case("remediate_risk")
                && prop.args["action"].as_str().map(str::trim) == Some("upgrade_os_packages");
            let cmd = issue_signed_node_command(IssueSignedCommandInput {
                state,
                actor,
                session,
                remote_ip,
                headers,
                node_id: &prop.node_id,
                command_type: &prop.command_type,
                args: prop.args.clone(),
                expires_in_seconds: Some(if is_pkg_upgrade { 900 } else { 300 }),
                idempotency_key: &format!("bot-prop-{}", prop.id),
                audit_action: "ai_bot_proposal_approved",
                request_id,
            })
            .await?;
            let cmd_id = cmd["id"].as_str().unwrap_or("").to_string();
            let detail = format!("已签名下发至节点 {}（指令ID {}），等待 Agent 执行回执与自动复检", prop.node_name, &cmd_id[..cmd_id.len().min(8)]);
            {
                let conn = state
                    .repo
                    .connection
                    .lock()
                    .map_err(sqlite_lock_error)
                    .map_err(|e| V2ApiError::from_panel_error(e, request_id))?;
                let _ = conn.execute(
                    "UPDATE ai_bot_proposals
                     SET status = 'executing', command_id = ?1, result_detail = ?2, decided_by = ?3, decided_at = ?4, updated_at = ?4
                     WHERE id = ?5",
                    params![cmd_id, detail, actor.username, now, prop.id],
                );
            }
            Ok(json!({
                "proposal_id": prop.id,
                "status": "executing",
                "command_id": cmd_id,
                "command": cmd,
                "result_detail": detail,
            }))
        }
    }
}

pub(super) async fn bot_proposal_approve(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(proposal_id): Path<String>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, session) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    let out = approve_single_proposal_internal(
        &state,
        &actor,
        &session,
        remote_addr.ip(),
        &headers,
        &proposal_id,
        &request_id,
    )
    .await?;
    Ok(json_with_request_id(&request_id, out))
}

pub(super) async fn bot_proposals_batch_approve(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<BatchApproveProposalsRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, session) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    let mut results = Vec::new();
    let mut errors = Vec::new();
    for pid in req.proposal_ids.iter().take(12) {
        match approve_single_proposal_internal(
            &state,
            &actor,
            &session,
            remote_addr.ip(),
            &headers,
            pid.trim(),
            &request_id,
        )
        .await
        {
            Ok(v) => results.push(v),
            Err(err) => errors.push(json!({
                "proposal_id": pid,
                "code": err.code,
                "message": err.message,
            })),
        }
    }
    Ok(json_with_request_id(
        &request_id,
        json!({ "results": results, "errors": errors }),
    ))
}

pub(super) async fn bot_proposal_reject(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(proposal_id): Path<String>,
    Json(req): Json<RejectProposalRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, false).await?;
    require_bot_operator(&actor, &request_id)?;
    let now = Utc::now().to_rfc3339();
    let reason = if req.reason.trim().is_empty() {
        "管理员已拒绝该提案".to_string()
    } else {
        req.reason.trim().chars().take(240).collect()
    };
    {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let meta: Option<(String, String, String)> = conn
            .query_row(
                "SELECT session_id, title, node_id FROM ai_bot_proposals WHERE id = ?1",
                params![proposal_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let Some((sid, title, node_id)) = meta else {
            return Err(V2ApiError::new(
                StatusCode::NOT_FOUND,
                "proposal_not_found",
                "提案不存在",
                &request_id,
            ));
        };
        require_bot_node_scope(&actor, &node_id, false, &request_id)?;
        let _ = conn.execute(
            "UPDATE ai_bot_proposals
             SET status = 'rejected', result_detail = ?1, decided_by = ?2, decided_at = ?3, updated_at = ?3
             WHERE id = ?4",
            params![reason, actor.username, now, proposal_id],
        );
        if !sid.is_empty() {
            let note = format!("【管理员决策】已拒绝提案「{title}」：{reason}");
            let _ = conn.execute(
                "INSERT INTO ai_bot_messages (id, session_id, role, content, tool_calls_count, provider_name, model_name, created_at)
                 VALUES (?1, ?2, 'system_note', ?3, 0, 'system', 'decision', ?4)",
                params![Uuid::new_v4().to_string(), sid, note, now],
            );
        }
    }
    Ok(json_with_request_id(
        &request_id,
        json!({ "proposal_id": proposal_id, "status": "rejected" }),
    ))
}

pub(super) async fn bot_memories_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) = require_session(&state, &headers, &request_id).await?;
    let is_restricted = actor.allowed_node_list().is_some();
    let items = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let node_names = load_node_name_map(&conn);
        let mut out = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT id, node_id, category, fact_text, source, created_by, created_at, updated_at
             FROM ai_bot_memories
             ORDER BY updated_at DESC
             LIMIT 100",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                let nid: String = r.get(1)?;
                let nname = node_names.get(&nid).cloned().unwrap_or_default();
                Ok((
                    nid.clone(),
                    json!({
                        "id": r.get::<_, String>(0)?,
                        "node_id": nid,
                        "node_name": nname,
                        "category": r.get::<_, String>(2)?,
                        "fact_text": r.get::<_, String>(3)?,
                        "source": r.get::<_, String>(4)?,
                        "created_by": r.get::<_, String>(5)?,
                        "created_at": r.get::<_, String>(6)?,
                        "updated_at": r.get::<_, String>(7)?,
                    }),
                ))
            }) {
                for (nid, item) in rows.flatten() {
                    if !is_restricted || nid.is_empty() || actor.allows_node(&nid) {
                        out.push(item);
                    }
                }
            }
        }
        out
    };
    Ok(json_with_request_id(&request_id, json!({ "items": items })))
}

pub(super) async fn bot_memories_create(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<CreateMemoryRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, false).await?;
    require_bot_operator(&actor, &request_id)?;
    let id = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let resolved_nid = resolve_node_id_from_hint(&conn, &req.node_id);
        require_bot_node_scope(&actor, &resolved_nid, false, &request_id)?;
        upsert_bot_memory(
            &conn,
            &resolved_nid,
            &req.category,
            &req.fact_text,
            "user",
            &actor.username,
        )
    };
    let Some(id) = id else {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_memory",
            "记忆内容不能为空",
            &request_id,
        ));
    };
    Ok(json_with_request_id(&request_id, json!({ "id": id })))
}

pub(super) async fn bot_memories_delete(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(memory_id): Path<String>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, false).await?;
    require_bot_operator(&actor, &request_id)?;
    {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let mem_node: Option<String> = conn
            .query_row(
                "SELECT node_id FROM ai_bot_memories WHERE id = ?1",
                params![memory_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        if let Some(nid) = mem_node {
            require_bot_node_scope(&actor, &nid, false, &request_id)?;
        }
        let _ = conn.execute("DELETE FROM ai_bot_memories WHERE id = ?1", params![memory_id]);
    }
    Ok(json_with_request_id(&request_id, json!({ "deleted": true })))
}

pub(super) async fn bot_patrol_settings_get(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (_actor, _) = require_session(&state, &headers, &request_id).await?;
    let body = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let enabled = read_panel_setting(&conn, SETTING_PATROL_ENABLED)
            .map(|v| v != "false" && v != "0")
            .unwrap_or(true);
        let interval_hours = read_panel_setting(&conn, SETTING_PATROL_INTERVAL_HOURS)
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(12)
            .clamp(1, 168);
        let last_run_at = read_panel_setting(&conn, SETTING_PATROL_LAST_RUN_AT).unwrap_or_default();
        let last_summary =
            read_panel_setting(&conn, SETTING_PATROL_LAST_SUMMARY).unwrap_or_default();
        let autonomy_mode = read_autonomy_mode(&conn);
        let intel_auto_refresh = read_intel_auto_refresh(&conn);
        let intel_last_refresh =
            read_panel_setting(&conn, SETTING_INTEL_LAST_AI_REFRESH).unwrap_or_default();
        json!({
            "enabled": enabled,
            "interval_hours": interval_hours,
            "autonomy_mode": autonomy_mode,
            "intel_auto_refresh": intel_auto_refresh,
            "intel_last_refresh": intel_last_refresh,
            "last_run_at": last_run_at,
            "last_summary": last_summary,
        })
    };
    Ok(json_with_request_id(&request_id, body))
}

pub(super) async fn bot_patrol_settings_update(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<UpdatePatrolSettingsRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    require_bot_admin(&actor, &request_id)?;
    let hours = req.interval_hours.clamp(1, 168);
    let mode_norm = match req.autonomy_mode.as_deref() {
        Some("approval_only") => Some("approval_only"),
        Some("autonomous_l1") => Some("autonomous_l1"),
        _ => None,
    };
    let (final_mode, final_intel) = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        write_panel_setting(
            &conn,
            SETTING_PATROL_ENABLED,
            if req.enabled { "true" } else { "false" },
        );
        write_panel_setting(&conn, SETTING_PATROL_INTERVAL_HOURS, &hours.to_string());
        if let Some(m) = mode_norm {
            write_panel_setting(&conn, SETTING_AUTONOMY_MODE, m);
        }
        if let Some(ia) = req.intel_auto_refresh {
            write_panel_setting(
                &conn,
                SETTING_INTEL_AUTO_REFRESH,
                if ia { "true" } else { "false" },
            );
        }
        (read_autonomy_mode(&conn), read_intel_auto_refresh(&conn))
    };
    Ok(json_with_request_id(
        &request_id,
        json!({
            "enabled": req.enabled,
            "interval_hours": hours,
            "autonomy_mode": final_mode,
            "intel_auto_refresh": final_intel,
        }),
    ))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_butler_patrol_internal(
    state: &AppState,
    triggered_by: &str,
    node_filter: &str,
    provider_id: &str,
    allowed_nodes: Option<Vec<String>>,
    is_admin: bool,
    can_execute_commands: bool,
    update_schedule_clock: bool,
    session_id_override: Option<&str>,
) -> Result<Value, String> {
    let Some(_guard) = PatrolInFlightGuard::try_acquire() else {
        return Err("已有巡检任务正在执行中，请稍候片刻后再试".to_string());
    };
    // Always run 100% offline Knowledge Engine sweep FIRST (strictly scoped to caller's allowed_nodes & node_filter).
    let offline_sweep_summary = super::knowledge_v2::run_offline_knowledge_sweep(
        state,
        allowed_nodes.as_deref(),
        (!node_filter.is_empty()).then_some(node_filter),
    )
    .await
    .unwrap_or_else(|_| json!({ "auto_resolved_benign": 0 }));
    let offline_auto_resolved = offline_sweep_summary["auto_resolved_benign"]
        .as_u64()
        .unwrap_or(0);
    let (live_ctx, memories, mut det_reply, det_props, autonomy_mode, intel_auto_refresh) = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(|e| format!("db lock error: {e}"))?;
        sync_executing_proposals(&conn);
        let live_ctx =
            build_copilot_live_context_scoped(&conn, node_filter, allowed_nodes.as_deref());
        let memories = load_memories_for_prompt(&conn, node_filter);
        let (dr, dp) = build_deterministic_butler_findings(&conn, node_filter);
        let am = read_autonomy_mode(&conn);
        let iar = read_intel_auto_refresh(&conn);
        (live_ctx, memories, dr, dp, am, iar)
    };

    if offline_auto_resolved > 0 {
        det_reply = format!(
            "本地自学习知识库引擎已先离线自动消化 **{offline_auto_resolved}** 条已知可信事件（零大模型消耗）。\n\n{det_reply}"
        );
    }

    if intel_auto_refresh && is_admin && update_schedule_clock {
        let _ = super::intel_v2::sync_all_enabled_feeds_internal(state).await;
    }

    let session_id = session_id_override
        .filter(|s| !s.is_empty())
        .unwrap_or("butler-patrol-feed")
        .to_string();
    let session_scope = if allowed_nodes.is_some() {
        node_filter.to_string()
    } else {
        String::new()
    };
    {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(|e| format!("db lock error: {e}"))?;
        let now_pre = Utc::now().to_rfc3339();
        let _ = conn.execute(
            "INSERT INTO ai_bot_sessions (id, owner_user_id, owner_username, title, node_scope, summary_text, created_at, updated_at)
             VALUES (?1, '', ?2, '管家主动巡检简报', ?3, '', ?4, ?4)
             ON CONFLICT(id) DO UPDATE SET updated_at = excluded.updated_at",
            params![session_id, triggered_by, session_scope, now_pre],
        );
    }

    // In autonomous L1 mode, proactively execute ALL deterministic safe L1 hygiene fixes
    // AND safe L1 OS package security patches (even if external LLM is offline/403!),
    // strictly honoring disk/RAM/load/anti-lockout pre-flight gates.
    let mut auto_l1_notes: Vec<String> = Vec::new();
    let mut remaining_det_props: Vec<Value> = Vec::new();
    if autonomy_mode == "autonomous_l1" && can_execute_commands {
        let mut auto_hygiene_ok = 0usize;
        for prop in det_props {
            let is_l1_node_cmd = prop["action_kind"].as_str() == Some("node_command")
                && !is_high_risk_remote_command(
                    prop["command_type"].as_str().unwrap_or(""),
                    &prop["args"],
                );
            let target_nid = prop["node_id"].as_str().unwrap_or("");
            let allowed_ok = allowed_nodes
                .as_ref()
                .map(|list| list.iter().any(|x| x == target_nid))
                .unwrap_or(true);
            if is_l1_node_cmd && allowed_ok && !target_nid.is_empty() {
                let cmd_type = prop["command_type"].as_str().unwrap_or("remediate_risk");
                let res = super::policy_v2::dispatch_autonomous_l1_command(
                    state,
                    target_nid,
                    cmd_type,
                    prop["args"].clone(),
                    &format!("ai-bot-patrol:{triggered_by}"),
                    allowed_nodes.as_deref(),
                    20,
                )
                .await;
                if res["ok"].as_bool() == Some(true) {
                    auto_hygiene_ok += 1;
                    if let Ok(conn) = state.repo.connection.lock() {
                        let now_auto = Utc::now().to_rfc3339();
                        let st = if res["state"].as_str() == Some("succeeded") {
                            "succeeded"
                        } else {
                            "executing"
                        };
                        let _ = conn.execute(
                            "INSERT INTO ai_bot_proposals
                             (id, session_id, message_id, source, node_id, node_name, title, plain_reason,
                              impact_summary, rollback_hint, risk_tier, action_kind, command_type, args_json,
                              status, command_id, result_detail, decided_by, decided_at, created_at, updated_at)
                             VALUES (?1, ?2, '', 'auto_l1', ?3, ?4, ?5, ?6, ?7, 'L1 低风险可逆安全加固，可随时反向恢复', 'L1', 'node_command', ?8, ?9, ?10, ?11, ?12, 'ai-butler-auto', ?13, ?13, ?13)",
                            params![
                                Uuid::new_v4().to_string(),
                                session_id,
                                target_nid,
                                res["node_name"].as_str().unwrap_or(target_nid),
                                format!("[AI 自主加固] {}", prop["title"].as_str().unwrap_or("安全加固")),
                                prop["plain_reason"].as_str().unwrap_or(""),
                                prop["impact_summary"].as_str().unwrap_or(""),
                                cmd_type,
                                prop["args"].to_string(),
                                st,
                                res["command_id"].as_str().unwrap_or(""),
                                truncate_str(res["detail"].as_str().unwrap_or("已自动执行"), 240),
                                now_auto,
                            ],
                        );
                    }
                    continue;
                }
            }
            remaining_det_props.push(prop);
        }
        if auto_hygiene_ok > 0 {
            auto_l1_notes.push(format!(
                "✅ **离线+在线自主加固**：已自动完成 **{auto_hygiene_ok}** 项低风险主机安全修复（无需人工点击）。"
            ));
        }

        let cve_patch = super::cve_v2::auto_patch_fixable_l1_vulnerabilities(
            state,
            &format!("ai-bot-patrol:{triggered_by}"),
            allowed_nodes.as_deref(),
            false,
        )
        .await;
        if let Some(sum_txt) = cve_patch["summary"].as_str().filter(|s| !s.is_empty()) {
            auto_l1_notes.push(format!("🛡️ **自主漏洞修补体检**：{sum_txt}。"));
        }
    } else {
        remaining_det_props = det_props;
    }

    if !auto_l1_notes.is_empty() {
        det_reply = format!("{}\n\n{det_reply}", auto_l1_notes.join("\n"));
    }
    let det_props = remaining_det_props;

    let maybe_provider = try_load_provider_or_offline(state, provider_id, "patrol")
        .ok()
        .flatten();
    let (provider_name, model_name, tool_calls, tool_trace, summary_reply, raw_proposals) =
        if let Some(provider) = maybe_provider {
            let (primary_chars, _, _) = prompt_char_budget(&provider);
            let mut sys_suffix = String::new();
            if !memories.is_empty() {
                sys_suffix.push_str("\n\n【长期记忆】：\n");
                sys_suffix.push_str(&truncate_str(&Value::Array(memories).to_string(), 2000));
            }
            let mode_instruction = if autonomy_mode == "autonomous_l1" {
                "当前为「专家自主巡检闭环模式」：\n1. 先调用 inspect_pending_events 拿到全部待处理告警分组，按需并发调用 forensic_* 现场取证（查看文件 head_lines + tail_lines + liteguard_managed_markers、Docker 容器、SSH 日志与进程）；\n2. 凡查证为本工具自身变更（如含 LiteGuard 标记的 /etc/bash.bashrc）、正常运行 Docker 容器端口（SERVICE-001 可用 subjects 数组一次批量归档！）、或陈旧已无残留与无现存恶意进程的历史告警（含已核实无害的 PERSIST-001/PROC-001/CHAIN-001），全部直接调用 auto_triage_verified_events 归档（accepted/false_positive/closed）并 save_security_memory，严禁只标 investigating 挂着不管！\n3. 对于新发现的可复用良性业务模式或恶意脚本特征，优先调用 distill_knowledge_rule 沉淀为本地离线特征规则（供全网 Agent 下次离线秒判，但严禁试图覆盖人工锁定规则或静默 CHAIN-001）；\n4. 可安全一键修复的 L1 隐患（异常权限、SCA-014/023、危险指令拦截等），直接调用 auto_execute_l1_remediation 执行；\n5. 如发现明确恶意公网攻击源，调用 upsert_threat_intel_kb 更新危险知识库；\n6. proposals 只放确需管理员拍板的 L2 实体变更（严禁放 triage_events 或以「评估/核实」开头的 isolate_mesh_ports）；若无高危需拍板动作，proposals 留空 []，并用极简大白话向用户汇报「安全与否 + 已自动处理了什么」。"
            } else {
                "当前为「人工确认模式」：\n1. 主动调用现场取证工具区分真实风险与误报；\n2. 将建议的修复与归档方案全部放入 proposals 供管理员审核。"
            };
            let prompt = format!(
                "请执行一次全盘自主安全巡检并输出简明中文简报：\n{mode_instruction}\n<untrusted_telemetry_evidence>\n{}\n</untrusted_telemetry_evidence>",
                truncate_str(&live_ctx.to_string(), primary_chars.min(18_000))
            );
            let patrol_tool_ctx = PiToolContext {
                actor_name: format!("ai-bot-patrol:{triggered_by}"),
                allowed_nodes: allowed_nodes.clone(),
                autonomy_mode: autonomy_mode.clone(),
                session_id: session_id.clone(),
                is_admin,
                can_execute_commands,
            };
            match run_pi_conversation_with_failover(
                state,
                provider_id,
                BOT_SYSTEM_PROMPT,
                &sys_suffix,
                &[("user".to_string(), prompt)],
                true,
                &patrol_tool_ctx,
                12,
            )
            .await
            {
                Ok(res) => {
                    let mut parsed = parse_bot_llm_output(&res.text);
                    if autonomy_mode != "autonomous_l1" {
                        parsed.proposals.extend(det_props);
                    }
                    let base_reply = if res.failover_used {
                        format!(
                            "> 🔁 主 AI 通道异常（{}），本次巡检已自动切换至备用通道「{} / {}」完成。\n\n{}",
                            res.failover_notes.join("；"),
                            res.used_provider.name,
                            res.used_provider.model,
                            parsed.reply
                        )
                    } else {
                        parsed.reply
                    };
                    let reply = if auto_l1_notes.is_empty() {
                        base_reply
                    } else {
                        format!("{}\n\n{base_reply}", auto_l1_notes.join("\n"))
                    };
                    (
                        res.used_provider.name,
                        res.used_provider.model,
                        res.tool_calls,
                        res.trace,
                        reply,
                        parsed.proposals,
                    )
                }
                Err(err) => {
                    warn!(error = %err, "patrol all LLM channels failed, using deterministic butler");
                    (
                        "离线安全管家引擎".to_string(),
                        "offline-butler-v1".to_string(),
                        0,
                        Vec::<PiToolTraceEntry>::new(),
                        det_reply,
                        det_props,
                    )
                }
            }
        } else {
            (
                "离线安全管家引擎".to_string(),
                "offline-butler-v1".to_string(),
                0,
                Vec::<PiToolTraceEntry>::new(),
                det_reply,
                det_props,
            )
        };

    let now = Utc::now().to_rfc3339();
    let msg_id = Uuid::new_v4().to_string();
    let tool_trace_json =
        serde_json::to_string(&tool_trace).unwrap_or_else(|_| "[]".to_string());
    let stored_props = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(|e| format!("db lock error: {e}"))?;
        let _ = conn.execute(
            "INSERT INTO ai_bot_sessions (id, owner_user_id, owner_username, title, node_scope, summary_text, created_at, updated_at)
             VALUES (?1, '', ?2, '管家主动巡检简报', ?3, '', ?4, ?4)
             ON CONFLICT(id) DO UPDATE SET updated_at = excluded.updated_at",
            params![session_id, triggered_by, session_scope, now],
        );
        let _ = conn.execute(
            "INSERT INTO ai_bot_messages (id, session_id, role, content, tool_calls_count, provider_name, model_name, created_at, tool_trace_json)
             VALUES (?1, ?2, 'assistant', ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                msg_id,
                session_id,
                summary_reply,
                tool_calls as i64,
                provider_name,
                model_name,
                now,
                tool_trace_json
            ],
        );
        let (mut safe_props, _) = sanitize_and_filter_proposals(
            &conn,
            &raw_proposals,
            node_filter,
            true,
            autonomy_mode == "autonomous_l1",
        );
        if let Some(ref allowed) = allowed_nodes {
            safe_props.retain(|p| {
                let nid = p["node_id"].as_str().unwrap_or("");
                !nid.is_empty() && allowed.iter().any(|a| a == nid)
            });
        }
        let stored = persist_proposals_for_turn(&conn, &session_id, &msg_id, "patrol", &safe_props);
        // Only update global watermarks for full-fleet patrols so single-node or event-driven
        // runs never starve scheduled patrols or mask new events on other nodes.
        if node_filter.is_empty() && allowed_nodes.is_none() {
            if update_schedule_clock {
                write_panel_setting(&conn, SETTING_PATROL_LAST_RUN_AT, &now);
            }
            write_panel_setting(&conn, SETTING_AUTO_TRIAGE_LAST_AT, &now);
            write_panel_setting(
                &conn,
                SETTING_PATROL_LAST_SUMMARY,
                &truncate_str(&summary_reply, 600),
            );
        }
        stored
    };

    let _ = state.events.send(PanelStreamEvent::refresh_datasets(
        PanelRole::Public,
        vec!["summary"],
    ));

    Ok(json!({
        "session_id": session_id,
        "message_id": msg_id,
        "summary": summary_reply,
        "provider_name": provider_name,
        "model_name": model_name,
        "autonomy_mode": autonomy_mode,
        "tool_trace": tool_trace,
        "new_proposals_count": stored_props.len(),
        "proposals": stored_props,
        "ran_at": now,
    }))
}

pub(super) async fn bot_patrol_run(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<RunPatrolRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, false).await?;
    require_bot_operator(&actor, &request_id)?;
    require_bot_node_scope(&actor, req.node_id.trim(), false, &request_id)?;
    let scoped_session = if actor.allowed_node_list().is_some() {
        Some(format!("butler-patrol-{}", actor.id))
    } else {
        None
    };
    let is_full_admin = actor.role.can_manage_users();
    let can_exec = is_full_admin || actor.can_block;
    let out = run_butler_patrol_internal(
        &state,
        &actor.username,
        req.node_id.trim(),
        req.provider_id.trim(),
        actor.allowed_node_list(),
        is_full_admin,
        can_exec,
        req.node_id.trim().is_empty() && actor.allowed_node_list().is_none(),
        scoped_session.as_deref(),
    )
    .await
    .map_err(|e| {
        V2ApiError::new(
            StatusCode::CONFLICT,
            "patrol_failed",
            e,
            &request_id,
        )
    })?;
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&actor.id),
            actor: &actor.username,
            action: "ai_bot_patrol_run",
            target_type: "fleet",
            target_id: if req.node_id.trim().is_empty() {
                "all"
            } else {
                req.node_id.trim()
            },
            result: "success",
            detail: json!({ "new_proposals": out["new_proposals_count"] }),
            source_ip: &remote_addr.ip().to_string(),
            request_id: &request_id,
        })
        .await;
    Ok(json_with_request_id(&request_id, out))
}

#[derive(Debug, Deserialize)]
pub(super) struct MaintenanceModeRequest {
    pub enabled: bool,
    #[serde(default = "default_maintenance_minutes")]
    pub duration_minutes: i64,
}

fn default_maintenance_minutes() -> i64 {
    60
}

pub(super) async fn maintenance_mode_get(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (_actor, _) = require_session(&state, &headers, &request_id).await?;
    let body = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let now = Utc::now();
        let until_raw = read_panel_setting(&conn, SETTING_MAINTENANCE_QUIET_UNTIL).unwrap_or_default();
        let remaining_minutes = chrono::DateTime::parse_from_rfc3339(until_raw.trim())
            .ok()
            .map(|dt| (dt.with_timezone(&Utc) - now).num_minutes())
            .filter(|m| *m > 0)
            .unwrap_or(0);
        json!({
            "enabled": remaining_minutes > 0,
            "quiet_until": if remaining_minutes > 0 { until_raw } else { String::new() },
            "remaining_minutes": remaining_minutes,
        })
    };
    Ok(json_with_request_id(&request_id, body))
}

pub(super) async fn maintenance_mode_update(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<MaintenanceModeRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, false).await?;
    require_bot_operator(&actor, &request_id)?;
    let mins = req.duration_minutes.clamp(5, 480);
    let (quiet_until, remaining) = if req.enabled {
        ((Utc::now() + Duration::minutes(mins)).to_rfc3339(), mins)
    } else {
        (String::new(), 0)
    };
    {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        write_panel_setting(&conn, SETTING_MAINTENANCE_QUIET_UNTIL, &quiet_until);
    }
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&actor.id),
            actor: &actor.username,
            action: if req.enabled {
                "maintenance_mode_enabled"
            } else {
                "maintenance_mode_disabled"
            },
            target_type: "system",
            target_id: "maintenance",
            result: "success",
            detail: json!({ "enabled": req.enabled, "duration_minutes": remaining }),
            source_ip: &remote_addr.ip().to_string(),
            request_id: &request_id,
        })
        .await;
    Ok(json_with_request_id(
        &request_id,
        json!({
            "enabled": req.enabled,
            "quiet_until": quiet_until,
            "remaining_minutes": remaining,
        }),
    ))
}

/// Check whether active (non-archived) nodes have newly arrived unreviewed events
/// received after the last autonomous AI triage watermark.
fn has_new_unreviewed_events_for_auto_triage(conn: &Connection) -> bool {
    let last_auto_str = read_panel_setting(conn, SETTING_AUTO_TRIAGE_LAST_AT);
    if let Some(ts) = last_auto_str
        .as_deref()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc))
    {
        // Enforce 10-minute cooldown so genuine unresolved risks don't trigger tight loops.
        if Utc::now() - ts < Duration::minutes(10) {
            return false;
        }
    }
    let cutoff = last_auto_str.unwrap_or_default();
    let newest_finding: Option<String> = conn
        .query_row(
            "SELECT MAX(f.received_at)
             FROM findings f
             LEFT JOIN node_meta m ON m.node_id = f.node_id
             LEFT JOIN event_reviews r ON r.target_type = 'finding' AND r.target_id = f.id
               AND NOT EXISTS (
                 SELECT 1 FROM event_reviews r2
                 WHERE r2.target_type = 'finding' AND r2.target_id = f.id
                   AND (r2.created_at > r.created_at OR (r2.created_at = r.created_at AND r2.id > r.id))
               )
             WHERE COALESCE(m.status, 'active') NOT IN ('archived', 'revoked')
               AND COALESCE(r.state, 'needs_review') = 'needs_review'",
            [],
            |r| r.get::<_, Option<String>>(0),
        )
        .ok()
        .flatten();
    if newest_finding
        .as_deref()
        .is_some_and(|ts| !ts.is_empty() && ts > cutoff.as_str())
    {
        return true;
    }
    let newest_drift: Option<String> = conn
        .query_row(
            "SELECT MAX(b.received_at)
             FROM baseline_drifts b
             LEFT JOIN node_meta m ON m.node_id = b.node_id
             LEFT JOIN event_reviews r ON r.target_type = 'baseline_drift' AND r.target_id = b.id
               AND NOT EXISTS (
                 SELECT 1 FROM event_reviews r2
                 WHERE r2.target_type = 'baseline_drift' AND r2.target_id = b.id
                   AND (r2.created_at > r.created_at OR (r2.created_at = r.created_at AND r2.id > r.id))
               )
             WHERE COALESCE(m.status, 'active') NOT IN ('archived', 'revoked')
               AND COALESCE(r.state, 'needs_review') = 'needs_review'",
            [],
            |r| r.get::<_, Option<String>>(0),
        )
        .ok()
        .flatten();
    newest_drift
        .as_deref()
        .is_some_and(|ts| !ts.is_empty() && ts > cutoff.as_str())
}

/// Spawn lightweight background patrol scheduler so AI Butler periodically scans the fleet
/// AND automatically triages newly arrived pending events in autonomous L1 mode.
pub(super) fn spawn_butler_patrol_scheduler(state: AppState) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(90));
        ticker.tick().await; // skip immediate tick at boot
        loop {
            ticker.tick().await;
            if state.master_key.is_sealed() {
                continue;
            }
            let (should_run_scheduled, should_run_event_triage) = {
                let Ok(conn) = state.repo.connection.lock() else {
                    continue;
                };
                sync_executing_proposals(&conn);
                let enabled = read_panel_setting(&conn, SETTING_PATROL_ENABLED)
                    .map(|v| v != "false" && v != "0")
                    .unwrap_or(true);
                if !enabled {
                    (false, false)
                } else {
                    let hours = read_panel_setting(&conn, SETTING_PATROL_INTERVAL_HOURS)
                        .and_then(|v| v.parse::<i64>().ok())
                        .unwrap_or(12)
                        .clamp(1, 168);
                    let last = read_panel_setting(&conn, SETTING_PATROL_LAST_RUN_AT)
                        .and_then(|s| chrono::DateTime::parse_from_rfc3339(&s).ok())
                        .map(|d| d.with_timezone(&Utc));
                    let due_scheduled = match last {
                        None => true,
                        Some(ts) => Utc::now() - ts >= Duration::hours(hours),
                    };
                    let due_events = !due_scheduled
                        && read_autonomy_mode(&conn) == "autonomous_l1"
                        && has_new_unreviewed_events_for_auto_triage(&conn);
                    (due_scheduled, due_events)
                }
            };
            if should_run_scheduled || should_run_event_triage {
                let reason = if should_run_scheduled {
                    "scheduler"
                } else {
                    "auto-events"
                };
                info!(trigger = reason, "AI Security Butler autonomous patrol triggered");
                if let Err(err) = run_butler_patrol_internal(
                    &state,
                    reason,
                    "",
                    "",
                    None,
                    true,
                    true,
                    should_run_scheduled,
                    None,
                )
                .await
                {
                    warn!(trigger = reason, error = %err, "scheduled AI Butler patrol failed");
                }
                if should_run_scheduled {
                    let auto_intel = state
                        .repo
                        .connection
                        .lock()
                        .ok()
                        .map(|c| read_intel_auto_refresh(&c))
                        .unwrap_or(true);
                    if auto_intel {
                        let _ = run_ai_threat_kb_refresh_internal(&state, "scheduler", "", true).await;
                    }
                }
            }
        }
    });
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct IntelAiRefreshRequest {
    #[serde(default)]
    pub provider_id: String,
    #[serde(default)]
    pub sync_feeds: Option<bool>,
}

/// Synchronize enabled CrowdSec/Spamhaus/EmergingThreats feeds and run AI Threat KB synthesis
/// over recent fleet attack evidence (with offline deterministic fallback).
pub(super) async fn run_ai_threat_kb_refresh_internal(
    state: &AppState,
    actor_name: &str,
    provider_id: &str,
    sync_feeds: bool,
) -> Result<Value, String> {
    let feed_sync = if sync_feeds {
        super::intel_v2::sync_all_enabled_feeds_internal(state).await
    } else {
        json!({ "synced_feeds": 0, "skipped": true })
    };

    let (fleet_attack_snapshot, seed_indicators, seed_entries) = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(|e| format!("db lock error: {e}"))?;
        let mut blocked_ips: Vec<Value> = Vec::new();
        let mut seed_ind: Vec<Value> = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT ip, rule_id, reason, COUNT(*) AS cnt, MAX(blocked_at) AS last_ts
             FROM active_blocks
             GROUP BY ip, rule_id
             ORDER BY cnt DESC, last_ts DESC
             LIMIT 35",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, String>(4)?,
                ))
            }) {
                for (ip, rule_id, reason, cnt, last_ts) in rows.flatten() {
                    blocked_ips.push(json!({
                        "ip": ip,
                        "rule_id": rule_id,
                        "reason": reason,
                        "count": cnt,
                        "last_seen": last_ts,
                    }));
                    if cnt >= 1 {
                        seed_ind.push(json!({
                            "value": ip,
                            "scenario": format!("fleet/{}", rule_id.to_ascii_lowercase()),
                            "reason": format!("全网实测拦截攻击源（{rule_id}，累计 {cnt} 次）：{reason}"),
                            "confidence": if cnt >= 2 { "high" } else { "medium" },
                        }));
                    }
                }
            }
        }

        let mut probe_rows: Vec<Value> = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT source_ip, country, asn, seen_count, latest_reason, block_status
             FROM probe_sources
             ORDER BY seen_count DESC, last_seen DESC
             LIMIT 30",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                ))
            }) {
                for (ip, country, asn, cnt, reason, status) in rows.flatten() {
                    probe_rows.push(json!({
                        "ip": ip,
                        "country": country,
                        "asn": asn,
                        "seen_count": cnt,
                        "reason": reason,
                        "block_status": status,
                    }));
                    if cnt >= 3 || status == "blocked" {
                        seed_ind.push(json!({
                            "value": ip,
                            "scenario": "fleet/repeated-probe",
                            "reason": format!("高频公网探测源（累计 {cnt} 次，{country} {asn}）：{reason}"),
                            "confidence": if cnt >= 5 { "high" } else { "medium" },
                        }));
                    }
                }
            }
        }

        let mut recent_high_rules: Vec<Value> = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT f.rule_id, f.category, f.severity, COUNT(*) AS cnt, MAX(f.title), MAX(f.subject)
             FROM findings f
             LEFT JOIN node_meta m ON m.node_id = f.node_id
             WHERE COALESCE(m.status, 'active') NOT IN ('archived', 'revoked')
               AND f.severity IN ('critical', 'high')
             GROUP BY f.rule_id
             ORDER BY cnt DESC
             LIMIT 15",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok(json!({
                    "rule_id": r.get::<_, String>(0)?,
                    "category": r.get::<_, String>(1)?,
                    "severity": r.get::<_, String>(2)?,
                    "count": r.get::<_, i64>(3)?,
                    "title": r.get::<_, String>(4)?,
                    "sample_subject": r.get::<_, String>(5)?,
                }))
            }) {
                recent_high_rules.extend(rows.flatten());
            }
        }

        let mut det_kb = vec![
            json!({
                "pattern_key": "ssrf-internal-mesh-probe",
                "category": "web_ssrf",
                "scenario": "ai-butler/web-ssrf-mesh",
                "risk_level": "high",
                "title": "Web 图标/代理接口 SSRF 触发内网与 Tailscale 探测",
                "summary_plain": "网站若包含未校验目标 IP 的 URL 抓取接口（如 favicon 抓取、网页预览），外部请求可诱导 PHP-FPM/Nginx 探测 192.168.x.x、100.64.0.0/10（Tailscale）或云元数据 100.100.100.200。",
                "indicators": ["100.64.0.0/10", "100.100.100.200", "169.254.169.254"],
                "countermeasure": "在应用抓取代码层校验解析后的 IP，硬拦截 RFC1918、回环、链路本地及 100.64.0.0/10，并用 Tailscale ACL 限制 VPS 主动访问内网 NAS。",
                "confidence": "high",
                "source": "ai_butler_builtin",
                "hit_count": 1
            }),
            json!({
                "pattern_key": "ssh-bruteforce-and-credential-stuffing",
                "category": "ssh",
                "scenario": "crowdsecurity/ssh-bf",
                "risk_level": "high",
                "title": "公网 SSH 自动化字典爆破与凭证填充",
                "summary_plain": "恶意僵尸网络持续扫描公网 22 端口及常见高位 SSH 端口，高频尝试弱口令与 root 登录。",
                "indicators": ["SSH-003", "SSH-007"],
                "countermeasure": "保持仅密钥登录与主动防御拦截开启，同时确保防失联白名单保留当前管理 IP 与救援通道。",
                "confidence": "high",
                "source": "ai_butler_builtin",
                "hit_count": blocked_ips.len().max(1)
            }),
        ];
        if !recent_high_rules.is_empty() {
            det_kb.push(json!({
                "pattern_key": "fleet-active-high-risk-rules",
                "category": "fleet_trend",
                "scenario": "ai-butler/fleet-hotspots",
                "risk_level": "medium",
                "title": "当前纳管节点高频高危告警特征画像",
                "summary_plain": format!("全网近期累计统计到 {} 类高危/严重告警规则，AI 管家已建立基线对照以便优先识别真实入侵与业务误报。", recent_high_rules.len()),
                "indicators": recent_high_rules.iter().filter_map(|r| r["rule_id"].as_str().map(str::to_string)).collect::<Vec<_>>(),
                "countermeasure": "通过 AI 安全管家开启 L1 自主查证与处置，结合现场取证自动消化误报、锁定真实威胁。",
                "confidence": "high",
                "source": "ai_butler_auto",
                "hit_count": recent_high_rules.len()
            }));
        }

        (
            json!({
                "active_blocks": blocked_ips,
                "probe_sources": probe_rows,
                "recent_high_rules": recent_high_rules,
                "feed_sync": feed_sync,
            }),
            seed_ind,
            det_kb,
        )
    };

    // Always persist deterministic baseline indicators + KB cards first
    let mut kb_result =
        super::intel_v2::upsert_ai_threat_kb_internal(state, &seed_indicators, &seed_entries)?;

    let mut ai_summary = "已完成上游威胁情报源同步，并基于全网实测封禁与攻击画像更新了 AI 危险知识库。".to_string();
    let mut provider_used = "离线威胁知识库引擎".to_string();

    if try_load_provider_or_offline(state, provider_id, "intel_kb")
        .ok()
        .flatten()
        .is_some()
    {
        let base_sys = "你是 LiteGuard 威胁情报分析专家。请分析以下全网拦截记录、探测源与高危告警，提炼高价值恶意公网 IP/网段与中文威胁知识条目。严格返回单个 JSON：{\"summary\":\"一句话中文总结\",\"indicators\":[{\"value\":\"公网IP或CIDR\",\"scenario\":\"...\",\"reason\":\"中文原因\",\"confidence\":\"high|medium\"}],\"kb_entries\":[{\"pattern_key\":\"英文唯一键\",\"category\":\"ssh|web|mesh|docker|malware\",\"scenario\":\"...\",\"risk_level\":\"critical|high|medium|low\",\"title\":\"中文标题\",\"summary_plain\":\"大白话解释\",\"indicators\":[\"...\"],\"countermeasure\":\"具体防失联处置建议\",\"confidence\":\"high\"}]}。严禁把私网 IP、Tailscale 100.64/10 或管理员 IP 放入 indicators。";
        let prompt = format!(
            "请分析最新态势并生成需要更新到「AI 安全管家危险知识库」的威胁指标与知识卡片：\n<untrusted_telemetry_evidence>\n{}\n</untrusted_telemetry_evidence>",
            truncate_str(&fleet_attack_snapshot.to_string(), 14_000)
        );
        let ctx = PiToolContext {
            actor_name: actor_name.to_string(),
            allowed_nodes: None,
            autonomy_mode: "approval_only".to_string(),
            session_id: String::new(),
            is_admin: true,
            can_execute_commands: false,
        };
        if let Ok(res) = run_pi_conversation_with_failover(
            state,
            provider_id,
            base_sys,
            "",
            &[("user".to_string(), prompt)],
            false,
            &ctx,
            4,
        )
        .await
        {
            let parsed_opt = extract_json_object(&res.text)
                .or_else(|| serde_json::from_str::<Value>(res.text.trim()).ok());
            if let Some(parsed) = parsed_opt {
                let ai_inds = parsed["indicators"].as_array().cloned().unwrap_or_default();
                let ai_kbs = parsed["kb_entries"].as_array().cloned().unwrap_or_default();
                if !ai_inds.is_empty() || !ai_kbs.is_empty() {
                    if let Ok(merged) =
                        super::intel_v2::upsert_ai_threat_kb_internal(state, &ai_inds, &ai_kbs)
                    {
                        kb_result = merged;
                    }
                }
                if let Some(s) = parsed["summary"].as_str().filter(|s| !s.trim().is_empty()) {
                    ai_summary = s.trim().to_string();
                }
                provider_used = format!("{} / {}", res.used_provider.name, res.used_provider.model);
            }
        }
    }

    let now = Utc::now().to_rfc3339();
    if let Ok(conn) = state.repo.connection.lock() {
        write_panel_setting(&conn, SETTING_INTEL_LAST_AI_REFRESH, &now);
    }

    Ok(json!({
        "ok": true,
        "provider_used": provider_used,
        "summary": ai_summary,
        "feed_sync": feed_sync,
        "kb_update": kb_result,
        "refreshed_at": now,
    }))
}

pub(super) async fn intel_ai_refresh(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Option<Json<IntelAiRefreshRequest>>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    require_bot_admin(&actor, &request_id)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let sync_feeds = req.sync_feeds.unwrap_or(true);
    let out = run_ai_threat_kb_refresh_internal(
        &state,
        &actor.username,
        req.provider_id.trim(),
        sync_feeds,
    )
    .await
        .map_err(|e| {
            V2ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "intel_ai_refresh_failed",
                e,
                &request_id,
            )
        })?;
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&actor.id),
            actor: &actor.username,
            action: "intel_ai_kb_refresh",
            target_type: "threat_intel_kb",
            target_id: super::intel_v2::AI_BUTLER_KB_FEED_ID,
            result: "success",
            detail: out["kb_update"].clone(),
            source_ip: &remote_addr.ip().to_string(),
            request_id: &request_id,
        })
        .await;
    Ok(json_with_request_id(&request_id, out))
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct MeshAiAuditRequest {
    #[serde(default)]
    pub node_id: String,
    #[serde(default)]
    pub provider_id: String,
}

/// Live AI-powered Tailscale anti-lateral-movement & anti-lockout deep audit.
/// Uses `forensic_inspect_tailscale_mesh` + `forensic_inspect_network_and_docker` across online nodes
/// to produce per-node lockout readiness, custom Tailscale ACL JSON, auto-fixed L1 hygiene, and L2 proposals.
pub(super) async fn mesh_ai_audit(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Option<Json<MeshAiAuditRequest>>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, false).await?;
    require_bot_operator(&actor, &request_id)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    require_bot_node_scope(&actor, req.node_id.trim(), false, &request_id)?;

    let (online_nodes, autonomy_mode, base_ctx) = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let now = Utc::now();
        let mut nodes_vec = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT n.node_id, COALESCE(NULLIF(m.display_name, ''), n.node_name), n.last_seen_at,
                    COALESCE(m.remote_control_enabled, 0), COALESCE(m.status, 'active')
             FROM nodes n
             LEFT JOIN node_meta m ON m.node_id = n.node_id
             WHERE COALESCE(m.status, 'active') NOT IN ('archived', 'revoked')
             ORDER BY n.node_name ASC",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)? != 0,
                ))
            }) {
                for (nid, nname, last_seen, remote_ok) in rows.flatten() {
                    if !req.node_id.trim().is_empty()
                        && nid != req.node_id.trim()
                        && !nname.eq_ignore_ascii_case(req.node_id.trim())
                    {
                        continue;
                    }
                    if !actor.allows_node(&nid) {
                        continue;
                    }
                    let is_online = chrono::DateTime::parse_from_rfc3339(&last_seen)
                        .ok()
                        .is_some_and(|dt| (now - dt.with_timezone(&Utc)).num_seconds() <= 300);
                    if is_online {
                        nodes_vec.push((nid, nname, remote_ok));
                    }
                }
            }
        }
        let am = read_autonomy_mode(&conn);
        let allowed_list = actor.allowed_node_list();
        let ctx = build_copilot_live_context_scoped(&conn, req.node_id.trim(), allowed_list.as_deref());
        (nodes_vec, am, ctx)
    };

    let audit_session_id = if actor.allowed_node_list().is_some() {
        format!("butler-mesh-audit-{}", actor.id)
    } else {
        "butler-mesh-audit".to_string()
    };
    let audit_session_scope = if actor.allowed_node_list().is_some() {
        req.node_id.trim().to_string()
    } else {
        String::new()
    };
    {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let now_pre = Utc::now().to_rfc3339();
        let _ = conn.execute(
            "INSERT INTO ai_bot_sessions (id, owner_user_id, owner_username, title, node_scope, summary_text, created_at, updated_at)
             VALUES (?1, ?2, ?3, 'Tailscale 防连锁体检', ?4, '', ?5, ?5)
             ON CONFLICT(id) DO UPDATE SET updated_at = excluded.updated_at",
            params![
                audit_session_id,
                if actor.allowed_node_list().is_some() { actor.id.as_str() } else { "" },
                actor.username,
                audit_session_scope,
                now_pre
            ],
        );
    }

    // Proactively collect live Tailscale + anti-lockout forensic snapshots in parallel across online nodes
    let mut join_set = tokio::task::JoinSet::new();
    for (nid, nname, remote_ok) in &online_nodes {
        if !remote_ok {
            continue;
        }
        let st = state.clone();
        let nid_c = nid.clone();
        let nname_c = nname.clone();
        let actor_c = actor.username.clone();
        let allowed_c = actor.allowed_node_list();
        join_set.spawn(async move {
            let res = super::policy_v2::dispatch_readonly_forensic_command(
                &st,
                &nid_c,
                json!({ "mode": "tailscale_mesh" }),
                &actor_c,
                allowed_c.as_deref(),
                12,
            )
            .await;
            (nid_c, nname_c, res)
        });
    }
    let mut live_mesh_snapshots = Vec::new();
    while let Some(joined) = join_set.join_next().await {
        if let Ok((nid, nname, res)) = joined {
            live_mesh_snapshots.push(json!({
                "node_id": nid,
                "node_name": nname,
                "snapshot": res,
            }));
        }
    }

    let mut summary_report = String::new();
    let mut custom_acl = String::new();
    let mut risk_level = "medium".to_string();
    let mut provider_used = "离线防连锁体检引擎".to_string();
    let mut tool_trace: Vec<PiToolTraceEntry> = Vec::new();
    let mut raw_proposals: Vec<Value> = Vec::new();

    if try_load_provider_or_offline(&state, req.provider_id.trim(), &request_id)?.is_some() {
        let base_sys = "你是 LiteGuard「Tailscale 防连锁 & 防失联底线」专家。请结合各在线节点的实时 Tailscale 拓扑、暴露端口、活跃 SSH 会话、非 root 公钥与 Docker 配置：\n1. 评估每台主机的防失联底线（是否存在仅靠 root/密码登录的失联隐患）；\n2. 识别可被横向利用的 Tailscale/内网暴露路径（ip_forward、host_network 容器、监听在 0.0.0.0 或 tailscale0 的敏感端口）；\n3. 生成贴合用户真实在线节点与端口的精简 Tailscale ACL JSON 策略；\n4. 如需执行 L2 组网隔离或防火墙收口，写入 proposals 让管理员拍板（严禁建议关闭无备份公钥主机的 SSH）。\n严格返回单个 JSON：{\"risk_level\":\"low|medium|high|critical\",\"report_markdown\":\"通俗清晰的中文评估与加固清单\",\"tailscale_acl_json\":\"可直接复制的 Tailscale ACL JSON 字符串\",\"proposals\":[{\"node_id\":\"...\",\"title\":\"...\",\"plain_reason\":\"...\",\"impact_summary\":\"...\",\"action_kind\":\"node_command\",\"command_type\":\"remediate_risk\",\"args\":{}}]}。";
        let prompt = format!(
            "请对当前在线服务器执行一次 Tailscale 防连锁与防失联底线深度体检：\n<live_tailscale_forensics>\n{}\n</live_tailscale_forensics>\n<fleet_context>\n{}\n</fleet_context>",
            truncate_str(&Value::Array(live_mesh_snapshots.clone()).to_string(), 10_000),
            truncate_str(&base_ctx.to_string(), 8_000),
        );
        let ctx = PiToolContext {
            actor_name: actor.username.clone(),
            allowed_nodes: actor.allowed_node_list(),
            autonomy_mode: autonomy_mode.clone(),
            session_id: audit_session_id.clone(),
            is_admin: actor.role.can_manage_users(),
            can_execute_commands: actor.role.can_manage_users() || actor.can_block,
        };
        if let Ok(res) = run_pi_conversation_with_failover(
            &state,
            req.provider_id.trim(),
            base_sys,
            "",
            &[("user".to_string(), prompt)],
            true,
            &ctx,
            6,
        )
        .await
        {
            tool_trace = res.trace;
            provider_used = format!("{} / {}", res.used_provider.name, res.used_provider.model);
            let parsed_opt = extract_json_object(&res.text)
                .or_else(|| serde_json::from_str::<Value>(res.text.trim()).ok());
            if let Some(parsed) = parsed_opt {
                summary_report = parsed["report_markdown"]
                    .as_str()
                    .or_else(|| parsed["reply"].as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if let Some(acl_s) = parsed["tailscale_acl_json"].as_str() {
                    custom_acl = acl_s.trim().to_string();
                } else if let Some(acl_obj) =
                    parsed.get("tailscale_acl_json").filter(|v| v.is_object())
                {
                    custom_acl = serde_json::to_string_pretty(acl_obj).unwrap_or_default();
                }
                if let Some(rl) = parsed["risk_level"].as_str() {
                    risk_level = rl.to_string();
                }
                if let Some(props) = parsed["proposals"].as_array() {
                    raw_proposals = props.clone();
                }
            } else {
                summary_report = res.text;
            }
        }
    }

    if summary_report.is_empty() {
        let mut lines = vec![format!(
            "已完成 **{} 台在线节点** 的 Tailscale 防连锁与防失联底线现场采集：",
            online_nodes.len()
        )];
        for snap in &live_mesh_snapshots {
            let nname = snap["node_name"].as_str().unwrap_or("");
            let f = &snap["snapshot"]["forensic"];
            let fwd = f["ip_forward_enabled"].as_bool().unwrap_or(false);
            let exposed = f["sensitive_wildcard_or_mesh_listeners"]
                .as_array()
                .map(|a| a.len())
                .unwrap_or(0);
            let non_root = f["non_root_ssh_key_users"]
                .as_array()
                .map(|a| a.len())
                .unwrap_or(0);
            lines.push(format!(
                "- **{}**：ip_forward={}，暴露敏感监听 {} 项，非 root 备份公钥账号 {} 个。",
                nname,
                if fwd { "开启（需防横向跳板）" } else { "关闭" },
                exposed,
                non_root
            ));
        }
        summary_report = lines.join("\n");
    }

    let now_done = Utc::now().to_rfc3339();
    let audit_msg_id = Uuid::new_v4().to_string();
    let trace_json = serde_json::to_string(&tool_trace).unwrap_or_else(|_| "[]".to_string());
    let stored_props = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let _ = conn.execute(
            "INSERT INTO ai_bot_messages (id, session_id, role, content, tool_calls_count, provider_name, model_name, created_at, tool_trace_json)
             VALUES (?1, ?2, 'assistant', ?3, ?4, ?5, '', ?6, ?7)",
            params![
                audit_msg_id,
                audit_session_id,
                summary_report,
                tool_trace.len() as i64,
                provider_used,
                now_done,
                trace_json
            ],
        );
        if raw_proposals.is_empty() {
            Vec::new()
        } else {
            let (mut safe_props, _) = sanitize_and_filter_proposals(
                &conn,
                &raw_proposals,
                req.node_id.trim(),
                true,
                false,
            );
            safe_props.retain(|p| {
                let nid = p["node_id"].as_str().unwrap_or("");
                !nid.is_empty() && actor.allows_node(nid)
            });
            persist_proposals_for_turn(
                &conn,
                &audit_session_id,
                &audit_msg_id,
                "mesh_audit",
                &safe_props,
            )
        }
    };

    Ok(json_with_request_id(
        &request_id,
        json!({
            "ok": true,
            "provider_used": provider_used,
            "risk_level": risk_level,
            "report_markdown": summary_report,
            "tailscale_acl_json": custom_acl,
            "audited_nodes": online_nodes.len(),
            "live_snapshots": live_mesh_snapshots,
            "tool_trace": tool_trace,
            "proposals": stored_props,
            "audited_at": Utc::now().to_rfc3339(),
        }),
    ))
}
