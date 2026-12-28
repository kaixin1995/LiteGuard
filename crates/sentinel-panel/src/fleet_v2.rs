use super::auth_handlers::{
    json_with_request_id, request_id_from_headers, require_session, require_session_write,
    V2ApiError,
};
use super::auth_repo::AuditLogEntry;
use super::auth_v2::{effective_client_ip, generate_random_token, sha256_hex};
use super::notify_v2::{enqueue_event_notifications, EventNotifyInput};
use super::{
    invalidate_summary_cache, sqlite_lock_error, AppState, PanelRole, PanelStreamEvent,
};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use rusqlite::{params, OptionalExtension};
use sentinel_core::panel_auth::{constant_time_eq, panel_body_sha256_hex, panel_v2_signature_hex};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;
use uuid::Uuid;

const ENROLLMENT_TTL_MINUTES: i64 = 15;
const KEY_ROTATION_GRACE_HOURS: i64 = 24;
const AGENT_CLOCK_SKEW_SECONDS: i64 = 120;
const MAX_V2_EVENT_BATCH: usize = 100;
const MAX_V2_EVENT_BODY_BYTES: usize = 512 * 1024;

#[derive(Debug, Deserialize)]
pub(super) struct CreateEnrollmentRequest {
    group_id: Option<String>,
    #[serde(default)]
    label: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct AgentEnrollRequest {
    enrollment_token: String,
    hostname: String,
    #[serde(default)]
    display_name: String,
    agent_version: String,
    #[serde(default = "default_strict_privacy")]
    privacy_mode: String,
    #[serde(default)]
    capabilities: Value,
    #[serde(default)]
    os_info: Value,
}

fn default_strict_privacy() -> String {
    "strict".to_string()
}

#[derive(Debug, Deserialize)]
pub(super) struct AgentHeartbeatRequest {
    #[serde(default)]
    node_id: Option<String>,
    #[serde(default)]
    agent_version: Option<String>,
    #[serde(default)]
    privacy_mode: Option<String>,
    #[serde(default)]
    keepalive: bool,
    sent_at: Option<DateTime<Utc>>,
    #[serde(default)]
    enabled_features: Vec<String>,
    #[serde(default)]
    capabilities: Option<Value>,
    #[serde(default)]
    os_info: Option<Value>,
    #[serde(default)]
    metrics: Option<Value>,
    #[serde(default)]
    storage: Option<Value>,
    #[serde(default)]
    scan: Option<Value>,
    #[serde(default)]
    live_network: Option<Vec<AgentLiveNetworkItem>>,
    #[serde(default)]
    live_processes: Option<Value>,
}

#[derive(Debug, Deserialize)]
pub(super) struct AgentLiveNetworkItem {
    direction: String,
    #[serde(default = "default_tcp_proto")]
    protocol: String,
    #[serde(default)]
    local_addr: String,
    #[serde(default)]
    local_port: i64,
    #[serde(default)]
    remote_addr: String,
    #[serde(default)]
    remote_port: i64,
    #[serde(default)]
    socket_state: String,
    #[serde(default)]
    process_name: String,
    #[serde(default)]
    executable: String,
    #[serde(default)]
    pid: String,
    #[serde(default = "default_internal_scope")]
    scope: String,
}

fn default_tcp_proto() -> String {
    "tcp".to_string()
}

fn default_internal_scope() -> String {
    "internal".to_string()
}

#[derive(Debug, Deserialize)]
pub(super) struct AgentEventsBatchRequest {
    #[serde(default)]
    node_id: Option<String>,
    #[serde(default)]
    events: Vec<AgentV2EventItem>,
    #[serde(default)]
    checks: Vec<AgentCheckReportItem>,
    #[serde(default)]
    blocks: Vec<AgentBlockReportItem>,
}

#[derive(Debug, Deserialize)]
pub(super) struct AgentV2EventItem {
    event_id: String,
    #[serde(default = "default_finding_kind")]
    kind: String,
    observed_at: DateTime<Utc>,
    rule_id: String,
    #[serde(default)]
    title: String,
    #[serde(default = "default_medium_sev")]
    severity: String,
    #[serde(default = "default_medium_sev")]
    confidence: String,
    #[serde(default = "default_system_cat")]
    category: String,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    evidence: Vec<Value>,
    #[serde(default)]
    impact: Vec<String>,
    #[serde(default)]
    recommendations: Vec<String>,
    #[serde(default)]
    dedup_key: String,
    #[serde(default)]
    tier: Option<String>,
}

fn default_finding_kind() -> String {
    "finding".to_string()
}

fn default_medium_sev() -> String {
    "medium".to_string()
}

fn default_system_cat() -> String {
    "system".to_string()
}

#[derive(Debug, Deserialize)]
pub(super) struct AgentCheckReportItem {
    check_id: String,
    title: String,
    #[serde(default = "default_system_cat")]
    category: String,
    #[serde(default = "default_medium_sev")]
    severity: String,
    status: String,
    #[serde(default)]
    evidence_summary: String,
    #[serde(default)]
    rationale: String,
    #[serde(default)]
    remediation: String,
    #[serde(default)]
    business_impact: String,
    #[serde(default)]
    verification: String,
    #[serde(default = "default_rule_ver")]
    rule_version: String,
    #[serde(default = "default_distros")]
    applicable_distros: String,
    checked_at: Option<DateTime<Utc>>,
}

fn default_rule_ver() -> String {
    "1".to_string()
}

fn default_distros() -> String {
    "linux".to_string()
}

#[derive(Debug, Deserialize)]
pub(super) struct AgentBlockReportItem {
    #[serde(default)]
    id: String,
    ip: String,
    rule_id: String,
    #[serde(default)]
    finding_id: String,
    #[serde(default)]
    reason: String,
    #[serde(default = "default_local_backend")]
    backend: String,
    blocked_at: DateTime<Utc>,
    expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    expired: bool,
    firewall_present: Option<bool>,
}

fn default_local_backend() -> String {
    "nftables".to_string()
}

fn header_str<'a>(
    headers: &'a HeaderMap,
    name: &str,
    request_id: &str,
) -> Result<&'a str, V2ApiError> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            V2ApiError::new(
                StatusCode::UNAUTHORIZED,
                "missing_agent_header",
                format!("缺少认证请求头 {name}"),
                request_id,
            )
        })
}

fn parse_agent_timestamp(raw: &str) -> Option<i64> {
    if let Ok(ts) = raw.parse::<i64>() {
        return Some(ts);
    }
    DateTime::parse_from_rfc3339(raw)
        .ok()
        .map(|dt| dt.timestamp())
}

pub(crate) async fn verify_v2_agent_request(
    state: &AppState,
    remote_ip: std::net::IpAddr,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    body: &[u8],
    request_id: &str,
) -> Result<(String, String), V2ApiError> {
    if state.master_key.is_sealed() {
        return Err(V2ApiError::new(
            StatusCode::LOCKED,
            "kms_sealed",
            "面板主密钥当前处于封印等待解封状态，解封后自动恢复节点心跳与指令同步",
            request_id,
        ));
    }
    let node_id = header_str(headers, "x-liteguard-node-id", request_id)?;
    let key_id = header_str(headers, "x-liteguard-key-id", request_id)?;
    let ts_raw = header_str(headers, "x-liteguard-timestamp", request_id)?;
    let nonce = header_str(headers, "x-liteguard-nonce", request_id)?;
    let body_hash_hdr = header_str(headers, "x-liteguard-body-sha256", request_id)?;
    let signature_hdr = header_str(headers, "x-liteguard-signature", request_id)?;

    let client_ip = effective_client_ip(remote_ip, headers, &state.trusted_proxies).to_string();
    let now = Utc::now();
    if let Err(retry) =
        state
            .rate_limiter
            .check(&client_ip, &format!("agent:{node_id}"), now.timestamp())
    {
        return Err(V2ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "agent_rate_limited",
            format!("节点请求过于频繁，请 {retry} 秒后重试"),
            request_id,
        ));
    }

    let Some(ts_secs) = parse_agent_timestamp(ts_raw) else {
        return Err(V2ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_timestamp",
            "无效的时间戳",
            request_id,
        ));
    };
    if (now.timestamp() - ts_secs).abs() > AGENT_CLOCK_SKEW_SECONDS {
        return Err(V2ApiError::new(
            StatusCode::UNAUTHORIZED,
            "timestamp_out_of_window",
            "时间戳超出 ±120 秒允许窗口",
            request_id,
        ));
    }

    let actual_body_hash = panel_body_sha256_hex(body);
    if !constant_time_eq(&actual_body_hash, &body_hash_hdr.to_ascii_lowercase()) {
        return Err(V2ApiError::new(
            StatusCode::UNAUTHORIZED,
            "body_hash_mismatch",
            "请求体摘要不匹配",
            request_id,
        ));
    }

    // Lookup active or non-expired rotating node credential.
    let cred_row: Option<(String, String, Option<String>)> = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, request_id))?;
        let node_status: Option<String> = conn
            .query_row(
                "SELECT status FROM node_meta WHERE node_id = ?1",
                params![node_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), request_id))?;
        if matches!(node_status.as_deref(), Some("revoked" | "archived")) {
            return Err(V2ApiError::new(
                StatusCode::UNAUTHORIZED,
                "node_revoked",
                "该节点凭据已撤销",
                request_id,
            ));
        }
        conn.query_row(
            "SELECT secret_ciphertext, status, valid_until
             FROM node_credentials
             WHERE node_id = ?1 AND key_id = ?2",
            params![node_id, key_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| V2ApiError::from_panel_error(e.into(), request_id))?
    };

    let Some((ciphertext, status, valid_until)) = cred_row else {
        state
            .rate_limiter
            .record_failure(&client_ip, &format!("agent:{node_id}"), now.timestamp());
        return Err(V2ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_node_credential",
            "未知节点或密钥 ID",
            request_id,
        ));
    };

    if status == "revoked"
        || (status == "rotating"
            && valid_until
                .as_deref()
                .map_or(true, |vu| vu <= now.to_rfc3339().as_str()))
    {
        return Err(V2ApiError::new(
            StatusCode::UNAUTHORIZED,
            "expired_or_revoked_key",
            "节点密钥已过期或已撤销",
            request_id,
        ));
    }

    let secret_bytes = state
        .master_key
        .decrypt_with_aad(&format!("node-cred:{node_id}:{key_id}"), &ciphertext)
        .map_err(|_| {
            V2ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "credential_decrypt_failed",
                "节点凭据校验异常",
                request_id,
            )
        })?;
    let secret = String::from_utf8(secret_bytes).map_err(|_| {
        V2ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "credential_invalid_utf8",
            "节点凭据格式无效",
            request_id,
        )
    })?;

    let expected_sig = panel_v2_signature_hex(
        &secret,
        method,
        path,
        ts_secs,
        nonce,
        &actual_body_hash,
        node_id,
    );
    if !constant_time_eq(&expected_sig, &signature_hdr.to_ascii_lowercase()) {
        state
            .rate_limiter
            .record_failure(&client_ip, &format!("agent:{node_id}"), now.timestamp());
        return Err(V2ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_signature",
            "HMAC 签名校验失败",
            request_id,
        ));
    }

    // Consume nonce atomically to block replay attacks.
    let scoped_nonce = format!("v2:{node_id}:{nonce}");
    let expires_unix = now.timestamp() + AGENT_CLOCK_SKEW_SECONDS * 2;
    {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, request_id))?;
        let inserted = conn
            .execute(
                "INSERT OR IGNORE INTO ingest_nonces (nonce, node_id, expires_at) VALUES (?1, ?2, ?3)",
                params![scoped_nonce, node_id, expires_unix],
            )
            .map_err(|e| V2ApiError::from_panel_error(e.into(), request_id))?;
        if inserted == 0 {
            return Err(V2ApiError::new(
                StatusCode::CONFLICT,
                "replay_detected",
                "检测到重放 nonce，拒绝请求",
                request_id,
            ));
        }
        let _ = conn.execute(
            "DELETE FROM ingest_nonces WHERE expires_at < ?1",
            params![now.timestamp()],
        );
    }

    state
        .rate_limiter
        .record_success(&client_ip, &format!("agent:{node_id}"));
    Ok((node_id.to_string(), key_id.to_string()))
}

pub(super) async fn enrollments_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) = require_session(&state, &headers, &request_id).await?;
    if !user.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可查看节点注册凭据",
            &request_id,
        ));
    }
    let items: Vec<Value> = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let mut stmt = conn
            .prepare(
                "SELECT e.id, e.group_id, COALESCE(g.name, ''), e.label, e.created_by,
                        e.created_at, e.expires_at, e.consumed_at, e.consumed_node_id
                 FROM enrollments e
                 LEFT JOIN node_groups g ON g.id = e.group_id
                 ORDER BY e.created_at DESC LIMIT 50",
            )
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "group_id": r.get::<_, Option<String>>(1)?,
                    "group_name": r.get::<_, String>(2)?,
                    "label": r.get::<_, String>(3)?,
                    "created_by": r.get::<_, String>(4)?,
                    "created_at": r.get::<_, String>(5)?,
                    "expires_at": r.get::<_, String>(6)?,
                    "consumed_at": r.get::<_, Option<String>>(7)?,
                    "consumed_node_id": r.get::<_, Option<String>>(8)?,
                }))
            })
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?);
        }
        out
    };
    Ok(json_with_request_id(&request_id, json!({ "items": items })))
}

pub(super) struct CliIssuedEnrollment {
    pub(super) id: String,
    pub(super) raw_token: String,
    pub(super) label: String,
    pub(super) expires_at: String,
}

pub(super) async fn issue_enrollment_for_cli(
    repo: &crate::Repository,
    raw_label: &str,
    raw_group_id: Option<&str>,
) -> Result<CliIssuedEnrollment, String> {
    let raw_token = format!("enr_{}", generate_random_token(24));
    let token_hash = sha256_hex(raw_token.as_bytes());
    let id = Uuid::new_v4().to_string();
    let now = Utc::now();
    let expires_at = (now + Duration::minutes(ENROLLMENT_TTL_MINUTES)).to_rfc3339();
    let label: String = raw_label.trim().chars().take(64).collect();
    let group_id = raw_group_id.map(str::trim).filter(|s| !s.is_empty());

    {
        let conn = repo
            .connection
            .lock()
            .map_err(|_| "database lock poisoned".to_string())?;
        if let Some(gid) = group_id {
            let exists: Option<String> = conn
                .query_row(
                    "SELECT id FROM node_groups WHERE id = ?1",
                    params![gid],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| e.to_string())?;
            if exists.is_none() {
                return Err(format!("node group not found: {gid}"));
            }
        }
        conn.execute(
            "INSERT INTO enrollments (id, token_hash, group_id, label, created_by, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![id, token_hash, group_id, label, "local-cli", now.to_rfc3339(), expires_at],
        )
        .map_err(|e| e.to_string())?;
    }

    let request_id = format!("cli-{}", Uuid::new_v4());
    let _ = repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: None,
            actor: "local-cli",
            action: "enrollment_created",
            target_type: "enrollment",
            target_id: &id,
            result: "success",
            detail: json!({ "label": label, "group_id": group_id, "source": "cli" }),
            source_ip: "127.0.0.1",
            request_id: &request_id,
        })
        .await;

    Ok(CliIssuedEnrollment {
        id,
        raw_token,
        label,
        expires_at,
    })
}

pub(super) async fn enrollments_create(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<CreateEnrollmentRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !actor.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可创建节点注册凭据",
            &request_id,
        ));
    }

    let raw_token = format!("enr_{}", generate_random_token(24));
    let token_hash = sha256_hex(raw_token.as_bytes());
    let id = Uuid::new_v4().to_string();
    let now = Utc::now();
    let expires_at = (now + Duration::minutes(ENROLLMENT_TTL_MINUTES)).to_rfc3339();
    let label: String = body.label.trim().chars().take(64).collect();
    let group_id = body
        .group_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        if let Some(gid) = group_id {
            let exists: Option<String> = conn
                .query_row(
                    "SELECT id FROM node_groups WHERE id = ?1",
                    params![gid],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
            if exists.is_none() {
                return Err(V2ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "group_not_found",
                    "指定的节点分组不存在",
                    &request_id,
                ));
            }
        }
        conn.execute(
            "INSERT INTO enrollments (id, token_hash, group_id, label, created_by, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![id, token_hash, group_id, label, actor.username, now.to_rfc3339(), expires_at],
        )
        .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
    }

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&actor.id),
            actor: &actor.username,
            action: "enrollment_created",
            target_type: "enrollment",
            target_id: &id,
            result: "success",
            detail: json!({ "label": label, "group_id": group_id }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    Ok(json_with_request_id(
        &request_id,
        json!({
            "id": id,
            "enrollment_token": raw_token,
            "expires_at": expires_at,
            "group_id": group_id,
            "label": label,
            "install_hint": "使用环境变量或文件传递注册口令（避免进入命令行参数与历史记录）：LITEGUARD_ENROLL_TOKEN=<token> vps-sentinel panel enroll --panel-url <HTTPS_PANEL_URL>",
        }),
    ))
}

pub(super) async fn enrollments_delete(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !actor.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可删除注册凭据",
            &request_id,
        ));
    }
    let affected = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        conn.execute(
            "DELETE FROM enrollments WHERE id = ?1 AND consumed_at IS NULL",
            params![id],
        )
        .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?
    };
    if affected == 0 {
        return Err(V2ApiError::new(
            StatusCode::NOT_FOUND,
            "enrollment_not_found_or_consumed",
            "注册凭据不存在或已消费",
            &request_id,
        ));
    }
    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&actor.id),
            actor: &actor.username,
            action: "enrollment_revoked",
            target_type: "enrollment",
            target_id: &id,
            result: "success",
            detail: json!({}),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;
    Ok(json_with_request_id(&request_id, json!({ "ok": true })))
}

pub(super) async fn agent_enroll(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<AgentEnrollRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    if state.master_key.is_sealed() {
        return Err(V2ApiError::new(
            StatusCode::LOCKED,
            "kms_sealed",
            "面板主密钥当前处于密封锁定状态，请先完成 ZeroGate KMS 解封",
            &request_id,
        ));
    }
    super::auth_v2::require_https_or_dev(
        remote_addr.ip(),
        &headers,
        &state.trusted_proxies,
        state.allow_insecure_http,
    )
    .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let now = Utc::now();
    if let Err(retry) = state
        .rate_limiter
        .check(&client_ip, "agent_enroll", now.timestamp())
    {
        return Err(V2ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            format!("注册尝试过于频繁，请 {retry} 秒后重试"),
            &request_id,
        ));
    }

    let token = body.enrollment_token.trim();
    if token.is_empty() {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "missing_enrollment_token",
            "缺少注册凭据",
            &request_id,
        ));
    }
    let hostname: String = body.hostname.trim().chars().take(128).collect();
    let display_name: String = if body.display_name.trim().is_empty() {
        hostname.clone()
    } else {
        body.display_name.trim().chars().take(64).collect()
    };
    if hostname.is_empty() {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "missing_hostname",
            "缺少节点主机名",
            &request_id,
        ));
    }

    let node_id = Uuid::new_v4().to_string();
    let key_id = format!("key_{}", generate_random_token(8));
    let node_secret = generate_random_token(32);
    let cred_cipher = state
        .master_key
        .encrypt_with_aad(
            &format!("node-cred:{node_id}:{key_id}"),
            node_secret.as_bytes(),
        )
        .map_err(|e| {
            V2ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "credential_encrypt_error",
                e.to_string(),
                &request_id,
            )
        })?;

    let token_hash = sha256_hex(token.as_bytes());
    let now_str = now.to_rfc3339();
    let caps_json = body.capabilities.to_string();
    let os_json = body.os_info.to_string();

    let enrollment_id: String = {
        let mut conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let tx = conn
            .transaction()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        struct EnrollmentLookupRow {
            id: String,
            group_id: Option<String>,
            label: String,
            consumed_at: Option<String>,
            expires_at: String,
        }
        let row: Option<EnrollmentLookupRow> = tx
            .query_row(
                "SELECT id, group_id, label, consumed_at, expires_at
                 FROM enrollments WHERE token_hash = ?1",
                params![token_hash],
                |r| {
                    Ok(EnrollmentLookupRow {
                        id: r.get(0)?,
                        group_id: r.get(1)?,
                        label: r.get(2)?,
                        consumed_at: r.get(3)?,
                        expires_at: r.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let Some(enr) = row else {
            state
                .rate_limiter
                .record_failure(&client_ip, "agent_enroll", now.timestamp());
            return Err(V2ApiError::new(
                StatusCode::UNAUTHORIZED,
                "invalid_enrollment_token",
                "注册凭据无效",
                &request_id,
            ));
        };
        let (eid, group_id, label, consumed_at, expires_at) = (
            enr.id,
            enr.group_id,
            enr.label,
            enr.consumed_at,
            enr.expires_at,
        );
        if consumed_at.is_some() {
            return Err(V2ApiError::new(
                StatusCode::CONFLICT,
                "enrollment_token_consumed",
                "注册凭据已被使用",
                &request_id,
            ));
        }
        if expires_at <= now_str {
            return Err(V2ApiError::new(
                StatusCode::UNAUTHORIZED,
                "enrollment_token_expired",
                "注册凭据已过期",
                &request_id,
            ));
        }

        let updated = tx
            .execute(
                "UPDATE enrollments SET consumed_at = ?1, consumed_node_id = ?2 WHERE id = ?3 AND consumed_at IS NULL",
                params![now_str, node_id, eid],
            )
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        if updated == 0 {
            return Err(V2ApiError::new(
                StatusCode::CONFLICT,
                "enrollment_token_consumed",
                "注册凭据已被并发消费",
                &request_id,
            ));
        }

        let final_name = if !label.is_empty() && display_name == hostname {
            label
        } else {
            display_name
        };
        tx.execute(
            "INSERT INTO nodes (node_id, node_name, host_id, hostname, agent_version, privacy_mode, enabled_features_json, storage_json, metrics_json, last_seen_at, updated_at)
             VALUES (?1, ?2, ?1, ?3, ?4, ?5, '[]', '{}', '{}', ?6, ?6)",
            params![
                node_id,
                final_name,
                hostname,
                body.agent_version.trim(),
                body.privacy_mode.trim(),
                now_str
            ],
        )
        .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let enroll_remote_enabled = if body
            .capabilities
            .get("remote_control_enabled")
            .and_then(Value::as_bool)
            == Some(true)
        {
            1i64
        } else {
            0i64
        };
        tx.execute(
            "INSERT INTO node_meta (node_id, display_name, group_id, capabilities_json, remote_control_enabled, os_info_json, enrolled_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
            params![node_id, final_name, group_id, caps_json, enroll_remote_enabled, os_json, now_str],
        )
        .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        tx.execute(
            "INSERT INTO node_credentials (id, node_id, key_id, secret_ciphertext, status, created_at)
             VALUES (?1, ?2, ?3, ?4, 'active', ?5)",
            params![Uuid::new_v4().to_string(), node_id, key_id, cred_cipher, now_str],
        )
        .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        tx.commit()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        eid
    };

    state
        .rate_limiter
        .record_success(&client_ip, "agent_enroll");
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: None,
            actor: &node_id,
            action: "node_enrolled",
            target_type: "node",
            target_id: &node_id,
            result: "success",
            detail: json!({ "enrollment_id": enrollment_id, "key_id": key_id }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;
    invalidate_summary_cache(&state);
    let _ = state.events.send(PanelStreamEvent::refresh_datasets(
        PanelRole::Public,
        vec!["nodes", "summary"],
    ));

    let control_public_key_hex = super::policy_v2::ensure_control_signing_key(&state)
        .map(|(_, pub_hex)| pub_hex)
        .unwrap_or_default();

    Ok(json_with_request_id(
        &request_id,
        json!({
            "node_id": node_id,
            "key_id": key_id,
            "node_secret": node_secret,
            "control_public_key_hex": control_public_key_hex,
            "server_time": now_str,
        }),
    ))
}

pub(super) async fn node_rotate_key(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(node_id): Path<String>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !actor.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可轮换节点密钥",
            &request_id,
        ));
    }

    let new_key_id = format!("key_{}", generate_random_token(8));
    let new_secret = generate_random_token(32);
    let cred_cipher = state
        .master_key
        .encrypt_with_aad(
            &format!("node-cred:{node_id}:{new_key_id}"),
            new_secret.as_bytes(),
        )
        .map_err(|e| {
            V2ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "credential_encrypt_error",
                e.to_string(),
                &request_id,
            )
        })?;

    let now = Utc::now();
    let now_str = now.to_rfc3339();
    let grace_until = (now + Duration::hours(KEY_ROTATION_GRACE_HOURS)).to_rfc3339();

    {
        let mut conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let tx = conn
            .transaction()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let exists: Option<String> = tx
            .query_row(
                "SELECT node_id FROM nodes WHERE node_id = ?1",
                params![node_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        if exists.is_none() {
            return Err(V2ApiError::new(
                StatusCode::NOT_FOUND,
                "node_not_found",
                "节点不存在",
                &request_id,
            ));
        }
        tx.execute(
            "UPDATE node_credentials
             SET status = 'rotating', valid_until = ?1
             WHERE node_id = ?2 AND status = 'active'",
            params![grace_until, node_id],
        )
        .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        tx.execute(
            "INSERT INTO node_credentials (id, node_id, key_id, secret_ciphertext, status, created_at)
             VALUES (?1, ?2, ?3, ?4, 'active', ?5)",
            params![Uuid::new_v4().to_string(), node_id, new_key_id, cred_cipher, now_str],
        )
        .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        tx.commit()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
    }

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&actor.id),
            actor: &actor.username,
            action: "node_key_rotated",
            target_type: "node",
            target_id: &node_id,
            result: "success",
            detail: json!({ "new_key_id": new_key_id, "grace_until": grace_until }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    Ok(json_with_request_id(
        &request_id,
        json!({
            "node_id": node_id,
            "key_id": new_key_id,
            "node_secret": new_secret,
            "previous_valid_until": grace_until,
        }),
    ))
}

pub(super) async fn node_revoke(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(node_id): Path<String>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !actor.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可撤销节点认证",
            &request_id,
        ));
    }
    let now_str = Utc::now().to_rfc3339();
    {
        let mut conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let tx = conn
            .transaction()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let exists: Option<String> = tx
            .query_row(
                "SELECT node_id FROM nodes WHERE node_id = ?1",
                params![node_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        if exists.is_none() {
            return Err(V2ApiError::new(
                StatusCode::NOT_FOUND,
                "node_not_found",
                "节点不存在",
                &request_id,
            ));
        }
        tx.execute(
            "UPDATE node_credentials SET status = 'revoked', revoked_at = ?1 WHERE node_id = ?2 AND status != 'revoked'",
            params![now_str, node_id],
        )
        .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        tx.execute(
            "INSERT INTO node_meta (node_id, status, archived_at, updated_at)
             VALUES (?1, 'revoked', ?2, ?2)
             ON CONFLICT(node_id) DO UPDATE SET status = 'revoked', archived_at = excluded.archived_at, updated_at = excluded.updated_at",
            params![node_id, now_str],
        )
        .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        tx.commit()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
    }

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&actor.id),
            actor: &actor.username,
            action: "node_revoked",
            target_type: "node",
            target_id: &node_id,
            result: "success",
            detail: json!({}),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;
    invalidate_summary_cache(&state);

    Ok(json_with_request_id(
        &request_id,
        json!({ "ok": true, "node_id": node_id }),
    ))
}

pub(super) async fn agent_heartbeat(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    if body.len() > MAX_V2_EVENT_BODY_BYTES {
        return Err(V2ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "body_too_large",
            "心跳载荷超出大小上限",
            &request_id,
        ));
    }
    let (node_id, _) = verify_v2_agent_request(
        &state,
        remote_addr.ip(),
        &headers,
        "POST",
        "/api/v2/agent/heartbeat",
        &body,
        &request_id,
    )
    .await?;

    let payload: AgentHeartbeatRequest = serde_json::from_slice(&body).map_err(|e| {
        V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_json",
            e.to_string(),
            &request_id,
        )
    })?;
    if payload
        .node_id
        .as_deref()
        .is_some_and(|n| !n.trim().is_empty() && n.trim() != node_id)
    {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "node_identity_mismatch",
            "请求体 node_id 与认证节点身份不一致",
            &request_id,
        ));
    }

    let now = Utc::now();
    let now_str = now.to_rfc3339();
    let skew = payload
        .sent_at
        .map(|s| (now.timestamp() - s.timestamp()).abs())
        .unwrap_or(0);
    let features_json =
        serde_json::to_string(&payload.enabled_features).unwrap_or_else(|_| "[]".to_string());
    let metrics_val = payload.metrics.unwrap_or_else(|| json!({}));
    let storage_val = payload.storage.unwrap_or_else(|| json!({}));
    let scan_val = payload.scan.unwrap_or_else(|| json!({}));

    let (policy_revision, pending_commands, auto_recovered) = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        if let Some(ver) = payload.agent_version.as_deref() {
            let _ = conn.execute(
                "UPDATE nodes SET agent_version = ?1 WHERE node_id = ?2",
                params![ver.trim(), node_id],
            );
        }
        if let Some(pm) = payload.privacy_mode.as_deref() {
            let _ = conn.execute(
                "UPDATE nodes SET privacy_mode = ?1 WHERE node_id = ?2",
                params![pm.trim(), node_id],
            );
        }
        if payload.keepalive {
            conn.execute(
                "UPDATE nodes SET last_seen_at = ?1, updated_at = ?1 WHERE node_id = ?2",
                params![now_str, node_id],
            )
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
            conn.execute(
                "INSERT INTO node_meta (node_id, clock_skew_seconds, updated_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT(node_id) DO UPDATE SET clock_skew_seconds = excluded.clock_skew_seconds, updated_at = excluded.updated_at",
                params![node_id, skew, now_str],
            )
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
            let rev: i64 = conn
                .query_row(
                    "SELECT COALESCE(MAX(revision), 0) FROM policy_versions WHERE status = 'published'",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let cmds: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM commands WHERE node_id = ?1 AND state IN ('queued', 'delivered')",
                    params![node_id],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            (rev, cmds, 0usize)
        } else {
            // Detect stale Outbox replay (e.g. payloads queued hours ago while panel was sealed or offline).
            // Never allow a historical Outbox snapshot to overwrite newer live metrics, uptime, network,
            // processes, capabilities, or corrupt `clock_skew_seconds`!
            let existing_metrics_raw: Option<String> = conn
                .query_row(
                    "SELECT metrics_json FROM nodes WHERE node_id = ?1",
                    params![node_id],
                    |r| r.get(0),
                )
                .optional()
                .ok()
                .flatten();
            let has_existing_metrics = existing_metrics_raw
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty() && s != "{}" && s != "null");
            let existing_sampled_at = existing_metrics_raw
                .as_deref()
                .and_then(|s| serde_json::from_str::<Value>(s).ok())
                .and_then(|v| {
                    v.get("sampled_at")
                        .and_then(Value::as_str)
                        .and_then(|ts| DateTime::parse_from_rfc3339(ts).ok())
                        .map(|dt| dt.with_timezone(&Utc))
                });
            let is_older_than_5m = payload
                .sent_at
                .is_some_and(|s| now.signed_duration_since(s).num_seconds() > 300);
            let is_older_than_stored = match (payload.sent_at, existing_sampled_at) {
                (Some(sent), Some(stored)) => sent < stored,
                _ => false,
            };
            let is_stale_backfill = has_existing_metrics && (is_older_than_5m || is_older_than_stored);

            // Always record the historical heartbeat row and refresh `last_seen_at` (agent is live right now).
            conn.execute(
                "INSERT INTO heartbeats (message_id, node_id, sent_at, received_at, scan_json)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    Uuid::new_v4().to_string(),
                    node_id,
                    payload
                        .sent_at
                        .map(|d| d.to_rfc3339())
                        .unwrap_or_else(|| now_str.clone()),
                    now_str,
                    scan_val.to_string()
                ],
            )
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;

            if is_stale_backfill {
                conn.execute(
                    "UPDATE nodes SET last_seen_at = ?1, updated_at = ?1 WHERE node_id = ?2",
                    params![now_str, node_id],
                )
                .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
                let rev: i64 = conn
                    .query_row(
                        "SELECT COALESCE(MAX(revision), 0) FROM policy_versions WHERE status = 'published'",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap_or(0);
                let cmds: i64 = conn
                    .query_row(
                        "SELECT COUNT(*) FROM commands WHERE node_id = ?1 AND state IN ('queued', 'delivered')",
                        params![node_id],
                        |r| r.get(0),
                    )
                    .unwrap_or(0);
                (rev, cmds, 0usize)
            } else {
                conn.execute(
                    "UPDATE nodes
                     SET enabled_features_json = ?1, metrics_json = ?2, storage_json = ?3, last_seen_at = ?4, updated_at = ?4
                     WHERE node_id = ?5",
                    params![
                        features_json,
                        metrics_val.to_string(),
                        storage_val.to_string(),
                        now_str,
                        node_id
                    ],
                )
                .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
                conn.execute(
                    "INSERT INTO node_meta (node_id, clock_skew_seconds, updated_at) VALUES (?1, ?2, ?3)
                     ON CONFLICT(node_id) DO UPDATE SET clock_skew_seconds = excluded.clock_skew_seconds, updated_at = excluded.updated_at",
                    params![node_id, skew, now_str],
                )
                .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
                let caps_snapshot = payload.capabilities.clone();
                if let Some(caps) = payload.capabilities {
                    let remote_enabled = i64::from(
                        caps.get("remote_control_enabled")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                    );
                    let max_ban = caps
                        .get("remote_control_max_ban_seconds")
                        .and_then(Value::as_i64)
                        .map_or(86_400, |v| v.clamp(60, 86_400));
                    let rescue_json = caps
                        .get("remote_control_rescue_ips")
                        .map(ToString::to_string)
                        .unwrap_or_else(|| "[]".to_string());
                    let _ = conn.execute(
                        "UPDATE node_meta
                         SET capabilities_json = ?1,
                             remote_control_enabled = ?2,
                             max_ban_seconds = ?3,
                             rescue_ips_json = ?4
                         WHERE node_id = ?5",
                        params![
                            caps.to_string(),
                            remote_enabled,
                            max_ban,
                            rescue_json,
                            node_id
                        ],
                    );
                }
                if let Some(os) = payload.os_info {
                    let _ = conn.execute(
                        "UPDATE node_meta SET os_info_json = ?1 WHERE node_id = ?2",
                        params![os.to_string(), node_id],
                    );
                }
                let mut exposed_mesh_ports: Option<std::collections::BTreeSet<i64>> = None;
                if let Some(net_items) = payload.live_network {
                    let mut ports_set = std::collections::BTreeSet::new();
                    let has_listening = net_items
                        .iter()
                        .any(|item| !item.direction.trim().eq_ignore_ascii_case("outbound"));
                    let _ = conn.execute(
                        "DELETE FROM node_live_network WHERE node_id = ?1",
                        params![node_id],
                    );
                    for (idx, item) in net_items.into_iter().take(200).enumerate() {
                        let row_id = format!("{node_id}:{idx}");
                        let dir = match item.direction.trim().to_ascii_lowercase().as_str() {
                            "outbound" => "outbound",
                            _ => "listening",
                        };
                        if dir == "listening" {
                            let scope_lc = item.scope.trim().to_ascii_lowercase();
                            let addr = item.local_addr.trim();
                            let is_wildcard_or_mesh = scope_lc == "public"
                                || scope_lc == "mesh"
                                || addr == "0.0.0.0"
                                || addr == "::"
                                || addr == "*"
                                || addr.starts_with("100.");
                            if is_wildcard_or_mesh && (1..=65535).contains(&item.local_port) {
                                ports_set.insert(item.local_port);
                            }
                        }
                        let _ = conn.execute(
                            "INSERT INTO node_live_network
                             (id, node_id, direction, protocol, local_addr, local_port, remote_addr, remote_port, socket_state, process_name, executable, pid, scope, updated_at)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                            params![
                                row_id,
                                node_id,
                                dir,
                                item.protocol.trim().chars().take(16).collect::<String>(),
                                item.local_addr.trim().chars().take(96).collect::<String>(),
                                item.local_port.clamp(0, 65535),
                                item.remote_addr.trim().chars().take(96).collect::<String>(),
                                item.remote_port.clamp(0, 65535),
                                item.socket_state.trim().chars().take(32).collect::<String>(),
                                item.process_name.trim().chars().take(64).collect::<String>(),
                                item.executable.trim().chars().take(256).collect::<String>(),
                                item.pid.trim().chars().take(24).collect::<String>(),
                                item.scope.trim().chars().take(24).collect::<String>(),
                                now_str
                            ],
                        );
                    }
                    if has_listening {
                        exposed_mesh_ports = Some(ports_set);
                    }
                }
                if let Some(proc_snap) = payload.live_processes {
                    if let Some(items_arr) = proc_snap.get("items").and_then(Value::as_array) {
                        let capped_items: Vec<Value> = items_arr.iter().take(200).cloned().collect();
                        let summary_val = proc_snap
                            .get("summary")
                            .cloned()
                            .unwrap_or_else(|| json!({ "total_count": capped_items.len() }));
                        let summary_json = serde_json::to_string(&summary_val)
                            .unwrap_or_else(|_| "{}".to_string());
                        let items_json = serde_json::to_string(&capped_items)
                            .unwrap_or_else(|_| "[]".to_string());
                        if items_json.len() <= 300_000 {
                            let _ = conn.execute(
                                "INSERT INTO node_live_processes (node_id, summary_json, items_json, updated_at)
                                 VALUES (?1, ?2, ?3, ?4)
                                 ON CONFLICT(node_id) DO UPDATE SET
                                   summary_json = excluded.summary_json,
                                   items_json = excluded.items_json,
                                   updated_at = excluded.updated_at",
                                params![node_id, summary_json, items_json, now_str],
                            );
                        }
                    }
                }
                let auto_recovered = crate::v2_repo::reconcile_posture_auto_recovery(
                    &conn,
                    &node_id,
                    caps_snapshot.as_ref(),
                    exposed_mesh_ports.as_ref(),
                    &now_str,
                );
                let rev: i64 = conn
                    .query_row(
                        "SELECT COALESCE(MAX(revision), 0) FROM policy_versions WHERE status = 'published'",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap_or(0);
                let cmds: i64 = conn
                    .query_row(
                        "SELECT COUNT(*) FROM commands WHERE node_id = ?1 AND state IN ('queued', 'delivered')",
                        params![node_id],
                        |r| r.get(0),
                    )
                    .unwrap_or(0);
                (rev, cmds, auto_recovered)
            }
        }
    };

    invalidate_summary_cache(&state);
    let mut refresh_sets = vec!["nodes", "summary"];
    if auto_recovered > 0 {
        refresh_sets.push("findings");
    }
    let _ = state
        .events
        .send(PanelStreamEvent::refresh_datasets(PanelRole::Public, refresh_sets));

    Ok(json_with_request_id(
        &request_id,
        json!({
            "ok": true,
            "server_time": now_str,
            "policy_revision": policy_revision,
            "pending_commands_count": pending_commands,
        }),
    ))
}

pub(super) async fn agent_events(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    if body.len() > MAX_V2_EVENT_BODY_BYTES {
        return Err(V2ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "body_too_large",
            "批量事件超出 512 KiB 硬上限",
            &request_id,
        ));
    }
    let (node_id, _) = verify_v2_agent_request(
        &state,
        remote_addr.ip(),
        &headers,
        "POST",
        "/api/v2/agent/events",
        &body,
        &request_id,
    )
    .await?;

    let batch: AgentEventsBatchRequest = serde_json::from_slice(&body).map_err(|e| {
        V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_json",
            e.to_string(),
            &request_id,
        )
    })?;
    if batch
        .node_id
        .as_deref()
        .is_some_and(|n| !n.trim().is_empty() && n.trim() != node_id)
    {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "node_identity_mismatch",
            "请求体 node_id 与认证节点身份不一致",
            &request_id,
        ));
    }
    if batch.events.len() > MAX_V2_EVENT_BATCH {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "batch_too_large",
            format!("单批最多上报 {MAX_V2_EVENT_BATCH} 条事件"),
            &request_id,
        ));
    }

    let now_str = Utc::now().to_rfc3339();
    let mut accepted = 0_usize;
    let mut duplicates = 0_usize;
    let mut rejected = Vec::new();
    let mut notify_queue = Vec::new();

    let node_name: String = {
        let mut conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let nname: String = conn
            .query_row(
                "SELECT COALESCE(NULLIF(m.display_name, ''), n.node_name)
                 FROM nodes n LEFT JOIN node_meta m ON m.node_id = n.node_id
                 WHERE n.node_id = ?1",
                params![node_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?
            .unwrap_or_else(|| node_id.clone());

        let tx = conn
            .transaction()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;

        for item in &batch.events {
            let eid = item.event_id.trim();
            if eid.is_empty() || eid.len() > 191 || item.rule_id.trim().is_empty() {
                rejected.push(json!({ "event_id": item.event_id, "reason": "missing_id_or_rule" }));
                continue;
            }
            let composite_id = format!("{node_id}:{eid}");
            let kind = item.kind.trim().to_ascii_lowercase();
            // Keep raw source/target IPs intact in private admin storage so admins & AI Butler
            // can investigate exact root causes; public read endpoints still apply full redaction.
            let title = item.title.trim().to_string();
            let subject = item.summary.trim().to_string();
            let ev_val = Value::Array(item.evidence.clone());

            if kind == "baseline_drift" {
                let inserted = tx
                    .execute(
                        "INSERT OR IGNORE INTO baseline_drifts
                         (id, node_id, finding_id, rule_id, category, severity, subject, review_signature, timestamp, tier, score, review_action, reasons_json, received_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, '', ?8, ?9, NULL, 'needs_review', ?10, ?11)",
                        params![
                            composite_id,
                            node_id,
                            eid,
                            item.rule_id.trim(),
                            item.category.trim().to_ascii_lowercase(),
                            item.severity.trim().to_ascii_lowercase(),
                            subject,
                            item.observed_at.to_rfc3339(),
                            item.tier.as_deref().unwrap_or("suspicious"),
                            ev_val.to_string(),
                            now_str
                        ],
                    )
                    .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
                if inserted == 0 {
                    duplicates += 1;
                } else {
                    accepted += 1;
                    let should_notify = crate::v2_repo::apply_ingest_suppression_and_dedup(
                        &tx,
                        "baseline_drift",
                        &composite_id,
                        &node_id,
                        item.rule_id.trim(),
                        &subject,
                        &now_str,
                    )
                    .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
                    if should_notify {
                        notify_queue.push((
                            item.rule_id.clone(),
                            "baseline_drift",
                            composite_id,
                            item.severity.clone(),
                            item.category.clone(),
                            subject,
                        ));
                    }
                }
            } else {
                let impact_j =
                    serde_json::to_string(&item.impact).unwrap_or_else(|_| "[]".to_string());
                let rec_j = serde_json::to_string(&item.recommendations)
                    .unwrap_or_else(|_| "[]".to_string());
                let dedup = if item.dedup_key.trim().is_empty() {
                    composite_id.clone()
                } else {
                    item.dedup_key.trim().to_string()
                };
                let inserted = tx
                    .execute(
                        "INSERT OR IGNORE INTO findings
                         (id, node_id, rule_id, title, severity, confidence, category, subject, review_signature, timestamp, dedup_key, evidence_json, impact_json, recommendations_json, received_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, '', ?9, ?10, ?11, ?12, ?13, ?14)",
                        params![
                            composite_id,
                            node_id,
                            item.rule_id.trim(),
                            if title.is_empty() { item.rule_id.trim().to_string() } else { title },
                            item.severity.trim().to_ascii_lowercase(),
                            item.confidence.trim().to_ascii_lowercase(),
                            item.category.trim().to_ascii_lowercase(),
                            subject,
                            item.observed_at.to_rfc3339(),
                            dedup,
                            ev_val.to_string(),
                            impact_j,
                            rec_j,
                            now_str
                        ],
                    )
                    .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
                if inserted == 0 {
                    duplicates += 1;
                } else {
                    accepted += 1;
                    let should_notify = crate::v2_repo::apply_ingest_suppression_and_dedup(
                        &tx,
                        "finding",
                        &composite_id,
                        &node_id,
                        item.rule_id.trim(),
                        &subject,
                        &now_str,
                    )
                    .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
                    if should_notify {
                        notify_queue.push((
                            item.rule_id.clone(),
                            "finding",
                            composite_id,
                            item.severity.clone(),
                            item.category.clone(),
                            subject,
                        ));
                    }
                }
            }
        }

        for chk in &batch.checks {
            let st = chk.status.trim().to_ascii_lowercase();
            if !matches!(st.as_str(), "pass" | "fail" | "unknown" | "not_applicable") {
                continue;
            }
            let cid = format!("{node_id}:{}", chk.check_id.trim());
            let checked_at = chk.checked_at.unwrap_or_else(Utc::now).to_rfc3339();
            tx.execute(
                "INSERT INTO check_results
                 (id, node_id, check_id, title, category, severity, status, evidence_summary, rationale, remediation, business_impact, verification, rule_version, applicable_distros, checked_at, received_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
                 ON CONFLICT(node_id, check_id) DO UPDATE SET
                   title = excluded.title,
                   category = excluded.category,
                   severity = excluded.severity,
                   status = excluded.status,
                   evidence_summary = excluded.evidence_summary,
                   rationale = excluded.rationale,
                   remediation = excluded.remediation,
                   business_impact = excluded.business_impact,
                   verification = excluded.verification,
                   rule_version = excluded.rule_version,
                   applicable_distros = excluded.applicable_distros,
                   checked_at = excluded.checked_at,
                   received_at = excluded.received_at",
                params![
                    cid,
                    node_id,
                    chk.check_id.trim(),
                    chk.title.trim(),
                    chk.category.trim().to_ascii_lowercase(),
                    chk.severity.trim().to_ascii_lowercase(),
                    st,
                    chk.evidence_summary.trim(),
                    chk.rationale,
                    chk.remediation,
                    chk.business_impact,
                    chk.verification,
                    chk.rule_version,
                    chk.applicable_distros,
                    checked_at,
                    now_str
                ],
            )
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
            accepted += 1;
        }

        for blk in &batch.blocks {
            let clean_ip = blk.ip.trim();
            if clean_ip.parse::<std::net::IpAddr>().is_err() {
                continue;
            }
            let bid = if blk.id.trim().is_empty() {
                format!("{node_id}:{clean_ip}:{}", blk.rule_id.trim())
            } else {
                format!("{node_id}:{}", blk.id.trim())
            };
            tx.execute(
                "INSERT INTO active_blocks (id, node_id, ip, rule_id, finding_id, reason, backend, blocked_at, expires_at, expired, firewall_present, received_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                 ON CONFLICT(id) DO UPDATE SET
                   expires_at = excluded.expires_at,
                   expired = excluded.expired,
                   firewall_present = excluded.firewall_present,
                   received_at = excluded.received_at",
                params![
                    bid,
                    node_id,
                    blk.ip.trim(),
                    blk.rule_id.trim(),
                    blk.finding_id.trim(),
                    blk.reason.trim(),
                    blk.backend.trim(),
                    blk.blocked_at.to_rfc3339(),
                    blk.expires_at.map(|d| d.to_rfc3339()),
                    i64::from(blk.expired),
                    blk.firewall_present.map(i64::from),
                    now_str
                ],
            )
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
            accepted += 1;
        }

        tx.commit()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        nname
    };

    for (rule_id, target_type, target_id, severity, category, summary) in notify_queue {
        enqueue_event_notifications(
            &state,
            EventNotifyInput {
                node_id: &node_id,
                node_name: &node_name,
                rule_id: &rule_id,
                target_type,
                target_id: &target_id,
                severity: &severity,
                category: &category,
                summary: &summary,
            },
        )
        .await;
    }

    invalidate_summary_cache(&state);
    let _ = state.events.send(PanelStreamEvent::refresh_datasets(
        PanelRole::Public,
        vec![
            "summary",
            "trends",
            "nodes",
            "findings",
            "baseline_drifts",
            "active_blocks",
        ],
    ));

    Ok(json_with_request_id(
        &request_id,
        json!({
            "ok": true,
            "accepted": accepted,
            "duplicates": duplicates,
            "rejected": rejected,
        }),
    ))
}
