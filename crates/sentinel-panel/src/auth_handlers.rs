use super::auth_repo::{AuditLogEntry, NewUserParams, UpdateUserParams};
use super::auth_v2::{
    build_otpauth_uri, build_session_cookie, clear_session_cookie, effective_client_ip,
    encode_totp_base32, generate_recovery_codes, generate_totp_secret, require_https_or_dev,
    sanitize_user_agent, session_token_from_headers, validate_password, validate_username,
    verify_csrf_token, verify_origin_header, verify_totp_code, AuthSession, AuthUser, UserRole,
    DEFAULT_SESSION_ABSOLUTE_HOURS, DEFAULT_SESSION_IDLE_MINUTES,
};
use super::{AppState, PanelApiError};
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use uuid::Uuid;

#[derive(Debug, Serialize)]
pub(super) struct V2ErrorBody {
    pub code: String,
    pub message: String,
    pub request_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_errors: Option<BTreeMap<String, String>>,
}

#[derive(Debug)]
pub(super) struct V2ApiError {
    pub status: StatusCode,
    pub code: String,
    pub message: String,
    pub request_id: String,
    pub field_errors: Option<BTreeMap<String, String>>,
}

impl V2ApiError {
    pub(super) fn new(
        status: StatusCode,
        code: impl Into<String>,
        message: impl Into<String>,
        request_id: impl Into<String>,
    ) -> Self {
        Self {
            status,
            code: code.into(),
            message: message.into(),
            request_id: request_id.into(),
            field_errors: None,
        }
    }

    pub(super) fn from_panel_error(err: PanelApiError, request_id: &str) -> Self {
        let message = if err.status.is_server_error() {
            "服务器内部错误".to_string()
        } else {
            err.detail
        };
        Self::new(err.status, err.code, message, request_id)
    }

    pub(super) fn with_field(
        mut self,
        field: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        self.field_errors
            .get_or_insert_with(BTreeMap::new)
            .insert(field.into(), reason.into());
        self
    }
}

impl IntoResponse for V2ApiError {
    fn into_response(self) -> Response {
        let mut response = (
            self.status,
            Json(V2ErrorBody {
                code: self.code,
                message: self.message,
                request_id: self.request_id.clone(),
                field_errors: self.field_errors,
            }),
        )
            .into_response();
        if let Ok(value) = HeaderValue::from_str(&self.request_id) {
            response.headers_mut().insert("x-request-id", value);
        }
        response
    }
}

pub(super) fn request_id_from_headers(headers: &HeaderMap) -> String {
    headers
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| {
            !v.is_empty()
                && v.len() <= 64
                && v.chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
        })
        .map(str::to_string)
        .unwrap_or_else(|| Uuid::new_v4().to_string())
}

pub(super) fn json_with_request_id(request_id: &str, body: Value) -> Response {
    let mut response = Json(body).into_response();
    if let Ok(value) = HeaderValue::from_str(request_id) {
        response.headers_mut().insert("x-request-id", value);
    }
    response
}

fn json_with_session_cookie(
    request_id: &str,
    cookie_value: String,
    body: Value,
) -> Result<Response, V2ApiError> {
    let mut response = json_with_request_id(request_id, body);
    let header_value = HeaderValue::from_str(&cookie_value).map_err(|_| {
        V2ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "cookie_error",
            "生成会话 Cookie 失败",
            request_id,
        )
    })?;
    response
        .headers_mut()
        .append(header::SET_COOKIE, header_value);
    Ok(response)
}

pub(super) fn serialize_auth_user(user: &AuthUser) -> Value {
    json!({
        "id": user.id,
        "username": user.username,
        "role": user.role.as_str(),
        "all_nodes": user.all_nodes,
        "can_export": user.can_export,
        "can_block": user.can_block,
        "node_ids": user.node_ids.iter().collect::<Vec<_>>(),
        "totp_enabled": user.totp_enabled,
    })
}

#[derive(Debug, Deserialize)]
pub(super) struct InitRequest {
    init_token: String,
    username: String,
    password: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct LoginRequest {
    username: String,
    password: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct TotpVerifyRequest {
    challenge_token: String,
    code: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct PasswordChangeRequest {
    current_password: String,
    new_password: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct CurrentPasswordRequest {
    current_password: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct TotpEnableRequest {
    code: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct TotpDisableRequest {
    current_password: String,
    code: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct CreateUserRequest {
    username: String,
    password: String,
    role: String,
    #[serde(default)]
    all_nodes: bool,
    #[serde(default)]
    can_export: bool,
    #[serde(default)]
    can_block: bool,
    #[serde(default)]
    node_ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub(super) struct UpdateUserRequest {
    role: Option<String>,
    all_nodes: Option<bool>,
    can_export: Option<bool>,
    can_block: Option<bool>,
    disabled: Option<bool>,
    node_ids: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
pub(super) struct AuditQuery {
    limit: Option<usize>,
    offset: Option<usize>,
    action: Option<String>,
}

pub(super) async fn auth_status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let zg = state.zerogate.config();
    let vault = state.master_key.status();
    let pending_unseal = state.zerogate.pending_unseal();
    let initialized = if vault.sealed {
        true
    } else {
        state
            .repo
            .count_users()
            .await
            .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?
            > 0
    };
    let db_enc = {
        let guard = state.repo.connection.lock().ok();
        let conn_ref = if vault.sealed { None } else { guard.as_deref() };
        super::repository::db_encryption_status_json(&state.database_url, conn_ref)
    };
    let offline = state.zerogate.offline.summary(&zg);
    Ok(json_with_request_id(
        &request_id,
        json!({
            "initialized": initialized,
            "https_required": !state.allow_insecure_http,
            "legacy_token_enabled": state.legacy_token_enabled,
            "server_time": Utc::now().to_rfc3339(),
            "zerogate": {
                "oidc_enabled": zg.oidc_enabled && zg.has_credentials(),
                "oidc_only": zg.oidc_enabled && zg.oidc_only && zg.has_credentials(),
                "approval_enabled": zg.approval_enabled && zg.has_credentials(),
                "approval_required_for_l2": zg.approval_enabled && zg.approval_required_for_l2 && zg.has_credentials(),
                "kms_enabled": zg.kms_enabled,
                "kms_sealed": vault.sealed,
                "sealed_reason": vault.sealed_reason,
                "has_recovery_wrap": !zg.kms_recovery_wrapped_dek.is_empty(),
                "pending_unseal": pending_unseal,
                "db_encryption": db_enc,
                "plaintext_key_present": super::zerogate_v2::has_lingering_plaintext_master_key(
                    &state.database_url,
                    state.master_key_file.as_deref(),
                ),
                "offline_emergency_ready": offline.ready,
                "offline_emergency_has_kms": offline.has_phone_kms,
                "offline_emergency_expires_at": offline.expires_at,
                "offline_emergency_device_count": offline.device_count,
            }
        }),
    ))
}

pub(super) async fn auth_init(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<InitRequest>,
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
    let secure = require_https_or_dev(
        remote_addr.ip(),
        &headers,
        &state.trusted_proxies,
        state.allow_insecure_http,
    )
    .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    verify_origin_header(remote_addr.ip(), &headers, &state.trusted_proxies, secure)
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let now_ts = Utc::now().timestamp();
    if let Err(retry) = state.rate_limiter.check(&client_ip, "__init__", now_ts) {
        return Err(V2ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            format!("请求过于频繁，请 {retry} 秒后重试"),
            &request_id,
        ));
    }

    if body.init_token.trim().is_empty() {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "missing_init_token",
            "请填写初始化凭据",
            &request_id,
        )
        .with_field("init_token", "required"));
    }

    let (username, username_norm) = validate_username(&body.username).map_err(|err| {
        V2ApiError::from_panel_error(err, &request_id).with_field(
            "username",
            "用户名需为 3~32 位字母、数字、点、下划线或短横线",
        )
    })?;
    validate_password(&body.password).map_err(|err| {
        V2ApiError::from_panel_error(err, &request_id)
            .with_field("password", "密码长度不能少于 12 个字符")
    })?;

    let existing_users = state
        .repo
        .count_users()
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    if existing_users > 0 {
        return Err(V2ApiError::new(
            StatusCode::CONFLICT,
            "panel_already_initialized",
            "系统已完成初始化，请直接登录",
            &request_id,
        ));
    }

    let password_hash = state
        .password_hasher
        .hash_password(body.password)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;

    let user = match state
        .repo
        .consume_init_token_and_create_admin(
            &body.init_token,
            &username,
            &username_norm,
            &password_hash,
        )
        .await
    {
        Ok(user) => user,
        Err(err) => {
            state
                .rate_limiter
                .record_failure(&client_ip, "__init__", now_ts);
            let _ = state
                .repo
                .append_audit_log(AuditLogEntry {
                    actor_user_id: None,
                    actor: &username,
                    action: "panel_init",
                    target_type: "user",
                    target_id: &username_norm,
                    result: "failure",
                    detail: json!({"reason": err.code}),
                    source_ip: &client_ip,
                    request_id: &request_id,
                })
                .await;
            return Err(V2ApiError::from_panel_error(err, &request_id));
        }
    };

    state.rate_limiter.record_success(&client_ip, "__init__");
    let ua = sanitize_user_agent(&headers);
    let abs_hours = DEFAULT_SESSION_ABSOLUTE_HOURS;
    let (raw_session, session) = state
        .repo
        .create_session(&user.id, abs_hours, &ua, &client_ip)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;

    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&user.id),
            actor: &user.username,
            action: "panel_init",
            target_type: "user",
            target_id: &user.id,
            result: "success",
            detail: json!({"role": "admin"}),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    let cookie = build_session_cookie(&raw_session, secure, abs_hours * 3600);
    json_with_session_cookie(
        &request_id,
        cookie,
        json!({
            "status": "authenticated",
            "user": serialize_auth_user(&user),
            "csrf_token": session.csrf_token,
            "session_id": session.id,
            "created_at": session.created_at.to_rfc3339(),
            "last_seen_at": session.last_seen_at.to_rfc3339(),
            "expires_at": session.expires_at.to_rfc3339(),
        }),
    )
}

pub(super) async fn auth_login(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<LoginRequest>,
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
    let zg = state.zerogate.config();
    if zg.oidc_enabled && zg.oidc_only && zg.has_credentials() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "oidc_only_enforced",
            "管理员已开启「仅允许 ZeroGate OIDC 安全登录」，请点击下方 ZeroGate 登录按钮",
            &request_id,
        ));
    }
    let secure = require_https_or_dev(
        remote_addr.ip(),
        &headers,
        &state.trusted_proxies,
        state.allow_insecure_http,
    )
    .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    verify_origin_header(remote_addr.ip(), &headers, &state.trusted_proxies, secure)
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let username_norm = body.username.trim().to_ascii_lowercase();
    if username_norm.is_empty() || body.password.is_empty() {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_credentials",
            "用户名或密码错误",
            &request_id,
        ));
    }

    let now_ts = Utc::now().timestamp();
    if let Err(retry) = state.rate_limiter.check(&client_ip, &username_norm, now_ts) {
        let _ = state
            .repo
            .append_audit_log(AuditLogEntry {
                actor_user_id: None,
                actor: &username_norm,
                action: "login",
                target_type: "session",
                target_id: &username_norm,
                result: "denied",
                detail: json!({"reason": "rate_limited"}),
                source_ip: &client_ip,
                request_id: &request_id,
            })
            .await;
        return Err(V2ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            format!("登录尝试过于频繁，请 {retry} 秒后重试"),
            &request_id,
        ));
    }

    let lookup = state
        .repo
        .find_user_login_by_username(&username_norm)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;

    let (user, password_ok) = match lookup {
        Some((user, stored_hash)) => {
            let ok = state
                .password_hasher
                .verify_password(body.password, stored_hash)
                .await
                .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
            (Some(user), ok)
        }
        None => {
            // Perform equivalent KDF work for unknown usernames to avoid timing enumeration.
            let _ = state
                .password_hasher
                .verify_password(
                    body.password,
                    "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
                )
                .await;
            (None, false)
        }
    };

    let Some(user) = user.filter(|u| password_ok && u.disabled_at.is_none()) else {
        state
            .rate_limiter
            .record_failure(&client_ip, &username_norm, now_ts);
        let _ = state
            .repo
            .append_audit_log(AuditLogEntry {
                actor_user_id: None,
                actor: &username_norm,
                action: "login",
                target_type: "session",
                target_id: &username_norm,
                result: "failure",
                detail: json!({"reason": "invalid_credentials"}),
                source_ip: &client_ip,
                request_id: &request_id,
            })
            .await;
        return Err(V2ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_credentials",
            "用户名或密码错误",
            &request_id,
        ));
    };

    if user.totp_enabled {
        let challenge_token = state
            .repo
            .create_mfa_challenge(&user.id)
            .await
            .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
        let _ = state
            .repo
            .append_audit_log(AuditLogEntry {
                actor_user_id: Some(&user.id),
                actor: &user.username,
                action: "login_mfa_challenge",
                target_type: "user",
                target_id: &user.id,
                result: "success",
                detail: json!({}),
                source_ip: &client_ip,
                request_id: &request_id,
            })
            .await;
        return Ok(json_with_request_id(
            &request_id,
            json!({
                "status": "totp_required",
                "challenge_token": challenge_token,
            }),
        ));
    }

    // Revoke any stale cookie session if present before creating a rotated new session.
    if let Some(old_raw) = session_token_from_headers(&headers) {
        if let Ok(Some((_, old_session))) = state
            .repo
            .lookup_active_session(&old_raw, DEFAULT_SESSION_IDLE_MINUTES)
            .await
        {
            let _ = state
                .repo
                .revoke_session(&old_session.id, &old_session.user_id)
                .await;
        }
    }

    state
        .rate_limiter
        .record_success(&client_ip, &username_norm);
    let ua = sanitize_user_agent(&headers);
    let abs_hours = DEFAULT_SESSION_ABSOLUTE_HOURS;
    let (raw_session, session) = state
        .repo
        .create_session(&user.id, abs_hours, &ua, &client_ip)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;

    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&user.id),
            actor: &user.username,
            action: "login",
            target_type: "session",
            target_id: &session.id,
            result: "success",
            detail: json!({"mfa": false}),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    let cookie = build_session_cookie(&raw_session, secure, abs_hours * 3600);
    json_with_session_cookie(
        &request_id,
        cookie,
        json!({
            "status": "authenticated",
            "user": serialize_auth_user(&user),
            "csrf_token": session.csrf_token,
            "session_id": session.id,
            "created_at": session.created_at.to_rfc3339(),
            "last_seen_at": session.last_seen_at.to_rfc3339(),
            "expires_at": session.expires_at.to_rfc3339(),
        }),
    )
}

pub(super) async fn auth_totp_verify(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<TotpVerifyRequest>,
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
    let zg = state.zerogate.config();
    if zg.oidc_enabled && zg.oidc_only && zg.has_credentials() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "oidc_only_enforced",
            "管理员已开启「仅允许 ZeroGate OIDC 安全登录」，请点击下方 ZeroGate 登录按钮",
            &request_id,
        ));
    }
    let secure = require_https_or_dev(
        remote_addr.ip(),
        &headers,
        &state.trusted_proxies,
        state.allow_insecure_http,
    )
    .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    verify_origin_header(remote_addr.ip(), &headers, &state.trusted_proxies, secure)
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let Some(user_id) = state
        .repo
        .peek_mfa_challenge_user(&body.challenge_token)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?
    else {
        return Err(V2ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_or_expired_challenge",
            "登录验证已过期，请重新输入用户名和密码",
            &request_id,
        ));
    };

    let now = Utc::now();
    let rate_key = format!("mfa:{user_id}");
    if let Err(retry) = state
        .rate_limiter
        .check(&client_ip, &rate_key, now.timestamp())
    {
        let _ = state
            .repo
            .consume_mfa_challenge(&body.challenge_token)
            .await;
        return Err(V2ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            format!("验证码尝试次数过多，请 {retry} 秒后重新登录"),
            &request_id,
        ));
    }

    let verified_kind = verify_user_mfa_code(&state, &user_id, &body.code)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    let Some(method) = verified_kind else {
        state
            .rate_limiter
            .record_failure(&client_ip, &rate_key, now.timestamp());
        let _ = state
            .repo
            .append_audit_log(AuditLogEntry {
                actor_user_id: Some(&user_id),
                actor: &user_id,
                action: "totp_verify",
                target_type: "user",
                target_id: &user_id,
                result: "failure",
                detail: json!({"reason": "invalid_totp_code"}),
                source_ip: &client_ip,
                request_id: &request_id,
            })
            .await;
        return Err(V2ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_totp_code",
            "动态验证码或恢复码无效",
            &request_id,
        ));
    };

    let Some(consumed_user_id) = state
        .repo
        .consume_mfa_challenge(&body.challenge_token)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?
    else {
        return Err(V2ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_or_expired_challenge",
            "登录验证已过期或已使用，请重新登录",
            &request_id,
        ));
    };

    let Some(user) = state
        .repo
        .get_user_by_id(&consumed_user_id)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?
        .filter(|u| u.disabled_at.is_none())
    else {
        return Err(V2ApiError::new(
            StatusCode::UNAUTHORIZED,
            "account_disabled",
            "账号不可用",
            &request_id,
        ));
    };

    state.rate_limiter.record_success(&client_ip, &rate_key);
    state
        .rate_limiter
        .record_success(&client_ip, &user.username_norm);
    let ua = sanitize_user_agent(&headers);
    let abs_hours = DEFAULT_SESSION_ABSOLUTE_HOURS;
    let (raw_session, session) = state
        .repo
        .create_session(&user.id, abs_hours, &ua, &client_ip)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;

    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&user.id),
            actor: &user.username,
            action: "login",
            target_type: "session",
            target_id: &session.id,
            result: "success",
            detail: json!({"mfa": true, "method": method}),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    let cookie = build_session_cookie(&raw_session, secure, abs_hours * 3600);
    json_with_session_cookie(
        &request_id,
        cookie,
        json!({
            "status": "authenticated",
            "user": serialize_auth_user(&user),
            "csrf_token": session.csrf_token,
            "session_id": session.id,
            "created_at": session.created_at.to_rfc3339(),
            "last_seen_at": session.last_seen_at.to_rfc3339(),
            "expires_at": session.expires_at.to_rfc3339(),
        }),
    )
}

async fn verify_user_mfa_code(
    state: &AppState,
    user_id: &str,
    raw_code: &str,
) -> Result<Option<&'static str>, PanelApiError> {
    let trimmed = raw_code.trim();
    let compact_digits: String = trimmed
        .chars()
        .filter(|ch| !ch.is_ascii_whitespace() && *ch != '-')
        .collect();
    if compact_digits.len() == 6 && compact_digits.chars().all(|ch| ch.is_ascii_digit()) {
        let Some((ciphertext, enabled, last_used_step)) =
            state.repo.get_totp_record(user_id).await?
        else {
            return Ok(None);
        };
        if !enabled {
            return Ok(None);
        }
        let secret = state
            .master_key
            .decrypt_for_user(user_id, &ciphertext)
            .map_err(|err| {
                PanelApiError::detail(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "totp_decrypt_failed",
                    err,
                )
            })?;
        let now_unix = Utc::now().timestamp();
        let Some(matched_step) =
            verify_totp_code(&secret, &compact_digits, now_unix, last_used_step)
        else {
            return Ok(None);
        };
        if state
            .repo
            .update_totp_last_used_step(user_id, matched_step)
            .await?
        {
            return Ok(Some("totp"));
        }
        return Ok(None);
    }

    if state.repo.consume_recovery_code(user_id, trimmed).await? {
        return Ok(Some("recovery_code"));
    }
    Ok(None)
}

pub(super) async fn auth_me(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, session) = require_session(&state, &headers, &request_id).await?;
    let remaining_recovery_codes = if user.totp_enabled {
        state
            .repo
            .count_remaining_recovery_codes(&user.id)
            .await
            .unwrap_or(0)
    } else {
        0
    };
    Ok(json_with_request_id(
        &request_id,
        json!({
            "user": serialize_auth_user(&user),
            "remaining_recovery_codes": remaining_recovery_codes,
            "csrf_token": session.csrf_token,
            "session_id": session.id,
            "created_at": session.created_at.to_rfc3339(),
            "last_seen_at": session.last_seen_at.to_rfc3339(),
            "expires_at": session.expires_at.to_rfc3339(),
            "reauth_valid": session.recently_reauthenticated(Utc::now()),
        }),
    ))
}

pub(super) async fn auth_logout(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, session) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, false).await?;
    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let secure =
        super::auth_v2::is_https_request(remote_addr.ip(), &headers, &state.trusted_proxies);
    state
        .repo
        .revoke_session(&session.id, &user.id)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&user.id),
            actor: &user.username,
            action: "logout",
            target_type: "session",
            target_id: &session.id,
            result: "success",
            detail: json!({}),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;
    json_with_session_cookie(
        &request_id,
        clear_session_cookie(secure),
        json!({ "ok": true }),
    )
}

pub(super) async fn auth_change_password(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<PasswordChangeRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let secure =
        super::auth_v2::is_https_request(remote_addr.ip(), &headers, &state.trusted_proxies);

    verify_current_password(
        &state,
        &user,
        body.current_password,
        &client_ip,
        &request_id,
    )
    .await?;
    validate_password(&body.new_password).map_err(|err| {
        V2ApiError::from_panel_error(err, &request_id)
            .with_field("new_password", "新密码长度不能少于 12 个字符")
    })?;
    let new_hash = state
        .password_hasher
        .hash_password(body.new_password)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    state
        .repo
        .update_user_password(&user.id, &new_hash)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;

    let ua = sanitize_user_agent(&headers);
    let abs_hours = DEFAULT_SESSION_ABSOLUTE_HOURS;
    let (raw_session, new_session) = state
        .repo
        .create_session(&user.id, abs_hours, &ua, &client_ip)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&user.id),
            actor: &user.username,
            action: "password_changed",
            target_type: "user",
            target_id: &user.id,
            result: "success",
            detail: json!({}),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    let cookie = build_session_cookie(&raw_session, secure, abs_hours * 3600);
    json_with_session_cookie(
        &request_id,
        cookie,
        json!({
            "ok": true,
            "csrf_token": new_session.csrf_token,
            "session_id": new_session.id,
            "expires_at": new_session.expires_at.to_rfc3339(),
        }),
    )
}

pub(super) async fn auth_totp_setup(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<CurrentPasswordRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();

    verify_current_password(
        &state,
        &user,
        body.current_password,
        &client_ip,
        &request_id,
    )
    .await?;
    let secret = generate_totp_secret();
    let ciphertext = state
        .master_key
        .encrypt_for_user(&user.id, &secret)
        .map_err(|err| {
            V2ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "totp_encrypt_failed",
                err.to_string(),
                &request_id,
            )
        })?;
    state
        .repo
        .upsert_pending_totp(&user.id, &ciphertext)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;

    let otpauth_uri = build_otpauth_uri(&user.username, &secret);
    let secret_base32 = encode_totp_base32(&secret);
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&user.id),
            actor: &user.username,
            action: "totp_setup_started",
            target_type: "user",
            target_id: &user.id,
            result: "success",
            detail: json!({}),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    Ok(json_with_request_id(
        &request_id,
        json!({
            "secret_base32": secret_base32,
            "otpauth_uri": otpauth_uri,
        }),
    ))
}

pub(super) async fn auth_totp_enable(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<TotpEnableRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, session) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let secure =
        super::auth_v2::is_https_request(remote_addr.ip(), &headers, &state.trusted_proxies);

    let Some((ciphertext, enabled, _)) = state
        .repo
        .get_totp_record(&user.id)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?
    else {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "totp_setup_not_pending",
            "请先生成 TOTP 绑定密钥",
            &request_id,
        ));
    };
    if enabled {
        return Err(V2ApiError::new(
            StatusCode::CONFLICT,
            "totp_already_enabled",
            "TOTP 已启用",
            &request_id,
        ));
    }

    let secret = state
        .master_key
        .decrypt_for_user(&user.id, &ciphertext)
        .map_err(|err| {
            V2ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "totp_decrypt_failed",
                err.to_string(),
                &request_id,
            )
        })?;
    let now_ts = Utc::now().timestamp();
    let totp_rate_key = format!("totp_enable:{}", user.username_norm);
    if let Err(retry) = state.rate_limiter.check(&client_ip, &totp_rate_key, now_ts) {
        return Err(V2ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            format!("动态验证码校验过于频繁，请 {retry} 秒后再试"),
            &request_id,
        ));
    }
    let Some(matched_step) = verify_totp_code(&secret, &body.code, now_ts, -1) else {
        state
            .rate_limiter
            .record_failure(&client_ip, &totp_rate_key, now_ts);
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_totp_code",
            "动态验证码无效，请核对设备时间后重试",
            &request_id,
        ));
    };
    state
        .rate_limiter
        .record_success(&client_ip, &totp_rate_key);

    let codes = generate_recovery_codes();
    let plain_codes = codes
        .iter()
        .map(|(plain, _)| plain.clone())
        .collect::<Vec<_>>();
    let hashes = codes.into_iter().map(|(_, hash)| hash).collect::<Vec<_>>();
    state
        .repo
        .enable_totp_and_store_recovery_codes(&user.id, matched_step, &hashes)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;

    let ua = sanitize_user_agent(&headers);
    let abs_hours = DEFAULT_SESSION_ABSOLUTE_HOURS;
    let (raw_session, rotated) = state
        .repo
        .rotate_session(&session.id, &user.id, abs_hours, &ua, &client_ip)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&user.id),
            actor: &user.username,
            action: "totp_enabled",
            target_type: "user",
            target_id: &user.id,
            result: "success",
            detail: json!({}),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    let cookie = build_session_cookie(&raw_session, secure, abs_hours * 3600);
    json_with_session_cookie(
        &request_id,
        cookie,
        json!({
            "ok": true,
            "recovery_codes": plain_codes,
            "csrf_token": rotated.csrf_token,
            "session_id": rotated.id,
            "expires_at": rotated.expires_at.to_rfc3339(),
        }),
    )
}

pub(super) async fn auth_totp_disable(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<TotpDisableRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, session) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let secure =
        super::auth_v2::is_https_request(remote_addr.ip(), &headers, &state.trusted_proxies);

    verify_current_password(
        &state,
        &user,
        body.current_password,
        &client_ip,
        &request_id,
    )
    .await?;
    let now_ts = Utc::now().timestamp();
    let disable_rate_key = format!("totp_disable:{}", user.username_norm);
    if let Err(retry) = state
        .rate_limiter
        .check(&client_ip, &disable_rate_key, now_ts)
    {
        return Err(V2ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            format!("动态验证码校验过于频繁，请 {retry} 秒后再试"),
            &request_id,
        ));
    }
    let verified = verify_user_mfa_code(&state, &user.id, &body.code)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    if verified.is_none() {
        state
            .rate_limiter
            .record_failure(&client_ip, &disable_rate_key, now_ts);
        return Err(V2ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_totp_code",
            "动态验证码或恢复码无效",
            &request_id,
        ));
    }
    state
        .rate_limiter
        .record_success(&client_ip, &disable_rate_key);
    state
        .repo
        .disable_totp_and_clear_recovery(&user.id)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;

    let ua = sanitize_user_agent(&headers);
    let abs_hours = DEFAULT_SESSION_ABSOLUTE_HOURS;
    let (raw_session, rotated) = state
        .repo
        .rotate_session(&session.id, &user.id, abs_hours, &ua, &client_ip)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&user.id),
            actor: &user.username,
            action: "totp_disabled",
            target_type: "user",
            target_id: &user.id,
            result: "success",
            detail: json!({}),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    let cookie = build_session_cookie(&raw_session, secure, abs_hours * 3600);
    json_with_session_cookie(
        &request_id,
        cookie,
        json!({
            "ok": true,
            "csrf_token": rotated.csrf_token,
            "session_id": rotated.id,
            "expires_at": rotated.expires_at.to_rfc3339(),
        }),
    )
}

pub(super) async fn auth_recovery_codes_regenerate(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<CurrentPasswordRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();

    if !user.totp_enabled {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "totp_not_enabled",
            "请先启用 TOTP 后再重置恢复码",
            &request_id,
        ));
    }
    verify_current_password(
        &state,
        &user,
        body.current_password,
        &client_ip,
        &request_id,
    )
    .await?;
    let codes = generate_recovery_codes();
    let plain_codes = codes
        .iter()
        .map(|(plain, _)| plain.clone())
        .collect::<Vec<_>>();
    let hashes = codes.into_iter().map(|(_, hash)| hash).collect::<Vec<_>>();
    state
        .repo
        .replace_recovery_codes(&user.id, &hashes)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&user.id),
            actor: &user.username,
            action: "recovery_codes_regenerated",
            target_type: "user",
            target_id: &user.id,
            result: "success",
            detail: json!({}),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    Ok(json_with_request_id(
        &request_id,
        json!({ "ok": true, "recovery_codes": plain_codes }),
    ))
}

pub(super) async fn auth_sessions_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, session) = require_session(&state, &headers, &request_id).await?;
    let items = state
        .repo
        .list_user_sessions(&user.id, &session.id)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    Ok(json_with_request_id(&request_id, json!({ "items": items })))
}

pub(super) async fn auth_session_revoke(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(session_id): Path<String>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, false).await?;
    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let revoked = state
        .repo
        .revoke_session(&session_id, &user.id)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    if !revoked {
        return Err(V2ApiError::new(
            StatusCode::NOT_FOUND,
            "session_not_found",
            "会话不存在或已注销",
            &request_id,
        ));
    }
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&user.id),
            actor: &user.username,
            action: "session_revoked",
            target_type: "session",
            target_id: &session_id,
            result: "success",
            detail: json!({}),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;
    Ok(json_with_request_id(&request_id, json!({ "ok": true })))
}

pub(super) async fn auth_sessions_revoke_others(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, session) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, false).await?;
    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let revoked_count = state
        .repo
        .revoke_other_sessions(&user.id, &session.id)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&user.id),
            actor: &user.username,
            action: "sessions_revoked_others",
            target_type: "session",
            target_id: &user.id,
            result: "success",
            detail: json!({ "revoked_count": revoked_count }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;
    Ok(json_with_request_id(
        &request_id,
        json!({ "ok": true, "revoked_count": revoked_count }),
    ))
}

pub(super) async fn users_reset_totp(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(target_user_id): Path<String>,
    Json(body): Json<CurrentPasswordRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !matches!(actor.role, UserRole::Admin) {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可协助其他用户重置双因素认证",
            &request_id,
        ));
    }
    if actor.id == target_user_id {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "cannot_self_reset_totp",
            "出于安全考虑，不能通过此接口重置自己的双因素认证；请使用「账号安全」输入恢复码停用，或在宿主机执行 CLI reset-totp",
            &request_id,
        ));
    }
    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    verify_current_password(
        &state,
        &actor,
        body.current_password,
        &client_ip,
        &request_id,
    )
    .await?;
    let target_username = state
        .repo
        .admin_reset_user_totp(&target_user_id)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&actor.id),
            actor: &actor.username,
            action: "admin_reset_user_totp",
            target_type: "user",
            target_id: &target_user_id,
            result: "success",
            detail: json!({ "target_username": target_username }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;
    Ok(json_with_request_id(
        &request_id,
        json!({ "ok": true, "username": target_username }),
    ))
}

pub(super) async fn users_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) = require_session(&state, &headers, &request_id).await?;
    if !user.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "需要管理员权限",
            &request_id,
        ));
    }
    let items = state
        .repo
        .list_users()
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    let available_nodes = state
        .repo
        .list_available_nodes()
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    Ok(json_with_request_id(
        &request_id,
        json!({ "items": items, "available_nodes": available_nodes }),
    ))
}

pub(super) async fn users_create(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<CreateUserRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !actor.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "需要管理员权限",
            &request_id,
        ));
    }
    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();

    let (username, username_norm) = validate_username(&body.username).map_err(|err| {
        V2ApiError::from_panel_error(err, &request_id).with_field(
            "username",
            "用户名需为 3~32 位字母、数字、点、下划线或短横线",
        )
    })?;
    validate_password(&body.password).map_err(|err| {
        V2ApiError::from_panel_error(err, &request_id)
            .with_field("password", "密码长度不能少于 12 个字符")
    })?;
    let Some(role) = UserRole::parse(&body.role) else {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_role",
            "角色仅支持 admin、operator 或 viewer",
            &request_id,
        ));
    };

    let password_hash = state
        .password_hasher
        .hash_password(body.password)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    let created = state
        .repo
        .create_user(NewUserParams {
            username: &username,
            username_norm: &username_norm,
            password_hash: &password_hash,
            role,
            all_nodes: body.all_nodes,
            can_export: body.can_export,
            can_block: if role == UserRole::Viewer {
                false
            } else {
                body.can_block
            },
            node_ids: &body.node_ids,
        })
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;

    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&actor.id),
            actor: &actor.username,
            action: "user_created",
            target_type: "user",
            target_id: &created.id,
            result: "success",
            detail: json!({
                "username": created.username,
                "role": created.role.as_str(),
                "all_nodes": created.all_nodes,
                "node_count": created.node_ids.len(),
            }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    Ok(json_with_request_id(
        &request_id,
        json!({ "user": serialize_auth_user(&created) }),
    ))
}

pub(super) async fn users_update(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(target_id): Path<String>,
    Json(body): Json<UpdateUserRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !actor.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "需要管理员权限",
            &request_id,
        ));
    }
    if actor.id == target_id && body.disabled == Some(true) {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "cannot_disable_self",
            "不能禁用当前正在使用的管理员账号",
            &request_id,
        ));
    }
    let next_role = match body.role.as_deref() {
        Some(raw) => Some(UserRole::parse(raw).ok_or_else(|| {
            V2ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_role",
                "角色仅支持 admin、operator 或 viewer",
                &request_id,
            )
        })?),
        None => None,
    };
    if actor.id == target_id && next_role.is_some_and(|r| r != UserRole::Admin) {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "cannot_demote_self",
            "不能直接降级当前登录的管理员账号",
            &request_id,
        ));
    }

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let updated = state
        .repo
        .update_user(
            &target_id,
            UpdateUserParams {
                role: next_role,
                all_nodes: body.all_nodes,
                can_export: body.can_export,
                can_block: body.can_block,
                disabled: body.disabled,
                node_ids: body.node_ids,
            },
        )
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;

    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&actor.id),
            actor: &actor.username,
            action: "user_updated",
            target_type: "user",
            target_id: &updated.id,
            result: "success",
            detail: json!({
                "role": updated.role.as_str(),
                "all_nodes": updated.all_nodes,
                "disabled": updated.disabled_at.is_some(),
                "node_count": updated.node_ids.len(),
            }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    Ok(json_with_request_id(
        &request_id,
        json!({ "user": serialize_auth_user(&updated) }),
    ))
}

pub(super) async fn audit_log_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AuditQuery>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) = require_session(&state, &headers, &request_id).await?;
    if !user.role.can_read_audit() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可查看操作审计日志",
            &request_id,
        ));
    }
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0);
    let (items, total) = state
        .repo
        .query_audit_log(limit, offset, query.action.as_deref())
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;

    Ok(json_with_request_id(
        &request_id,
        json!({
            "items": items,
            "total": total,
            "limit": limit,
            "offset": offset,
        }),
    ))
}

pub(super) async fn audit_log_export(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AuditQuery>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) = require_session(&state, &headers, &request_id).await?;
    if !user.role.can_read_audit() || !user.can_export {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "无权导出操作审计日志",
            &request_id,
        ));
    }
    let (items, _) = state
        .repo
        .query_audit_log(2000, 0, query.action.as_deref())
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    let mut csv = String::from(
        "\u{FEFF}created_at,actor,action,target_type,target_id,result,source_ip,request_id\n",
    );
    for row in items {
        let cells = [
            row["created_at"].as_str().unwrap_or_default(),
            row["actor"].as_str().unwrap_or_default(),
            row["action"].as_str().unwrap_or_default(),
            row["target_type"].as_str().unwrap_or_default(),
            row["target_id"].as_str().unwrap_or_default(),
            row["result"].as_str().unwrap_or_default(),
            row["source_ip"].as_str().unwrap_or_default(),
            row["request_id"].as_str().unwrap_or_default(),
        ]
        .into_iter()
        .map(super::v2_api::csv_escape)
        .collect::<Vec<_>>()
        .join(",");
        csv.push_str(&cells);
        csv.push('\n');
    }
    let mut response = (StatusCode::OK, csv).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    response.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"liteguard-audit.csv\""),
    );
    Ok(response)
}

pub(super) async fn require_session(
    state: &AppState,
    headers: &HeaderMap,
    request_id: &str,
) -> Result<(AuthUser, AuthSession), V2ApiError> {
    if state.master_key.is_sealed() {
        return Err(V2ApiError::new(
            StatusCode::LOCKED,
            "kms_sealed",
            "面板主密钥当前处于密封锁定状态，请先完成 ZeroGate KMS 解封或离线恢复",
            request_id,
        ));
    }
    let Some(raw_token) = session_token_from_headers(headers) else {
        return Err(V2ApiError::new(
            StatusCode::UNAUTHORIZED,
            "authentication_required",
            "请先登录后再访问",
            request_id,
        ));
    };
    let Some((user, session)) = state
        .repo
        .lookup_active_session(&raw_token, DEFAULT_SESSION_IDLE_MINUTES)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, request_id))?
    else {
        return Err(V2ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_or_expired_session",
            "会话已失效或已过期，请重新登录",
            request_id,
        ));
    };
    Ok((user, session))
}

pub(super) async fn require_session_write(
    state: &AppState,
    remote_ip: std::net::IpAddr,
    headers: &HeaderMap,
    request_id: &str,
    enforce_https: bool,
) -> Result<(AuthUser, AuthSession), V2ApiError> {
    let secure = if enforce_https {
        require_https_or_dev(
            remote_ip,
            headers,
            &state.trusted_proxies,
            state.allow_insecure_http,
        )
        .map_err(|err| V2ApiError::from_panel_error(err, request_id))?
    } else {
        super::auth_v2::is_https_request(remote_ip, headers, &state.trusted_proxies)
    };
    verify_origin_header(remote_ip, headers, &state.trusted_proxies, secure)
        .map_err(|err| V2ApiError::from_panel_error(err, request_id))?;
    let (user, session) = require_session(state, headers, request_id).await?;
    verify_csrf_token(headers, &session)
        .map_err(|err| V2ApiError::from_panel_error(err, request_id))?;
    Ok((user, session))
}

#[derive(Debug, Deserialize)]
pub(super) struct ReauthRequest {
    current_password: String,
    #[serde(default)]
    mfa_code: String,
}

pub(super) async fn auth_reauth(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<ReauthRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, session) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    let zg = state.zerogate.config();
    if zg.approval_enabled && zg.approval_required_for_l2 && zg.has_credentials() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "zerogate_approval_required",
            "已启用「高危操作强制 ZeroGate 手机审批」，禁止使用本地密码/TOTP 跳过手机确认，请通过 ZeroGate 手机端批准",
            &request_id,
        ));
    }
    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let now_ts = Utc::now().timestamp();
    let rate_key = format!("reauth_mfa:{}", user.username_norm);
    if let Err(retry) = state.rate_limiter.check(&client_ip, &rate_key, now_ts) {
        return Err(V2ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            format!("验证过于频繁，请 {retry} 秒后再试"),
            &request_id,
        ));
    }

    verify_current_password(
        &state,
        &user,
        body.current_password,
        &client_ip,
        &request_id,
    )
    .await?;

    if user.totp_enabled {
        let code = body.mfa_code.trim();
        if code.is_empty() {
            return Err(V2ApiError::new(
                StatusCode::BAD_REQUEST,
                "mfa_code_required",
                "请输入动态口令或恢复码以完成高危操作验证",
                &request_id,
            ));
        }
        let verified = verify_user_mfa_code(&state, &user.id, code)
            .await
            .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
        if verified.is_none() {
            state
                .rate_limiter
                .record_failure(&client_ip, &rate_key, now_ts);
            let _ = state
                .repo
                .append_audit_log(AuditLogEntry {
                    actor_user_id: Some(&user.id),
                    actor: &user.username,
                    action: "reauth_failed",
                    target_type: "user",
                    target_id: &user.id,
                    result: "failure",
                    detail: json!({ "reason": "invalid_mfa_code" }),
                    source_ip: &client_ip,
                    request_id: &request_id,
                })
                .await;
            return Err(V2ApiError::new(
                StatusCode::UNAUTHORIZED,
                "invalid_mfa_code",
                "动态口令或恢复码无效",
                &request_id,
            ));
        }
    }

    state.rate_limiter.record_success(&client_ip, &rate_key);
    let reauth_at = state
        .repo
        .touch_session_reauth(&session.id, &user.id)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&user.id),
            actor: &user.username,
            action: "session_reauthenticated",
            target_type: "session",
            target_id: &session.id,
            result: "success",
            detail: json!({ "totp_verified": user.totp_enabled }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    Ok(json_with_request_id(
        &request_id,
        json!({
            "ok": true,
            "reauth_valid": true,
            "reauth_at": reauth_at.to_rfc3339(),
        }),
    ))
}

async fn verify_current_password(
    state: &AppState,
    user: &AuthUser,
    current_password: String,
    client_ip: &str,
    request_id: &str,
) -> Result<(), V2ApiError> {
    if current_password.is_empty() {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "current_password_required",
            "请输入当前密码以完成安全确认",
            request_id,
        ));
    }
    let now_ts = Utc::now().timestamp();
    let rate_key = format!("reauth_pwd:{}", user.username_norm);
    if let Err(retry) = state.rate_limiter.check(client_ip, &rate_key, now_ts) {
        return Err(V2ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            format!("当前密码验证过于频繁，请 {retry} 秒后再试"),
            request_id,
        ));
    }
    let Some((_, stored_hash)) = state
        .repo
        .find_user_login_by_username(&user.username_norm)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, request_id))?
    else {
        state
            .rate_limiter
            .record_failure(client_ip, &rate_key, now_ts);
        return Err(V2ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_credentials",
            "当前密码验证失败",
            request_id,
        ));
    };
    let ok = state
        .password_hasher
        .verify_password(current_password, stored_hash)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, request_id))?;
    if !ok {
        state
            .rate_limiter
            .record_failure(client_ip, &rate_key, now_ts);
        let _ = state
            .repo
            .append_audit_log(AuditLogEntry {
                actor_user_id: Some(&user.id),
                actor: &user.username,
                action: "reauth_failed",
                target_type: "user",
                target_id: &user.id,
                result: "failure",
                detail: json!({}),
                source_ip: client_ip,
                request_id,
            })
            .await;
        return Err(V2ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_credentials",
            "当前密码验证失败",
            request_id,
        ));
    }
    state.rate_limiter.record_success(client_ip, &rate_key);
    Ok(())
}
