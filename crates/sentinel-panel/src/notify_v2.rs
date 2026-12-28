use super::auth_handlers::{
    json_with_request_id, request_id_from_headers, require_session, require_session_write,
    V2ApiError,
};
use super::auth_repo::AuditLogEntry;
use super::auth_v2::effective_client_ip;
use super::{sqlite_lock_error, AppState, PanelApiError};
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Json;
use chrono::{Duration, Utc};
use lettre::message::Mailbox;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message as EmailMessage, Tokio1Executor};
use reqwest::redirect::Policy;
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration as StdDuration;
use tracing::{info, warn};
use uuid::Uuid;

const DEFAULT_DEDUP_WINDOW_SECONDS: i64 = 300;
const MAX_NOTIFICATION_ATTEMPTS: i64 = 5;

#[derive(Debug, Deserialize)]
pub(super) struct CreateChannelRequest {
    name: String,
    kind: String,
    config: Value,
    #[serde(default = "default_high")]
    min_severity: String,
    group_id: Option<String>,
    #[serde(default)]
    categories: Vec<String>,
    dedup_window_seconds: Option<i64>,
    #[serde(default = "default_true")]
    enabled: bool,
}

#[derive(Debug, Deserialize)]
pub(super) struct UpdateChannelRequest {
    name: Option<String>,
    config: Option<Value>,
    min_severity: Option<String>,
    group_id: Option<Option<String>>,
    categories: Option<Vec<String>>,
    dedup_window_seconds: Option<i64>,
    enabled: Option<bool>,
}

fn default_high() -> String {
    "high".to_string()
}

fn default_true() -> bool {
    true
}

fn severity_weight(sev: &str) -> u8 {
    match sev.trim().to_ascii_lowercase().as_str() {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

pub(crate) fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || is_cgnat_v4(v4)
                || v4.octets()[0] == 0
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_non_public_ip(IpAddr::V4(v4));
            }
            let segs = v6.segments();
            let is_documentation_v6 = segs[0] == 0x2001 && segs[1] == 0x0db8;
            let is_teredo_v6 = segs[0] == 0x2001 && segs[1] == 0x0000;
            let is_benchmarking_v6 = segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0x0000;
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_unique_local_v6(v6)
                || is_unicast_link_local_v6(v6)
                || is_documentation_v6
                || is_teredo_v6
                || is_benchmarking_v6
        }
    }
}

fn is_cgnat_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 100 && (o[1] & 0b1100_0000) == 0b0100_0000
}

fn is_unique_local_v6(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xfe00) == 0xfc00
}

fn is_unicast_link_local_v6(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xffc0) == 0xfe80
}

pub(crate) fn validate_webhook_url_syntax(raw_url: &str) -> Result<reqwest::Url, PanelApiError> {
    let parsed = reqwest::Url::parse(raw_url.trim())
        .map_err(|_| PanelApiError::new(StatusCode::BAD_REQUEST, "invalid_webhook_url"))?;
    if !matches!(parsed.scheme(), "https" | "http") {
        return Err(PanelApiError::new(
            StatusCode::BAD_REQUEST,
            "unsupported_webhook_scheme",
        ));
    }
    let Some(host) = parsed.host_str() else {
        return Err(PanelApiError::new(
            StatusCode::BAD_REQUEST,
            "missing_webhook_host",
        ));
    };
    let host_lower = host
        .trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase();
    if host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower.ends_with(".local")
        || host_lower.ends_with(".internal")
        || host_lower == "metadata.google.internal"
    {
        return Err(PanelApiError::new(
            StatusCode::BAD_REQUEST,
            "ssrf_blocked_host",
        ));
    }
    if let Ok(ip) = host_lower.parse::<IpAddr>() {
        if is_non_public_ip(ip) {
            return Err(PanelApiError::new(
                StatusCode::BAD_REQUEST,
                "ssrf_blocked_ip",
            ));
        }
    }
    Ok(parsed)
}

pub(crate) async fn validate_public_host_and_resolve(
    host: &str,
    port: u16,
    block_code: &'static str,
    dns_code: &'static str,
) -> Result<Vec<SocketAddr>, PanelApiError> {
    let host_clean = host.trim().trim_matches(|c| c == '[' || c == ']');
    let host_lower = host_clean.to_ascii_lowercase();
    if host_lower.is_empty()
        || host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower.ends_with(".local")
        || host_lower.ends_with(".internal")
        || host_lower == "metadata.google.internal"
    {
        return Err(PanelApiError::new(
            StatusCode::BAD_REQUEST,
            "ssrf_blocked_host",
        ));
    }
    if let Ok(ip) = host_lower.parse::<IpAddr>() {
        if is_non_public_ip(ip) {
            return Err(PanelApiError::new(StatusCode::BAD_REQUEST, block_code));
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let addrs = tokio::net::lookup_host((host_clean, port))
        .await
        .map_err(|_| PanelApiError::new(StatusCode::BAD_GATEWAY, dns_code))?
        .collect::<Vec<_>>();
    if addrs.is_empty() {
        return Err(PanelApiError::new(StatusCode::BAD_GATEWAY, dns_code));
    }
    if addrs.iter().any(|addr| is_non_public_ip(addr.ip())) {
        return Err(PanelApiError::new(StatusCode::BAD_REQUEST, block_code));
    }
    Ok(addrs)
}

pub(crate) async fn validate_and_resolve_webhook_target(
    raw_url: &str,
) -> Result<(reqwest::Url, Vec<SocketAddr>), PanelApiError> {
    let parsed = validate_webhook_url_syntax(raw_url)?;
    let host = parsed
        .host_str()
        .ok_or_else(|| PanelApiError::new(StatusCode::BAD_REQUEST, "missing_webhook_host"))?;
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| PanelApiError::new(StatusCode::BAD_REQUEST, "invalid_webhook_port"))?;
    let host_clean = host.trim_matches(|c| c == '[' || c == ']');
    let addrs = tokio::net::lookup_host((host_clean, port))
        .await
        .map_err(|_| PanelApiError::new(StatusCode::BAD_GATEWAY, "webhook_dns_failed"))?
        .collect::<Vec<_>>();
    if addrs.is_empty() {
        return Err(PanelApiError::new(
            StatusCode::BAD_GATEWAY,
            "webhook_dns_empty",
        ));
    }
    for addr in &addrs {
        if is_non_public_ip(addr.ip()) {
            return Err(PanelApiError::new(
                StatusCode::BAD_REQUEST,
                "ssrf_blocked_resolved_ip",
            ));
        }
    }
    Ok((parsed, addrs))
}

fn redact_channel_config(kind: &str, cfg: &Value) -> Value {
    match kind {
        "webhook" => {
            let host = cfg["url"]
                .as_str()
                .and_then(|u| reqwest::Url::parse(u).ok())
                .and_then(|u| u.host_str().map(str::to_string))
                .unwrap_or_else(|| "***".to_string());
            json!({
                "url_host": host,
                "secret_configured": !cfg["bearer_token"].as_str().unwrap_or_default().is_empty(),
            })
        }
        "telegram" => json!({
            "chat_id": cfg["chat_id"].as_str().unwrap_or_default(),
            "bot_token_configured": !cfg["bot_token"].as_str().unwrap_or_default().is_empty(),
        }),
        "smtp" => json!({
            "host": cfg["host"].as_str().unwrap_or_default(),
            "port": cfg["port"].as_u64().unwrap_or(587),
            "from": cfg["from"].as_str().unwrap_or_default(),
            "to": cfg["to"].as_str().unwrap_or_default(),
            "credentials_configured": !cfg["password"].as_str().unwrap_or_default().is_empty(),
        }),
        _ => json!({}),
    }
}

fn sanitize_delivery_error(raw: &str) -> String {
    let mut cleaned = raw.trim().to_string();
    if let Some(pos) = cleaned.find("bot") {
        // Mask any Telegram bot path token segment if present.
        let suffix = &cleaned[pos..];
        if let Some(colon) = suffix.find(':') {
            let end = pos + colon + 32.min(suffix.len() - colon);
            cleaned.replace_range(pos..end, "bot***");
        }
    }
    if let Some(pos) = cleaned.find("token=") {
        cleaned.truncate(pos + 6);
        cleaned.push_str("***");
    }
    cleaned.chars().take(240).collect()
}

fn validate_channel_config(kind: &str, cfg: &Value) -> Result<(), PanelApiError> {
    match kind {
        "webhook" => {
            let url = cfg["url"].as_str().unwrap_or_default();
            validate_webhook_url_syntax(url)?;
            Ok(())
        }
        "telegram" => {
            let bot_token = cfg["bot_token"].as_str().unwrap_or_default().trim();
            let chat_id = cfg["chat_id"].as_str().unwrap_or_default().trim();
            let valid_token = (10..=128).contains(&bot_token.len())
                && bot_token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-'));
            let valid_chat = (1..=64).contains(&chat_id.len())
                && chat_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'@'));
            if !valid_token || !valid_chat {
                return Err(PanelApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_telegram_config",
                ));
            }
            Ok(())
        }
        "smtp" => {
            let host = cfg["host"].as_str().unwrap_or_default().trim();
            let port = cfg["port"].as_u64().unwrap_or(587);
            let username = cfg["username"].as_str().unwrap_or_default();
            let from = cfg["from"].as_str().unwrap_or_default().trim();
            let to = cfg["to"].as_str().unwrap_or_default().trim();
            let has_ctl = |s: &str| {
                s.bytes()
                    .any(|b| b == b'\r' || b == b'\n' || b == b'\0' || b.is_ascii_control())
            };
            if host.is_empty()
                || !(1..=65535).contains(&port)
                || has_ctl(host)
                || host.bytes().any(|b| b.is_ascii_whitespace())
                || has_ctl(username)
                || has_ctl(from)
                || has_ctl(to)
                || from.parse::<Mailbox>().is_err()
                || to.parse::<Mailbox>().is_err()
            {
                return Err(PanelApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_smtp_config",
                ));
            }
            let host_lower = host
                .trim_matches(|c| c == '[' || c == ']')
                .to_ascii_lowercase();
            if host_lower == "localhost"
                || host_lower.ends_with(".localhost")
                || host_lower.ends_with(".local")
                || host_lower.ends_with(".internal")
                || host_lower == "metadata.google.internal"
            {
                return Err(PanelApiError::new(
                    StatusCode::BAD_REQUEST,
                    "ssrf_blocked_host",
                ));
            }
            if let Ok(ip) = host_lower.parse::<IpAddr>() {
                if is_non_public_ip(ip) {
                    return Err(PanelApiError::new(
                        StatusCode::BAD_REQUEST,
                        "ssrf_blocked_ip",
                    ));
                }
            }
            Ok(())
        }
        _ => Err(PanelApiError::new(
            StatusCode::BAD_REQUEST,
            "unsupported_channel_kind",
        )),
    }
}

pub(super) async fn channels_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) = require_session(&state, &headers, &request_id).await?;
    if !user.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可管理通知渠道",
            &request_id,
        ));
    }

    struct ChannelListRow {
        id: String,
        name: String,
        kind: String,
        ciphertext: String,
        min_severity: String,
        group_id: Option<String>,
        categories_json: String,
        dedup_window_seconds: i64,
        enabled: bool,
        created_at: String,
        updated_at: String,
    }
    let rows: Vec<ChannelListRow> = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let mut stmt = conn
            .prepare(
                "SELECT id, name, kind, config_ciphertext, min_severity, group_id, categories_json,
                        dedup_window_seconds, enabled, created_at, updated_at
                 FROM notification_channels ORDER BY created_at DESC",
            )
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let mapped = stmt
            .query_map([], |r| {
                Ok(ChannelListRow {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    kind: r.get(2)?,
                    ciphertext: r.get(3)?,
                    min_severity: r.get(4)?,
                    group_id: r.get(5)?,
                    categories_json: r.get(6)?,
                    dedup_window_seconds: r.get(7)?,
                    enabled: r.get::<_, i64>(8)? != 0,
                    created_at: r.get(9)?,
                    updated_at: r.get(10)?,
                })
            })
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let mut out = Vec::new();
        for row in mapped {
            out.push(row.map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?);
        }
        out
    };

    let mut items = Vec::new();
    for row in rows {
        let id = row.id;
        let name = row.name;
        let kind = row.kind;
        let enc = row.ciphertext;
        let min_sev = row.min_severity;
        let group_id = row.group_id;
        let cats_json = row.categories_json;
        let dedup_sec = row.dedup_window_seconds;
        let enabled = row.enabled;
        let created_at = row.created_at;
        let updated_at = row.updated_at;
        let cfg = state
            .master_key
            .decrypt_with_aad(&format!("notify:{id}"), &enc)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .unwrap_or_else(|| json!({}));
        items.push(json!({
            "id": id,
            "name": name,
            "kind": kind,
            "config_masked": redact_channel_config(&kind, &cfg),
            "min_severity": min_sev,
            "group_id": group_id,
            "categories": serde_json::from_str::<Value>(&cats_json).unwrap_or_else(|_| json!([])),
            "dedup_window_seconds": dedup_sec,
            "enabled": enabled,
            "created_at": created_at,
            "updated_at": updated_at,
        }));
    }
    Ok(json_with_request_id(&request_id, json!({ "items": items })))
}

pub(super) async fn channels_create(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<CreateChannelRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !actor.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可创建通知渠道",
            &request_id,
        ));
    }
    let name = body.name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_channel_name",
            "渠道名称不能为空且不超过 64 字符",
            &request_id,
        ));
    }
    let kind = body.kind.trim().to_ascii_lowercase();
    validate_channel_config(&kind, &body.config)
        .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;

    let id = Uuid::new_v4().to_string();
    let cfg_bytes = serde_json::to_vec(&body.config).map_err(|e| {
        V2ApiError::from_panel_error(
            PanelApiError::detail(StatusCode::BAD_REQUEST, "invalid_config", e),
            &request_id,
        )
    })?;
    let ciphertext = state
        .master_key
        .encrypt_with_aad(&format!("notify:{id}"), &cfg_bytes)
        .map_err(|e| {
            V2ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "encrypt_error",
                e.to_string(),
                &request_id,
            )
        })?;

    let now = Utc::now().to_rfc3339();
    let dedup_sec = body
        .dedup_window_seconds
        .unwrap_or(DEFAULT_DEDUP_WINDOW_SECONDS)
        .clamp(30, 86400);
    let min_sev = body.min_severity.trim().to_ascii_lowercase();
    let cats_json = serde_json::to_string(&body.categories).unwrap_or_else(|_| "[]".to_string());

    {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        conn.execute(
            "INSERT INTO notification_channels
             (id, name, kind, config_ciphertext, min_severity, group_id, categories_json, dedup_window_seconds, enabled, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)",
            params![
                id,
                name,
                kind,
                ciphertext,
                min_sev,
                body.group_id.as_deref().map(str::trim).filter(|s| !s.is_empty()),
                cats_json,
                dedup_sec,
                i64::from(body.enabled),
                now
            ],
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
            action: "notification_channel_created",
            target_type: "notification_channel",
            target_id: &id,
            result: "success",
            detail: json!({ "name": name, "kind": kind }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    Ok(json_with_request_id(
        &request_id,
        json!({
            "channel": {
                "id": id,
                "name": name,
                "kind": kind,
                "config_masked": redact_channel_config(&kind, &body.config),
                "min_severity": min_sev,
                "dedup_window_seconds": dedup_sec,
                "enabled": body.enabled,
            }
        }),
    ))
}

pub(super) async fn channels_update(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<UpdateChannelRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !actor.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可修改通知渠道",
            &request_id,
        ));
    }

    let now = Utc::now().to_rfc3339();
    let (
        existing_name,
        existing_kind,
        existing_enc,
        existing_sev,
        existing_gid,
        existing_cats,
        existing_dedup,
        existing_enabled,
    ): (
        String,
        String,
        String,
        String,
        Option<String>,
        String,
        i64,
        bool,
    ) = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let opt = conn
            .query_row(
                "SELECT name, kind, config_ciphertext, min_severity, group_id, categories_json, dedup_window_seconds, enabled
                 FROM notification_channels WHERE id = ?1",
                params![id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get::<_, i64>(7)? != 0,
                    ))
                },
            )
            .optional()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let Some(row) = opt else {
            return Err(V2ApiError::new(
                StatusCode::NOT_FOUND,
                "channel_not_found",
                "通知渠道不存在",
                &request_id,
            ));
        };
        row
    };

    let next_enc = if let Some(cfg) = body.config {
        validate_channel_config(&existing_kind, &cfg)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let bytes = serde_json::to_vec(&cfg).unwrap_or_default();
        state
            .master_key
            .encrypt_with_aad(&format!("notify:{id}"), &bytes)
            .map_err(|e| {
                V2ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "encrypt_error",
                    e.to_string(),
                    &request_id,
                )
            })?
    } else {
        existing_enc
    };
    let next_name = body
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&existing_name)
        .to_string();
    let next_sev = body
        .min_severity
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or(existing_sev);
    let next_gid = match body.group_id {
        Some(opt) => opt,
        None => existing_gid,
    };
    let next_cats = body
        .categories
        .map(|v| serde_json::to_string(&v).unwrap_or_else(|_| "[]".to_string()))
        .unwrap_or(existing_cats);
    let next_dedup = body
        .dedup_window_seconds
        .unwrap_or(existing_dedup)
        .clamp(30, 86400);
    let next_enabled = body.enabled.unwrap_or(existing_enabled);

    {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        conn.execute(
            "UPDATE notification_channels
             SET name = ?1, config_ciphertext = ?2, min_severity = ?3, group_id = ?4,
                 categories_json = ?5, dedup_window_seconds = ?6, enabled = ?7, updated_at = ?8
             WHERE id = ?9",
            params![
                next_name,
                next_enc,
                next_sev,
                next_gid,
                next_cats,
                next_dedup,
                i64::from(next_enabled),
                now,
                id
            ],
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
            action: "notification_channel_updated",
            target_type: "notification_channel",
            target_id: &id,
            result: "success",
            detail: json!({ "enabled": next_enabled }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    Ok(json_with_request_id(&request_id, json!({ "ok": true })))
}

pub(super) async fn channels_delete(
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
            "仅管理员可删除通知渠道",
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
            "DELETE FROM notification_channels WHERE id = ?1",
            params![id],
        )
        .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?
    };
    if affected == 0 {
        return Err(V2ApiError::new(
            StatusCode::NOT_FOUND,
            "channel_not_found",
            "通知渠道不存在",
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
            action: "notification_channel_deleted",
            target_type: "notification_channel",
            target_id: &id,
            result: "success",
            detail: json!({}),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;
    Ok(json_with_request_id(&request_id, json!({ "ok": true })))
}

pub(super) async fn channels_test(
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
            "仅管理员可触发测试通知",
            &request_id,
        ));
    }
    let (kind, enc): (String, String) = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let opt = conn
            .query_row(
                "SELECT kind, config_ciphertext FROM notification_channels WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let Some(pair) = opt else {
            return Err(V2ApiError::new(
                StatusCode::NOT_FOUND,
                "channel_not_found",
                "通知渠道不存在",
                &request_id,
            ));
        };
        pair
    };
    let cfg_bytes = state
        .master_key
        .decrypt_with_aad(&format!("notify:{id}"), &enc)
        .map_err(|e| {
            V2ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "decrypt_error",
                e.to_string(),
                &request_id,
            )
        })?;
    let cfg: Value = serde_json::from_slice(&cfg_bytes).unwrap_or_else(|_| json!({}));

    let payload = json!({
        "title": "[LiteGuard 测试通知] 中心通知渠道连通性验证",
        "severity": "info",
        "node_name": "liteguard-panel",
        "summary": "如果您收到此消息，说明通知渠道配置及出站安全检查有效。请勿在通知中转发登录令牌。",
        "timestamp": Utc::now().to_rfc3339(),
    });

    let delivery_res = deliver_channel_payload(&kind, &cfg, &payload).await;
    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&actor.id),
            actor: &actor.username,
            action: "notification_channel_tested",
            target_type: "notification_channel",
            target_id: &id,
            result: if delivery_res.is_ok() {
                "success"
            } else {
                "failure"
            },
            detail: json!({ "kind": kind }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    match delivery_res {
        Ok(()) => Ok(json_with_request_id(&request_id, json!({ "ok": true }))),
        Err(err) => Err(V2ApiError::new(
            StatusCode::BAD_GATEWAY,
            "notification_delivery_failed",
            err,
            &request_id,
        )),
    }
}

pub(super) async fn notification_jobs_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) = require_session(&state, &headers, &request_id).await?;
    if !user.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可查看通知发送记录",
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
                "SELECT j.id, j.channel_id, COALESCE(c.name, ''), j.node_id, j.severity, j.state,
                        j.attempts, j.last_error, j.created_at, j.updated_at
                 FROM notification_jobs j
                 LEFT JOIN notification_channels c ON c.id = j.channel_id
                 ORDER BY j.created_at DESC LIMIT 100",
            )
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let mapped = stmt
            .query_map([], |r| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "channel_id": r.get::<_, String>(1)?,
                    "channel_name": r.get::<_, String>(2)?,
                    "node_id": r.get::<_, String>(3)?,
                    "severity": r.get::<_, String>(4)?,
                    "state": r.get::<_, String>(5)?,
                    "attempts": r.get::<_, i64>(6)?,
                    "last_error": r.get::<_, String>(7)?,
                    "created_at": r.get::<_, String>(8)?,
                    "updated_at": r.get::<_, String>(9)?,
                }))
            })
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let mut out = Vec::new();
        for row in mapped {
            out.push(row.map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?);
        }
        out
    };
    Ok(json_with_request_id(&request_id, json!({ "items": items })))
}

pub(crate) struct EventNotifyInput<'a> {
    pub node_id: &'a str,
    pub node_name: &'a str,
    pub rule_id: &'a str,
    pub target_type: &'a str,
    pub target_id: &'a str,
    pub severity: &'a str,
    pub category: &'a str,
    pub summary: &'a str,
}

pub(crate) async fn enqueue_event_notifications(state: &AppState, input: EventNotifyInput<'_>) {
    let now = Utc::now();
    let now_str = now.to_rfc3339();
    let sev_norm = input.severity.trim().to_ascii_lowercase();
    let sev_w = severity_weight(&sev_norm);
    let cat_norm = input.category.trim().to_ascii_lowercase();

    let Ok(conn) = state.repo.connection.lock() else {
        return;
    };
    let node_group: Option<String> = conn
        .query_row(
            "SELECT group_id FROM node_meta WHERE node_id = ?1",
            params![input.node_id],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten();

    let Ok(mut stmt) = conn.prepare(
        "SELECT id, min_severity, group_id, categories_json, dedup_window_seconds
         FROM notification_channels WHERE enabled = 1",
    ) else {
        return;
    };
    let Ok(rows) = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, Option<String>>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, i64>(4)?,
        ))
    }) else {
        return;
    };
    let channels: Vec<(String, String, Option<String>, String, i64)> =
        rows.filter_map(Result::ok).collect();
    drop(stmt);

    for (channel_id, min_sev, ch_group, cats_json, dedup_sec) in channels {
        if sev_w < severity_weight(&min_sev) {
            continue;
        }
        if let Some(ref cg) = ch_group.filter(|s| !s.is_empty()) {
            if node_group.as_deref() != Some(cg.as_str()) {
                continue;
            }
        }
        let cats: Vec<String> = serde_json::from_str(&cats_json).unwrap_or_default();
        if !cats.is_empty() && !cats.iter().any(|c| c.eq_ignore_ascii_case(&cat_norm)) {
            continue;
        }

        let dedup_key = format!(
            "{channel_id}:{}:{}:{}",
            input.node_id, input.rule_id, input.target_type
        );
        let cutoff = (now - Duration::seconds(dedup_sec.max(30))).to_rfc3339();
        let existing_recent: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM notification_jobs
                 WHERE dedup_key = ?1 AND created_at >= ?2 AND state IN ('pending', 'sent')",
                params![dedup_key, cutoff],
                |r| r.get(0),
            )
            .unwrap_or(0);
        // Never suppress first occurrence or critical state transitions when no recent send exists.
        let job_state = if existing_recent > 0 && sev_w < 4 {
            "suppressed"
        } else {
            "pending"
        };
        let payload = json!({
            "title": format!("[{}] {} 检测到安全告警 ({})", sev_norm.to_uppercase(), input.node_name, input.rule_id),
            "severity": sev_norm,
            "node_name": input.node_name,
            "rule_id": input.rule_id,
            "category": cat_norm,
            "summary": input.summary,
            "timestamp": now_str,
        });
        let _ = conn.execute(
            "INSERT INTO notification_jobs
             (id, channel_id, dedup_key, target_type, target_id, node_id, severity, payload_json, state, attempts, last_error, next_attempt_at, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0, '', ?10, ?10, ?10)",
            params![
                Uuid::new_v4().to_string(),
                channel_id,
                dedup_key,
                input.target_type,
                input.target_id,
                input.node_id,
                sev_norm,
                payload.to_string(),
                job_state,
                now_str
            ],
        );
    }
}

pub(super) fn spawn_notification_worker(state: AppState) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(StdDuration::from_secs(5));
        loop {
            interval.tick().await;
            if state.master_key.is_sealed() {
                continue;
            }
            if let Err(err) = process_pending_notification_jobs(&state).await {
                warn!(error = %err, "notification dispatch cycle encountered error");
            }
        }
    });
}

pub(crate) async fn process_pending_notification_jobs(state: &AppState) -> Result<usize, String> {
    let now_str = Utc::now().to_rfc3339();
    let jobs: Vec<(String, String, String, String, String, i64)> = {
        let conn = state.repo.connection.lock().map_err(|e| e.to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT j.id, j.channel_id, c.kind, c.config_ciphertext, j.payload_json, j.attempts
                 FROM notification_jobs j
                 JOIN notification_channels c ON c.id = j.channel_id
                 WHERE j.state = 'pending' AND j.next_attempt_at <= ?1 AND c.enabled = 1
                 ORDER BY j.created_at ASC LIMIT 20",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![now_str], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })
            .map_err(|e| e.to_string())?;
        rows.filter_map(Result::ok).collect()
    };

    let mut processed = 0;
    for (job_id, channel_id, kind, enc, payload_json, attempts) in jobs {
        processed += 1;
        let next_attempt = attempts + 1;
        let payload: Value = serde_json::from_str(&payload_json).unwrap_or_else(|_| json!({}));
        let res = match state
            .master_key
            .decrypt_with_aad(&format!("notify:{channel_id}"), &enc)
        {
            Ok(bytes) => match serde_json::from_slice::<Value>(&bytes) {
                Ok(cfg) => deliver_channel_payload(&kind, &cfg, &payload).await,
                Err(_) => Err("通知渠道配置反序列化失败".to_string()),
            },
            Err(_) => Err("通知渠道密钥解密失败".to_string()),
        };

        let now = Utc::now();
        let now_rfc = now.to_rfc3339();
        let Ok(conn) = state.repo.connection.lock() else {
            continue;
        };
        match res {
            Ok(()) => {
                let _ = conn.execute(
                    "UPDATE notification_jobs
                     SET state = 'sent', attempts = ?1, last_error = '', updated_at = ?2
                     WHERE id = ?3",
                    params![next_attempt, now_rfc, job_id],
                );
                info!(job_id = %job_id, channel_id = %channel_id, "dispatched notification job");
            }
            Err(err) => {
                let delay_secs = 30 * (1_i64 << attempts.min(4));
                let next_at = (now + Duration::seconds(delay_secs)).to_rfc3339();
                let state_str = if next_attempt >= MAX_NOTIFICATION_ATTEMPTS {
                    "failed"
                } else {
                    "pending"
                };
                let _ = conn.execute(
                    "UPDATE notification_jobs
                     SET state = ?1, attempts = ?2, last_error = ?3, next_attempt_at = ?4, updated_at = ?5
                     WHERE id = ?6",
                    params![
                        state_str,
                        next_attempt,
                        sanitize_delivery_error(&err),
                        next_at,
                        now_rfc,
                        job_id
                    ],
                );
            }
        }
    }
    Ok(processed)
}

pub(crate) async fn deliver_channel_payload(
    kind: &str,
    cfg: &Value,
    payload: &Value,
) -> Result<(), String> {
    match kind {
        "webhook" => {
            let raw_url = cfg["url"].as_str().unwrap_or_default();
            let (parsed, resolved_addrs) = validate_and_resolve_webhook_target(raw_url)
                .await
                .map_err(|e| e.detail)?;
            let host = parsed.host_str().unwrap_or_default().to_string();
            let mut builder = reqwest::Client::builder()
                .redirect(Policy::none())
                .timeout(StdDuration::from_secs(8));
            if let Some(first_addr) = resolved_addrs.first() {
                builder = builder.resolve(&host, *first_addr);
            }
            let client = builder
                .build()
                .map_err(|e| sanitize_delivery_error(&e.to_string()))?;
            let mut req = client.post(parsed).json(payload);
            if let Some(bearer) = cfg["bearer_token"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
            {
                req = req.bearer_auth(bearer.trim());
            }
            let resp = req
                .send()
                .await
                .map_err(|e| sanitize_delivery_error(&e.to_string()))?;
            if !resp.status().is_success() {
                return Err(format!("Webhook 返回状态 HTTP {}", resp.status().as_u16()));
            }
            Ok(())
        }
        "telegram" => {
            let bot_token = cfg["bot_token"].as_str().unwrap_or_default().trim();
            let chat_id = cfg["chat_id"].as_str().unwrap_or_default().trim();
            let valid_token = (10..=128).contains(&bot_token.len())
                && bot_token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-'));
            let valid_chat = (1..=64).contains(&chat_id.len())
                && chat_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'@'));
            if !valid_token || !valid_chat {
                return Err("Telegram 配置无效：bot_token 或 chat_id 格式非法".to_string());
            }
            let mut tg_url = reqwest::Url::parse("https://api.telegram.org")
                .map_err(|e| sanitize_delivery_error(&e.to_string()))?;
            {
                let mut segs = tg_url
                    .path_segments_mut()
                    .map_err(|_| "Telegram URL 构造失败".to_string())?;
                segs.push(&format!("bot{bot_token}"));
                segs.push("sendMessage");
            }
            let text_msg = format!(
                "{}\n节点：{}\n摘要：{}\n请登录 LiteGuard 私有控制台查看完整上下文（不发送免密登录令牌）。",
                payload["title"].as_str().unwrap_or("LiteGuard 告警"),
                payload["node_name"].as_str().unwrap_or("-"),
                payload["summary"].as_str().unwrap_or("-"),
            );
            let client = reqwest::Client::builder()
                .redirect(Policy::none())
                .timeout(StdDuration::from_secs(8))
                .build()
                .map_err(|e| sanitize_delivery_error(&e.to_string()))?;
            let resp = client
                .post(tg_url)
                .json(&json!({ "chat_id": chat_id, "text": text_msg }))
                .send()
                .await
                .map_err(|e| sanitize_delivery_error(&e.to_string()))?;
            if !resp.status().is_success() {
                return Err(format!("Telegram 返回状态 HTTP {}", resp.status().as_u16()));
            }
            Ok(())
        }
        "smtp" => {
            let host = cfg["host"].as_str().unwrap_or_default().trim();
            let port_raw = cfg["port"].as_u64().unwrap_or(587);
            if !(1..=65535).contains(&port_raw) {
                return Err("SMTP 端口配置无效".to_string());
            }
            let port = port_raw as u16;
            let username = cfg["username"].as_str().unwrap_or_default().trim();
            let password = cfg["password"].as_str().unwrap_or_default();
            let from_raw = cfg["from"].as_str().unwrap_or_default().trim();
            let to_raw = cfg["to"].as_str().unwrap_or_default().trim();
            if [host, username, from_raw, to_raw]
                .iter()
                .any(|s| s.bytes().any(|b| b == b'\r' || b == b'\n' || b == b'\0'))
            {
                return Err("SMTP 配置包含非法控制字符".to_string());
            }
            validate_public_host_and_resolve(host, port, "ssrf_blocked_ip", "smtp_dns_failed")
                .await
                .map_err(|e| format!("SMTP 目标被安全策略拦截 ({})", e.code))?;
            let from: Mailbox = from_raw
                .parse()
                .map_err(|_| "SMTP 发件人地址格式无效".to_string())?;
            let to: Mailbox = to_raw
                .parse()
                .map_err(|_| "SMTP 收件人地址格式无效".to_string())?;
            let subject: String = payload["title"]
                .as_str()
                .unwrap_or("LiteGuard 告警")
                .chars()
                .filter(|c| *c != '\r' && *c != '\n' && *c != '\0')
                .collect();
            let body = format!(
                "{}\n节点：{}\n摘要：{}\n时间：{}\n\n请登录 LiteGuard 私有面板排查处置。",
                subject,
                payload["node_name"].as_str().unwrap_or("-"),
                payload["summary"].as_str().unwrap_or("-"),
                payload["timestamp"].as_str().unwrap_or("-")
            );
            let email = EmailMessage::builder()
                .from(from)
                .to(to)
                .subject(subject)
                .body(body)
                .map_err(|e| sanitize_delivery_error(&e.to_string()))?;
            let mut transport_builder = AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host)
                .map_err(|e| sanitize_delivery_error(&e.to_string()))?
                .port(port)
                .timeout(Some(StdDuration::from_secs(8)));
            if !username.is_empty() || !password.is_empty() {
                transport_builder = transport_builder
                    .credentials(Credentials::new(username.to_string(), password.to_string()));
            }
            let mailer = transport_builder.build();
            mailer
                .send(email)
                .await
                .map_err(|e| sanitize_delivery_error(&e.to_string()))?;
            Ok(())
        }
        _ => Err("不支持的通知渠道类型".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::{is_non_public_ip, validate_webhook_url_syntax};
    use std::net::IpAddr;

    #[test]
    fn ssrf_blocker_rejects_loopback_private_link_local_and_metadata() {
        for bad_ip in [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "::1",
            "fe80::1",
            "fc00::1",
        ] {
            let ip: IpAddr = bad_ip.parse().unwrap();
            assert!(is_non_public_ip(ip), "{bad_ip} must be blocked");
        }
        assert!(!is_non_public_ip("93.184.216.34".parse().unwrap()));

        for bad_url in [
            "http://127.0.0.1:8080/hook",
            "http://169.254.169.254/latest/meta-data",
            "https://localhost/webhook",
            "https://metadata.google.internal/computeMetadata",
            "file:///etc/passwd",
        ] {
            assert!(
                validate_webhook_url_syntax(bad_url).is_err(),
                "{bad_url} must fail"
            );
        }
        assert!(validate_webhook_url_syntax("https://hooks.example.com/notify").is_ok());
    }
}
