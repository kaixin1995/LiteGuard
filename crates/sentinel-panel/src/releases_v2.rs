use super::auth_handlers::{
    json_with_request_id, request_id_from_headers, require_session, require_session_write,
    V2ApiError,
};
use super::auth_repo::AuditLogEntry;
use super::auth_v2::{effective_client_ip, sha256_hex};
use super::fleet_v2::verify_v2_agent_request;
use super::{sqlite_lock_error, AppState, PanelRole, PanelStreamEvent, Repository};
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use sentinel_core::control_plane::{sign_release_ed25519, SignedReleaseEnvelope};
use chrono::Utc;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path as StdPath, PathBuf};
use uuid::Uuid;

pub(super) const MAX_AGENT_RELEASE_BYTES: usize = 100 * 1024 * 1024;
const MIN_AGENT_RELEASE_BYTES: usize = 64 * 1024;
const MAX_RETAINED_RELEASES_PER_ARCH: usize = 3;
const BOOTSTRAP_SYSTEMD_UNIT: &str = include_str!("../../../packaging/systemd/vps-sentinel.service");

#[derive(Debug, Deserialize)]
pub(super) struct UploadAgentReleaseQuery {
    #[serde(default)]
    version: String,
    #[serde(default)]
    arch: String,
    #[serde(default)]
    notes: String,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct AgentReleaseRecord {
    pub(super) id: String,
    pub(super) os: String,
    pub(super) arch: String,
    pub(super) version: String,
    pub(super) sha256: String,
    pub(super) size_bytes: i64,
    pub(super) filename: String,
    pub(super) notes: String,
    pub(super) is_active: bool,
    pub(super) uploaded_by: String,
    pub(super) created_at: String,
    pub(super) file_present: bool,
}

pub(super) fn default_agent_releases_dir(database_url: &str) -> PathBuf {
    let raw = database_url.trim();
    let path_str = raw.strip_prefix("sqlite://").unwrap_or(raw);
    if path_str.is_empty() || path_str == ":memory:" {
        return std::env::temp_dir().join("liteguard-agent-releases");
    }
    let db_path = StdPath::new(path_str);
    match db_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(parent) => parent.join("agent-releases"),
        None => PathBuf::from("agent-releases"),
    }
}

pub(super) fn inspect_linux_elf_arch(bytes: &[u8]) -> Result<&'static str, &'static str> {
    if bytes.len() < 64 || &bytes[0..4] != b"\x7fELF" {
        return Err("上传的文件不是有效的 Linux ELF 可执行程序 (vps-sentinel)");
    }
    if bytes[4] != 2 || bytes[5] != 1 {
        return Err("仅支持 64 位小端序 Linux ELF 二进制文件 (x86_64 / aarch64)");
    }
    let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    match e_machine {
        0x003e => Ok("x86_64"),
        0x00b7 => Ok("aarch64"),
        _ => Err("不支持的 CPU 架构，目前仅支持 Linux x86_64 与 aarch64"),
    }
}

fn normalize_arch(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "x86_64" | "amd64" => Some("x86_64"),
        "aarch64" | "arm64" => Some("aarch64"),
        _ => None,
    }
}

fn validate_release_version(raw: &str) -> Result<String, &'static str> {
    let ver = raw.trim().trim_start_matches('v');
    if ver.is_empty() || ver.len() > 64 {
        return Err("版本号不能为空且长度不能超过 64 位（例如 0.3.2）");
    }
    if !ver
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
    {
        return Err("版本号仅支持字母、数字及 . _ - + 字符");
    }
    Ok(ver.to_string())
}

pub(super) fn publish_agent_release_bytes(
    repo: &Repository,
    releases_dir: &StdPath,
    bytes: &[u8],
    version_raw: &str,
    arch_hint: &str,
    notes_raw: &str,
    uploaded_by: &str,
) -> Result<AgentReleaseRecord, (StatusCode, &'static str, String)> {
    if bytes.len() < MIN_AGENT_RELEASE_BYTES || bytes.len() > MAX_AGENT_RELEASE_BYTES {
        return Err((
            StatusCode::BAD_REQUEST,
            "invalid_binary_size",
            format!(
                "采集端二进制体积需介于 {} KB 到 {} MB 之间（当前 {} bytes）",
                MIN_AGENT_RELEASE_BYTES / 1024,
                MAX_AGENT_RELEASE_BYTES / (1024 * 1024),
                bytes.len()
            ),
        ));
    }
    let detected_arch = inspect_linux_elf_arch(bytes)
        .map_err(|msg| (StatusCode::BAD_REQUEST, "invalid_elf_binary", msg.to_string()))?;
    if !arch_hint.trim().is_empty() && !arch_hint.trim().eq_ignore_ascii_case("auto") {
        let Some(expected) = normalize_arch(arch_hint) else {
            return Err((
                StatusCode::BAD_REQUEST,
                "invalid_arch",
                "仅支持 x86_64 或 aarch64 架构".to_string(),
            ));
        };
        if expected != detected_arch {
            return Err((
                StatusCode::BAD_REQUEST,
                "arch_mismatch",
                format!(
                    "上传的二进制实际为 Linux {detected_arch}，与指定架构 {expected} 不一致"
                ),
            ));
        }
    }

    let version = validate_release_version(version_raw)
        .map_err(|msg| (StatusCode::BAD_REQUEST, "invalid_version", msg.to_string()))?;
    let notes: String = notes_raw.trim().chars().take(500).collect();
    let sha256 = sha256_hex(bytes);
    let safe_filename = format!("vps-sentinel-linux-{detected_arch}-{}.bin", &sha256[..12]);

    fs::create_dir_all(releases_dir).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "releases_dir_error",
            format!("创建安装包存储目录失败: {e}"),
        )
    })?;
    let final_path = releases_dir.join(&safe_filename);
    let temp_path = releases_dir.join(format!(".{safe_filename}.tmp.{}", Uuid::new_v4()));
    {
        let mut f = fs::File::create(&temp_path).map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "write_failed",
                format!("写入临时文件失败: {e}"),
            )
        })?;
        f.write_all(bytes).map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "write_failed",
                format!("写入安装包数据失败: {e}"),
            )
        })?;
        f.sync_all().map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "write_failed",
                format!("落盘失败: {e}"),
            )
        })?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&temp_path, fs::Permissions::from_mode(0o644));
    }
    fs::rename(&temp_path, &final_path).map_err(|e| {
        let _ = fs::remove_file(&temp_path);
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "rename_failed",
            format!("提交安装包文件失败: {e}"),
        )
    })?;

    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let size_bytes = bytes.len() as i64;
    {
        let mut conn = repo.connection.lock().map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_lock_error",
                e.to_string(),
            )
        })?;
        let tx = conn.transaction().map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_tx_error",
                e.to_string(),
            )
        })?;
        tx.execute(
            "UPDATE agent_releases SET is_active = 0 WHERE os = 'linux' AND arch = ?1",
            params![detected_arch],
        )
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_update_error",
                e.to_string(),
            )
        })?;
        tx.execute(
            "INSERT INTO agent_releases
             (id, os, arch, version, sha256, size_bytes, filename, notes, is_active, uploaded_by, created_at)
             VALUES (?1, 'linux', ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8, ?9)",
            params![
                id,
                detected_arch,
                version,
                sha256,
                size_bytes,
                safe_filename,
                notes,
                uploaded_by,
                now
            ],
        )
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_insert_error",
                e.to_string(),
            )
        })?;
        tx.commit().map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_commit_error",
                e.to_string(),
            )
        })?;
        // Auto-prune older inactive binaries per (os, arch) so release storage never grows unboundedly.
        let mut stale_rows: Vec<(String, String)> = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT id, filename FROM agent_releases
             WHERE os = 'linux' AND arch = ?1
             ORDER BY is_active DESC, created_at DESC",
        ) {
            if let Ok(iter) = stmt.query_map(params![detected_arch], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            }) {
                for (idx, item) in iter.flatten().enumerate() {
                    if idx >= MAX_RETAINED_RELEASES_PER_ARCH {
                        stale_rows.push(item);
                    }
                }
            }
        }
        for (old_id, old_file) in stale_rows {
            let _ = conn.execute("DELETE FROM agent_releases WHERE id = ?1", params![old_id]);
            let still_referenced: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM agent_releases WHERE filename = ?1",
                    params![old_file],
                    |r| r.get(0),
                )
                .unwrap_or(1);
            if still_referenced == 0 {
                let _ = fs::remove_file(releases_dir.join(&old_file));
            }
        }
    }

    Ok(AgentReleaseRecord {
        id,
        os: "linux".to_string(),
        arch: detected_arch.to_string(),
        version,
        sha256,
        size_bytes,
        filename: safe_filename,
        notes,
        is_active: true,
        uploaded_by: uploaded_by.to_string(),
        created_at: now,
        file_present: true,
    })
}

pub(super) fn active_agent_release_map(
    conn: &rusqlite::Connection,
    releases_dir: &StdPath,
) -> BTreeMap<String, (String, String, i64)> {
    let mut out = BTreeMap::new();
    let Ok(mut stmt) = conn.prepare(
        "SELECT arch, version, sha256, size_bytes, filename
         FROM agent_releases
         WHERE os = 'linux' AND is_active = 1
         ORDER BY created_at DESC",
    ) else {
        return out;
    };
    let Ok(rows) = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, String>(4)?,
        ))
    }) else {
        return out;
    };
    for row in rows.flatten() {
        let (arch, version, sha256, size_bytes, filename) = row;
        if !out.contains_key(&arch) && releases_dir.join(&filename).is_file() {
            out.insert(arch, (version, sha256, size_bytes));
        }
    }
    out
}

pub(super) async fn releases_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (_user, _) = require_session(&state, &headers, &request_id).await?;

    let items: Vec<AgentReleaseRecord> = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let mut stmt = conn
            .prepare(
                "SELECT id, os, arch, version, sha256, size_bytes, filename, notes, is_active, uploaded_by, created_at
                 FROM agent_releases
                 ORDER BY is_active DESC, created_at DESC
                 LIMIT 100",
            )
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let rows = stmt
            .query_map([], |r| {
                let filename: String = r.get(6)?;
                let present = state.agent_releases_dir.join(&filename).is_file();
                Ok(AgentReleaseRecord {
                    id: r.get(0)?,
                    os: r.get(1)?,
                    arch: r.get(2)?,
                    version: r.get(3)?,
                    sha256: r.get(4)?,
                    size_bytes: r.get(5)?,
                    filename,
                    notes: r.get(7)?,
                    is_active: r.get::<_, i64>(8)? != 0,
                    uploaded_by: r.get(9)?,
                    created_at: r.get(10)?,
                    file_present: present,
                })
            })
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let mut list = Vec::new();
        for row in rows {
            list.push(row.map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?);
        }
        list
    };

    let mut latest_by_arch = serde_json::Map::new();
    for item in &items {
        if item.is_active && item.file_present && !latest_by_arch.contains_key(&item.arch) {
            latest_by_arch.insert(
                item.arch.clone(),
                serde_json::to_value(item).unwrap_or(Value::Null),
            );
        }
    }

    Ok(json_with_request_id(
        &request_id,
        json!({
            "items": items,
            "latest_by_arch": latest_by_arch,
        }),
    ))
}

async fn require_admin_release_write(
    state: &AppState,
    remote_ip: std::net::IpAddr,
    headers: &HeaderMap,
    request_id: &str,
    forbidden_msg: &str,
) -> Result<super::auth_v2::AuthUser, V2ApiError> {
    let (actor, session) =
        require_session_write(state, remote_ip, headers, request_id, true).await?;
    if !actor.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            forbidden_msg,
            request_id,
        ));
    }
    if !session.recently_reauthenticated(Utc::now()) {
        let zg = state.zerogate.config();
        let msg = if zg.approval_enabled && zg.approval_required_for_l2 && zg.has_credentials() {
            "已启用强制 ZeroGate 手机审批，请先在手机端 ZeroGate 确认放行后再变更中心分发安装包"
        } else {
            "需要最近 5 分钟内二次口令/TOTP 确认才可变更中心分发安装包"
        };
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "reauth_required",
            msg,
            request_id,
        ));
    }
    Ok(actor)
}

fn sign_release_record(
    state: &AppState,
    rec: &AgentReleaseRecord,
) -> Option<String> {
    let (pkcs8, _) = super::policy_v2::ensure_control_signing_key(state).ok()?;
    let env = SignedReleaseEnvelope {
        os: &rec.os,
        arch: &rec.arch,
        version: &rec.version,
        sha256: &rec.sha256,
        size_bytes: rec.size_bytes.max(0) as u64,
    };
    sign_release_ed25519(&pkcs8, &env).ok()
}

pub(super) async fn releases_upload(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<UploadAgentReleaseQuery>,
    body: Bytes,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let actor = require_admin_release_write(
        &state,
        remote_addr.ip(),
        &headers,
        &request_id,
        "仅管理员可上传并发布采集端安装包",
    )
    .await?;

    let version_input = if query.version.trim().is_empty() {
        env!("CARGO_PKG_VERSION").to_string()
    } else {
        query.version.clone()
    };

    let release = publish_agent_release_bytes(
        &state.repo,
        &state.agent_releases_dir,
        &body,
        &version_input,
        &query.arch,
        &query.notes,
        &actor.username,
    )
    .map_err(|(status, code, msg)| V2ApiError::new(status, code, msg, &request_id))?;

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&actor.id),
            actor: &actor.username,
            action: "agent_release_uploaded",
            target_type: "agent_release",
            target_id: &release.id,
            result: "success",
            detail: json!({
                "os": release.os,
                "arch": release.arch,
                "version": release.version,
                "sha256": release.sha256,
                "size_bytes": release.size_bytes,
            }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;
    let _ = state
        .events
        .send(PanelStreamEvent::refresh_datasets(PanelRole::Public, vec!["nodes"]));

    Ok(json_with_request_id(
        &request_id,
        json!({ "ok": true, "release": release }),
    ))
}

pub(super) async fn releases_delete(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let actor = require_admin_release_write(
        &state,
        remote_addr.ip(),
        &headers,
        &request_id,
        "仅管理员可删除采集端安装包",
    )
    .await?;

    let (removed_filename, remaining_refs): (String, i64) = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let filename: Option<String> = conn
            .query_row(
                "SELECT filename FROM agent_releases WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let Some(filename) = filename else {
            return Err(V2ApiError::new(
                StatusCode::NOT_FOUND,
                "release_not_found",
                "安装包记录不存在",
                &request_id,
            ));
        };
        conn.execute("DELETE FROM agent_releases WHERE id = ?1", params![id])
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let refs: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM agent_releases WHERE filename = ?1",
                params![filename],
                |r| r.get(0),
            )
            .unwrap_or(0);
        (filename, refs)
    };

    if remaining_refs == 0 {
        let path = state.agent_releases_dir.join(&removed_filename);
        if path.is_file() {
            let _ = fs::remove_file(path);
        }
    }

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&actor.id),
            actor: &actor.username,
            action: "agent_release_deleted",
            target_type: "agent_release",
            target_id: &id,
            result: "success",
            detail: json!({ "filename": removed_filename }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;
    let _ = state
        .events
        .send(PanelStreamEvent::refresh_datasets(PanelRole::Public, vec!["nodes"]));

    Ok(json_with_request_id(&request_id, json!({ "ok": true })))
}

async fn verify_valid_enrollment_bearer(
    state: &AppState,
    remote_ip: std::net::IpAddr,
    headers: &HeaderMap,
    request_id: &str,
) -> Result<(Option<String>, String), V2ApiError> {
    if state.master_key.is_sealed() {
        return Err(V2ApiError::new(
            StatusCode::LOCKED,
            "kms_sealed",
            "面板主密钥当前处于密封锁定状态，请先完成 ZeroGate KMS 解封",
            request_id,
        ));
    }
    let client_ip = effective_client_ip(remote_ip, headers, &state.trusted_proxies).to_string();
    let now = Utc::now();
    if let Err(retry) = state
        .rate_limiter
        .check(&client_ip, "agent_release_token", now.timestamp())
    {
        return Err(V2ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            format!("请求过于频繁，请 {retry} 秒后重试"),
            request_id,
        ));
    }

    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            V2ApiError::new(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "缺少有效的节点签名或注册凭据",
                request_id,
            )
        })?;

    let token_hash = sha256_hex(token.as_bytes());
    let row: Option<(Option<String>, String, String)> = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, request_id))?;
        conn.query_row(
            "SELECT consumed_at, expires_at, label FROM enrollments WHERE token_hash = ?1",
            params![token_hash],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| V2ApiError::from_panel_error(e.into(), request_id))?
    };
    let Some((consumed_at, expires_at, label)) = row else {
        state
            .rate_limiter
            .record_failure(&client_ip, "agent_release_token", now.timestamp());
        return Err(V2ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_enrollment_token",
            "注册凭据无效",
            request_id,
        ));
    };
    if consumed_at.is_some() || expires_at <= now.to_rfc3339() {
        return Err(V2ApiError::new(
            StatusCode::UNAUTHORIZED,
            "enrollment_token_expired",
            "注册凭据已使用或已过期",
            request_id,
        ));
    }
    Ok((Some(token.to_string()), label))
}

async fn authorize_agent_or_enrollment(
    state: &AppState,
    remote_ip: std::net::IpAddr,
    headers: &HeaderMap,
    exact_path: &str,
    request_id: &str,
) -> Result<(), V2ApiError> {
    if headers.contains_key("x-liteguard-node-id") {
        let _ = verify_v2_agent_request(state, remote_ip, headers, "GET", exact_path, &[], request_id)
            .await?;
        return Ok(());
    }
    if headers.contains_key(header::AUTHORIZATION) {
        let _ = verify_valid_enrollment_bearer(state, remote_ip, headers, request_id).await?;
        return Ok(());
    }
    let _ = require_session(state, headers, request_id).await?;
    Ok(())
}

fn load_active_release_for_platform(
    state: &AppState,
    os_raw: &str,
    arch_raw: &str,
    request_id: &str,
) -> Result<(AgentReleaseRecord, PathBuf), V2ApiError> {
    let os = os_raw.trim().to_ascii_lowercase();
    if os != "linux" {
        return Err(V2ApiError::new(
            StatusCode::NOT_FOUND,
            "unsupported_os",
            "仅支持 Linux 采集端分发",
            request_id,
        ));
    }
    let Some(arch) = normalize_arch(arch_raw) else {
        return Err(V2ApiError::new(
            StatusCode::NOT_FOUND,
            "unsupported_arch",
            "不支持的目标架构",
            request_id,
        ));
    };

    let rec: Option<AgentReleaseRecord> = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, request_id))?;
        conn.query_row(
            "SELECT id, os, arch, version, sha256, size_bytes, filename, notes, is_active, uploaded_by, created_at
             FROM agent_releases
             WHERE os = 'linux' AND arch = ?1 AND is_active = 1
             ORDER BY created_at DESC LIMIT 1",
            params![arch],
            |r| {
                Ok(AgentReleaseRecord {
                    id: r.get(0)?,
                    os: r.get(1)?,
                    arch: r.get(2)?,
                    version: r.get(3)?,
                    sha256: r.get(4)?,
                    size_bytes: r.get(5)?,
                    filename: r.get(6)?,
                    notes: r.get(7)?,
                    is_active: r.get::<_, i64>(8)? != 0,
                    uploaded_by: r.get(9)?,
                    created_at: r.get(10)?,
                    file_present: true,
                })
            },
        )
        .optional()
        .map_err(|e| V2ApiError::from_panel_error(e.into(), request_id))?
    };

    let Some(rec) = rec else {
        return Err(V2ApiError::new(
            StatusCode::NOT_FOUND,
            "agent_release_not_found",
            format!("中心面板尚未上传适用于 Linux {arch} 的采集端安装包"),
            request_id,
        ));
    };
    let file_path = state.agent_releases_dir.join(&rec.filename);
    if !file_path.is_file() {
        return Err(V2ApiError::new(
            StatusCode::NOT_FOUND,
            "agent_release_file_missing",
            format!("安装包元数据存在但磁盘文件缺失：{}", rec.filename),
            request_id,
        ));
    }
    Ok((rec, file_path))
}

pub(super) async fn agent_release_manifest(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((os, arch)): Path<(String, String)>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let exact_path = format!("/api/v2/agent/releases/{os}/{arch}/manifest");
    authorize_agent_or_enrollment(&state, remote_addr.ip(), &headers, &exact_path, &request_id)
        .await?;

    let (rec, _) = load_active_release_for_platform(&state, &os, &arch, &request_id)?;
    let ed25519_sig = sign_release_record(&state, &rec).unwrap_or_default();
    Ok(json_with_request_id(
        &request_id,
        json!({
            "version": rec.version,
            "os": rec.os,
            "arch": rec.arch,
            "sha256": rec.sha256,
            "size_bytes": rec.size_bytes,
            "notes": rec.notes,
            "created_at": rec.created_at,
            "ed25519_signature": ed25519_sig,
        }),
    ))
}

pub(super) async fn agent_release_download(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((os, arch)): Path<(String, String)>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let exact_path = format!("/api/v2/agent/releases/{os}/{arch}/download");
    authorize_agent_or_enrollment(&state, remote_addr.ip(), &headers, &exact_path, &request_id)
        .await?;

    let (rec, file_path) = load_active_release_for_platform(&state, &os, &arch, &request_id)?;
    let ed25519_sig = sign_release_record(&state, &rec);
    // Stream binary in 64 KiB chunks instead of loading the entire 15-20 MiB ELF into RAM.
    let file = tokio::fs::File::open(&file_path).await.map_err(|e| {
        V2ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "release_read_failed",
            format!("读取采集端安装包失败: {e}"),
            &request_id,
        )
    })?;
    let file_len = file.metadata().await.ok().map(|m| m.len());
    let stream = tokio_util::io::ReaderStream::with_capacity(file, 64 * 1024);

    let mut resp = Response::new(Body::from_stream(stream));
    *resp.status_mut() = StatusCode::OK;
    let hdrs = resp.headers_mut();
    hdrs.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Some(len) = file_len {
        if let Ok(val) = HeaderValue::from_str(&len.to_string()) {
            hdrs.insert(header::CONTENT_LENGTH, val);
        }
    }
    hdrs.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    hdrs.insert(
        header::HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    if let Ok(val) = HeaderValue::from_str(&rec.sha256) {
        hdrs.insert("x-checksum-sha256", val);
    }
    if let Some(sig) = ed25519_sig {
        if let Ok(val) = HeaderValue::from_str(&sig) {
            hdrs.insert("x-liteguard-release-ed25519", val);
        }
    }
    if let Ok(val) = HeaderValue::from_str(&format!(
        "attachment; filename=\"vps-sentinel-linux-{}\"",
        rec.arch
    )) {
        hdrs.insert(header::CONTENT_DISPOSITION, val);
    }
    Ok(resp)
}

fn sanitize_panel_origin(headers: &HeaderMap, state: &AppState, remote_ip: std::net::IpAddr) -> String {
    let trusted_forwarded = !state.trusted_proxies.is_empty()
        && state.trusted_proxies.iter().any(|c| c.matches(remote_ip));
    let proto = if trusted_forwarded {
        headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .map(str::trim)
            .filter(|p| matches!(*p, "http" | "https"))
            .unwrap_or("https")
    } else if state.allow_insecure_http {
        "http"
    } else {
        "https"
    };
    let raw_host = if trusted_forwarded {
        headers
            .get("x-forwarded-host")
            .or_else(|| headers.get(header::HOST))
            .and_then(|v| v.to_str().ok())
    } else {
        headers.get(header::HOST).and_then(|v| v.to_str().ok())
    };
    let clean_host = raw_host
        .and_then(|h| h.split(',').next())
        .map(str::trim)
        .filter(|h| {
            !h.is_empty()
                && h.len() <= 253
                && h.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
        })
        .unwrap_or("127.0.0.1:8858");
    format!("{proto}://{clean_host}")
}

fn shell_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

pub(super) async fn agent_bootstrap_script(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let label = if headers.contains_key(header::AUTHORIZATION) {
        verify_valid_enrollment_bearer(&state, remote_addr.ip(), &headers, &request_id)
            .await?
            .1
    } else {
        let _ = require_session(&state, &headers, &request_id).await?;
        String::new()
    };

    let origin = sanitize_panel_origin(&headers, &state, remote_addr.ip());
    let releases = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        active_agent_release_map(&conn, &state.agent_releases_dir)
    };
    if releases.is_empty() {
        return Err(V2ApiError::new(
            StatusCode::NOT_FOUND,
            "no_agent_releases",
            "中心面板尚未托管任何 Linux 采集端安装包，请先在“服务器 -> 采集端包管理”上传 vps-sentinel 二进制。",
            &request_id,
        ));
    }

    let unit_rendered = BOOTSTRAP_SYSTEMD_UNIT
        .replace("@BIN_PATH@", "/usr/local/bin/vps-sentinel")
        .replace("@BIN_DIR@", "/usr/local/bin")
        .replace("@CONFIG_PATH@", "/etc/vps-sentinel/config.toml")
        .replace("@CONFIG_DIR@", "/etc/vps-sentinel")
        .replace("@DATA_DIR@", "/var/lib/vps-sentinel")
        .replace("@LOG_DIR@", "/var/log/vps-sentinel");

    let x64_sha = releases
        .get("x86_64")
        .map(|x| x.1.as_str())
        .unwrap_or("");
    let arm64_sha = releases
        .get("aarch64")
        .map(|x| x.1.as_str())
        .unwrap_or("");
    let control_pubkey_hex = super::policy_v2::ensure_control_signing_key(&state)
        .map(|(_, pub_hex)| pub_hex)
        .unwrap_or_default();
    let clean_label: String = label
        .trim()
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '\'' | '"' | '`' | '$' | '\\' | ';' | '|' | '&' | '\n' | '\r'))
        .take(64)
        .collect();

    let script = format!(
        r#"#!/usr/bin/env sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "请使用 root 权限执行（例如：sudo -E sh）" >&2
  exit 1
fi

if [ -z "${{LITEGUARD_ENROLL_TOKEN:-}}" ]; then
  echo "缺少环境变量 LITEGUARD_ENROLL_TOKEN" >&2
  exit 1
fi

PANEL_URL="${{PANEL_URL:-{origin}}}"
LABEL="${{LITEGUARD_NODE_LABEL:-{clean_label}}}"
ENABLE_CONTROL="${{LITEGUARD_ENABLE_CONTROL:-1}}"
PANEL_CONTROL_PUBKEY="{control_pubkey_hex}"
CURL_PROTO="--proto =https --tlsv1.2"
HTTP_FLAG=""
case "$PANEL_URL" in
  https://*)
    CURL_PROTO="--proto =https --tlsv1.2"
    HTTP_FLAG=""
    ;;
  http://*)
    CURL_PROTO="--proto =http"
    HTTP_FLAG="--allow-insecure-http"
    ;;
  *)
    echo "非法 PANEL_URL：仅允许 https:// 或受控内网 http://" >&2
    exit 1
    ;;
esac

RAW_ARCH="$(uname -m)"
case "$RAW_ARCH" in
  x86_64|amd64) ARCH="x86_64"; EXPECTED_SHA="{x64_sha}" ;;
  aarch64|arm64) ARCH="aarch64"; EXPECTED_SHA="{arm64_sha}" ;;
  *)
    echo "暂不支持的架构: $RAW_ARCH" >&2
    exit 1
    ;;
esac

if [ -z "$EXPECTED_SHA" ]; then
  echo "中心面板尚未上传适用于 Linux $ARCH 的采集端二进制，请先在面板上传后重试。" >&2
  exit 1
fi

command -v curl >/dev/null 2>&1 || {{ echo "缺少 curl" >&2; exit 1; }}

umask 077
TMP_BIN="$(mktemp /tmp/vps-sentinel.XXXXXX)"
BACKUP_BIN=""
BACKUP_CFG=""
cleanup_tmp() {{
  rm -f "$TMP_BIN"
}}
trap cleanup_tmp EXIT INT TERM

rollback_bootstrap() {{
  echo "检测到安装或配置失败，正在自动回滚采集端..." >&2
  if [ -n "$BACKUP_BIN" ] && [ -f "$BACKUP_BIN" ]; then
    mv -f "$BACKUP_BIN" /usr/local/bin/vps-sentinel || true
    chmod 0755 /usr/local/bin/vps-sentinel || true
  fi
  if [ -n "$BACKUP_CFG" ] && [ -f "$BACKUP_CFG" ]; then
    mv -f "$BACKUP_CFG" /etc/vps-sentinel/config.toml || true
  fi
  systemctl restart vps-sentinel >/dev/null 2>&1 || true
}}

echo "正在从中心面板安全下载 LiteGuard 采集端 ($ARCH，禁用重定向)..."
curl -fsS --max-redirs 0 $CURL_PROTO "$PANEL_URL/api/v2/agent/releases/linux/$ARCH/download" \
  -H "Authorization: Bearer $LITEGUARD_ENROLL_TOKEN" \
  -o "$TMP_BIN"

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "$TMP_BIN" | awk '{{print $1}}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA="$(shasum -a 256 "$TMP_BIN" | awk '{{print $1}}')"
else
  echo "缺少 sha256sum / shasum，无法校验二进制完整性" >&2
  exit 1
fi

if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
  echo "SHA-256 校验失败: expected=$EXPECTED_SHA got=$ACTUAL_SHA" >&2
  exit 1
fi

if command -v od >/dev/null 2>&1; then
  MAGIC_HEX="$(od -An -tx1 -N4 "$TMP_BIN" | tr -d ' \n')"
  if [ "$MAGIC_HEX" != "7f454c46" ]; then
    echo "下载文件不是合法的 Linux ELF 可执行程序" >&2
    exit 1
  fi
fi

chmod 0755 "$TMP_BIN"
"$TMP_BIN" --version

if systemctl is-active vps-sentinel >/dev/null 2>&1; then
  "$TMP_BIN" --config /etc/vps-sentinel/config.toml maintenance start --duration-seconds 300 --reason "panel bootstrap" >/dev/null 2>&1 || true
  systemctl stop vps-sentinel || true
fi

install -d /usr/local/bin /etc/vps-sentinel /var/lib/vps-sentinel /var/log/vps-sentinel
if [ -f /usr/local/bin/vps-sentinel ]; then
  cp -f /usr/local/bin/vps-sentinel /usr/local/bin/vps-sentinel.bak
  BACKUP_BIN="/usr/local/bin/vps-sentinel.bak"
fi
if [ -f /etc/vps-sentinel/config.toml ]; then
  cp -f /etc/vps-sentinel/config.toml /etc/vps-sentinel/config.toml.upgrade.bak
  BACKUP_CFG="/etc/vps-sentinel/config.toml.upgrade.bak"
fi

install -m 0755 "$TMP_BIN" /usr/local/bin/vps-sentinel
ln -sf vps-sentinel /usr/local/bin/vs

if [ ! -f /etc/vps-sentinel/config.toml ]; then
  /usr/local/bin/vps-sentinel init --path /etc/vps-sentinel/config.toml
fi
if ! (
  /usr/local/bin/vps-sentinel --config /etc/vps-sentinel/config.toml config migrate &&
  /usr/local/bin/vps-sentinel --config /etc/vps-sentinel/config.toml config sync-defaults &&
  /usr/local/bin/vps-sentinel --config /etc/vps-sentinel/config.toml config validate
); then
  rollback_bootstrap
  exit 1
fi

if [ -n "$LABEL" ]; then
  if ! /usr/local/bin/vps-sentinel --config /etc/vps-sentinel/config.toml panel enroll --panel-url "$PANEL_URL" $HTTP_FLAG --name "$LABEL"; then
    rollback_bootstrap
    exit 1
  fi
else
  if ! /usr/local/bin/vps-sentinel --config /etc/vps-sentinel/config.toml panel enroll --panel-url "$PANEL_URL" $HTTP_FLAG; then
    rollback_bootstrap
    exit 1
  fi
fi

if [ "$ENABLE_CONTROL" = "1" ] && [ -n "$PANEL_CONTROL_PUBKEY" ]; then
  echo "正在为本机开启可控管理权限（绑定中心面板 Ed25519 公钥，默认防失联底线）..."
  /usr/local/bin/vps-sentinel --config /etc/vps-sentinel/config.toml control enable --panel-pubkey "$PANEL_CONTROL_PUBKEY" --max-ban-seconds 3600 || true
fi

cat <<'EOF_UNIT' > /etc/systemd/system/vps-sentinel.service
{unit_rendered}
EOF_UNIT
chmod 0644 /etc/systemd/system/vps-sentinel.service

if ! /usr/local/bin/vps-sentinel --config /etc/vps-sentinel/config.toml baseline show >/dev/null 2>&1; then
  /usr/local/bin/vps-sentinel --config /etc/vps-sentinel/config.toml baseline create
fi

systemctl daemon-reload
systemctl enable vps-sentinel
if ! systemctl restart vps-sentinel; then
  rollback_bootstrap
  exit 1
fi
sleep 2
if ! systemctl is-active --quiet vps-sentinel; then
  rollback_bootstrap
  exit 1
fi
echo ""
echo "================================================================"
echo "LiteGuard 客户端已安装、接入并回传中心面板：$PANEL_URL"
echo "如需卸载本机客户端，随时运行：sudo vps-sentinel uninstall --yes"
echo "================================================================"
"#,
        origin = origin,
        clean_label = clean_label,
        control_pubkey_hex = control_pubkey_hex,
        x64_sha = shell_single_quote(x64_sha).trim_matches('\''),
        arm64_sha = shell_single_quote(arm64_sha).trim_matches('\''),
        unit_rendered = unit_rendered.trim_end(),
    );

    let mut resp = Response::new(Body::from(script));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/x-shellscript; charset=utf-8"),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

/// Safe, self-contained one-click uninstall script for LiteGuard Linux Agent.
/// Cleanly stops/removes client services, managed firewall chains, command guard hooks,
/// binaries, and data directories without touching `liteguard-panel` or SSH access.
pub(super) async fn agent_uninstall_script() -> Response {
    const UNINSTALL_SCRIPT: &str = r#"#!/usr/bin/env sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "请使用 root 权限执行卸载（例如：sudo sh）" >&2
  exit 1
fi

echo "正在安全卸载 LiteGuard 客户端（不会影响 SSH 登录或中心面板服务）..."

for svc in vps-sentinel liteguard-agent; do
  if command -v systemctl >/dev/null 2>&1; then
    systemctl stop "$svc" >/dev/null 2>&1 || true
    systemctl disable "$svc" >/dev/null 2>&1 || true
  fi
  rm -f "/etc/systemd/system/${svc}.service" "/lib/systemd/system/${svc}.service"
done
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl reset-failed >/dev/null 2>&1 || true
fi

# Clean only LiteGuard-owned firewall chains (never flush user/Docker/SSH rules)
if command -v nft >/dev/null 2>&1; then
  for tbl in "inet vps_sentinel" "inet liteguard_ports" "inet liteguard_mesh"; do
    nft delete table $tbl >/dev/null 2>&1 || true
  done
fi
for ipt in iptables ip6tables; do
  if command -v "$ipt" >/dev/null 2>&1; then
    for chain in VPS_SENTINEL_BLOCK VPS_SENTINEL_OUT LITEGUARD_PORTS LITEGUARD_MESH; do
      "$ipt" -D INPUT -j "$chain" >/dev/null 2>&1 || true
      "$ipt" -D OUTPUT -j "$chain" >/dev/null 2>&1 || true
      "$ipt" -D DOCKER-USER -j "$chain" >/dev/null 2>&1 || true
      "$ipt" -F "$chain" >/dev/null 2>&1 || true
      "$ipt" -X "$chain" >/dev/null 2>&1 || true
    done
  fi
done

# Remove LiteGuard interactive dangerous-command guard hooks cleanly
rm -f /etc/profile.d/99-liteguard-cmd-guard.sh /etc/profile.d/liteguard-cmd-guard.sh
if [ -f /etc/bash.bashrc ] && grep -q "LiteGuard Dangerous Command Guard" /etc/bash.bashrc 2>/dev/null; then
  TMP_RC="$(mktemp /tmp/bashrc.lg.XXXXXX)"
  grep -v -E "LiteGuard Dangerous Command Guard|99-liteguard-cmd-guard\.sh|liteguard-cmd-guard\.sh" /etc/bash.bashrc > "$TMP_RC" || true
  cat "$TMP_RC" > /etc/bash.bashrc
  rm -f "$TMP_RC"
fi

# Remove client binaries, configs, state DBs, and logs (never touch /opt/liteguard-panel)
rm -f /usr/local/bin/vps-sentinel /usr/local/bin/vps-sentinel.bak /usr/local/bin/vs
rm -rf /opt/liteguard-agent /etc/vps-sentinel /var/lib/vps-sentinel /var/log/vps-sentinel /etc/liteguard-agent /var/lib/liteguard-agent /var/log/liteguard-agent

echo "LiteGuard 客户端已彻底卸载完成。若该主机已退休，可在控制台「服务器」页点击「下线」或「彻底删除」。"
"#;

    let mut resp = Response::new(Body::from(UNINSTALL_SCRIPT));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/x-shellscript; charset=utf-8"),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}
