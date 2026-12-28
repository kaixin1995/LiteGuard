use super::auth_handlers::{
    json_with_request_id, request_id_from_headers, require_session, require_session_write,
    V2ApiError,
};
use super::auth_repo::AuditLogEntry;
use super::auth_v2::{effective_client_ip, AuthSession, AuthUser};
use super::fleet_v2::verify_v2_agent_request;
use super::{invalidate_summary_cache, sqlite_lock_error, AppState, PanelRole, PanelStreamEvent};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Json;
use chrono::{Duration, Utc};
use rusqlite::{params, OptionalExtension};
use sentinel_core::control_plane::{
    canonical_json_string, diff_effective_policies, generate_ed25519_keypair,
    render_policy_toml_snippet, resolve_layered_policy, sha512_crypt_hash, sign_command_ed25519,
    validate_posix_username, validate_remote_command, validate_ssh_public_key_line,
    ControlPolicyBody, EffectivePolicy, LocalSafetyFloor, SignedCommandEnvelope,
    MAX_REMOTE_BAN_SECONDS,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;
use uuid::Uuid;

const DEFAULT_CONTROL_KEY_ID: &str = "default";
const MAX_PENDING_COMMANDS_PER_NODE: i64 = 20;

fn is_admin_only_remote_command(command_type: &str, args: &Value) -> bool {
    if command_type.trim().eq_ignore_ascii_case("remediate_risk") {
        let act = args
            .get("action")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        return matches!(
            act,
            "rescue_add_ssh_key"
                | "rescue_remove_ssh_keys"
                | "rescue_temp_ssh_password"
                | "rescue_revoke_temp_password"
                | "disable_cloud_init_authkeys_overwrite"
                | "uninstall_agent"
        );
    }
    false
}

fn redact_sensitive_command_args(args: &Value) -> Value {
    let mut cloned = args.clone();
    if let Some(obj) = cloned.as_object_mut() {
        if obj.contains_key("password_crypt") {
            obj.insert(
                "password_crypt".to_string(),
                json!("[REDACTED_SHA512_CRYPT]"),
            );
        }
    }
    cloned
}

fn generate_one_time_rescue_password() -> Result<(String, String), String> {
    use ring::rand::{SecureRandom, SystemRandom};
    const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    const DIGIT: &[u8] = b"23456789";
    const SYMBOL: &[u8] = b"@#%^*_-+=";
    const ALL: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789@#%^*_-+=";
    const SALT_ALPHA: &[u8] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

    let rng = SystemRandom::new();
    let mut raw = [0u8; 64];
    rng.fill(&mut raw)
        .map_err(|_| "系统安全随机数生成器不可用".to_string())?;

    let mut chars: Vec<u8> = Vec::with_capacity(20);
    chars.push(UPPER[(raw[0] as usize) % UPPER.len()]);
    chars.push(LOWER[(raw[1] as usize) % LOWER.len()]);
    chars.push(DIGIT[(raw[2] as usize) % DIGIT.len()]);
    chars.push(SYMBOL[(raw[3] as usize) % SYMBOL.len()]);
    for &b in &raw[4..20] {
        chars.push(ALL[(b as usize) % ALL.len()]);
    }
    // Fisher-Yates shuffle using CSPRNG bytes
    for i in (1..chars.len()).rev() {
        let j = (raw[20 + i] as usize) % (i + 1);
        chars.swap(i, j);
    }
    let plaintext = String::from_utf8(chars).map_err(|_| "生成临时密码失败".to_string())?;

    let mut salt = String::with_capacity(16);
    for &b in &raw[40..56] {
        salt.push(SALT_ALPHA[(b as usize) % SALT_ALPHA.len()] as char);
    }
    let crypt_hash = sha512_crypt_hash(plaintext.as_bytes(), &salt)?;
    Ok((plaintext, crypt_hash))
}

pub(crate) async fn wait_for_signed_command_receipt(
    state: &AppState,
    command_id: &str,
    timeout_secs: u64,
    fallback_detail: &str,
) -> (String, String) {
    let mut final_state = "queued".to_string();
    let mut final_detail = fallback_detail.to_string();
    if command_id.is_empty() {
        return (final_state, final_detail);
    }
    let deadline =
        tokio::time::Instant::now() + std::time::Duration::from_secs(timeout_secs.clamp(3, 90));
    while tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(350)).await;
        let row: Option<(String, String)> = state
            .repo
            .connection
            .lock()
            .ok()
            .and_then(|conn| {
                conn.query_row(
                    "SELECT c.state, COALESCE(cr.detail, '')
                     FROM commands c
                     LEFT JOIN command_results cr ON cr.command_id = c.id
                     WHERE c.id = ?1",
                    params![command_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .ok()
                .flatten()
            });
        if let Some((st, det)) = row {
            final_state = st.clone();
            if !det.trim().is_empty() {
                final_detail = det;
            }
            if matches!(
                st.as_str(),
                "succeeded" | "failed" | "rejected" | "expired" | "canceled"
            ) {
                break;
            }
        }
    }
    (final_state, final_detail)
}

#[derive(Debug, Deserialize)]
pub(super) struct CreatePolicyDraftRequest {
    #[serde(default)]
    name: String,
    target_scope: String,
    #[serde(default)]
    target_id: String,
    #[serde(default)]
    description: String,
    body: Value,
}

#[derive(Debug, Deserialize)]
pub(super) struct CreateCommandRequest {
    node_id: String,
    command_type: String,
    #[serde(default)]
    args: Value,
    #[serde(default)]
    expires_in_seconds: Option<i64>,
    #[serde(default)]
    idempotency_key: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct AgentPolicyResultRequest {
    policy_id: String,
    revision: i64,
    #[serde(default)]
    digest: String,
    state: String,
    #[serde(default)]
    reason: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct AgentCommandResultRequest {
    #[serde(default = "default_attempt_one")]
    attempt: i64,
    state: String,
    #[serde(default)]
    detail: String,
    #[serde(default)]
    actual_firewall_state: String,
}

fn default_attempt_one() -> i64 {
    1
}

pub(super) fn ensure_control_signing_key(state: &AppState) -> Result<(Vec<u8>, String), String> {
    let conn = state.repo.connection.lock().map_err(|e| e.to_string())?;
    let existing: Option<(String, String)> = conn
        .query_row(
            "SELECT pkcs8_ciphertext, public_key_hex FROM control_signing_keys WHERE id = ?1",
            params![DEFAULT_CONTROL_KEY_ID],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    if let Some((enc, pub_hex)) = existing {
        let pkcs8 = state
            .master_key
            .decrypt_with_aad("control-ed25519:default", &enc)
            .map_err(|e| e.to_string())?;
        return Ok((pkcs8, pub_hex));
    }

    let (pkcs8, pub_hex) = generate_ed25519_keypair().map_err(|e| e.to_string())?;
    let enc = state
        .master_key
        .encrypt_with_aad("control-ed25519:default", &pkcs8)
        .map_err(|e| e.to_string())?;
    let now = Utc::now().to_rfc3339();
    conn.execute(
        "INSERT OR IGNORE INTO control_signing_keys (id, pkcs8_ciphertext, public_key_hex, created_at)
         VALUES (?1, ?2, ?3, ?4)",
        params![DEFAULT_CONTROL_KEY_ID, enc, pub_hex, now],
    )
    .map_err(|e| e.to_string())?;

    let (stored_enc, stored_pub): (String, String) = conn
        .query_row(
            "SELECT pkcs8_ciphertext, public_key_hex FROM control_signing_keys WHERE id = ?1",
            params![DEFAULT_CONTROL_KEY_ID],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| e.to_string())?;
    let stored_pkcs8 = state
        .master_key
        .decrypt_with_aad("control-ed25519:default", &stored_enc)
        .map_err(|e| e.to_string())?;
    Ok((stored_pkcs8, stored_pub))
}

pub(super) async fn policies_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) = require_session(&state, &headers, &request_id).await?;
    if !user.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可查看中心策略列表与公钥配置",
            &request_id,
        ));
    }
    let (_, public_key_hex) = ensure_control_signing_key(&state).map_err(|e| {
        V2ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "control_key_error",
            e,
            &request_id,
        )
    })?;

    let (versions, node_states): (Vec<Value>, Vec<Value>) = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let mut stmt = conn
            .prepare(
                "SELECT pv.id, pv.policy_id, p.name, pv.target_scope, pv.target_id, p.description,
                        pv.revision, pv.body_json, pv.digest, pv.status, pv.created_by, pv.created_at, pv.published_at
                 FROM policy_versions pv
                 JOIN policies p ON p.id = pv.policy_id
                 ORDER BY pv.revision DESC LIMIT 100",
            )
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let mapped = stmt
            .query_map([], |r| {
                let body_str: String = r.get(7)?;
                let body_val: Value = serde_json::from_str(&body_str).unwrap_or_else(|_| json!({}));
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "policy_id": r.get::<_, String>(1)?,
                    "name": r.get::<_, String>(2)?,
                    "target_scope": r.get::<_, String>(3)?,
                    "target_id": r.get::<_, String>(4)?,
                    "description": r.get::<_, String>(5)?,
                    "revision": r.get::<_, i64>(6)?,
                    "body": body_val,
                    "digest": r.get::<_, String>(8)?,
                    "status": r.get::<_, String>(9)?,
                    "created_by": r.get::<_, String>(10)?,
                    "created_at": r.get::<_, String>(11)?,
                    "published_at": r.get::<_, Option<String>>(12)?,
                }))
            })
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let mut versions = Vec::new();
        for row in mapped {
            versions.push(row.map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?);
        }

        let mut ns_stmt = conn
            .prepare(
                "SELECT pr.node_id, COALESCE(NULLIF(m.display_name, ''), n.node_name, pr.node_id),
                        pr.policy_id, pr.revision, pr.digest, pr.state, pr.reason, pr.applied_at, pr.updated_at
                 FROM policy_results pr
                 LEFT JOIN nodes n ON n.node_id = pr.node_id
                 LEFT JOIN node_meta m ON m.node_id = pr.node_id
                 ORDER BY pr.updated_at DESC LIMIT 200",
            )
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let ns_rows = ns_stmt
            .query_map([], |r| {
                Ok(json!({
                    "node_id": r.get::<_, String>(0)?,
                    "node_name": r.get::<_, String>(1)?,
                    "policy_id": r.get::<_, String>(2)?,
                    "revision": r.get::<_, i64>(3)?,
                    "digest": r.get::<_, String>(4)?,
                    "state": r.get::<_, String>(5)?,
                    "reason": r.get::<_, String>(6)?,
                    "applied_at": r.get::<_, String>(7)?,
                    "updated_at": r.get::<_, String>(8)?,
                }))
            })
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let mut node_states = Vec::new();
        for row in ns_rows {
            node_states.push(row.map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?);
        }
        (versions, node_states)
    };

    Ok(json_with_request_id(
        &request_id,
        json!({
            "control_public_key_hex": public_key_hex,
            "versions": versions,
            "node_states": node_states,
        }),
    ))
}

pub(super) async fn policies_create(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<CreatePolicyDraftRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !actor.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可创建或修改安全策略草稿",
            &request_id,
        ));
    }

    let scope = req.target_scope.trim().to_ascii_lowercase();
    if !matches!(scope.as_str(), "global" | "group" | "node") {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_policy_scope",
            "target_scope 仅允许 global / group / node",
            &request_id,
        ));
    }
    let target_id = if scope == "global" {
        String::new()
    } else {
        let tid = req.target_id.trim().to_string();
        if tid.is_empty() {
            return Err(V2ApiError::new(
                StatusCode::BAD_REQUEST,
                "missing_target_id",
                "group/node 策略必须指定 target_id",
                &request_id,
            ));
        }
        tid
    };
    let parsed_body: ControlPolicyBody = serde_json::from_value(req.body).map_err(|e| {
        V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_policy_fields",
            format!("策略包含未知或非法字段（禁止任意 TOML 透传）: {e}"),
            &request_id,
        )
    })?;
    let (version_id, policy_id, revision, digest, body_json) = save_policy_draft_validated(
        &state,
        &request_id,
        &req.name,
        &scope,
        &target_id,
        &req.description,
        &parsed_body,
        &actor.username,
    )?;

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&actor.id),
            actor: &actor.username,
            action: "policy_draft_created",
            target_type: "policy_version",
            target_id: &version_id,
            result: "success",
            detail: json!({ "policy_id": policy_id, "revision": revision, "scope": scope, "digest": digest }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    Ok(json_with_request_id(
        &request_id,
        json!({
            "version": {
                "id": version_id,
                "policy_id": policy_id,
                "name": if req.name.trim().is_empty() { format!("{scope}-policy") } else { req.name.trim().chars().take(64).collect::<String>() },
                "target_scope": scope,
                "target_id": target_id,
                "revision": revision,
                "digest": digest,
                "status": "draft",
                "body": serde_json::from_str::<Value>(&body_json).unwrap_or_else(|_| json!({})),
                "created_by": actor.username,
            }
        }),
    ))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn save_policy_draft_validated(
    state: &AppState,
    request_id: &str,
    name: &str,
    scope: &str,
    target_id: &str,
    description: &str,
    parsed_body: &ControlPolicyBody,
    created_by: &str,
) -> Result<(String, String, i64, String, String), V2ApiError> {
    if let Err(err) = parsed_body.validate() {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "policy_out_of_bounds",
            err,
            request_id,
        ));
    }

    let digest = parsed_body.canonical_digest();
    let body_json = serde_json::to_string(parsed_body).unwrap_or_else(|_| "{}".to_string());
    let now = Utc::now().to_rfc3339();
    let version_id = Uuid::new_v4().to_string();
    let display_name: String = if name.trim().is_empty() {
        format!("{scope}-policy")
    } else {
        name.trim().chars().take(64).collect()
    };
    let desc: String = description.trim().chars().take(200).collect();

    let (policy_id, revision): (String, i64) = {
        let mut conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, request_id))?;
        let tx = conn
            .transaction()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), request_id))?;
        let existing_pid: Option<String> = tx
            .query_row(
                "SELECT id FROM policies WHERE target_scope = ?1 AND target_id = ?2",
                params![scope, target_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), request_id))?;
        let pid = match existing_pid {
            Some(id) => {
                tx.execute(
                    "UPDATE policies SET name = ?1, description = ?2, updated_at = ?3 WHERE id = ?4",
                    params![display_name, desc, now, id],
                )
                .map_err(|e| V2ApiError::from_panel_error(e.into(), request_id))?;
                id
            }
            None => {
                let id = Uuid::new_v4().to_string();
                tx.execute(
                    "INSERT INTO policies (id, name, target_scope, target_id, description, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
                    params![id, display_name, scope, target_id, desc, now],
                )
                .map_err(|e| V2ApiError::from_panel_error(e.into(), request_id))?;
                id
            }
        };
        let next_rev: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(revision), 0) + 1 FROM policy_versions",
                [],
                |r| r.get(0),
            )
            .map_err(|e| V2ApiError::from_panel_error(e.into(), request_id))?;
        tx.execute(
            "INSERT INTO policy_versions
             (id, policy_id, revision, target_scope, target_id, body_json, digest, status, created_by, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'draft', ?8, ?9)",
            params![version_id, pid, next_rev, scope, target_id, body_json, digest, created_by, now],
        )
        .map_err(|e| V2ApiError::from_panel_error(e.into(), request_id))?;
        tx.commit()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), request_id))?;
        (pid, next_rev)
    };
    Ok((version_id, policy_id, revision, digest, body_json))
}

pub(super) async fn policies_publish(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(version_id): Path<String>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !actor.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可发布策略版本",
            &request_id,
        ));
    }

    let now = Utc::now().to_rfc3339();
    let (policy_id, revision, scope, target_id): (String, i64, String, String) = {
        let mut conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let tx = conn
            .transaction()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let opt: Option<(String, i64, String, String)> = tx
            .query_row(
                "SELECT policy_id, revision, target_scope, target_id FROM policy_versions WHERE id = ?1",
                params![version_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let Some((pid, rev, sc, tid)) = opt else {
            return Err(V2ApiError::new(
                StatusCode::NOT_FOUND,
                "policy_version_not_found",
                "策略版本不存在",
                &request_id,
            ));
        };
        tx.execute(
            "UPDATE policy_versions SET status = 'superseded'
             WHERE policy_id = ?1 AND status = 'published' AND id != ?2",
            params![pid, version_id],
        )
        .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        tx.execute(
            "UPDATE policy_versions SET status = 'published', published_at = ?1 WHERE id = ?2",
            params![now, version_id],
        )
        .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        tx.commit()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        (pid, rev, sc, tid)
    };

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&actor.id),
            actor: &actor.username,
            action: "policy_published",
            target_type: "policy_version",
            target_id: &version_id,
            result: "success",
            detail: json!({ "policy_id": policy_id, "revision": revision, "scope": scope, "target_id": target_id }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;
    let _ = state.events.send(PanelStreamEvent::refresh_datasets(
        PanelRole::Public,
        vec!["nodes", "policies"],
    ));

    Ok(json_with_request_id(
        &request_id,
        json!({ "ok": true, "revision": revision, "published_at": now }),
    ))
}

pub(super) async fn policy_version_diff(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(version_id): Path<String>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) = require_session(&state, &headers, &request_id).await?;
    if !user.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可查看策略差异对比",
            &request_id,
        ));
    }

    let (policy_id, revision, scope, target_id, candidate_body, prev_body): (
        String,
        i64,
        String,
        String,
        ControlPolicyBody,
        Option<ControlPolicyBody>,
    ) = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let opt: Option<(String, i64, String, String, String)> = conn
            .query_row(
                "SELECT policy_id, revision, target_scope, target_id, body_json
                 FROM policy_versions WHERE id = ?1",
                params![version_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let Some((pid, rev, sc, tid, bstr)) = opt else {
            return Err(V2ApiError::new(
                StatusCode::NOT_FOUND,
                "policy_version_not_found",
                "策略版本不存在",
                &request_id,
            ));
        };
        let parsed: ControlPolicyBody = serde_json::from_str(&bstr).unwrap_or_default();
        let prev_str: Option<String> = conn
            .query_row(
                "SELECT body_json FROM policy_versions
                 WHERE policy_id = ?1 AND status = 'published' AND id != ?2
                 ORDER BY revision DESC LIMIT 1",
                params![pid, version_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let prev = prev_str.and_then(|s| serde_json::from_str::<ControlPolicyBody>(&s).ok());
        (pid, rev, sc, tid, parsed, prev)
    };

    let base = EffectivePolicy::default();
    let floor = LocalSafetyFloor::default();
    let (before_eff, _) = resolve_layered_policy(&base, prev_body.as_ref(), None, None, &floor);
    let (after_eff, notes) =
        resolve_layered_policy(&base, Some(&candidate_body), None, None, &floor);
    let diffs = diff_effective_policies(&before_eff, &after_eff);
    let toml_snippet = render_policy_toml_snippet(&after_eff);

    Ok(json_with_request_id(
        &request_id,
        json!({
            "version_id": version_id,
            "policy_id": policy_id,
            "revision": revision,
            "target_scope": scope,
            "target_id": target_id,
            "effective": after_eff,
            "diffs": diffs,
            "safety_notes": notes,
            "toml_snippet": toml_snippet,
            "local_apply_hint": "无远控节点可将导出 JSON 保存为 policy.json 并运行：vps-sentinel control apply-policy --file policy.json",
        }),
    ))
}

pub(super) async fn agent_policy_get(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (node_id, _) = verify_v2_agent_request(
        &state,
        remote_addr.ip(),
        &headers,
        "GET",
        "/api/v2/agent/policy",
        &[],
        &request_id,
    )
    .await?;
    let (_, pub_hex) = ensure_control_signing_key(&state).map_err(|e| {
        V2ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "control_key_error",
            e,
            &request_id,
        )
    })?;

    struct LayerRow {
        policy_id: String,
        revision: i64,
        body: ControlPolicyBody,
    }

    let load_layer = |conn: &rusqlite::Connection,
                      scope: &str,
                      tid: &str|
     -> Result<Option<LayerRow>, V2ApiError> {
        conn.query_row(
            "SELECT policy_id, revision, body_json
                 FROM policy_versions
                 WHERE target_scope = ?1 AND target_id = ?2 AND status = 'published'
                 ORDER BY revision DESC LIMIT 1",
            params![scope, tid],
            |r| {
                let b: String = r.get(2)?;
                Ok(LayerRow {
                    policy_id: r.get(0)?,
                    revision: r.get(1)?,
                    body: serde_json::from_str(&b).unwrap_or_default(),
                })
            },
        )
        .optional()
        .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))
    };

    let (global_layer, group_layer, node_layer) = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let gid: Option<String> = conn
            .query_row(
                "SELECT group_id FROM node_meta WHERE node_id = ?1",
                params![node_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?
            .flatten();
        let g = load_layer(&conn, "global", "")?;
        let grp = match gid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(id) => load_layer(&conn, "group", id)?,
            None => None,
        };
        let n = load_layer(&conn, "node", &node_id)?;
        (g, grp, n)
    };

    let (effective, notes) = resolve_layered_policy(
        &EffectivePolicy::default(),
        global_layer.as_ref().map(|x| &x.body),
        group_layer.as_ref().map(|x| &x.body),
        node_layer.as_ref().map(|x| &x.body),
        &LocalSafetyFloor::default(),
    );
    let max_revision = [
        global_layer.as_ref().map_or(0, |x| x.revision),
        group_layer.as_ref().map_or(0, |x| x.revision),
        node_layer.as_ref().map_or(0, |x| x.revision),
    ]
    .into_iter()
    .max()
    .unwrap_or(0);
    let active_policy_id = node_layer
        .as_ref()
        .or(group_layer.as_ref())
        .or(global_layer.as_ref())
        .map(|x| x.policy_id.clone())
        .unwrap_or_else(|| "default-baseline".to_string());
    let digest = effective.canonical_digest();

    Ok(json_with_request_id(
        &request_id,
        json!({
            "policy_id": active_policy_id,
            "revision": max_revision,
            "digest": digest,
            "policy": effective,
            "safety_notes": notes,
            "control_public_key_hex": pub_hex,
        }),
    ))
}

pub(super) async fn agent_policy_result(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (node_id, _) = verify_v2_agent_request(
        &state,
        remote_addr.ip(),
        &headers,
        "POST",
        "/api/v2/agent/policy/result",
        &body,
        &request_id,
    )
    .await?;
    let req: AgentPolicyResultRequest = serde_json::from_slice(&body).map_err(|e| {
        V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_json",
            e.to_string(),
            &request_id,
        )
    })?;
    let st = req.state.trim().to_ascii_lowercase();
    if !matches!(
        st.as_str(),
        "pending" | "applied" | "rejected" | "unsupported" | "rolled_back" | "expired"
    ) {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_policy_state",
            "不支持的策略应用状态",
            &request_id,
        ));
    }
    let now = Utc::now().to_rfc3339();
    {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        conn.execute(
            "INSERT INTO policy_results (node_id, policy_id, revision, digest, state, reason, applied_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)
             ON CONFLICT(node_id) DO UPDATE SET
               policy_id = excluded.policy_id,
               revision = excluded.revision,
               digest = excluded.digest,
               state = excluded.state,
               reason = excluded.reason,
               applied_at = excluded.applied_at,
               updated_at = excluded.updated_at",
            params![
                node_id,
                req.policy_id.trim(),
                req.revision,
                req.digest.trim(),
                st,
                req.reason.trim().chars().take(240).collect::<String>(),
                now
            ],
        )
        .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        if st == "applied" {
            let _ = conn.execute(
                "UPDATE node_meta SET policy_revision = ?1, updated_at = ?2 WHERE node_id = ?3",
                params![req.revision, now, node_id],
            );
        }
    }
    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: None,
            actor: &node_id,
            action: "policy_result_reported",
            target_type: "node",
            target_id: &node_id,
            result: &st,
            detail: json!({ "policy_id": req.policy_id, "revision": req.revision, "reason": req.reason }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;
    Ok(json_with_request_id(&request_id, json!({ "ok": true })))
}

pub(super) async fn commands_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) = require_session(&state, &headers, &request_id).await?;
    if !user.role.can_review() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "只读账号无权查看远程执行指令",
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
                "SELECT c.id, c.node_id, COALESCE(NULLIF(m.display_name, ''), n.node_name, c.node_id),
                        c.command_type, c.args_json, c.state, c.requested_by, c.approved_by,
                        c.expires_at, c.created_at, c.updated_at,
                        COALESCE(cr.detail, ''), COALESCE(cr.actual_firewall_state, '')
                 FROM commands c
                 LEFT JOIN nodes n ON n.node_id = c.node_id
                 LEFT JOIN node_meta m ON m.node_id = c.node_id
                 LEFT JOIN command_results cr ON cr.command_id = c.id
                 ORDER BY c.created_at DESC LIMIT 100",
            )
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let rows = stmt
            .query_map([], |r| {
                let nid: String = r.get(1)?;
                let args_str: String = r.get(4)?;
                let args: Value = redact_sensitive_command_args(
                    &serde_json::from_str(&args_str).unwrap_or_else(|_| json!({})),
                );
                Ok((
                    nid.clone(),
                    json!({
                        "id": r.get::<_, String>(0)?,
                        "node_id": nid,
                        "node_name": r.get::<_, String>(2)?,
                        "command_type": r.get::<_, String>(3)?,
                        "args": args,
                        "state": r.get::<_, String>(5)?,
                        "requested_by": r.get::<_, String>(6)?,
                        "approved_by": r.get::<_, Option<String>>(7)?,
                        "expires_at": r.get::<_, String>(8)?,
                        "created_at": r.get::<_, String>(9)?,
                        "updated_at": r.get::<_, String>(10)?,
                        "detail": r.get::<_, String>(11)?,
                        "actual_firewall_state": r.get::<_, String>(12)?,
                    }),
                ))
            })
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let mut out = Vec::new();
        for row in rows {
            let (nid, val) =
                row.map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
            if user.allows_node(&nid) {
                out.push(val);
            }
        }
        out
    };
    Ok(json_with_request_id(&request_id, json!({ "items": items })))
}

pub(crate) struct IssueSignedCommandInput<'a> {
    pub state: &'a AppState,
    pub actor: &'a AuthUser,
    pub session: &'a AuthSession,
    pub remote_ip: std::net::IpAddr,
    pub headers: &'a HeaderMap,
    pub node_id: &'a str,
    pub command_type: &'a str,
    pub args: Value,
    pub expires_in_seconds: Option<i64>,
    pub idempotency_key: &'a str,
    pub audit_action: &'a str,
    pub request_id: &'a str,
}

pub(crate) async fn issue_signed_node_command(
    input: IssueSignedCommandInput<'_>,
) -> Result<Value, V2ApiError> {
    let IssueSignedCommandInput {
        state,
        actor,
        session,
        remote_ip,
        headers,
        node_id: node_id_raw,
        command_type: command_type_raw,
        args,
        expires_in_seconds,
        idempotency_key: idempotency_key_raw,
        audit_action,
        request_id,
    } = input;
    if !actor.role.can_manage_users() && !actor.can_block {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "无权提交受限远程控制指令",
            request_id,
        ));
    }
    if is_admin_only_remote_command(command_type_raw, &args) && !actor.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "admin_required",
            "该高敏应急/生命周期指令仅限系统管理员（Admin）执行",
            request_id,
        ));
    }
    let now = Utc::now();
    let high_risk = sentinel_core::control_plane::is_high_risk_remote_command(
        command_type_raw,
        &args,
    );
    if high_risk {
        let zg = state.zerogate.config();
        let approval_active = zg.approval_enabled && zg.has_credentials();
        if !actor.totp_enabled && !approval_active {
            return Err(V2ApiError::new(
                StatusCode::FORBIDDEN,
                "totp_required",
                "执行高风险远程控制动作前必须先开启管理员 TOTP 双因素认证或 ZeroGate 高危审批",
                request_id,
            ));
        }
        if !session.recently_reauthenticated(now) {
            let msg = if approval_active && zg.approval_required_for_l2 {
                "已启用强制 ZeroGate 手机审批，请先在手机端 ZeroGate 确认放行后再执行高风险远程指令"
            } else if approval_active {
                "需要最近 5 分钟内通过 ZeroGate 手机审批或二次口令/TOTP 确认才可执行高风险远程指令"
            } else {
                "需要最近 5 分钟内二次口令/TOTP 确认才可执行高风险远程指令"
            };
            return Err(V2ApiError::new(
                StatusCode::FORBIDDEN,
                "reauth_required",
                msg,
                request_id,
            ));
        }
    }

    let node_id = node_id_raw.trim();
    if node_id.is_empty() || !actor.allows_node(node_id) {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "node_access_denied",
            "无权或无效目标节点",
            request_id,
        ));
    }

    let (remote_enabled, node_status, max_ban_sec, rescue_ips): (bool, String, u64, Vec<String>) = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, request_id))?;
        let opt: Option<(i64, String, i64, String)> = conn
            .query_row(
                "SELECT COALESCE(m.remote_control_enabled, 0),
                        COALESCE(m.status, 'active'),
                        COALESCE(m.max_ban_seconds, 86400),
                        COALESCE(m.rescue_ips_json, '[]')
                 FROM nodes n
                 LEFT JOIN node_meta m ON m.node_id = n.node_id
                 WHERE n.node_id = ?1",
                params![node_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), request_id))?;
        let Some((re, st, mb, rj)) = opt else {
            return Err(V2ApiError::new(
                StatusCode::NOT_FOUND,
                "node_not_found",
                "目标节点不存在",
                request_id,
            ));
        };
        let rescues: Vec<String> = serde_json::from_str(&rj).unwrap_or_default();
        (
            re != 0,
            st,
            mb.clamp(60, MAX_REMOTE_BAN_SECONDS as i64) as u64,
            rescues,
        )
    };

    if node_status == "revoked" {
        return Err(V2ApiError::new(
            StatusCode::CONFLICT,
            "node_revoked",
            "已吊销凭据的节点禁止接收命令",
            request_id,
        ));
    }
    if !remote_enabled {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "remote_control_disabled",
            "该节点尚未在本地通过 CLI 明确授权远程控制（默认仅监控模式，AT-17）",
            request_id,
        ));
    }

    let cmd_type = command_type_raw.trim().to_ascii_lowercase();
    if let Err(err) = validate_remote_command(&cmd_type, &args, &rescue_ips, max_ban_sec) {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "command_validation_failed",
            err,
            request_id,
        ));
    }

    let command_id = Uuid::new_v4().to_string();
    let idempotency_key = if idempotency_key_raw.trim().is_empty() {
        command_id.clone()
    } else {
        idempotency_key_raw.trim().chars().take(64).collect()
    };
    let expires_sec = expires_in_seconds.unwrap_or(300).clamp(30, 1800);
    let expires_at = (now + Duration::seconds(expires_sec)).to_rfc3339();
    let now_str = now.to_rfc3339();
    let args_canonical = canonical_json_string(&args);

    let (pkcs8, _) = ensure_control_signing_key(state).map_err(|e| {
        V2ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "control_key_error",
            e,
            request_id,
        )
    })?;
    let sig_hex = sign_command_ed25519(
        &pkcs8,
        &SignedCommandEnvelope {
            command_id: &command_id,
            node_id,
            command_type: &cmd_type,
            args_canonical_json: &args_canonical,
            idempotency_key: &idempotency_key,
            expires_at_rfc3339: &expires_at,
        },
    )
    .map_err(|e| {
        V2ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "command_sign_error",
            e.to_string(),
            request_id,
        )
    })?;

    {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, request_id))?;
        let pending_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM commands WHERE node_id = ?1 AND state IN ('queued', 'delivered', 'accepted', 'running')",
                params![node_id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if pending_count >= MAX_PENDING_COMMANDS_PER_NODE {
            return Err(V2ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "command_rate_limited",
                "目标节点待处理指令已达安全队列上限",
                request_id,
            ));
        }
        conn.execute(
            "INSERT INTO commands
             (id, node_id, command_type, args_json, state, idempotency_key, signature_hex, requested_by, approved_by, expires_at, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, 'queued', ?5, ?6, ?7, ?7, ?8, ?9, ?9)",
            params![
                command_id,
                node_id,
                cmd_type,
                args_canonical,
                idempotency_key,
                sig_hex,
                actor.username,
                expires_at,
                now_str
            ],
        )
        .map_err(|e| V2ApiError::from_panel_error(e.into(), request_id))?;
    }

    let client_ip = effective_client_ip(remote_ip, headers, &state.trusted_proxies).to_string();
    let audit_args = redact_sensitive_command_args(&args);
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&actor.id),
            actor: &actor.username,
            action: audit_action,
            target_type: "command",
            target_id: &command_id,
            result: "success",
            detail: json!({ "node_id": node_id, "command_type": cmd_type, "args": audit_args, "expires_at": expires_at }),
            source_ip: &client_ip,
            request_id,
        })
        .await;
    let _ = state.events.send(PanelStreamEvent::refresh_datasets(
        PanelRole::Public,
        vec!["nodes", "commands"],
    ));

    Ok(json!({
        "id": command_id,
        "node_id": node_id,
        "command_type": cmd_type,
        "state": "queued",
        "expires_at": expires_at,
        "signature_hex": sig_hex,
    }))
}

pub(super) async fn commands_create(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<CreateCommandRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, session) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    let command = issue_signed_node_command(IssueSignedCommandInput {
        state: &state,
        actor: &actor,
        session: &session,
        remote_ip: remote_addr.ip(),
        headers: &headers,
        node_id: &req.node_id,
        command_type: &req.command_type,
        args: req.args,
        expires_in_seconds: req.expires_in_seconds,
        idempotency_key: &req.idempotency_key,
        audit_action: "remote_command_queued",
        request_id: &request_id,
    })
    .await?;

    Ok(json_with_request_id(
        &request_id,
        json!({ "command": command }),
    ))
}

pub(super) async fn command_detail(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) = require_session(&state, &headers, &request_id).await?;
    if !user.role.can_review() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "只读账号无权查看远程执行指令详情",
            &request_id,
        ));
    }
    let row: Option<(String, Value)> = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        conn.query_row(
            "SELECT c.id, c.node_id, c.command_type, c.args_json, c.state, c.requested_by,
                    c.expires_at, c.created_at, c.updated_at,
                    COALESCE(cr.detail, ''), COALESCE(cr.actual_firewall_state, '')
             FROM commands c
             LEFT JOIN command_results cr ON cr.command_id = c.id
             WHERE c.id = ?1",
            params![id],
            |r| {
                let nid: String = r.get(1)?;
                let args_s: String = r.get(3)?;
                let args: Value = redact_sensitive_command_args(
                    &serde_json::from_str(&args_s).unwrap_or_else(|_| json!({})),
                );
                Ok((
                    nid.clone(),
                    json!({
                        "id": r.get::<_, String>(0)?,
                        "node_id": nid,
                        "command_type": r.get::<_, String>(2)?,
                        "args": args,
                        "state": r.get::<_, String>(4)?,
                        "requested_by": r.get::<_, String>(5)?,
                        "expires_at": r.get::<_, String>(6)?,
                        "created_at": r.get::<_, String>(7)?,
                        "updated_at": r.get::<_, String>(8)?,
                        "detail": r.get::<_, String>(9)?,
                        "actual_firewall_state": r.get::<_, String>(10)?,
                    }),
                ))
            },
        )
        .optional()
        .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?
    };
    let Some((nid, val)) = row else {
        return Err(V2ApiError::new(
            StatusCode::NOT_FOUND,
            "command_not_found",
            "指令不存在",
            &request_id,
        ));
    };
    if !user.allows_node(&nid) {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "无权查看该节点指令",
            &request_id,
        ));
    }
    Ok(json_with_request_id(&request_id, val))
}

pub(super) async fn command_cancel(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !actor.role.can_review() || (!actor.role.can_manage_users() && !actor.can_block) {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "无权取消指令",
            &request_id,
        ));
    }
    let now = Utc::now().to_rfc3339();
    let (target_node_id, affected): (String, usize) = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let existing_node_id: Option<String> = conn
            .query_row(
                "SELECT node_id FROM commands WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let Some(nid) = existing_node_id else {
            return Err(V2ApiError::new(
                StatusCode::NOT_FOUND,
                "command_not_found",
                "指令不存在",
                &request_id,
            ));
        };
        if !actor.allows_node(&nid) {
            return Err(V2ApiError::new(
                StatusCode::FORBIDDEN,
                "forbidden",
                "无权取消该节点指令",
                &request_id,
            ));
        }
        let changed = conn
            .execute(
                "UPDATE commands SET state = 'canceled', updated_at = ?1
                 WHERE id = ?2 AND node_id = ?3 AND state IN ('queued', 'delivered')",
                params![now, id, nid],
            )
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        if changed > 0 {
            if let Ok(Some(raw_args)) = conn
                .query_row(
                    "SELECT args_json FROM commands WHERE id = ?1",
                    params![id],
                    |r| r.get::<_, String>(0),
                )
                .optional()
            {
                if raw_args.contains("password_crypt") {
                    if let Ok(parsed) = serde_json::from_str::<Value>(&raw_args) {
                        let scrubbed =
                            canonical_json_string(&redact_sensitive_command_args(&parsed));
                        let _ = conn.execute(
                            "UPDATE commands SET args_json = ?1 WHERE id = ?2",
                            params![scrubbed, id],
                        );
                    }
                }
            }
        }
        (nid, changed)
    };
    if affected == 0 {
        return Err(V2ApiError::new(
            StatusCode::CONFLICT,
            "command_not_cancelable",
            "仅排队或刚投递但尚未执行完毕的指令可取消",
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
            action: "command_canceled",
            target_type: "command",
            target_id: &id,
            result: "success",
            detail: json!({ "node_id": target_node_id }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;
    invalidate_summary_cache(&state);
    let _ = state.events.send(PanelStreamEvent::refresh_datasets(
        PanelRole::Public,
        vec!["commands", "nodes"],
    ));
    Ok(json_with_request_id(&request_id, json!({ "ok": true })))
}

pub(super) async fn agent_commands_poll(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (node_id, _) = verify_v2_agent_request(
        &state,
        remote_addr.ip(),
        &headers,
        "POST",
        "/api/v2/agent/commands/poll",
        &body,
        &request_id,
    )
    .await?;
    let (_, pub_hex) = ensure_control_signing_key(&state).map_err(|e| {
        V2ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "control_key_error",
            e,
            &request_id,
        )
    })?;
    let now_str = Utc::now().to_rfc3339();
    let items: Vec<Value> = {
        let mut conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let tx = conn
            .transaction()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let _ = tx.execute(
            "UPDATE commands SET state = 'expired', updated_at = ?1
             WHERE node_id = ?2 AND state IN ('queued', 'delivered') AND expires_at < ?1",
            params![now_str, node_id],
        );
        // Scrub any password_crypt hashes from newly expired commands
        let expired_secret_rows: Vec<(String, String)> = tx
            .prepare(
                "SELECT id, args_json FROM commands
                 WHERE node_id = ?1 AND state = 'expired' AND args_json LIKE '%password_crypt%' AND args_json NOT LIKE '%REDACTED_SHA512_CRYPT%'",
            )
            .and_then(|mut s| {
                let iter = s.query_map(params![node_id], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })?;
                Ok(iter.flatten().collect())
            })
            .unwrap_or_default();
        for (exp_id, raw_args) in expired_secret_rows {
            if let Ok(parsed) = serde_json::from_str::<Value>(&raw_args) {
                let scrubbed = canonical_json_string(&redact_sensitive_command_args(&parsed));
                let _ = tx.execute(
                    "UPDATE commands SET args_json = ?1 WHERE id = ?2",
                    params![scrubbed, exp_id],
                );
            }
        }
        let remote_enabled: i64 = tx
            .query_row(
                "SELECT COALESCE(remote_control_enabled, 0) FROM node_meta WHERE node_id = ?1",
                params![node_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?
            .unwrap_or(0);
        if remote_enabled == 0 {
            tx.commit()
                .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
            Vec::new()
        } else {
            let mut stmt = tx
                .prepare(
                    "SELECT id, node_id, command_type, args_json, idempotency_key, signature_hex, expires_at
                     FROM commands
                     WHERE node_id = ?1 AND state = 'queued' AND expires_at >= ?2
                     ORDER BY created_at ASC LIMIT 10",
                )
                .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
            let rows = stmt
                .query_map(params![node_id, now_str], |r| {
                    let cid: String = r.get(0)?;
                    let nid: String = r.get(1)?;
                    let ctype: String = r.get(2)?;
                    let args_str: String = r.get(3)?;
                    let args_val: Value =
                        serde_json::from_str(&args_str).unwrap_or_else(|_| json!({}));
                    Ok((
                        cid.clone(),
                        json!({
                            "command_id": cid,
                            "node_id": nid,
                            "command_type": ctype,
                            "args": args_val,
                            "args_canonical_json": args_str,
                            "idempotency_key": r.get::<_, String>(4)?,
                            "signature_hex": r.get::<_, String>(5)?,
                            "expires_at": r.get::<_, String>(6)?,
                        }),
                    ))
                })
                .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
            let mut collected = Vec::new();
            for row in rows {
                collected
                    .push(row.map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?);
            }
            drop(stmt);
            for (cid, _) in &collected {
                tx.execute(
                    "UPDATE commands SET state = 'delivered', updated_at = ?1 WHERE id = ?2",
                    params![now_str, cid],
                )
                .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
            }
            tx.commit()
                .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
            collected.into_iter().map(|(_, v)| v).collect()
        }
    };

    Ok(json_with_request_id(
        &request_id,
        json!({
            "control_public_key_hex": pub_hex,
            "items": items,
        }),
    ))
}

pub(super) async fn agent_command_result(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(command_id): Path<String>,
    body: Bytes,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let path_str = format!("/api/v2/agent/commands/{command_id}/result");
    let (node_id, _) = verify_v2_agent_request(
        &state,
        remote_addr.ip(),
        &headers,
        "POST",
        &path_str,
        &body,
        &request_id,
    )
    .await?;
    let req: AgentCommandResultRequest = serde_json::from_slice(&body).map_err(|e| {
        V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_json",
            e.to_string(),
            &request_id,
        )
    })?;
    let st = req.state.trim().to_ascii_lowercase();
    if !matches!(
        st.as_str(),
        "accepted" | "running" | "succeeded" | "failed" | "rejected" | "expired"
    ) {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_command_state",
            "不支持的命令回执状态",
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
        let existing: Option<(String, String)> = tx
            .query_row(
                "SELECT state, command_type FROM commands WHERE id = ?1 AND node_id = ?2",
                params![command_id, node_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let Some((existing_state, command_type)) = existing else {
            return Err(V2ApiError::new(
                StatusCode::NOT_FOUND,
                "command_not_found",
                "该节点下不存在目标指令",
                &request_id,
            ));
        };
        if matches!(existing_state.as_str(), "canceled" | "expired") {
            return Ok(json_with_request_id(
                &request_id,
                json!({ "ok": true, "ignored": true, "state": existing_state }),
            ));
        }
        let detail_limit = if command_type == "inspect_forensics" {
            262_144
        } else if command_type == "remediate_risk" {
            512
        } else {
            240
        };
        tx.execute(
            "UPDATE commands SET state = ?1, updated_at = ?2 WHERE id = ?3 AND state NOT IN ('canceled', 'expired')",
            params![st, now_str, command_id],
        )
        .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        // Scrub any one-time password hash from commands.args_json once terminal state is reached
        if matches!(st.as_str(), "succeeded" | "failed" | "rejected" | "expired") {
            let stored_args: Option<String> = tx
                .query_row(
                    "SELECT args_json FROM commands WHERE id = ?1",
                    params![command_id],
                    |r| r.get(0),
                )
                .optional()
                .ok()
                .flatten();
            if let Some(raw_args) = stored_args {
                if raw_args.contains("password_crypt") {
                    if let Ok(parsed) = serde_json::from_str::<Value>(&raw_args) {
                        let scrubbed = canonical_json_string(&redact_sensitive_command_args(&parsed));
                        let _ = tx.execute(
                            "UPDATE commands SET args_json = ?1 WHERE id = ?2",
                            params![scrubbed, command_id],
                        );
                    }
                }
            }
        }
        tx.execute(
            "INSERT INTO command_results (command_id, attempt, state, detail, actual_firewall_state, reported_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(command_id) DO UPDATE SET
               attempt = excluded.attempt,
               state = excluded.state,
               detail = excluded.detail,
               actual_firewall_state = excluded.actual_firewall_state,
               reported_at = excluded.reported_at",
            params![
                command_id,
                req.attempt.max(1),
                st,
                req.detail.trim().chars().take(detail_limit).collect::<String>(),
                req.actual_firewall_state.trim().chars().take(240).collect::<String>(),
                now_str
            ],
        )
        .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        tx.commit()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
    }

    invalidate_summary_cache(&state);
    let _ = state.events.send(PanelStreamEvent::refresh_datasets(
        PanelRole::Public,
        vec!["nodes", "bans", "commands"],
    ));

    Ok(json_with_request_id(&request_id, json!({ "ok": true })))
}

/// Dispatch a constrained, Ed25519-signed read-only `inspect_forensics` command to an online
/// node and await its structured receipt for AI root-cause investigation.
pub(crate) async fn dispatch_readonly_forensic_command(
    state: &AppState,
    node_ref: &str,
    args: Value,
    actor_name: &str,
    allowed_nodes: Option<&[String]>,
    timeout_secs: u64,
) -> Value {
    let trimmed_ref = node_ref.trim();
    if trimmed_ref.is_empty() {
        return json!({
            "ok": false,
            "error": "missing_node_id",
            "detail": "必须提供目标节点的 node_id 或节点名称"
        });
    }

    if let Err(err) = validate_remote_command("inspect_forensics", &args, &[], 3600) {
        return json!({
            "ok": false,
            "error": "forensic_validation_failed",
            "detail": err
        });
    }

    struct ForensicTargetNode {
        node_id: String,
        node_name: String,
        remote_enabled: bool,
        node_status: String,
        last_seen_at: String,
    }

    let resolved: Result<Option<ForensicTargetNode>, String> = {
        match state.repo.connection.lock() {
            Ok(conn) => conn
                .query_row(
                    "SELECT n.node_id,
                            COALESCE(NULLIF(m.display_name, ''), n.node_name),
                            COALESCE(m.remote_control_enabled, 0),
                            COALESCE(m.status, 'active'),
                            COALESCE(n.last_seen_at, '')
                     FROM nodes n
                     LEFT JOIN node_meta m ON m.node_id = n.node_id
                     WHERE n.node_id = ?1
                        OR LOWER(n.node_name) = LOWER(?1)
                        OR LOWER(COALESCE(m.display_name, '')) = LOWER(?1)
                     ORDER BY CASE WHEN COALESCE(m.status, 'active') NOT IN ('archived', 'revoked') THEN 0 ELSE 1 END,
                              n.last_seen_at DESC
                     LIMIT 1",
                    params![trimmed_ref],
                    |r| {
                        Ok(ForensicTargetNode {
                            node_id: r.get::<_, String>(0)?,
                            node_name: r.get::<_, String>(1)?,
                            remote_enabled: r.get::<_, i64>(2)? != 0,
                            node_status: r.get::<_, String>(3)?,
                            last_seen_at: r.get::<_, String>(4)?,
                        })
                    },
                )
                .optional()
                .map_err(|e| e.to_string()),
            Err(err) => Err(err.to_string()),
        }
    };

    let ForensicTargetNode {
        node_id,
        node_name,
        remote_enabled,
        node_status,
        last_seen_at,
    } = match resolved {
        Ok(Some(row)) => row,
        Ok(None) => {
            return json!({
                "ok": false,
                "error": "node_not_found",
                "detail": format!("未找到节点: {trimmed_ref}")
            });
        }
        Err(err) => {
            return json!({
                "ok": false,
                "error": "db_error",
                "detail": err
            });
        }
    };

    if let Some(allowed) = allowed_nodes {
        if !allowed.iter().any(|n| n == &node_id) {
            return json!({
                "ok": false,
                "error": "forbidden_node_scope",
                "node_id": node_id,
                "node_name": node_name,
                "detail": "当前登录账号无权对目标节点发起现场取证"
            });
        }
    }

    if matches!(node_status.as_str(), "revoked" | "archived") {
        return json!({
            "ok": false,
            "error": "node_inactive",
            "node_id": node_id,
            "node_name": node_name,
            "detail": "目标节点已归档或凭据已吊销，禁止下发取证指令"
        });
    }
    if !remote_enabled {
        return json!({
            "ok": false,
            "error": "remote_control_disabled",
            "node_id": node_id,
            "node_name": node_name,
            "detail": "目标节点处于仅监控模式，尚未开启受控远控，无法实时拉取现场取证"
        });
    }

    let now = Utc::now();
    if let Ok(ts) = chrono::DateTime::parse_from_rfc3339(&last_seen_at) {
        let age_secs = (now - ts.with_timezone(&Utc)).num_seconds();
        if age_secs > 300 {
            return json!({
                "ok": false,
                "error": "node_offline",
                "node_id": node_id,
                "node_name": node_name,
                "last_seen_at": last_seen_at,
                "detail": "目标节点当前离线（超过 5 分钟未心跳），无法实时拉取现场取证"
            });
        }
    }

    let (pkcs8, _) = match ensure_control_signing_key(state) {
        Ok(pair) => pair,
        Err(err) => {
            return json!({
                "ok": false,
                "error": "control_key_error",
                "detail": err
            });
        }
    };

    let command_id = Uuid::new_v4().to_string();
    let idempotency_key = command_id.clone();
    let expires_at = (now + Duration::seconds(60)).to_rfc3339();
    let now_str = now.to_rfc3339();
    let args_canonical = canonical_json_string(&args);
    let sig_hex = match sign_command_ed25519(
        &pkcs8,
        &SignedCommandEnvelope {
            command_id: &command_id,
            node_id: &node_id,
            command_type: "inspect_forensics",
            args_canonical_json: &args_canonical,
            idempotency_key: &idempotency_key,
            expires_at_rfc3339: &expires_at,
        },
    ) {
        Ok(sig) => sig,
        Err(err) => {
            return json!({
                "ok": false,
                "error": "command_sign_error",
                "detail": err.to_string()
            });
        }
    };

    let actor_label = if actor_name.trim().is_empty() {
        "ai-butler"
    } else {
        actor_name.trim()
    };

    {
        let conn = match state.repo.connection.lock() {
            Ok(c) => c,
            Err(err) => {
                return json!({ "ok": false, "error": "db_lock", "detail": err.to_string() });
            }
        };
        let pending_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM commands WHERE node_id = ?1 AND state IN ('queued', 'delivered', 'accepted', 'running')",
                params![node_id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if pending_count >= MAX_PENDING_COMMANDS_PER_NODE {
            return json!({
                "ok": false,
                "error": "command_rate_limited",
                "node_id": node_id,
                "node_name": node_name,
                "detail": "节点待处理指令队列已满，请稍后再发起实时取证"
            });
        }
        if let Err(err) = conn.execute(
            "INSERT INTO commands
             (id, node_id, command_type, args_json, state, idempotency_key, signature_hex, requested_by, approved_by, expires_at, created_at, updated_at)
             VALUES (?1, ?2, 'inspect_forensics', ?3, 'queued', ?4, ?5, ?6, ?6, ?7, ?8, ?8)",
            params![
                command_id,
                node_id,
                args_canonical,
                idempotency_key,
                sig_hex,
                actor_label,
                expires_at,
                now_str
            ],
        ) {
            return json!({
                "ok": false,
                "error": "command_insert_failed",
                "detail": err.to_string()
            });
        }
    }

    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: None,
            actor: actor_label,
            action: "ai_forensic_inspect",
            target_type: "command",
            target_id: &command_id,
            result: "queued",
            detail: json!({
                "node_id": node_id,
                "node_name": node_name,
                "args": args,
            }),
            source_ip: "127.0.0.1",
            request_id: &command_id,
        })
        .await;

    let deadline = std::time::Instant::now()
        + std::time::Duration::from_secs(timeout_secs.clamp(4, 25));
    while std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(350)).await;
        let poll_res: Option<(String, String)> = state
            .repo
            .connection
            .lock()
            .ok()
            .and_then(|conn| {
                conn.query_row(
                    "SELECT c.state, COALESCE(r.detail, '')
                     FROM commands c
                     LEFT JOIN command_results r ON r.command_id = c.id
                     WHERE c.id = ?1",
                    params![command_id],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                )
                .optional()
                .ok()
                .flatten()
            });
        let Some((st, detail)) = poll_res else {
            break;
        };
        match st.as_str() {
            "succeeded" => {
                let parsed = serde_json::from_str::<Value>(&detail)
                    .unwrap_or_else(|_| json!({ "raw_detail": detail }));
                return json!({
                    "ok": true,
                    "node_id": node_id,
                    "node_name": node_name,
                    "command_id": command_id,
                    "forensic": parsed
                });
            }
            "failed" | "rejected" | "expired" | "canceled" => {
                return json!({
                    "ok": false,
                    "node_id": node_id,
                    "node_name": node_name,
                    "command_id": command_id,
                    "state": st,
                    "detail": detail
                });
            }
            _ => {}
        }
    }

    json!({
        "ok": false,
        "timeout": true,
        "node_id": node_id,
        "node_name": node_name,
        "command_id": command_id,
        "detail": "节点在等待窗口内未返回实时取证回执（可能是该节点 Agent 尚未升级至 v0.7.0 或网络延迟），请基于已有证据说明并建议升级节点 Agent。"
    })
}

const AUTONOMOUS_L1_REMEDIATE_ACTIONS: &[&str] = &[
    "fix_all_improper_permissions",
    "fix_ssh_key_permissions",
    "harden_sshd_log_level",
    "vacuum_agent_db",
    "enable_dangerous_cmd_guard",
    "enable_nginx_access_log",
    "harden_mysql_secure_file_priv",
    "allowlist_add_port",
    "allowlist_remove_port",
    "disable_cloud_init_authkeys_overwrite",
    "upgrade_os_packages",
];

/// Dispatch a strictly L1-safe, reversible, Ed25519-signed remediation or re-check command
/// autonomously from the Pi AI Security Butler loop. Hard-rejects any L2 / lockout-sensitive action.
pub(crate) async fn dispatch_autonomous_l1_command(
    state: &AppState,
    node_ref: &str,
    command_type_raw: &str,
    args: Value,
    actor_name: &str,
    allowed_nodes: Option<&[String]>,
    timeout_secs: u64,
) -> Value {
    let trimmed_ref = node_ref.trim();
    if trimmed_ref.is_empty() {
        return json!({
            "ok": false,
            "error": "missing_node_id",
            "detail": "必须指定目标节点 node_id 或节点名称"
        });
    }

    let cmd_type = command_type_raw.trim().to_ascii_lowercase();
    let is_strict_l1 = match cmd_type.as_str() {
        "run_checks" => true,
        "remediate_risk" => {
            let act = args["action"].as_str().unwrap_or("").trim();
            AUTONOMOUS_L1_REMEDIATE_ACTIONS.contains(&act)
                && !sentinel_core::control_plane::is_high_risk_remote_command(&cmd_type, &args)
        }
        _ => false,
    };
    if !is_strict_l1 {
        return json!({
            "ok": false,
            "must_escalate_to_proposal": true,
            "error": "l2_requires_human_approval",
            "detail": "该动作属于 L2 高危或可能影响连通性/业务的操作（如防火墙规则、SSH 登录方式、IP 封禁/隔离、Tailscale 端口隔离），严禁 AI 自动执行；请放入 proposals 由管理员二次验证拍板。"
        });
    }

    struct L1TargetNode {
        node_id: String,
        node_name: String,
        remote_enabled: bool,
        node_status: String,
        last_seen_at: String,
        rescue_ips: Vec<String>,
        max_ban_sec: u64,
    }

    let resolved: Result<Option<L1TargetNode>, String> = {
        match state.repo.connection.lock() {
            Ok(conn) => conn
                .query_row(
                    "SELECT n.node_id,
                            COALESCE(NULLIF(m.display_name, ''), n.node_name),
                            COALESCE(m.remote_control_enabled, 0),
                            COALESCE(m.status, 'active'),
                            COALESCE(n.last_seen_at, ''),
                            COALESCE(m.rescue_ips_json, '[]'),
                            COALESCE(m.max_ban_seconds, 86400)
                     FROM nodes n
                     LEFT JOIN node_meta m ON m.node_id = n.node_id
                     WHERE n.node_id = ?1
                        OR LOWER(n.node_name) = LOWER(?1)
                        OR LOWER(COALESCE(m.display_name, '')) = LOWER(?1)
                     ORDER BY CASE WHEN COALESCE(m.status, 'active') NOT IN ('archived', 'revoked') THEN 0 ELSE 1 END,
                              n.last_seen_at DESC
                     LIMIT 1",
                    params![trimmed_ref],
                    |r| {
                        let rj: String = r.get(5)?;
                        let mb: i64 = r.get(6)?;
                        Ok(L1TargetNode {
                            node_id: r.get(0)?,
                            node_name: r.get(1)?,
                            remote_enabled: r.get::<_, i64>(2)? != 0,
                            node_status: r.get(3)?,
                            last_seen_at: r.get(4)?,
                            rescue_ips: serde_json::from_str(&rj).unwrap_or_default(),
                            max_ban_sec: mb.clamp(60, MAX_REMOTE_BAN_SECONDS as i64) as u64,
                        })
                    },
                )
                .optional()
                .map_err(|e| e.to_string()),
            Err(err) => Err(err.to_string()),
        }
    };

    let target = match resolved {
        Ok(Some(row)) => row,
        Ok(None) => {
            return json!({
                "ok": false,
                "error": "node_not_found",
                "detail": format!("未找到目标节点: {trimmed_ref}")
            });
        }
        Err(err) => return json!({ "ok": false, "error": "db_error", "detail": err }),
    };

    if let Some(allowed) = allowed_nodes {
        if !allowed.iter().any(|n| n == &target.node_id) {
            return json!({
                "ok": false,
                "error": "forbidden_node_scope",
                "node_id": target.node_id,
                "node_name": target.node_name,
                "detail": "当前登录账号无权操作该节点"
            });
        }
    }
    if matches!(target.node_status.as_str(), "revoked" | "archived") {
        return json!({
            "ok": false,
            "error": "node_inactive",
            "node_id": target.node_id,
            "node_name": target.node_name,
            "detail": "目标节点已归档或凭据已吊销，跳过执行"
        });
    }
    if !target.remote_enabled {
        return json!({
            "ok": false,
            "error": "remote_control_disabled",
            "node_id": target.node_id,
            "node_name": target.node_name,
            "detail": "目标节点尚未开启受控远控，无法自动执行修复"
        });
    }

    let now = Utc::now();
    if let Ok(ts) = chrono::DateTime::parse_from_rfc3339(&target.last_seen_at) {
        if (now - ts.with_timezone(&Utc)).num_seconds() > 300 {
            return json!({
                "ok": false,
                "error": "node_offline",
                "node_id": target.node_id,
                "node_name": target.node_name,
                "detail": "目标节点离线（超过 5 分钟未心跳），跳过自动修复"
            });
        }
    }

    if let Err(err) = validate_remote_command(&cmd_type, &args, &target.rescue_ips, target.max_ban_sec) {
        return json!({
            "ok": false,
            "error": "command_validation_failed",
            "detail": err
        });
    }

    let (pkcs8, _) = match ensure_control_signing_key(state) {
        Ok(pair) => pair,
        Err(err) => return json!({ "ok": false, "error": "control_key_error", "detail": err }),
    };

    let command_id = Uuid::new_v4().to_string();
    let idempotency_key = command_id.clone();
    let is_pkg_upgrade = cmd_type == "remediate_risk"
        && args["action"].as_str().map(str::trim) == Some("upgrade_os_packages");
    let expires_at = (now + Duration::seconds(if is_pkg_upgrade { 900 } else { 120 })).to_rfc3339();
    let now_str = now.to_rfc3339();
    let args_canonical = canonical_json_string(&args);
    let sig_hex = match sign_command_ed25519(
        &pkcs8,
        &SignedCommandEnvelope {
            command_id: &command_id,
            node_id: &target.node_id,
            command_type: &cmd_type,
            args_canonical_json: &args_canonical,
            idempotency_key: &idempotency_key,
            expires_at_rfc3339: &expires_at,
        },
    ) {
        Ok(sig) => sig,
        Err(err) => return json!({ "ok": false, "error": "command_sign_error", "detail": err.to_string() }),
    };

    let actor_label = if actor_name.trim().is_empty() {
        "ai-butler-auto"
    } else {
        actor_name.trim()
    };

    {
        let conn = match state.repo.connection.lock() {
            Ok(c) => c,
            Err(err) => return json!({ "ok": false, "error": "db_lock", "detail": err.to_string() }),
        };
        let pending_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM commands WHERE node_id = ?1 AND state IN ('queued', 'delivered', 'accepted', 'running')",
                params![target.node_id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if pending_count >= MAX_PENDING_COMMANDS_PER_NODE {
            return json!({
                "ok": false,
                "error": "command_rate_limited",
                "node_id": target.node_id,
                "node_name": target.node_name,
                "detail": "节点待处理指令队列已满"
            });
        }
        if let Err(err) = conn.execute(
            "INSERT INTO commands
             (id, node_id, command_type, args_json, state, idempotency_key, signature_hex, requested_by, approved_by, expires_at, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, 'queued', ?5, ?6, ?7, 'ai-butler-auto', ?8, ?9, ?9)",
            params![
                command_id,
                target.node_id,
                cmd_type,
                args_canonical,
                idempotency_key,
                sig_hex,
                actor_label,
                expires_at,
                now_str
            ],
        ) {
            return json!({ "ok": false, "error": "command_insert_failed", "detail": err.to_string() });
        }
    }

    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: None,
            actor: actor_label,
            action: "ai_butler_auto_l1",
            target_type: "command",
            target_id: &command_id,
            result: "queued",
            detail: json!({
                "node_id": target.node_id,
                "node_name": target.node_name,
                "command_type": cmd_type,
                "args": args,
            }),
            source_ip: "127.0.0.1",
            request_id: &command_id,
        })
        .await;

    let max_wait = if is_pkg_upgrade { 620 } else { 90 };
    let deadline = std::time::Instant::now()
        + std::time::Duration::from_secs(timeout_secs.clamp(5, max_wait));
    while std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        let poll_res: Option<(String, String)> = state
            .repo
            .connection
            .lock()
            .ok()
            .and_then(|conn| {
                conn.query_row(
                    "SELECT c.state, COALESCE(r.detail, '')
                     FROM commands c
                     LEFT JOIN command_results r ON r.command_id = c.id
                     WHERE c.id = ?1",
                    params![command_id],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                )
                .optional()
                .ok()
                .flatten()
            });
        let Some((st, detail)) = poll_res else {
            break;
        };
        if st == "succeeded" {
            return json!({
                "ok": true,
                "executed": true,
                "node_id": target.node_id,
                "node_name": target.node_name,
                "command_id": command_id,
                "state": st,
                "detail": detail
            });
        }
        if matches!(st.as_str(), "failed" | "rejected" | "expired" | "canceled") {
            return json!({
                "ok": false,
                "executed": true,
                "node_id": target.node_id,
                "node_name": target.node_name,
                "command_id": command_id,
                "state": st,
                "detail": detail
            });
        }
    }

    json!({
        "ok": true,
        "executed": false,
        "queued": true,
        "node_id": target.node_id,
        "node_name": target.node_name,
        "command_id": command_id,
        "state": "queued",
        "detail": "L1 安全指令已签名下发至节点队列，节点将在下次轮询执行并回传结果。"
    })
}

#[derive(Debug, Deserialize)]
pub(super) struct SshRescueAddKeyRequest {
    pub public_key: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub ttl_minutes: Option<u64>,
    #[serde(default)]
    pub disable_cloud_init_overwrite: bool,
}

#[derive(Debug, Deserialize)]
pub(super) struct SshRescueTempPasswordRequest {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub ttl_minutes: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub(super) struct SshRescueRevokeRequest {
    pub mode: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub rescue_id: String,
}

/// ZeroGate / MFA reauth-gated, Admin-only Emergency SSH Public Key Injection.
pub(super) async fn node_ssh_rescue_add_key(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(node_id): Path<String>,
    Json(req): Json<SshRescueAddKeyRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, session) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !actor.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "admin_required",
            "应急 SSH 公钥救援仅限管理员执行",
            &request_id,
        ));
    }
    let raw_user = if req.username.trim().is_empty() {
        "root"
    } else {
        req.username.trim()
    };
    let username = validate_posix_username(raw_user)
        .map_err(|e| V2ApiError::new(StatusCode::BAD_REQUEST, "invalid_username", e, &request_id))?;
    let (canonical_key, fingerprint) = validate_ssh_public_key_line(&req.public_key)
        .map_err(|e| V2ApiError::new(StatusCode::BAD_REQUEST, "invalid_public_key", e, &request_id))?;
    let ttl_minutes = req.ttl_minutes.unwrap_or(120);
    if ttl_minutes != 0 && !(5..=10_080).contains(&ttl_minutes) {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_ttl_minutes",
            "救援公钥有效期需为 0（永久）或 5..=10080 分钟",
            &request_id,
        ));
    }

    let args = json!({
        "action": "rescue_add_ssh_key",
        "username": username,
        "public_key": canonical_key,
        "ttl_minutes": ttl_minutes,
        "disable_cloud_init_overwrite": req.disable_cloud_init_overwrite,
    });
    let command = issue_signed_node_command(IssueSignedCommandInput {
        state: &state,
        actor: &actor,
        session: &session,
        remote_ip: remote_addr.ip(),
        headers: &headers,
        node_id: &node_id,
        command_type: "remediate_risk",
        args,
        expires_in_seconds: Some(180),
        idempotency_key: "",
        audit_action: "ssh_rescue_add_key",
        request_id: &request_id,
    })
    .await?;

    let cmd_id = command["id"].as_str().unwrap_or("");
    let (final_state, final_detail) = wait_for_signed_command_receipt(
        &state,
        cmd_id,
        12,
        "已签发应急 SSH 公钥补发指令，正在等待节点 Agent 执行…",
    )
    .await;

    let ok = matches!(
        final_state.as_str(),
        "succeeded" | "queued" | "delivered" | "accepted" | "running"
    );
    Ok(json_with_request_id(
        &request_id,
        json!({
            "ok": ok,
            "username": username,
            "fingerprint": fingerprint,
            "ttl_minutes": ttl_minutes,
            "command": command,
            "state": final_state,
            "detail": final_detail,
        }),
    ))
}

/// ZeroGate / MFA reauth-gated, Admin-only 15-Minute Emergency Temporary SSH Password.
/// Plaintext password is generated in RAM, returned ONCE with `Cache-Control: no-store`,
/// and ONLY the `$6$` SHA-512 crypt hash is sent in the Ed25519-signed command.
pub(super) async fn node_ssh_rescue_temp_password(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(node_id): Path<String>,
    Json(req): Json<SshRescueTempPasswordRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, session) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !actor.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "admin_required",
            "限时应急 SSH 密码通道仅限管理员开启",
            &request_id,
        ));
    }
    let raw_user = if req.username.trim().is_empty() {
        "root"
    } else {
        req.username.trim()
    };
    let username = validate_posix_username(raw_user)
        .map_err(|e| V2ApiError::new(StatusCode::BAD_REQUEST, "invalid_username", e, &request_id))?;
    let ttl_minutes = req.ttl_minutes.unwrap_or(15).clamp(5, 60);

    let (one_time_password, password_crypt) = generate_one_time_rescue_password().map_err(|e| {
        V2ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "password_generation_failed",
            e,
            &request_id,
        )
    })?;

    let args = json!({
        "action": "rescue_temp_ssh_password",
        "username": username,
        "password_crypt": password_crypt,
        "ttl_minutes": ttl_minutes,
    });
    let command = issue_signed_node_command(IssueSignedCommandInput {
        state: &state,
        actor: &actor,
        session: &session,
        remote_ip: remote_addr.ip(),
        headers: &headers,
        node_id: &node_id,
        command_type: "remediate_risk",
        args,
        expires_in_seconds: Some(180),
        idempotency_key: "",
        audit_action: "ssh_rescue_temp_password",
        request_id: &request_id,
    })
    .await?;

    let cmd_id = command["id"].as_str().unwrap_or("");
    let (final_state, final_detail) = wait_for_signed_command_receipt(
        &state,
        cmd_id,
        12,
        "已签发限时应急密码指令，正在等待节点 Agent 执行…",
    )
    .await;

    let ok = matches!(
        final_state.as_str(),
        "succeeded" | "queued" | "delivered" | "accepted" | "running"
    );
    let mut payload = json!({
        "ok": ok,
        "username": username,
        "ttl_minutes": ttl_minutes,
        "command": command,
        "state": final_state,
        "detail": final_detail,
    });
    if ok {
        payload["one_time_password"] = json!(one_time_password);
    }

    let mut resp = json_with_request_id(&request_id, payload);
    resp.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store, no-cache, must-revalidate"),
    );
    resp.headers_mut().insert(
        axum::http::header::PRAGMA,
        axum::http::HeaderValue::from_static("no-cache"),
    );
    Ok(resp)
}

/// ZeroGate / MFA reauth-gated, Admin-only Emergency SSH Rescue Revoke & Cloud-Init Shield.
pub(super) async fn node_ssh_rescue_revoke(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(node_id): Path<String>,
    Json(req): Json<SshRescueRevokeRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, session) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !actor.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "admin_required",
            "仅限管理员撤销应急 SSH 救援通道或禁用 cloud-init 覆写服务",
            &request_id,
        ));
    }

    let mode = req.mode.trim().to_ascii_lowercase();
    let (args, audit_action, fallback_detail) = match mode.as_str() {
        "temp_password" => (
            json!({ "action": "rescue_revoke_temp_password" }),
            "ssh_rescue_revoke_temp_password",
            "已签发立即关闭应急密码指令，正在等待节点恢复原 SSH 配置…",
        ),
        "keys" => {
            let mut a = json!({ "action": "rescue_remove_ssh_keys" });
            if !req.username.trim().is_empty() {
                let u = validate_posix_username(req.username.trim()).map_err(|e| {
                    V2ApiError::new(StatusCode::BAD_REQUEST, "invalid_username", e, &request_id)
                })?;
                a["username"] = json!(u);
            }
            if !req.rescue_id.trim().is_empty() {
                a["rescue_id"] = json!(req.rescue_id.trim());
            }
            (
                a,
                "ssh_rescue_remove_keys",
                "已签发撤销救援公钥指令，正在等待节点清理…",
            )
        }
        "disable_cloud_init" => (
            json!({ "action": "disable_cloud_init_authkeys_overwrite" }),
            "ssh_disable_cloud_init_overwrite",
            "已签发禁用开机覆写公钥服务指令，正在等待节点执行…",
        ),
        _ => {
            return Err(V2ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_rescue_mode",
                "mode 必须为 temp_password、keys 或 disable_cloud_init",
                &request_id,
            ));
        }
    };

    let command = issue_signed_node_command(IssueSignedCommandInput {
        state: &state,
        actor: &actor,
        session: &session,
        remote_ip: remote_addr.ip(),
        headers: &headers,
        node_id: &node_id,
        command_type: "remediate_risk",
        args,
        expires_in_seconds: Some(180),
        idempotency_key: "",
        audit_action,
        request_id: &request_id,
    })
    .await?;

    let cmd_id = command["id"].as_str().unwrap_or("");
    let (final_state, final_detail) =
        wait_for_signed_command_receipt(&state, cmd_id, 12, fallback_detail).await;
    let ok = matches!(
        final_state.as_str(),
        "succeeded" | "queued" | "delivered" | "accepted" | "running"
    );

    Ok(json_with_request_id(
        &request_id,
        json!({
            "ok": ok,
            "mode": mode,
            "command": command,
            "state": final_state,
            "detail": final_detail,
        }),
    ))
}

#[cfg(test)]
mod ssh_rescue_unit_tests {
    use super::*;

    #[test]
    fn generates_high_entropy_one_time_password_and_valid_sha512_crypt() {
        let (pw1, hash1) = generate_one_time_rescue_password().unwrap();
        let (pw2, hash2) = generate_one_time_rescue_password().unwrap();
        assert_eq!(pw1.len(), 20);
        assert_ne!(pw1, pw2);
        assert_ne!(hash1, hash2);
        assert!(hash1.starts_with("$6$"));
        assert!(sentinel_core::control_plane::validate_sha512_crypt_hash(&hash1).is_ok());
    }

    #[test]
    fn redacts_password_crypt_and_marks_rescue_actions_admin_only() {
        let args = json!({
            "action": "rescue_temp_ssh_password",
            "username": "root",
            "password_crypt": "$6$testsalt$hashvalue",
            "ttl_minutes": 15
        });
        assert!(is_admin_only_remote_command("remediate_risk", &args));
        assert!(sentinel_core::control_plane::is_high_risk_remote_command(
            "remediate_risk",
            &args
        ));
        let redacted = redact_sensitive_command_args(&args);
        assert_eq!(redacted["password_crypt"], "[REDACTED_SHA512_CRYPT]");
        assert_eq!(redacted["username"], "root");
    }
}
