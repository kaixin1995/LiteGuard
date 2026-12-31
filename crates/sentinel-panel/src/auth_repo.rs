use super::auth_v2::{
    generate_random_token, session_absolute_expiry, session_idle_deadline, sha256_hex,
    verify_recovery_code_hash, AuthSession, AuthUser, UserRole, INIT_TOKEN_TTL_SECONDS,
    MFA_CHALLENGE_TTL_SECONDS,
};
use super::{sqlite_lock_error, PanelApiError, Repository};
use axum::http::StatusCode;
use chrono::{DateTime, Duration, Utc};
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use uuid::Uuid;

pub(super) struct NewUserParams<'a> {
    pub username: &'a str,
    pub username_norm: &'a str,
    pub password_hash: &'a str,
    pub role: UserRole,
    pub all_nodes: bool,
    pub can_export: bool,
    pub can_block: bool,
    pub node_ids: &'a [String],
}

pub(super) struct UpdateUserParams {
    pub role: Option<UserRole>,
    pub all_nodes: Option<bool>,
    pub can_export: Option<bool>,
    pub can_block: Option<bool>,
    pub disabled: Option<bool>,
    pub node_ids: Option<Vec<String>>,
}

pub(super) struct AuditLogEntry<'a> {
    pub actor_user_id: Option<&'a str>,
    pub actor: &'a str,
    pub action: &'a str,
    pub target_type: &'a str,
    pub target_id: &'a str,
    pub result: &'a str,
    pub detail: Value,
    pub source_ip: &'a str,
    pub request_id: &'a str,
}

impl Repository {
    pub(super) async fn count_users(&self) -> Result<i64, PanelApiError> {
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let count: i64 = connection.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
        Ok(count)
    }

    pub(super) async fn create_init_token(&self) -> Result<(String, DateTime<Utc>), PanelApiError> {
        let now = Utc::now();
        let expires_at = now + Duration::seconds(INIT_TOKEN_TTL_SECONDS);
        let raw_token = generate_random_token(24);
        let token_hash = sha256_hex(raw_token.as_bytes());
        let id = Uuid::new_v4().to_string();

        let mut connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let tx = connection.transaction()?;
        let user_count: i64 = tx.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
        if user_count > 0 {
            return Err(PanelApiError::new(
                StatusCode::CONFLICT,
                "panel_already_initialized",
            ));
        }
        tx.execute(
            "DELETE FROM init_tokens WHERE consumed_at IS NOT NULL OR expires_at <= ?",
            params![now.to_rfc3339()],
        )?;
        tx.execute(
            "INSERT INTO init_tokens (id, token_hash, created_at, expires_at, consumed_at)
             VALUES (?, ?, ?, ?, NULL)",
            params![id, token_hash, now.to_rfc3339(), expires_at.to_rfc3339()],
        )?;
        tx.commit()?;
        Ok((raw_token, expires_at))
    }

    pub(super) async fn consume_init_token_and_create_admin(
        &self,
        raw_init_token: &str,
        username: &str,
        username_norm: &str,
        password_hash: &str,
    ) -> Result<AuthUser, PanelApiError> {
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let token_hash = sha256_hex(raw_init_token.trim().as_bytes());
        let user_id = Uuid::new_v4().to_string();

        let mut connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let tx = connection.transaction()?;
        let user_count: i64 = tx.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
        if user_count > 0 {
            return Err(PanelApiError::new(
                StatusCode::CONFLICT,
                "panel_already_initialized",
            ));
        }

        let updated = tx.execute(
            "UPDATE init_tokens
             SET consumed_at = ?
             WHERE token_hash = ? AND consumed_at IS NULL AND expires_at > ?",
            params![now_str, token_hash, now_str],
        )?;
        if updated != 1 {
            return Err(PanelApiError::new(
                StatusCode::UNAUTHORIZED,
                "invalid_or_expired_init_token",
            ));
        }

        tx.execute(
            "INSERT INTO users
             (id, username, username_norm, password_hash, role, all_nodes, can_export, can_block, disabled_at, created_at, updated_at)
             VALUES (?, ?, ?, ?, 'admin', 1, 1, 1, NULL, ?, ?)",
            params![user_id, username, username_norm, password_hash, now_str, now_str],
        )?;
        tx.commit()?;

        Ok(AuthUser {
            id: user_id,
            username: username.to_string(),
            username_norm: username_norm.to_string(),
            role: UserRole::Admin,
            all_nodes: true,
            can_export: true,
            can_block: true,
            node_ids: BTreeSet::new(),
            totp_enabled: false,
            disabled_at: None,
        })
    }

    pub(super) async fn find_user_login_by_username(
        &self,
        username_norm: &str,
    ) -> Result<Option<(AuthUser, String)>, PanelApiError> {
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let row = connection
            .query_row(
                "SELECT id, username, username_norm, password_hash, role, all_nodes, can_export, can_block, disabled_at
                 FROM users WHERE username_norm = ?",
                params![username_norm],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, i64>(6)?,
                        r.get::<_, i64>(7)?,
                        r.get::<_, Option<String>>(8)?,
                    ))
                },
            )
            .optional()?;
        let Some((
            id,
            username,
            norm,
            password_hash,
            role_str,
            all_nodes,
            can_export,
            can_block,
            disabled_at,
        )) = row
        else {
            return Ok(None);
        };
        let role = UserRole::parse(&role_str).unwrap_or(UserRole::Viewer);
        let node_ids = load_user_node_scopes_conn(&connection, &id)?;
        let totp_enabled = load_totp_enabled_conn(&connection, &id)?;
        Ok(Some((
            AuthUser {
                id,
                username,
                username_norm: norm,
                role,
                all_nodes: all_nodes != 0,
                can_export: can_export != 0,
                can_block: can_block != 0,
                node_ids,
                totp_enabled,
                disabled_at,
            },
            password_hash,
        )))
    }

    pub(super) async fn get_user_by_id(
        &self,
        user_id: &str,
    ) -> Result<Option<AuthUser>, PanelApiError> {
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        load_user_by_id_conn(&connection, user_id)
    }

    pub(super) async fn find_primary_admin_user(&self) -> Result<Option<AuthUser>, PanelApiError> {
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let admin_id: Option<String> = connection
            .query_row(
                "SELECT id FROM users WHERE role = 'admin' AND disabled_at IS NULL ORDER BY created_at ASC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        match admin_id {
            Some(id) => load_user_by_id_conn(&connection, &id),
            None => Ok(None),
        }
    }

    pub(super) async fn create_user(
        &self,
        input: NewUserParams<'_>,
    ) -> Result<AuthUser, PanelApiError> {
        let now = Utc::now().to_rfc3339();
        let user_id = Uuid::new_v4().to_string();
        let mut connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let tx = connection.transaction()?;
        let existing: Option<String> = tx
            .query_row(
                "SELECT id FROM users WHERE username_norm = ?",
                params![input.username_norm],
                |r| r.get(0),
            )
            .optional()?;
        if existing.is_some() {
            return Err(PanelApiError::new(
                StatusCode::CONFLICT,
                "username_already_exists",
            ));
        }

        let effective_all_nodes = input.role == UserRole::Admin || input.all_nodes;
        let effective_can_export = input.role == UserRole::Admin || input.can_export;
        let effective_can_block = input.role == UserRole::Admin || input.can_block;
        tx.execute(
            "INSERT INTO users
             (id, username, username_norm, password_hash, role, all_nodes, can_export, can_block, disabled_at, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)",
            params![
                user_id,
                input.username,
                input.username_norm,
                input.password_hash,
                input.role.as_str(),
                i64::from(effective_all_nodes),
                i64::from(effective_can_export),
                i64::from(effective_can_block),
                now,
                now
            ],
        )?;
        let mut unique_nodes = BTreeSet::new();
        for node_id in input.node_ids {
            let trimmed = node_id.trim();
            if !trimmed.is_empty() && unique_nodes.insert(trimmed.to_string()) {
                tx.execute(
                    "INSERT INTO user_node_scopes (user_id, node_id, created_at) VALUES (?, ?, ?)",
                    params![user_id, trimmed, now],
                )?;
            }
        }
        tx.commit()?;

        Ok(AuthUser {
            id: user_id,
            username: input.username.to_string(),
            username_norm: input.username_norm.to_string(),
            role: input.role,
            all_nodes: effective_all_nodes,
            can_export: effective_can_export,
            can_block: effective_can_block,
            node_ids: unique_nodes,
            totp_enabled: false,
            disabled_at: None,
        })
    }

    pub(super) async fn update_user(
        &self,
        user_id: &str,
        input: UpdateUserParams,
    ) -> Result<AuthUser, PanelApiError> {
        let now = Utc::now().to_rfc3339();
        let mut connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let tx = connection.transaction()?;
        let existing = load_user_by_id_conn(&tx, user_id)?
            .ok_or_else(|| PanelApiError::new(StatusCode::NOT_FOUND, "user_not_found"))?;

        let next_role = input.role.unwrap_or(existing.role);
        let next_all_nodes = if next_role == UserRole::Admin {
            true
        } else {
            input.all_nodes.unwrap_or(existing.all_nodes)
        };
        let next_can_export = if next_role == UserRole::Admin {
            true
        } else {
            input.can_export.unwrap_or(existing.can_export)
        };
        let next_can_block = if next_role == UserRole::Admin {
            true
        } else if next_role == UserRole::Viewer {
            false
        } else {
            input.can_block.unwrap_or(existing.can_block)
        };
        let next_disabled_at = match input.disabled {
            Some(true) => Some(existing.disabled_at.clone().unwrap_or_else(|| now.clone())),
            Some(false) => None,
            None => existing.disabled_at.clone(),
        };

        tx.execute(
            "UPDATE users
             SET role = ?, all_nodes = ?, can_export = ?, can_block = ?, disabled_at = ?, updated_at = ?
             WHERE id = ?",
            params![
                next_role.as_str(),
                i64::from(next_all_nodes),
                i64::from(next_can_export),
                i64::from(next_can_block),
                next_disabled_at,
                now,
                user_id
            ],
        )?;
        if let Some(nodes) = input.node_ids {
            tx.execute(
                "DELETE FROM user_node_scopes WHERE user_id = ?",
                params![user_id],
            )?;
            let mut seen = BTreeSet::new();
            for node_id in nodes {
                let trimmed = node_id.trim();
                if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
                    tx.execute(
                        "INSERT INTO user_node_scopes (user_id, node_id, created_at) VALUES (?, ?, ?)",
                        params![user_id, trimmed, now],
                    )?;
                }
            }
        }
        // Revoke active sessions if disabled or role changed to prevent privilege retention.
        if input.disabled == Some(true) || input.role.is_some_and(|r| r != existing.role) {
            tx.execute(
                "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
                params![now, user_id],
            )?;
        }
        let updated_user = load_user_by_id_conn(&tx, user_id)?
            .ok_or_else(|| PanelApiError::new(StatusCode::NOT_FOUND, "user_not_found"))?;
        tx.commit()?;
        Ok(updated_user)
    }

    pub(super) async fn list_users(&self) -> Result<Vec<Value>, PanelApiError> {
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let mut stmt = connection.prepare(
            "SELECT u.id, u.username, u.role, u.all_nodes, u.can_export, u.can_block, u.disabled_at, u.created_at, u.updated_at,
                    COALESCE((SELECT enabled FROM user_totp t WHERE t.user_id = u.id), 0) AS totp_enabled
             FROM users u
             ORDER BY u.created_at ASC, u.username ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)? != 0,
                r.get::<_, i64>(4)? != 0,
                r.get::<_, i64>(5)? != 0,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, String>(8)?,
                r.get::<_, i64>(9)? != 0,
            ))
        })?;
        let mut users = Vec::new();
        for row in rows {
            let (
                id,
                username,
                role,
                all_nodes,
                can_export,
                can_block,
                disabled_at,
                created_at,
                updated_at,
                totp_enabled,
            ) = row?;
            let node_ids = load_user_node_scopes_conn(&connection, &id)?
                .into_iter()
                .collect::<Vec<_>>();
            users.push(json!({
                "id": id,
                "username": username,
                "role": role,
                "all_nodes": all_nodes,
                "can_export": can_export,
                "can_block": can_block,
                "node_ids": node_ids,
                "totp_enabled": totp_enabled,
                "disabled_at": disabled_at,
                "created_at": created_at,
                "updated_at": updated_at,
            }));
        }
        Ok(users)
    }

    pub(super) async fn list_available_nodes(&self) -> Result<Vec<Value>, PanelApiError> {
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let mut stmt = connection.prepare(
            "SELECT node_id, COALESCE(MAX(node_name), node_id) AS node_name
             FROM nodes
             GROUP BY node_id
             ORDER BY MAX(last_seen_at) DESC, node_name ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(json!({
                "node_id": row.get::<_, String>(0)?,
                "node_name": row.get::<_, String>(1)?,
            }))
        })?;
        let mut nodes = Vec::new();
        for row in rows {
            nodes.push(row?);
        }
        Ok(nodes)
    }

    pub(super) async fn update_user_password(
        &self,
        user_id: &str,
        new_password_hash: &str,
    ) -> Result<(), PanelApiError> {
        let now = Utc::now().to_rfc3339();
        let mut connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let tx = connection.transaction()?;
        let updated = tx.execute(
            "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
            params![new_password_hash, now, user_id],
        )?;
        if updated != 1 {
            return Err(PanelApiError::new(StatusCode::NOT_FOUND, "user_not_found"));
        }
        tx.execute(
            "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
            params![now, user_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub(super) async fn touch_session_reauth(
        &self,
        session_id: &str,
        user_id: &str,
    ) -> Result<DateTime<Utc>, PanelApiError> {
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let affected = connection.execute(
            "UPDATE sessions SET reauth_at = ?1 WHERE id = ?2 AND user_id = ?3 AND revoked_at IS NULL",
            params![now_str, session_id, user_id],
        )?;
        if affected != 1 {
            return Err(PanelApiError::new(
                StatusCode::UNAUTHORIZED,
                "invalid_or_expired_session",
            ));
        }
        Ok(now)
    }

    pub(super) async fn is_session_active(&self, session_id: &str) -> Result<bool, PanelApiError> {
        let now = Utc::now();
        let idle_deadline =
            session_idle_deadline(now, super::auth_v2::DEFAULT_SESSION_IDLE_MINUTES);
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let row: Option<(String, String, Option<String>, Option<String>)> = connection
            .query_row(
                "SELECT s.last_seen_at, s.expires_at, s.revoked_at, u.disabled_at
                 FROM sessions s
                 JOIN users u ON u.id = s.user_id
                 WHERE s.id = ?1",
                params![session_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((last_seen_str, expires_str, revoked_at, disabled_at)) = row else {
            return Ok(false);
        };
        if revoked_at.is_some() || disabled_at.is_some() {
            return Ok(false);
        }
        let last_seen_at = parse_rfc3339_utc(&last_seen_str)?;
        let expires_at = parse_rfc3339_utc(&expires_str)?;
        Ok(expires_at > now && last_seen_at > idle_deadline)
    }

    pub(super) async fn create_session(
        &self,
        user_id: &str,
        abs_hours: i64,
        user_agent: &str,
        source_ip: &str,
    ) -> Result<(String, AuthSession), PanelApiError> {
        let now = Utc::now();
        let expires_at = session_absolute_expiry(now, abs_hours);
        self.create_session_until(user_id, now, expires_at, user_agent, source_ip)
    }

    pub(super) async fn create_session_with_ttl_seconds(
        &self,
        user_id: &str,
        ttl_seconds: i64,
        user_agent: &str,
        source_ip: &str,
    ) -> Result<(String, AuthSession), PanelApiError> {
        let now = Utc::now();
        let expires_at = now + Duration::seconds(ttl_seconds.max(60));
        self.create_session_until(user_id, now, expires_at, user_agent, source_ip)
    }

    fn create_session_until(
        &self,
        user_id: &str,
        now: DateTime<Utc>,
        expires_at: DateTime<Utc>,
        user_agent: &str,
        source_ip: &str,
    ) -> Result<(String, AuthSession), PanelApiError> {
        let raw_token = generate_random_token(32);
        let token_hash = sha256_hex(raw_token.as_bytes());
        let csrf_token = generate_random_token(24);
        let session_id = Uuid::new_v4().to_string();

        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        connection.execute(
            "DELETE FROM sessions WHERE expires_at <= ?",
            params![now.to_rfc3339()],
        )?;
        connection.execute(
            "INSERT INTO sessions
             (id, token_hash, user_id, csrf_token, created_at, last_seen_at, reauth_at, expires_at, revoked_at, user_agent_summary, source_ip)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)",
            params![
                session_id,
                token_hash,
                user_id,
                csrf_token,
                now.to_rfc3339(),
                now.to_rfc3339(),
                now.to_rfc3339(),
                expires_at.to_rfc3339(),
                user_agent,
                source_ip
            ],
        )?;

        Ok((
            raw_token,
            AuthSession {
                id: session_id,
                user_id: user_id.to_string(),
                csrf_token,
                created_at: now,
                last_seen_at: now,
                reauth_at: now,
                expires_at,
            },
        ))
    }

    pub(super) async fn lookup_active_session(
        &self,
        raw_token: &str,
        idle_minutes: i64,
    ) -> Result<Option<(AuthUser, AuthSession)>, PanelApiError> {
        let now = Utc::now();
        let idle_deadline = session_idle_deadline(now, idle_minutes);
        let token_hash = sha256_hex(raw_token.as_bytes());
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let row = connection
            .query_row(
                "SELECT id, user_id, csrf_token, created_at, last_seen_at, reauth_at, expires_at, revoked_at
                 FROM sessions WHERE token_hash = ?",
                params![token_hash],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, Option<String>>(7)?,
                    ))
                },
            )
            .optional()?;
        let Some((
            id,
            user_id,
            csrf_token,
            created_str,
            last_seen_str,
            reauth_str,
            expires_str,
            revoked_at,
        )) = row
        else {
            return Ok(None);
        };
        if revoked_at.is_some() {
            return Ok(None);
        }
        let created_at = parse_rfc3339_utc(&created_str)?;
        let last_seen_at = parse_rfc3339_utc(&last_seen_str)?;
        let reauth_at = parse_rfc3339_utc(&reauth_str)?;
        let expires_at = parse_rfc3339_utc(&expires_str)?;
        if expires_at <= now || last_seen_at <= idle_deadline {
            let _ = connection.execute(
                "UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                params![now.to_rfc3339(), id],
            );
            return Ok(None);
        }
        let Some(user) = load_user_by_id_conn(&connection, &user_id)? else {
            return Ok(None);
        };
        if user.disabled_at.is_some() {
            return Ok(None);
        }
        connection.execute(
            "UPDATE sessions SET last_seen_at = ? WHERE id = ?",
            params![now.to_rfc3339(), id],
        )?;
        Ok(Some((
            user,
            AuthSession {
                id,
                user_id,
                csrf_token,
                created_at,
                last_seen_at: now,
                reauth_at,
                expires_at,
            },
        )))
    }

    pub(super) async fn rotate_session(
        &self,
        old_session_id: &str,
        user_id: &str,
        abs_hours: i64,
        user_agent: &str,
        source_ip: &str,
    ) -> Result<(String, AuthSession), PanelApiError> {
        let now = Utc::now();
        let expires_at = session_absolute_expiry(now, abs_hours);
        let raw_token = generate_random_token(32);
        let token_hash = sha256_hex(raw_token.as_bytes());
        let csrf_token = generate_random_token(24);
        let session_id = Uuid::new_v4().to_string();

        let mut connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let tx = connection.transaction()?;
        tx.execute(
            "UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
            params![now.to_rfc3339(), old_session_id],
        )?;
        tx.execute(
            "INSERT INTO sessions
             (id, token_hash, user_id, csrf_token, created_at, last_seen_at, reauth_at, expires_at, revoked_at, user_agent_summary, source_ip)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)",
            params![
                session_id,
                token_hash,
                user_id,
                csrf_token,
                now.to_rfc3339(),
                now.to_rfc3339(),
                now.to_rfc3339(),
                expires_at.to_rfc3339(),
                user_agent,
                source_ip
            ],
        )?;
        tx.commit()?;
        Ok((
            raw_token,
            AuthSession {
                id: session_id,
                user_id: user_id.to_string(),
                csrf_token,
                created_at: now,
                last_seen_at: now,
                reauth_at: now,
                expires_at,
            },
        ))
    }

    pub(super) async fn revoke_session(
        &self,
        session_id: &str,
        user_id: &str,
    ) -> Result<bool, PanelApiError> {
        let now = Utc::now().to_rfc3339();
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let updated = connection.execute(
            "UPDATE sessions SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
            params![now, session_id, user_id],
        )?;
        Ok(updated > 0)
    }

    pub(super) async fn list_user_sessions(
        &self,
        user_id: &str,
        current_session_id: &str,
    ) -> Result<Vec<Value>, PanelApiError> {
        let now = Utc::now().to_rfc3339();
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let mut stmt = connection.prepare(
            "SELECT id, created_at, last_seen_at, expires_at, user_agent_summary, source_ip
             FROM sessions
             WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?
             ORDER BY last_seen_at DESC",
        )?;
        let rows = stmt.query_map(params![user_id, now], |r| {
            let id: String = r.get(0)?;
            Ok(json!({
                "id": id,
                "created_at": r.get::<_, String>(1)?,
                "last_seen_at": r.get::<_, String>(2)?,
                "expires_at": r.get::<_, String>(3)?,
                "user_agent": r.get::<_, String>(4)?,
                "source_ip": r.get::<_, String>(5)?,
                "is_current": id == current_session_id,
            }))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub(super) async fn create_mfa_challenge(
        &self,
        user_id: &str,
    ) -> Result<String, PanelApiError> {
        let now = Utc::now();
        let expires_at = now + Duration::seconds(MFA_CHALLENGE_TTL_SECONDS);
        let raw_token = generate_random_token(24);
        let token_hash = sha256_hex(raw_token.as_bytes());
        let id = Uuid::new_v4().to_string();

        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        connection.execute(
            "DELETE FROM mfa_challenges WHERE consumed_at IS NOT NULL OR expires_at <= ?",
            params![now.to_rfc3339()],
        )?;
        connection.execute(
            "INSERT INTO mfa_challenges (id, token_hash, user_id, expires_at, consumed_at)
             VALUES (?, ?, ?, ?, NULL)",
            params![id, token_hash, user_id, expires_at.to_rfc3339()],
        )?;
        Ok(raw_token)
    }

    pub(super) async fn peek_mfa_challenge_user(
        &self,
        raw_token: &str,
    ) -> Result<Option<String>, PanelApiError> {
        let now = Utc::now().to_rfc3339();
        let token_hash = sha256_hex(raw_token.trim().as_bytes());
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let user_id = connection
            .query_row(
                "SELECT user_id FROM mfa_challenges
                 WHERE token_hash = ? AND consumed_at IS NULL AND expires_at > ?",
                params![token_hash, now],
                |r| r.get::<_, String>(0),
            )
            .optional()?;
        Ok(user_id)
    }

    pub(super) async fn consume_mfa_challenge(
        &self,
        raw_token: &str,
    ) -> Result<Option<String>, PanelApiError> {
        let now = Utc::now().to_rfc3339();
        let token_hash = sha256_hex(raw_token.trim().as_bytes());
        let mut connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let tx = connection.transaction()?;
        let user_id = tx
            .query_row(
                "SELECT user_id FROM mfa_challenges
                 WHERE token_hash = ? AND consumed_at IS NULL AND expires_at > ?",
                params![token_hash, now],
                |r| r.get::<_, String>(0),
            )
            .optional()?;
        let Some(user_id) = user_id else {
            return Ok(None);
        };
        let updated = tx.execute(
            "UPDATE mfa_challenges SET consumed_at = ?
             WHERE token_hash = ? AND consumed_at IS NULL AND expires_at > ?",
            params![now, token_hash, now],
        )?;
        if updated != 1 {
            return Ok(None);
        }
        tx.commit()?;
        Ok(Some(user_id))
    }

    pub(super) async fn upsert_pending_totp(
        &self,
        user_id: &str,
        secret_ciphertext: &str,
    ) -> Result<(), PanelApiError> {
        let now = Utc::now().to_rfc3339();
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let existing_enabled: Option<i64> = connection
            .query_row(
                "SELECT enabled FROM user_totp WHERE user_id = ?",
                params![user_id],
                |r| r.get(0),
            )
            .optional()?;
        if existing_enabled == Some(1) {
            return Err(PanelApiError::new(
                StatusCode::CONFLICT,
                "totp_already_enabled",
            ));
        }
        connection.execute(
            "INSERT INTO user_totp (user_id, secret_ciphertext, enabled, last_used_step, created_at, enabled_at)
             VALUES (?, ?, 0, -1, ?, NULL)
             ON CONFLICT(user_id) DO UPDATE SET
               secret_ciphertext = excluded.secret_ciphertext,
               enabled = 0,
               last_used_step = -1,
               created_at = excluded.created_at,
               enabled_at = NULL",
            params![user_id, secret_ciphertext, now],
        )?;
        Ok(())
    }

    pub(super) async fn get_totp_record(
        &self,
        user_id: &str,
    ) -> Result<Option<(String, bool, i64)>, PanelApiError> {
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let row = connection
            .query_row(
                "SELECT secret_ciphertext, enabled, last_used_step FROM user_totp WHERE user_id = ?",
                params![user_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)? != 0,
                        r.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()?;
        Ok(row)
    }

    pub(super) async fn enable_totp_and_store_recovery_codes(
        &self,
        user_id: &str,
        matched_step: i64,
        code_hashes: &[String],
    ) -> Result<(), PanelApiError> {
        let now = Utc::now().to_rfc3339();
        let mut connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let tx = connection.transaction()?;
        let updated = tx.execute(
            "UPDATE user_totp
             SET enabled = 1, last_used_step = ?, enabled_at = ?
             WHERE user_id = ? AND enabled = 0",
            params![matched_step, now, user_id],
        )?;
        if updated != 1 {
            return Err(PanelApiError::new(
                StatusCode::CONFLICT,
                "totp_setup_not_pending",
            ));
        }
        tx.execute(
            "DELETE FROM recovery_codes WHERE user_id = ?",
            params![user_id],
        )?;
        for code_hash in code_hashes {
            tx.execute(
                "INSERT INTO recovery_codes (id, user_id, code_hash, used_at, created_at)
                 VALUES (?, ?, ?, NULL, ?)",
                params![Uuid::new_v4().to_string(), user_id, code_hash, now],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub(super) async fn update_totp_last_used_step(
        &self,
        user_id: &str,
        matched_step: i64,
    ) -> Result<bool, PanelApiError> {
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let updated = connection.execute(
            "UPDATE user_totp SET last_used_step = ?
             WHERE user_id = ? AND enabled = 1 AND last_used_step < ?",
            params![matched_step, user_id, matched_step],
        )?;
        Ok(updated == 1)
    }

    pub(super) async fn disable_totp_and_clear_recovery(
        &self,
        user_id: &str,
    ) -> Result<(), PanelApiError> {
        let mut connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let tx = connection.transaction()?;
        tx.execute("DELETE FROM user_totp WHERE user_id = ?", params![user_id])?;
        tx.execute(
            "DELETE FROM recovery_codes WHERE user_id = ?",
            params![user_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub(super) async fn replace_recovery_codes(
        &self,
        user_id: &str,
        code_hashes: &[String],
    ) -> Result<(), PanelApiError> {
        let now = Utc::now().to_rfc3339();
        let mut connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let tx = connection.transaction()?;
        tx.execute(
            "DELETE FROM recovery_codes WHERE user_id = ?",
            params![user_id],
        )?;
        for code_hash in code_hashes {
            tx.execute(
                "INSERT INTO recovery_codes (id, user_id, code_hash, used_at, created_at)
                 VALUES (?, ?, ?, NULL, ?)",
                params![Uuid::new_v4().to_string(), user_id, code_hash, now],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub(super) async fn consume_recovery_code(
        &self,
        user_id: &str,
        raw_code: &str,
    ) -> Result<bool, PanelApiError> {
        let now = Utc::now().to_rfc3339();
        let mut connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let tx = connection.transaction()?;
        let candidates = {
            let mut stmt = tx.prepare(
                "SELECT id, code_hash FROM recovery_codes WHERE user_id = ? AND used_at IS NULL",
            )?;
            let rows = stmt.query_map(params![user_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            let mut list = Vec::new();
            for row in rows {
                list.push(row?);
            }
            list
        };
        let mut matched_id = None;
        for (id, stored_hash) in candidates {
            if verify_recovery_code_hash(raw_code, &stored_hash) {
                matched_id = Some(id);
                break;
            }
        }
        let Some(code_id) = matched_id else {
            return Ok(false);
        };
        let updated = tx.execute(
            "UPDATE recovery_codes SET used_at = ? WHERE id = ? AND used_at IS NULL",
            params![now, code_id],
        )?;
        if updated != 1 {
            return Ok(false);
        }
        tx.commit()?;
        Ok(true)
    }

    pub(super) async fn emergency_reset_totp_by_username(
        &self,
        username_norm: &str,
    ) -> Result<String, PanelApiError> {
        let now = Utc::now().to_rfc3339();
        let mut connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let tx = connection.transaction()?;
        let user_id: Option<String> = tx
            .query_row(
                "SELECT id FROM users WHERE username_norm = ?",
                params![username_norm],
                |r| r.get(0),
            )
            .optional()?;
        let Some(user_id) = user_id else {
            return Err(PanelApiError::new(StatusCode::NOT_FOUND, "user_not_found"));
        };
        tx.execute("DELETE FROM user_totp WHERE user_id = ?", params![user_id])?;
        tx.execute(
            "DELETE FROM recovery_codes WHERE user_id = ?",
            params![user_id],
        )?;
        tx.execute(
            "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
            params![now, user_id],
        )?;
        tx.execute(
            "INSERT INTO audit_log
             (id, actor_user_id, actor, action, target_type, target_id, result, detail_json, source_ip, request_id, created_at)
             VALUES (?, NULL, 'cli:local', 'emergency_reset_totp', 'user', ?, 'success', ?, '127.0.0.1', ?, ?)",
            params![
                Uuid::new_v4().to_string(),
                user_id,
                json!({"username": username_norm}).to_string(),
                Uuid::new_v4().to_string(),
                now
            ],
        )?;
        tx.commit()?;
        Ok(user_id)
    }

    pub(super) async fn count_remaining_recovery_codes(
        &self,
        user_id: &str,
    ) -> Result<i64, PanelApiError> {
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let count: i64 = connection.query_row(
            "SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL",
            params![user_id],
            |r| r.get(0),
        )?;
        Ok(count)
    }

    pub(super) async fn revoke_other_sessions(
        &self,
        user_id: &str,
        keep_session_id: &str,
    ) -> Result<usize, PanelApiError> {
        let now = Utc::now().to_rfc3339();
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let updated = connection.execute(
            "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND id != ? AND revoked_at IS NULL",
            params![now, user_id, keep_session_id],
        )?;
        Ok(updated)
    }

    pub(super) async fn admin_reset_user_totp(
        &self,
        target_user_id: &str,
    ) -> Result<String, PanelApiError> {
        let now = Utc::now().to_rfc3339();
        let mut connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let tx = connection.transaction()?;
        let username: Option<String> = tx
            .query_row(
                "SELECT username FROM users WHERE id = ?",
                params![target_user_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(username) = username else {
            return Err(PanelApiError::new(StatusCode::NOT_FOUND, "user_not_found"));
        };
        tx.execute(
            "DELETE FROM user_totp WHERE user_id = ?",
            params![target_user_id],
        )?;
        tx.execute(
            "DELETE FROM recovery_codes WHERE user_id = ?",
            params![target_user_id],
        )?;
        tx.execute(
            "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
            params![now, target_user_id],
        )?;
        tx.commit()?;
        Ok(username)
    }

    pub(super) async fn emergency_reset_password_by_username(
        &self,
        username_norm: &str,
        new_password_hash: &str,
    ) -> Result<String, PanelApiError> {
        let now = Utc::now().to_rfc3339();
        let mut connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let tx = connection.transaction()?;
        let user_id: Option<String> = tx
            .query_row(
                "SELECT id FROM users WHERE username_norm = ?",
                params![username_norm],
                |r| r.get(0),
            )
            .optional()?;
        let Some(user_id) = user_id else {
            return Err(PanelApiError::new(StatusCode::NOT_FOUND, "user_not_found"));
        };
        tx.execute(
            "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
            params![new_password_hash, now, user_id],
        )?;
        tx.execute(
            "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
            params![now, user_id],
        )?;
        tx.execute(
            "INSERT INTO audit_log
             (id, actor_user_id, actor, action, target_type, target_id, result, detail_json, source_ip, request_id, created_at)
             VALUES (?, NULL, 'cli:local', 'emergency_reset_password', 'user', ?, 'success', ?, '127.0.0.1', ?, ?)",
            params![
                Uuid::new_v4().to_string(),
                user_id,
                json!({"username": username_norm}).to_string(),
                Uuid::new_v4().to_string(),
                now
            ],
        )?;
        tx.commit()?;
        Ok(user_id)
    }

    pub(super) async fn append_audit_log(
        &self,
        entry: AuditLogEntry<'_>,
    ) -> Result<(), PanelApiError> {
        let now = Utc::now().to_rfc3339();
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        connection.execute(
            "INSERT INTO audit_log
             (id, actor_user_id, actor, action, target_type, target_id, result, detail_json, source_ip, request_id, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                Uuid::new_v4().to_string(),
                entry.actor_user_id,
                entry.actor,
                entry.action,
                entry.target_type,
                entry.target_id,
                entry.result,
                entry.detail.to_string(),
                entry.source_ip,
                entry.request_id,
                now
            ],
        )?;
        Ok(())
    }

    pub(super) async fn query_audit_log(
        &self,
        limit: usize,
        offset: usize,
        action_filter: Option<&str>,
    ) -> Result<(Vec<Value>, i64), PanelApiError> {
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let (where_sql, total) =
            if let Some(action) = action_filter.filter(|a| !a.trim().is_empty()) {
                let count: i64 = connection.query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = ?",
                    params![action.trim()],
                    |r| r.get(0),
                )?;
                (" WHERE action = ?", count)
            } else {
                let count: i64 =
                    connection.query_row("SELECT COUNT(*) FROM audit_log", [], |r| r.get(0))?;
                ("", count)
            };

        let sql = format!(
            "SELECT id, actor_user_id, actor, action, target_type, target_id, result, detail_json, source_ip, request_id, created_at
             FROM audit_log{where_sql}
             ORDER BY created_at DESC, id DESC
             LIMIT ? OFFSET ?"
        );
        let mut stmt = connection.prepare(&sql)?;
        let mapper = |r: &rusqlite::Row<'_>| {
            let detail_text: String = r.get(7)?;
            let detail: Value = serde_json::from_str(&detail_text).unwrap_or_else(|_| json!({}));
            Ok(json!({
                "id": r.get::<_, String>(0)?,
                "actor_user_id": r.get::<_, Option<String>>(1)?,
                "actor": r.get::<_, String>(2)?,
                "action": r.get::<_, String>(3)?,
                "target_type": r.get::<_, String>(4)?,
                "target_id": r.get::<_, String>(5)?,
                "result": r.get::<_, String>(6)?,
                "detail": detail,
                "source_ip": r.get::<_, String>(8)?,
                "request_id": r.get::<_, String>(9)?,
                "created_at": r.get::<_, String>(10)?,
            }))
        };
        let mut out = Vec::new();
        if let Some(action) = action_filter.filter(|a| !a.trim().is_empty()) {
            let rows =
                stmt.query_map(params![action.trim(), limit as i64, offset as i64], mapper)?;
            for row in rows {
                out.push(row?);
            }
        } else {
            let rows = stmt.query_map(params![limit as i64, offset as i64], mapper)?;
            for row in rows {
                out.push(row?);
            }
        }
        Ok((out, total))
    }
}

fn load_user_by_id_conn(
    connection: &rusqlite::Connection,
    user_id: &str,
) -> Result<Option<AuthUser>, PanelApiError> {
    let row = connection
        .query_row(
            "SELECT id, username, username_norm, role, all_nodes, can_export, can_block, disabled_at
             FROM users WHERE id = ?",
            params![user_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, Option<String>>(7)?,
                ))
            },
        )
        .optional()?;
    let Some((
        id,
        username,
        username_norm,
        role_str,
        all_nodes,
        can_export,
        can_block,
        disabled_at,
    )) = row
    else {
        return Ok(None);
    };
    let role = UserRole::parse(&role_str).unwrap_or(UserRole::Viewer);
    let node_ids = load_user_node_scopes_conn(connection, &id)?;
    let totp_enabled = load_totp_enabled_conn(connection, &id)?;
    Ok(Some(AuthUser {
        id,
        username,
        username_norm,
        role,
        all_nodes: all_nodes != 0,
        can_export: can_export != 0,
        can_block: can_block != 0,
        node_ids,
        totp_enabled,
        disabled_at,
    }))
}

fn load_user_node_scopes_conn(
    connection: &rusqlite::Connection,
    user_id: &str,
) -> Result<BTreeSet<String>, PanelApiError> {
    let mut stmt = connection
        .prepare("SELECT node_id FROM user_node_scopes WHERE user_id = ? ORDER BY node_id")?;
    let rows = stmt.query_map(params![user_id], |r| r.get::<_, String>(0))?;
    let mut set = BTreeSet::new();
    for row in rows {
        set.insert(row?);
    }
    Ok(set)
}

fn load_totp_enabled_conn(
    connection: &rusqlite::Connection,
    user_id: &str,
) -> Result<bool, PanelApiError> {
    let enabled: Option<i64> = connection
        .query_row(
            "SELECT enabled FROM user_totp WHERE user_id = ?",
            params![user_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(enabled == Some(1))
}

fn parse_rfc3339_utc(raw: &str) -> Result<DateTime<Utc>, PanelApiError> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|_| {
            PanelApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "invalid_stored_timestamp",
            )
        })
}
