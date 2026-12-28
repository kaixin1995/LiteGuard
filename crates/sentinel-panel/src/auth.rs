use super::auth_v2::{
    effective_client_ip, is_https_request, session_token_from_headers, verify_csrf_token,
    verify_origin_header, AuthContext, DEFAULT_SESSION_IDLE_MINUTES,
};
use super::*;
use std::net::IpAddr;
use uuid::Uuid;

pub(super) async fn resolve_auth_context(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<AuthContext, PanelApiError> {
    if state.master_key.is_sealed() {
        return Err(PanelApiError::new(StatusCode::LOCKED, "kms_sealed"));
    }
    if let Some(raw_session) = session_token_from_headers(headers) {
        if let Some((user, session)) = state
            .repo
            .lookup_active_session(&raw_session, DEFAULT_SESSION_IDLE_MINUTES)
            .await?
        {
            return Ok(AuthContext::Session {
                user: Box::new(user),
                session: Box::new(session),
            });
        }
        if !panel_public_access_enabled(state) {
            return Err(PanelApiError::new(
                StatusCode::UNAUTHORIZED,
                "invalid_or_expired_session",
            ));
        }
    }

    if state.legacy_token_enabled {
        if let Some(actual) = panel_token_from_headers(headers) {
            if state
                .panel_token
                .as_deref()
                .is_some_and(|expected| constant_time_eq(expected, actual))
            {
                return Ok(AuthContext::LegacyToken);
            }
            if !panel_public_access_enabled(state) {
                return Err(PanelApiError::new(
                    StatusCode::UNAUTHORIZED,
                    "invalid_panel_token",
                ));
            }
        }
    }

    if panel_public_access_enabled(state) {
        return Ok(AuthContext::Public);
    }

    Err(PanelApiError::new(
        StatusCode::UNAUTHORIZED,
        "authentication_required",
    ))
}

pub(super) async fn verify_panel_role_async(
    state: &AppState,
    headers: &HeaderMap,
    minimum: PanelRole,
) -> Result<AuthContext, PanelApiError> {
    let auth = resolve_auth_context(state, headers).await?;
    if auth.panel_role() < minimum {
        return Err(PanelApiError::new(
            StatusCode::FORBIDDEN,
            "insufficient_panel_role",
        ));
    }
    Ok(auth)
}

pub(super) async fn verify_panel_page_role_async(
    state: &AppState,
    headers: &HeaderMap,
    page_id: &str,
    default_minimum: PanelRole,
) -> Result<AuthContext, PanelApiError> {
    let minimum = if state.public_pages.contains(page_id) {
        PanelRole::Public
    } else {
        default_minimum
    };
    verify_panel_role_async(state, headers, minimum).await
}

pub(super) async fn verify_review_write_auth(
    state: &AppState,
    remote_ip: IpAddr,
    headers: &HeaderMap,
) -> Result<AuthContext, PanelApiError> {
    let auth = verify_panel_role_async(state, headers, PanelRole::Private).await?;
    if !auth.can_review() {
        return Err(PanelApiError::new(
            StatusCode::FORBIDDEN,
            "insufficient_permissions",
        ));
    }
    if let AuthContext::Session { session, .. } = &auth {
        let secure = is_https_request(remote_ip, headers, &state.trusted_proxies);
        verify_origin_header(remote_ip, headers, &state.trusted_proxies, secure)?;
        verify_csrf_token(headers, session)?;
    }
    Ok(auth)
}

#[cfg(test)]
pub(super) fn verify_panel_role(
    state: &AppState,
    headers: &HeaderMap,
    minimum: PanelRole,
) -> Result<PanelRole, PanelApiError> {
    let role = resolve_panel_role(state, headers)?;
    if role < minimum {
        return Err(PanelApiError::new(
            StatusCode::FORBIDDEN,
            "insufficient_panel_role",
        ));
    }
    Ok(role)
}

#[cfg(test)]
pub(super) fn verify_private_auth(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(), PanelApiError> {
    verify_panel_role(state, headers, PanelRole::Private).map(|_| ())
}

#[cfg(test)]
pub(super) fn verify_private_write_auth(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(), PanelApiError> {
    if !state.legacy_token_enabled || state.panel_token.is_none() {
        return Err(PanelApiError::new(
            StatusCode::FORBIDDEN,
            "panel_token_not_configured",
        ));
    }
    verify_panel_role(state, headers, PanelRole::Private).map(|_| ())
}

#[cfg(test)]
pub(super) fn resolve_panel_role(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<PanelRole, PanelApiError> {
    if !state.legacy_token_enabled {
        if panel_public_access_enabled(state) {
            return Ok(PanelRole::Public);
        }
        return Err(PanelApiError::new(
            StatusCode::UNAUTHORIZED,
            "authentication_required",
        ));
    }
    if state.panel_token.is_none() && !panel_public_access_enabled(state) {
        return Err(PanelApiError::new(
            StatusCode::FORBIDDEN,
            "panel_token_not_configured",
        ));
    }
    let Some(actual) = panel_token_from_headers(headers) else {
        if panel_public_access_enabled(state) {
            return Ok(PanelRole::Public);
        }
        return Err(PanelApiError::new(
            StatusCode::UNAUTHORIZED,
            "missing_panel_token",
        ));
    };
    if state
        .panel_token
        .as_deref()
        .is_some_and(|expected| constant_time_eq(expected, actual))
    {
        return Ok(PanelRole::Private);
    }
    if panel_public_access_enabled(state) {
        return Ok(PanelRole::Public);
    }
    Err(PanelApiError::new(
        StatusCode::UNAUTHORIZED,
        "invalid_panel_token",
    ))
}

pub(super) fn client_ip_string(remote_ip: IpAddr, headers: &HeaderMap, state: &AppState) -> String {
    effective_client_ip(remote_ip, headers, &state.trusted_proxies).to_string()
}

pub(super) fn panel_public_access_enabled(state: &AppState) -> bool {
    state.public_enabled
}

pub(super) fn parse_public_pages(value: &str) -> BTreeSet<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|page| !page.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

pub(super) fn normalize_panel_path(value: &str) -> String {
    let trimmed = value.trim();
    let path = if trimmed.is_empty() {
        DEFAULT_ADMIN_PATH
    } else {
        trimmed
    };
    let with_slash = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let normalized = with_slash.trim_end_matches('/').to_string();
    if normalized.is_empty() {
        DEFAULT_ADMIN_PATH.to_string()
    } else {
        normalized
    }
}

pub(super) fn request_path_matches_admin(admin_path: &str, candidate: Option<&str>) -> bool {
    let Some(candidate) = candidate else {
        return false;
    };
    let path = candidate
        .trim()
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    if path.is_empty() {
        return false;
    }
    normalize_panel_path(path) == normalize_panel_path(admin_path)
}

pub(super) fn random_panel_admin_path() -> String {
    let id = Uuid::new_v4().simple().to_string();
    format!("/{}", &id[..12])
}

pub(super) fn parse_panel_themes(value: &str) -> Vec<PanelThemeOption> {
    let mut seen = BTreeSet::new();
    let mut themes = value
        .split(',')
        .filter_map(|entry| {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                return None;
            }
            let (id, label) = trimmed
                .split_once(':')
                .map(|(id, label)| (id.trim(), label.trim()))
                .unwrap_or((trimmed, trimmed));
            let id = sanitize_theme_id(id);
            if id.is_empty() || !seen.insert(id.clone()) {
                return None;
            }
            Some(PanelThemeOption {
                label: if label.is_empty() {
                    id.clone()
                } else {
                    label.to_string()
                },
                id,
            })
        })
        .collect::<Vec<_>>();
    if themes.is_empty() {
        themes.push(PanelThemeOption {
            id: "default".to_string(),
            label: "Default".to_string(),
        });
    }
    themes
}

fn sanitize_theme_id(value: &str) -> String {
    value
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(*ch, '-' | '_'))
        .collect::<String>()
}

pub(super) fn panel_token_from_headers(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(bearer_token)
}

fn bearer_token(value: &str) -> Option<&str> {
    let (scheme, token) = value.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        let token = token.trim();
        if !token.is_empty() {
            return Some(token);
        }
    }
    None
}
