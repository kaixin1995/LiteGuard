use super::auth_handlers::{
    json_with_request_id, request_id_from_headers, require_session, require_session_write,
    V2ApiError,
};
use super::auth_repo::AuditLogEntry;
use super::auth_v2::effective_client_ip;
use super::v2_repo::{
    query_params_nonempty, EventGroupTriageInput, EventGroupsFilter, EventReviewV2Input,
    EventsV2Filter,
};
use super::{invalidate_summary_cache, AppState, PanelRole, PanelStreamEvent};
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;

#[derive(Debug, Deserialize)]
pub(super) struct OverviewQuery {
    range: Option<String>,
    node_id: Option<String>,
    group_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(super) struct NodesV2Query {
    q: Option<String>,
    status: Option<String>,
    group_id: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub(super) struct UpdateNodeMetaRequest {
    display_name: Option<String>,
    group_id: Option<Option<String>>,
    tags: Option<Vec<String>>,
    archived: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct DecommissionNodeRequest {
    #[serde(default = "default_true_flag")]
    revoke_credentials: bool,
    #[serde(default)]
    reason: String,
}

fn default_true_flag() -> bool {
    true
}

#[derive(Debug, Deserialize)]
pub(super) struct CreateGroupRequest {
    name: String,
    #[serde(default)]
    description: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct EventsV2Query {
    target_type: Option<String>,
    node_id: Option<String>,
    severity: Option<String>,
    category: Option<String>,
    status: Option<String>,
    q: Option<String>,
    from: Option<String>,
    to: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub(super) struct EventDetailQuery {
    target_type: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(super) struct EventReviewV2Request {
    #[serde(default = "default_finding_target")]
    target_type: String,
    state: String,
    #[serde(default)]
    reason: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct EventGroupsV2Query {
    node_id: Option<String>,
    severity: Option<String>,
    category: Option<String>,
    hint: Option<String>,
    group_by: Option<String>,
    q: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(super) struct EventGroupTriageRequest {
    node_id: Option<String>,
    rule_id: String,
    subject: Option<String>,
    state: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    remember_rule: bool,
    #[serde(default)]
    all_nodes: bool,
    #[serde(default)]
    match_all_subjects: bool,
}

#[derive(Debug, Deserialize)]
pub(super) struct EventBulkTriageItem {
    node_id: Option<String>,
    rule_id: String,
    subject: Option<String>,
    #[serde(default)]
    all_nodes: bool,
    #[serde(default)]
    match_all_subjects: bool,
}

#[derive(Debug, Deserialize)]
pub(super) struct EventBulkTriageRequest {
    items: Vec<EventBulkTriageItem>,
    state: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    remember_rule: bool,
}

fn default_finding_target() -> String {
    "finding".to_string()
}

#[derive(Debug, Deserialize)]
pub(super) struct BansV2Query {
    node_id: Option<String>,
    status: Option<String>,
    q: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub(super) struct CreateWhitelistRequest {
    cidr: String,
    #[serde(default = "default_global_scope")]
    scope: String,
    #[serde(default)]
    target_id: String,
    #[serde(default)]
    reason: String,
    expires_at: Option<String>,
}

fn default_global_scope() -> String {
    "global".to_string()
}

#[derive(Debug, Deserialize)]
pub(super) struct HostSummaryQuery {
    #[serde(default = "default_ssh_section")]
    section: String,
    node_id: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
}

fn default_ssh_section() -> String {
    "ssh".to_string()
}

#[derive(Debug, Deserialize)]
pub(super) struct ChecksV2Query {
    node_id: Option<String>,
    status: Option<String>,
    severity: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
}

pub(super) fn csv_escape(cell: &str) -> String {
    let clean = cell.replace('\0', "");
    let trimmed = clean.trim_start_matches([' ', '\t', '\r', '\n']);
    let mut neutralized = if trimmed.starts_with(['=', '+', '-', '@']) {
        format!("'{clean}")
    } else {
        clean
    };
    for ch in ['=', '+', '-', '@'] {
        if neutralized.contains(&format!("\n{ch}")) {
            neutralized = neutralized.replace(&format!("\n{ch}"), &format!("\n'{ch}"));
        }
        if neutralized.contains(&format!("\r{ch}")) {
            neutralized = neutralized.replace(&format!("\r{ch}"), &format!("\r'{ch}"));
        }
    }
    if neutralized.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", neutralized.replace('"', "\"\""))
    } else {
        neutralized
    }
}

pub(super) async fn healthz() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

pub(super) async fn overview_v2(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<OverviewQuery>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) = require_session(&state, &headers, &request_id).await?;
    let allowed = user.allowed_node_list();
    let range = query_params_nonempty(&query.range).unwrap_or("24h");
    let display_timezone = state
        .repo
        .get_display_timezone(&state.default_timezone)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    let in_grace = crate::liveness_v2::is_in_boot_or_unseal_grace(&state, chrono::Utc::now());
    let data = state
        .repo
        .overview_v2(
            range,
            query_params_nonempty(&query.node_id),
            query_params_nonempty(&query.group_id),
            allowed.as_deref(),
            &display_timezone,
            &state.default_timezone,
            in_grace,
        )
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    Ok(json_with_request_id(&request_id, data))
}

pub(super) fn compare_semver(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    fn parse(v: &str) -> Option<(u64, u64, u64)> {
        let core = v.trim().trim_start_matches(['v', 'V']).split(['-', '+']).next()?;
        let mut parts = core.split('.');
        let major = parts.next()?.parse::<u64>().ok()?;
        let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
        let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
        Some((major, minor, patch))
    }
    Some(parse(a)?.cmp(&parse(b)?))
}

pub(super) fn is_agent_upgrade_available(
    agent_ver: &str,
    binary_sha256: &str,
    latest_ver: &str,
    latest_sha: &str,
) -> bool {
    match compare_semver(latest_ver, agent_ver) {
        Some(std::cmp::Ordering::Less) => false, // Never offer a downgrade when node is already newer
        Some(std::cmp::Ordering::Greater) => true,
        Some(std::cmp::Ordering::Equal) => {
            !binary_sha256.is_empty() && !binary_sha256.eq_ignore_ascii_case(latest_sha)
        }
        None => {
            if !binary_sha256.is_empty() {
                !binary_sha256.eq_ignore_ascii_case(latest_sha)
            } else {
                agent_ver != latest_ver
            }
        }
    }
}

fn enrich_node_upgrade_status(
    node_val: &mut Value,
    latest_by_arch: &std::collections::BTreeMap<String, (String, String, i64)>,
) {
    let Some(obj) = node_val.as_object_mut() else {
        return;
    };
    let raw_arch = obj
        .get("os_info")
        .and_then(|o| o.get("arch"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let arch = match raw_arch.to_ascii_lowercase().as_str() {
        "x86_64" | "amd64" => "x86_64".to_string(),
        "aarch64" | "arm64" => "aarch64".to_string(),
        other => other.to_string(),
    };
    let binary_sha256 = obj
        .get("os_info")
        .and_then(|o| o.get("binary_sha256"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let self_upgrade_writable = obj
        .get("os_info")
        .and_then(|o| o.get("self_upgrade_writable"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let agent_ver = obj
        .get("agent_version")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();

    obj.insert("arch".to_string(), json!(arch));
    obj.insert("binary_sha256".to_string(), json!(binary_sha256));
    obj.insert(
        "self_upgrade_writable".to_string(),
        json!(self_upgrade_writable),
    );

    if let Some((latest_ver, latest_sha, _size)) = latest_by_arch.get(&arch) {
        let upgrade_available =
            is_agent_upgrade_available(&agent_ver, &binary_sha256, latest_ver, latest_sha);
        obj.insert("latest_agent_version".to_string(), json!(latest_ver));
        obj.insert("latest_agent_sha256".to_string(), json!(latest_sha));
        obj.insert("upgrade_available".to_string(), json!(upgrade_available));
    } else {
        obj.insert("latest_agent_version".to_string(), Value::Null);
        obj.insert("latest_agent_sha256".to_string(), Value::Null);
        obj.insert("upgrade_available".to_string(), json!(false));
    }
}

pub(super) async fn nodes_v2_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<NodesV2Query>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) = require_session(&state, &headers, &request_id).await?;
    let allowed = user.allowed_node_list();
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0);
    let in_grace = crate::liveness_v2::is_in_boot_or_unseal_grace(&state, chrono::Utc::now());
    let (mut items, total) = state
        .repo
        .nodes_v2_list(
            query_params_nonempty(&query.q),
            query_params_nonempty(&query.status),
            query_params_nonempty(&query.group_id),
            allowed.as_deref(),
            limit,
            offset,
            in_grace,
        )
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    if let Ok(conn) = state.repo.connection.lock() {
        let latest_by_arch =
            super::releases_v2::active_agent_release_map(&conn, &state.agent_releases_dir);
        for item in &mut items {
            enrich_node_upgrade_status(item, &latest_by_arch);
        }
    }
    Ok(json_with_request_id(
        &request_id,
        json!({ "items": items, "total": total, "limit": limit, "offset": offset }),
    ))
}

pub(super) async fn node_v2_detail(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) = require_session(&state, &headers, &request_id).await?;
    let allowed = user.allowed_node_list();
    let in_grace = crate::liveness_v2::is_in_boot_or_unseal_grace(&state, chrono::Utc::now());
    let mut detail = state
        .repo
        .node_v2_detail(&id, allowed.as_deref(), in_grace)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    if let Ok(conn) = state.repo.connection.lock() {
        let latest_by_arch =
            super::releases_v2::active_agent_release_map(&conn, &state.agent_releases_dir);
        if let Some(node_obj) = detail.get_mut("node") {
            enrich_node_upgrade_status(node_obj, &latest_by_arch);
        }
    }
    Ok(json_with_request_id(&request_id, detail))
}

pub(super) async fn node_v2_update(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<UpdateNodeMetaRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !actor.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可修改节点分组或备注",
            &request_id,
        ));
    }
    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let res = state
        .repo
        .node_v2_update(
            &id,
            body.display_name,
            body.group_id,
            body.tags,
            body.archived,
        )
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&actor.id),
            actor: &actor.username,
            action: "node_updated",
            target_type: "node",
            target_id: res["node_id"].as_str().unwrap_or(&id),
            result: "success",
            detail: json!({}),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;
    invalidate_summary_cache(&state);
    let _ = state.events.send(PanelStreamEvent::refresh_datasets(
        PanelRole::Public,
        vec!["nodes", "summary"],
    ));
    Ok(json_with_request_id(&request_id, res))
}

pub(super) async fn node_v2_decommission(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Option<Json<DecommissionNodeRequest>>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !actor.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可下线节点",
            &request_id,
        ));
    }
    let req = body.map(|b| b.0).unwrap_or_default();
    let res = state
        .repo
        .node_v2_decommission(&id, req.revoke_credentials)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&actor.id),
            actor: &actor.username,
            action: "node_decommissioned",
            target_type: "node",
            target_id: res["node_id"].as_str().unwrap_or(&id),
            result: "success",
            detail: json!({
                "node_name": res["node_name"],
                "revoke_credentials": req.revoke_credentials,
                "reason": req.reason.trim(),
            }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;
    invalidate_summary_cache(&state);
    let _ = state.events.send(PanelStreamEvent::refresh_datasets(
        PanelRole::Public,
        vec!["nodes", "summary", "events"],
    ));
    Ok(json_with_request_id(&request_id, res))
}

pub(super) async fn node_v2_delete(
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
            "仅管理员可彻底删除节点",
            &request_id,
        ));
    }
    let res = state
        .repo
        .node_v2_delete(&id)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&actor.id),
            actor: &actor.username,
            action: "node_deleted",
            target_type: "node",
            target_id: res["node_id"].as_str().unwrap_or(&id),
            result: "success",
            detail: json!({ "node_name": res["node_name"] }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;
    invalidate_summary_cache(&state);
    let _ = state.events.send(PanelStreamEvent::refresh_datasets(
        PanelRole::Public,
        vec!["nodes", "summary", "events"],
    ));
    Ok(json_with_request_id(&request_id, res))
}

pub(super) async fn groups_v2_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) = require_session(&state, &headers, &request_id).await?;
    let allowed = user.allowed_node_list();
    let items = state
        .repo
        .groups_v2_list(allowed.as_deref())
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    Ok(json_with_request_id(&request_id, json!({ "items": items })))
}

pub(super) async fn groups_v2_create(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<CreateGroupRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !actor.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可创建节点分组",
            &request_id,
        ));
    }
    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let group = state
        .repo
        .groups_v2_create(&body.name, &body.description)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&actor.id),
            actor: &actor.username,
            action: "group_created",
            target_type: "node_group",
            target_id: group["id"].as_str().unwrap_or_default(),
            result: "success",
            detail: json!({ "name": &group["name"] }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;
    Ok(json_with_request_id(&request_id, json!({ "group": group })))
}

fn build_events_filter(query: EventsV2Query, default_limit: usize) -> EventsV2Filter {
    EventsV2Filter {
        target_type: query_params_nonempty(&query.target_type)
            .unwrap_or("all")
            .to_string(),
        node_id: query_params_nonempty(&query.node_id).map(str::to_string),
        severity: query_params_nonempty(&query.severity).map(str::to_string),
        category: query_params_nonempty(&query.category).map(str::to_string),
        status: query_params_nonempty(&query.status).map(str::to_string),
        q: query_params_nonempty(&query.q).map(str::to_string),
        from: query_params_nonempty(&query.from).map(str::to_string),
        to: query_params_nonempty(&query.to).map(str::to_string),
        limit: query.limit.unwrap_or(default_limit).clamp(1, 200),
        offset: query.offset.unwrap_or(0),
    }
}

pub(super) async fn events_v2_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<EventsV2Query>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) = require_session(&state, &headers, &request_id).await?;
    let allowed = user.allowed_node_list();
    let filter = build_events_filter(query, 50);
    let (items, total) = state
        .repo
        .events_v2_list(&filter, allowed.as_deref())
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    let json_items: Vec<Value> = items.into_iter().map(|i| i.to_json()).collect();
    Ok(json_with_request_id(
        &request_id,
        json!({
            "items": json_items,
            "total": total,
            "limit": filter.limit,
            "offset": filter.offset,
        }),
    ))
}

pub(super) async fn events_v2_export(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<EventsV2Query>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) = require_session(&state, &headers, &request_id).await?;
    if !user.can_export && user.role != super::auth_v2::UserRole::Admin {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden_export",
            "当前账户未获授权导出安全事件",
            &request_id,
        ));
    }
    let allowed = user.allowed_node_list();
    let mut filter = build_events_filter(query, 200);
    filter.limit = 5000;
    filter.offset = 0;
    let (items, _) = state
        .repo
        .events_v2_list(&filter, allowed.as_deref())
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;

    let mut csv = String::from(
        "\u{FEFF}timestamp,target_type,id,node_name,severity,category,rule_id,status,title,subject,count\n",
    );
    for item in &items {
        let count_str = item.count.to_string();
        let line = [
            item.timestamp.as_str(),
            item.target_type,
            item.id.as_str(),
            item.node_name.as_str(),
            item.severity.as_str(),
            item.category.as_str(),
            item.rule_id.as_str(),
            item.state.as_str(),
            item.title.as_str(),
            item.subject.as_str(),
            count_str.as_str(),
        ]
        .into_iter()
        .map(csv_escape)
        .collect::<Vec<_>>()
        .join(",");
        csv.push_str(&line);
        csv.push('\n');
    }

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&user.id),
            actor: &user.username,
            action: "events_exported",
            target_type: "events",
            target_id: &filter.target_type,
            result: "success",
            detail: json!({ "exported_rows": items.len() }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    let mut response = (StatusCode::OK, csv).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    response.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"liteguard-events.csv\""),
    );
    if let Ok(val) = HeaderValue::from_str(&request_id) {
        response.headers_mut().insert("x-request-id", val);
    }
    Ok(response)
}

pub(super) async fn event_v2_detail(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<EventDetailQuery>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) = require_session(&state, &headers, &request_id).await?;
    let allowed = user.allowed_node_list();
    let detail = state
        .repo
        .event_v2_detail(
            &id,
            query_params_nonempty(&query.target_type),
            allowed.as_deref(),
        )
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    Ok(json_with_request_id(&request_id, detail))
}

pub(super) async fn event_v2_review(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<EventReviewV2Request>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, false).await?;
    if !user.role.can_review() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden_role",
            "只读角色无权复核或更改事件状态",
            &request_id,
        ));
    }
    let allowed = user.allowed_node_list();
    let review = state
        .repo
        .event_v2_review(
            EventReviewV2Input {
                target_type_str: &body.target_type,
                target_id: &id,
                state: &body.state,
                reason: &body.reason,
                reviewer_user_id: Some(&user.id),
                reviewer_name: &user.username,
            },
            allowed.as_deref(),
        )
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&user.id),
            actor: &user.username,
            action: "event_reviewed",
            target_type: review["target_type"].as_str().unwrap_or("finding"),
            target_id: &id,
            result: "success",
            detail: json!({ "state": &review["state"], "reason": &review["reason"] }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    invalidate_summary_cache(&state);
    let _ = state.events.send(PanelStreamEvent::refresh_datasets(
        PanelRole::Public,
        vec![
            "summary",
            "trends",
            "findings",
            "incidents",
            "baseline_drifts",
        ],
    ));
    Ok(json_with_request_id(
        &request_id,
        json!({ "ok": true, "review": review }),
    ))
}

pub(super) async fn events_v2_groups(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<EventGroupsV2Query>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) = require_session(&state, &headers, &request_id).await?;
    let allowed = user.allowed_node_list();
    let filter = EventGroupsFilter {
        node_id: query_params_nonempty(&query.node_id).map(|s| s.to_string()),
        severity: query_params_nonempty(&query.severity).map(|s| s.to_string()),
        category: query_params_nonempty(&query.category).map(|s| s.to_string()),
        hint: query_params_nonempty(&query.hint).map(|s| s.to_string()),
        group_by: query
            .group_by
            .as_deref()
            .unwrap_or("node_rule_subject")
            .to_string(),
        q: query_params_nonempty(&query.q).map(|s| s.to_string()),
    };
    let data = state
        .repo
        .events_v2_groups(&filter, allowed.as_deref())
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    Ok(json_with_request_id(&request_id, data))
}

pub(super) async fn events_v2_triage_group(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<EventGroupTriageRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, false).await?;
    if !user.role.can_review() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden_role",
            "只读角色无权批量处理安全事件",
            &request_id,
        ));
    }
    let allowed = user.allowed_node_list();
    let result = state
        .repo
        .triage_event_group(
            EventGroupTriageInput {
                node_id: body.node_id.as_deref(),
                rule_id: &body.rule_id,
                subject: body.subject.as_deref(),
                state: &body.state,
                reason: &body.reason,
                remember_rule: body.remember_rule,
                all_nodes: body.all_nodes,
                match_all_subjects: body.match_all_subjects,
                reviewer_user_id: Some(&user.id),
                reviewer_name: &user.username,
            },
            allowed.as_deref(),
        )
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&user.id),
            actor: &user.username,
            action: "event_group_triaged",
            target_type: "rule",
            target_id: &body.rule_id,
            result: "success",
            detail: result.clone(),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    invalidate_summary_cache(&state);
    let _ = state.events.send(PanelStreamEvent::refresh_datasets(
        PanelRole::Public,
        vec![
            "summary",
            "trends",
            "findings",
            "incidents",
            "baseline_drifts",
        ],
    ));
    Ok(json_with_request_id(
        &request_id,
        json!({ "ok": true, "result": result }),
    ))
}

pub(super) async fn events_v2_triage_bulk(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<EventBulkTriageRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, false).await?;
    if !user.role.can_review() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden_role",
            "只读角色无权批量处理安全事件",
            &request_id,
        ));
    }
    if body.items.is_empty() || body.items.len() > 200 {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_bulk_items",
            "单次批量处理分组数量需在 1 至 200 之间",
            &request_id,
        ));
    }
    let allowed = user.allowed_node_list();
    let mut total_updated = 0_u64;
    let mut rules_created = 0_u64;
    for item in &body.items {
        let res = state
            .repo
            .triage_event_group(
                EventGroupTriageInput {
                    node_id: item.node_id.as_deref(),
                    rule_id: &item.rule_id,
                    subject: item.subject.as_deref(),
                    state: &body.state,
                    reason: &body.reason,
                    remember_rule: body.remember_rule,
                    all_nodes: item.all_nodes,
                    match_all_subjects: item.match_all_subjects,
                    reviewer_user_id: Some(&user.id),
                    reviewer_name: &user.username,
                },
                allowed.as_deref(),
            )
            .await
            .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
        total_updated += res["updated_count"].as_u64().unwrap_or(0);
        if res["suppression_id"].is_string() {
            rules_created += 1;
        }
    }

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&user.id),
            actor: &user.username,
            action: "event_groups_bulk_triaged",
            target_type: "events",
            target_id: "bulk",
            result: "success",
            detail: json!({
                "group_count": body.items.len(),
                "updated_count": total_updated,
                "rules_created": rules_created,
                "state": body.state,
                "remember_rule": body.remember_rule,
            }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    invalidate_summary_cache(&state);
    let _ = state.events.send(PanelStreamEvent::refresh_datasets(
        PanelRole::Public,
        vec![
            "summary",
            "trends",
            "findings",
            "incidents",
            "baseline_drifts",
        ],
    ));
    Ok(json_with_request_id(
        &request_id,
        json!({
            "ok": true,
            "group_count": body.items.len(),
            "updated_count": total_updated,
            "rules_created": rules_created,
        }),
    ))
}

pub(super) async fn events_v2_suppressions_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) = require_session(&state, &headers, &request_id).await?;
    let allowed = user.allowed_node_list();
    let items = state
        .repo
        .list_review_suppressions(allowed.as_deref())
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    Ok(json_with_request_id(
        &request_id,
        json!({ "items": items, "total": items.len() }),
    ))
}

pub(super) async fn events_v2_suppression_delete(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, false).await?;
    if !user.role.can_review() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden_role",
            "只读角色无权删除静默规则",
            &request_id,
        ));
    }
    let allowed = user.allowed_node_list();
    let deleted = state
        .repo
        .delete_review_suppression(&id, allowed.as_deref())
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&user.id),
            actor: &user.username,
            action: "event_suppression_deleted",
            target_type: "review_suppression",
            target_id: &id,
            result: "success",
            detail: deleted.clone(),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;
    Ok(json_with_request_id(&request_id, deleted))
}

pub(super) async fn bans_v2_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<BansV2Query>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) = require_session(&state, &headers, &request_id).await?;
    let allowed = user.allowed_node_list();
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0);
    let (items, total) = state
        .repo
        .bans_v2_list(
            query_params_nonempty(&query.node_id),
            query_params_nonempty(&query.status),
            query_params_nonempty(&query.q),
            allowed.as_deref(),
            limit,
            offset,
        )
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    Ok(json_with_request_id(
        &request_id,
        json!({ "items": items, "total": total, "limit": limit, "offset": offset }),
    ))
}

pub(super) async fn whitelist_v2_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) = require_session(&state, &headers, &request_id).await?;
    let allowed = user.allowed_node_list();
    let items = state
        .repo
        .whitelist_v2_list(allowed.as_deref())
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    Ok(json_with_request_id(&request_id, json!({ "items": items })))
}

pub(super) async fn whitelist_v2_create(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<CreateWhitelistRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !actor.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可修改中心白名单",
            &request_id,
        ));
    }
    let res = state
        .repo
        .whitelist_v2_create(
            &body.cidr,
            &body.scope,
            &body.target_id,
            &body.reason,
            body.expires_at.as_deref(),
            &actor.username,
        )
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&actor.id),
            actor: &actor.username,
            action: "whitelist_created",
            target_type: "whitelist",
            target_id: res["entry"]["id"].as_str().unwrap_or_default(),
            result: "success",
            detail: json!({
                "cidr": &res["entry"]["cidr"],
                "scope": &res["entry"]["scope"],
                "conflicting_active_bans": &res["conflicting_active_bans"],
            }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;
    Ok(json_with_request_id(&request_id, res))
}

pub(super) async fn whitelist_v2_delete(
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
            "仅管理员可删除白名单条目",
            &request_id,
        ));
    }
    let deleted = state
        .repo
        .whitelist_v2_delete(&id)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    if !deleted {
        return Err(V2ApiError::new(
            StatusCode::NOT_FOUND,
            "whitelist_not_found",
            "白名单条目不存在",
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
            action: "whitelist_deleted",
            target_type: "whitelist",
            target_id: &id,
            result: "success",
            detail: json!({}),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;
    Ok(json_with_request_id(&request_id, json!({ "ok": true })))
}

pub(super) async fn host_v2_summary(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HostSummaryQuery>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) = require_session(&state, &headers, &request_id).await?;
    let allowed = user.allowed_node_list();
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0);
    let data = state
        .repo
        .host_v2_summary(
            &query.section,
            query_params_nonempty(&query.node_id),
            allowed.as_deref(),
            limit,
            offset,
        )
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    Ok(json_with_request_id(&request_id, data))
}

pub(super) async fn checks_v2_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ChecksV2Query>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) = require_session(&state, &headers, &request_id).await?;
    let allowed = user.allowed_node_list();
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0);
    let data = state
        .repo
        .checks_v2_list(
            query_params_nonempty(&query.node_id),
            query_params_nonempty(&query.status),
            query_params_nonempty(&query.severity),
            allowed.as_deref(),
            limit,
            offset,
        )
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    Ok(json_with_request_id(&request_id, data))
}

pub(super) async fn system_health_v2(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) = require_session(&state, &headers, &request_id).await?;
    if !user.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "系统健康与容量详情仅管理员可查看",
            &request_id,
        ));
    }
    let in_grace = crate::liveness_v2::is_in_boot_or_unseal_grace(&state, chrono::Utc::now());
    let data = state
        .repo
        .system_health_v2(!state.allow_insecure_http, in_grace)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    Ok(json_with_request_id(&request_id, data))
}

#[derive(Debug, Deserialize)]
pub(super) struct UpdateSystemSettingsRequest {
    display_timezone: String,
}

fn serialize_system_settings(display_timezone: &str, default_timezone: &str) -> Value {
    json!({
        "display_timezone": display_timezone,
        "default_timezone": default_timezone,
        "timezone_options": crate::timezone::timezone_options_json(),
        "server_time": chrono::Utc::now().to_rfc3339(),
    })
}

pub(super) async fn system_settings_get(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (_user, _) = require_session(&state, &headers, &request_id).await?;
    let display_timezone = state
        .repo
        .get_display_timezone(&state.default_timezone)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
    Ok(json_with_request_id(
        &request_id,
        serialize_system_settings(&display_timezone, &state.default_timezone),
    ))
}

pub(super) async fn system_settings_update(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<UpdateSystemSettingsRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, false).await?;
    if !actor.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可修改系统参数",
            &request_id,
        ));
    }
    let updated_tz = state
        .repo
        .set_display_timezone(&body.display_timezone)
        .await
        .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&actor.id),
            actor: &actor.username,
            action: "system_settings_updated",
            target_type: "system_settings",
            target_id: crate::timezone::SETTING_KEY_DISPLAY_TIMEZONE,
            result: "success",
            detail: json!({ "display_timezone": &updated_tz }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    invalidate_summary_cache(&state);
    let _ = state.events.send(PanelStreamEvent::refresh_datasets(
        PanelRole::Public,
        vec!["summary", "trends"],
    ));

    Ok(json_with_request_id(
        &request_id,
        serialize_system_settings(&updated_tz, &state.default_timezone),
    ))
}

#[derive(Debug, Deserialize)]
pub(super) struct UpdateRetentionPolicyRequest {
    auto_enabled: Option<bool>,
    heartbeats_days: Option<i64>,
    resolved_events_days: Option<i64>,
    commands_and_ai_days: Option<i64>,
    audit_days: Option<i64>,
}

pub(super) async fn system_retention_get(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) = require_session(&state, &headers, &request_id).await?;
    if !actor.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可查看数据清理策略",
            &request_id,
        ));
    }
    let payload = {
        let conn = state.repo.connection.lock().map_err(|_| {
            V2ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_lock_error",
                "数据库连接锁异常",
                &request_id,
            )
        })?;
        crate::backup::build_retention_status_json(&conn, &state.agent_releases_dir)
    };
    Ok(json_with_request_id(&request_id, payload))
}

pub(super) async fn system_retention_update(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<UpdateRetentionPolicyRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, false).await?;
    if !actor.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可修改数据清理策略",
            &request_id,
        ));
    }

    let (saved, payload) = {
        let conn = state.repo.connection.lock().map_err(|_| {
            V2ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_lock_error",
                "数据库连接锁异常",
                &request_id,
            )
        })?;
        let current = crate::backup::load_retention_policy(&conn);
        let next = crate::backup::PanelRetentionPolicy {
            auto_enabled: body.auto_enabled.unwrap_or(current.auto_enabled),
            heartbeats_days: body.heartbeats_days.unwrap_or(current.heartbeats_days),
            resolved_events_days: body
                .resolved_events_days
                .unwrap_or(current.resolved_events_days),
            commands_and_ai_days: body
                .commands_and_ai_days
                .unwrap_or(current.commands_and_ai_days),
            audit_days: body.audit_days.unwrap_or(current.audit_days),
        };
        let saved = crate::backup::save_retention_policy(&conn, next).map_err(|e| {
            V2ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "retention_save_failed",
                format!("保存清理策略失败: {e}"),
                &request_id,
            )
        })?;
        let status = crate::backup::build_retention_status_json(&conn, &state.agent_releases_dir);
        (saved, status)
    };

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&actor.id),
            actor: &actor.username,
            action: "retention_policy_updated",
            target_type: "system_settings",
            target_id: "retention_policy",
            result: "success",
            detail: json!(saved),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    Ok(json_with_request_id(&request_id, payload))
}

pub(super) async fn system_retention_run(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, false).await?;
    if !actor.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可执行数据清理",
            &request_id,
        ));
    }

    let (report, status_payload) = {
        let conn = state.repo.connection.lock().map_err(|_| {
            V2ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_lock_error",
                "数据库连接锁异常",
                &request_id,
            )
        })?;
        let policy = crate::backup::load_retention_policy(&conn);
        let report = crate::backup::run_panel_retention_cleanup(&conn, &policy, "manual", true)
            .map_err(|e| {
                V2ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "retention_cleanup_failed",
                    format!("执行数据清理失败: {e}"),
                    &request_id,
                )
            })?;
        let status = crate::backup::build_retention_status_json(&conn, &state.agent_releases_dir);
        (report, status)
    };
    sentinel_core::mem_tune::trim_heap_to_os();

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&actor.id),
            actor: &actor.username,
            action: "retention_cleanup_executed",
            target_type: "system_settings",
            target_id: "retention_policy",
            result: "success",
            detail: json!({
                "total_deleted": report.total_deleted,
                "heartbeats_deleted": report.heartbeats_deleted,
                "findings_deleted": report.findings_deleted,
                "commands_deleted": report.commands_deleted,
                "ai_records_deleted": report.ai_records_deleted,
                "audit_logs_deleted": report.audit_logs_deleted,
                "vacuumed": report.vacuumed,
                "db_bytes_before": report.db_bytes_before,
                "db_bytes_after": report.db_bytes_after,
            }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    invalidate_summary_cache(&state);
    let _ = state.events.send(PanelStreamEvent::refresh_datasets(
        PanelRole::Public,
        vec!["summary", "events"],
    ));

    Ok(json_with_request_id(
        &request_id,
        json!({
            "report": report,
            "retention": status_payload,
        }),
    ))
}
