use super::auth_handlers::{
    json_with_request_id, request_id_from_headers, require_session, require_session_write,
    V2ApiError,
};
use super::auth_repo::AuditLogEntry;
use super::auth_v2::effective_client_ip;
use super::fleet_v2::verify_v2_agent_request;
use super::intel_v2::validate_intel_or_ai_url_and_resolve;
use super::policy_v2::{
    ensure_control_signing_key, issue_signed_node_command, IssueSignedCommandInput,
};
use super::v2_repo::{EventReviewV2Input, EventsV2Filter};
use super::{invalidate_summary_cache, sqlite_lock_error, AppState, PanelRole, PanelStreamEvent};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::Response;
use axum::Json;
use chrono::Utc;
use reqwest::redirect::Policy;
use rusqlite::{params, Connection, OptionalExtension};
use sentinel_core::knowledge_pack::{
    builtin_knowledge_rules, default_priority_for_source, glob_match_pattern,
    is_forbidden_quarantine_path, sign_knowledge_pack_ed25519, simhash_hamming_distance,
    validate_knowledge_rule, verify_knowledge_pack_ed25519, KnowledgeMatchSpec, KnowledgePack,
    KnowledgeRule, SignedKnowledgePackEnvelope, DEFAULT_AUTO_QUARANTINE_THRESHOLD,
    KNOWLEDGE_PACK_SCHEMA_VERSION, PRIORITY_HUMAN_LOCKED, PRIORITY_REMOTE_FEED,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration as StdDuration;
use uuid::Uuid;

const SETTING_KB_PACK_VERSION: &str = "kb_pack_version";
const SETTING_KB_AUTO_QUARANTINE_ENABLED: &str = "kb_auto_quarantine_enabled";
const SETTING_KB_AUTO_QUARANTINE_THRESHOLD: &str = "kb_auto_quarantine_threshold";
const SETTING_KB_OFFLINE_RESOLVED_TOTAL: &str = "kb_offline_resolved_total";
const MAX_REMOTE_KB_FEED_BYTES: usize = 2 * 1024 * 1024;
const MAX_RULES_PER_REMOTE_FEED: usize = 500;
const NON_HUMAN_BENIGN_DNA_VETO_SCORE: i64 = 45;

#[derive(Debug, Deserialize)]
pub(super) struct AgentKnowledgePackSyncRequest {
    #[serde(default)]
    current_version: u64,
}

#[derive(Debug, Deserialize)]
pub(super) struct CreateOrUpdateRuleRequest {
    #[serde(default)]
    id: String,
    title: String,
    #[serde(default = "default_kind_script_dna")]
    kind: String,
    #[serde(default)]
    #[allow(dead_code)]
    source: String,
    verdict: String,
    action: String,
    #[serde(default = "default_confidence_95")]
    confidence: u8,
    #[serde(default)]
    #[allow(dead_code)]
    priority: Option<i32>,
    #[serde(default)]
    scope_node_id: String,
    #[serde(default)]
    match_spec: KnowledgeMatchSpec,
    #[serde(default)]
    explanation_zh: String,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    #[allow(dead_code)]
    override_lock: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub(super) struct UpdateKbSettingsRequest {
    auto_quarantine_enabled: bool,
    #[serde(default = "default_threshold_95")]
    auto_quarantine_threshold: u8,
}

#[derive(Debug, Deserialize)]
pub(super) struct HumanCorrectRequest {
    #[serde(default)]
    event_id: String,
    #[serde(default = "default_target_finding")]
    target_type: String,
    #[serde(default)]
    node_id: String,
    #[serde(default)]
    rule_id: String,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    sha256: String,
    #[serde(default)]
    simhash: String,
    /// "benign" | "malicious"
    verdict: String,
    #[serde(default)]
    scope_all_nodes: bool,
    #[serde(default)]
    note: String,
    #[serde(default)]
    restore_quarantine_entry_id: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct QuarantineRestoreRequest {
    node_id: String,
    entry_id: String,
    #[serde(default)]
    sha256: String,
    #[serde(default)]
    original_path: String,
    #[serde(default = "default_true")]
    trust_as_benign: bool,
    #[serde(default)]
    overwrite: bool,
    #[serde(default)]
    note: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct CreateRemoteFeedRequest {
    name: String,
    url: String,
    #[serde(default)]
    public_key_hex: String,
    #[serde(default)]
    allow_private_network: bool,
    #[serde(default = "default_true")]
    enabled: bool,
}

#[derive(Debug, Deserialize)]
struct GenericRulesWrapper {
    #[serde(default)]
    pack_version: u64,
    #[serde(default)]
    rules: Vec<KnowledgeRule>,
}

fn default_kind_script_dna() -> String {
    "script_dna".to_string()
}
fn default_confidence_95() -> u8 {
    95
}
fn default_threshold_95() -> u8 {
    DEFAULT_AUTO_QUARANTINE_THRESHOLD
}
fn default_target_finding() -> String {
    "finding".to_string()
}
fn default_true() -> bool {
    true
}

/// Idempotently seed & upgrade official built-in knowledge rules without ever overwriting
/// `human_locked` entries or flipping an operator's `enabled` toggle.
pub(super) fn ensure_builtin_knowledge_seeded(conn: &Connection) -> Result<usize, rusqlite::Error> {
    let now = Utc::now().to_rfc3339();
    let had_pack_version: bool = conn
        .query_row(
            "SELECT COUNT(1) FROM panel_settings WHERE key = ?1",
            params![SETTING_KB_PACK_VERSION],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0)
        > 0;

    let mut changed_builtin_rules = 0usize;
    for rule in builtin_knowledge_rules() {
        let match_json = serde_json::to_string(&rule.match_spec).unwrap_or_else(|_| "{}".to_string());
        let existing_spec: Option<(String, String, i64)> = conn
            .query_row(
                "SELECT source, match_spec_json, override_lock FROM security_knowledge_rules WHERE id = ?1",
                params![rule.id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        match existing_spec {
            None => {
                conn.execute(
                    "INSERT INTO security_knowledge_rules
                       (id, title, kind, source, verdict, action, confidence, priority, scope_node_id,
                        match_spec_json, explanation_zh, enabled, override_lock, hit_count,
                        created_by, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 0, 0, ?13, ?14, ?14)",
                    params![
                        rule.id,
                        rule.title,
                        rule.kind,
                        rule.source,
                        rule.verdict,
                        rule.action,
                        i64::from(rule.confidence),
                        rule.priority,
                        rule.scope_node_id,
                        match_json,
                        rule.explanation_zh,
                        if rule.enabled { 1 } else { 0 },
                        rule.created_by,
                        now,
                    ],
                )?;
                changed_builtin_rules += 1;
            }
            Some((src, old_spec, lock)) if src == "builtin" && lock == 0 && old_spec != match_json => {
                conn.execute(
                    "UPDATE security_knowledge_rules
                     SET title = ?1, kind = ?2, verdict = ?3, action = ?4, confidence = ?5,
                         match_spec_json = ?6, explanation_zh = ?7, updated_at = ?8
                     WHERE id = ?9 AND source = 'builtin' AND override_lock = 0",
                    params![
                        rule.title,
                        rule.kind,
                        rule.verdict,
                        rule.action,
                        i64::from(rule.confidence),
                        match_json,
                        rule.explanation_zh,
                        now,
                        rule.id,
                    ],
                )?;
                changed_builtin_rules += 1;
            }
            _ => {}
        }
    }

    conn.execute(
        "INSERT OR IGNORE INTO panel_settings (key, value, updated_at) VALUES (?1, '1', ?2)",
        params![SETTING_KB_PACK_VERSION, now],
    )?;
    conn.execute(
        "INSERT OR IGNORE INTO panel_settings (key, value, updated_at) VALUES (?1, 'true', ?2)",
        params![SETTING_KB_AUTO_QUARANTINE_ENABLED, now],
    )?;
    conn.execute(
        "INSERT OR IGNORE INTO panel_settings (key, value, updated_at) VALUES (?1, ?2, ?3)",
        params![
            SETTING_KB_AUTO_QUARANTINE_THRESHOLD,
            DEFAULT_AUTO_QUARANTINE_THRESHOLD.to_string(),
            now
        ],
    )?;
    conn.execute(
        "INSERT OR IGNORE INTO panel_settings (key, value, updated_at) VALUES (?1, '0', ?2)",
        params![SETTING_KB_OFFLINE_RESOLVED_TOTAL, now],
    )?;

    // If an existing DB had built-in rules upgraded on Panel binary upgrade, bump pack version once so Agents pull the update!
    if had_pack_version && changed_builtin_rules > 0 {
        let _ = bump_kb_pack_version(conn);
    }
    Ok(changed_builtin_rules)
}

pub(super) fn read_kb_settings(conn: &Connection) -> (u64, bool, u8, u64) {
    let read_key = |key: &str| -> Option<String> {
        conn.query_row(
            "SELECT value FROM panel_settings WHERE key = ?1",
            params![key],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten()
    };
    let pack_version = read_key(SETTING_KB_PACK_VERSION)
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(1)
        .max(1);
    let auto_quarantine_enabled = read_key(SETTING_KB_AUTO_QUARANTINE_ENABLED)
        .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "false" | "0" | "off"))
        .unwrap_or(true);
    let auto_quarantine_threshold = read_key(SETTING_KB_AUTO_QUARANTINE_THRESHOLD)
        .and_then(|v| v.trim().parse::<u8>().ok())
        .unwrap_or(DEFAULT_AUTO_QUARANTINE_THRESHOLD)
        .clamp(90, 100);
    let offline_resolved_total = read_key(SETTING_KB_OFFLINE_RESOLVED_TOTAL)
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0);
    (
        pack_version,
        auto_quarantine_enabled,
        auto_quarantine_threshold,
        offline_resolved_total,
    )
}

pub(super) fn bump_kb_pack_version(conn: &Connection) -> Result<u64, rusqlite::Error> {
    let (cur, _, _, _) = read_kb_settings(conn);
    let next = cur.saturating_add(1);
    let now = Utc::now().to_rfc3339();
    conn.execute(
        "INSERT INTO panel_settings (key, value, updated_at) VALUES (?1, ?2, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        params![SETTING_KB_PACK_VERSION, next.to_string(), now],
    )?;
    Ok(next)
}

fn increment_offline_resolved_counter(conn: &Connection, delta: u64) {
    if delta == 0 {
        return;
    }
    let (_, _, _, cur) = read_kb_settings(conn);
    let next = cur.saturating_add(delta);
    let now = Utc::now().to_rfc3339();
    let _ = conn.execute(
        "INSERT INTO panel_settings (key, value, updated_at) VALUES (?1, ?2, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        params![SETTING_KB_OFFLINE_RESOLVED_TOTAL, next.to_string(), now],
    );
}

fn load_knowledge_rules_from_db(
    conn: &Connection,
    node_scope: Option<&str>,
    enabled_only: bool,
) -> Result<Vec<(KnowledgeRule, i64)>, rusqlite::Error> {
    let sql = if enabled_only {
        "SELECT id, title, kind, source, verdict, action, confidence, priority, scope_node_id,
                match_spec_json, explanation_zh, enabled, override_lock, hit_count, created_by, updated_at
         FROM security_knowledge_rules
         WHERE enabled = 1
         ORDER BY priority DESC, override_lock DESC, confidence DESC, updated_at DESC"
    } else {
        "SELECT id, title, kind, source, verdict, action, confidence, priority, scope_node_id,
                match_spec_json, explanation_zh, enabled, override_lock, hit_count, created_by, updated_at
         FROM security_knowledge_rules
         ORDER BY priority DESC, override_lock DESC, confidence DESC, updated_at DESC"
    };
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map([], |r| {
        let match_json: String = r.get(9)?;
        let match_spec: KnowledgeMatchSpec = serde_json::from_str(&match_json).unwrap_or_default();
        let conf_i64: i64 = r.get(6)?;
        let rule = KnowledgeRule {
            id: r.get(0)?,
            title: r.get(1)?,
            kind: r.get(2)?,
            source: r.get(3)?,
            verdict: r.get(4)?,
            action: r.get(5)?,
            confidence: conf_i64.clamp(0, 100) as u8,
            priority: r.get(7)?,
            scope_node_id: r.get(8)?,
            match_spec,
            explanation_zh: r.get(10)?,
            enabled: r.get::<_, i64>(11)? != 0,
            override_lock: r.get::<_, i64>(12)? != 0,
            created_by: r.get(14)?,
            updated_at: r.get(15)?,
        };
        let hit_count: i64 = r.get(13)?;
        Ok((rule, hit_count))
    })?;
    let mut out = Vec::new();
    for item in rows {
        let (rule, hits) = item?;
        if let Some(target_node) = node_scope {
            if !rule.scope_node_id.trim().is_empty() && rule.scope_node_id.trim() != target_node {
                continue;
            }
        }
        out.push((rule, hits));
    }
    Ok(out)
}

fn upsert_non_human_knowledge_rule_no_bump(
    conn: &Connection,
    mut rule: KnowledgeRule,
) -> Result<(bool, String), String> {
    if !matches!(
        rule.source.as_str(),
        "ai_distilled" | "remote_feed" | "fleet_consensus"
    ) {
        return Err("AI/remote sources cannot forge human_locked or builtin rules".to_string());
    }
    rule.override_lock = false;
    rule.priority = default_priority_for_source(&rule.source);
    validate_knowledge_rule(&rule)?;

    let existing_meta: Option<(String, i64, i64)> = conn
        .query_row(
            "SELECT source, override_lock, enabled FROM security_knowledge_rules WHERE id = ?1",
            params![rule.id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    let existed = existing_meta.is_some();
    if let Some((src, lock, enabled)) = existing_meta {
        if lock != 0 || src == "human_locked" {
            return Err(format!(
                "规则 '{}' 已被人工纠偏锁定，AI 或远程情报无权覆盖",
                rule.id
            ));
        }
        if src == "builtin" {
            return Err(format!(
                "规则 '{}' 属于官方内置基线，AI 或远程情报无权覆盖",
                rule.id
            ));
        }
        if enabled == 0 {
            return Err(format!(
                "规则 '{}' 已被管理员人工停用，AI 或远程情报无权重新启用",
                rule.id
            ));
        }
    }

    let now = Utc::now().to_rfc3339();
    let match_json = serde_json::to_string(&rule.match_spec).map_err(|e| e.to_string())?;
    conn.execute(
        "INSERT INTO security_knowledge_rules
           (id, title, kind, source, verdict, action, confidence, priority, scope_node_id,
            match_spec_json, explanation_zh, enabled, override_lock, hit_count,
            created_by, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 0, 0, ?13, ?14, ?14)
         ON CONFLICT(id) DO UPDATE SET
           title = excluded.title,
           kind = excluded.kind,
           source = excluded.source,
           verdict = excluded.verdict,
           action = excluded.action,
           confidence = excluded.confidence,
           priority = excluded.priority,
           scope_node_id = excluded.scope_node_id,
           match_spec_json = excluded.match_spec_json,
           explanation_zh = excluded.explanation_zh,
           updated_at = excluded.updated_at",
        params![
            rule.id,
            rule.title,
            rule.kind,
            rule.source,
            rule.verdict,
            rule.action,
            i64::from(rule.confidence),
            rule.priority,
            rule.scope_node_id,
            match_json,
            rule.explanation_zh,
            if rule.enabled { 1 } else { 0 },
            rule.created_by,
            now,
        ],
    )
    .map_err(|e| e.to_string())?;
    Ok((!existed, rule.id))
}

/// Insert or update an AI-distilled or feed-imported rule while strictly respecting human/builtin locks.
pub(super) fn upsert_non_human_knowledge_rule(
    conn: &Connection,
    rule: KnowledgeRule,
) -> Result<(bool, u64, String), String> {
    let (created, rid) = upsert_non_human_knowledge_rule_no_bump(conn, rule)?;
    let new_ver = bump_kb_pack_version(conn).map_err(|e| e.to_string())?;
    Ok((created, new_ver, rid))
}

pub(super) fn build_signed_knowledge_pack_for_node(
    state: &AppState,
    node_id: &str,
) -> Result<SignedKnowledgePackEnvelope, String> {
    let (pack_version, auto_q_enabled, auto_q_threshold, rules) = {
        let conn = state.repo.connection.lock().map_err(|e| e.to_string())?;
        let (ver, aq_en, aq_th, _) = read_kb_settings(&conn);
        let loaded = load_knowledge_rules_from_db(&conn, Some(node_id), true)
            .map_err(|e| e.to_string())?;
        let rules: Vec<KnowledgeRule> = loaded.into_iter().map(|(r, _)| r).collect();
        (ver, aq_en, aq_th, rules)
    };
    let now = Utc::now();
    let pack = KnowledgePack {
        schema_version: KNOWLEDGE_PACK_SCHEMA_VERSION,
        pack_version,
        pack_label: format!("kb-{}.{:03}", now.format("%Y.%m.%d"), pack_version),
        issued_at: now.to_rfc3339(),
        target_node_id: node_id.to_string(),
        auto_quarantine_enabled: auto_q_enabled,
        auto_quarantine_threshold: auto_q_threshold,
        rules,
    };
    let (pkcs8, _) = ensure_control_signing_key(state)?;
    sign_knowledge_pack_ed25519(&pack, &pkcs8).map_err(|e| e.to_string())
}

/// Agent endpoint: sync latest Ed25519-signed Knowledge Pack (POST with current_version or GET).
pub(super) async fn agent_knowledge_pack_sync(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (node_id, _) = verify_v2_agent_request(
        &state,
        remote_addr.ip(),
        &headers,
        method.as_str(),
        "/api/v2/agent/knowledge-pack",
        &body,
        &request_id,
    )
    .await?;

    let req: AgentKnowledgePackSyncRequest = if body.is_empty() {
        AgentKnowledgePackSyncRequest { current_version: 0 }
    } else {
        serde_json::from_slice(&body).unwrap_or(AgentKnowledgePackSyncRequest { current_version: 0 })
    };

    let current_ver = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        read_kb_settings(&conn).0
    };

    if req.current_version >= current_ver && current_ver > 0 {
        return Ok(json_with_request_id(
            &request_id,
            json!({
                "unchanged": true,
                "pack_version": current_ver,
            }),
        ));
    }

    let envelope = build_signed_knowledge_pack_for_node(&state, &node_id).map_err(|e| {
        V2ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "knowledge_pack_sign_failed",
            e,
            &request_id,
        )
    })?;
    Ok(json_with_request_id(
        &request_id,
        json!({
            "unchanged": false,
            "pack_version": envelope.pack.pack_version,
            "envelope": envelope,
        }),
    ))
}

/// 100% Offline Panel Knowledge Engine sweep (zero external LLM calls):
/// Strictly respects `allowed_nodes` and optional `node_filter` for RBAC isolation.
pub(super) async fn run_offline_knowledge_sweep(
    state: &AppState,
    allowed_nodes: Option<&[String]>,
    node_filter: Option<&str>,
) -> Result<Value, String> {
    let (pack_version, rules) = {
        let conn = state.repo.connection.lock().map_err(|e| e.to_string())?;
        let (ver, _, _, _) = read_kb_settings(&conn);
        let rules = load_knowledge_rules_from_db(&conn, None, true).map_err(|e| e.to_string())?;
        (ver, rules)
    };

    let (items, _) = state
        .repo
        .events_v2_list(
            &EventsV2Filter {
                target_type: "all".to_string(),
                node_id: node_filter
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
                severity: None,
                category: None,
                status: Some("needs_review".to_string()),
                q: None,
                from: None,
                to: None,
                limit: 200,
                offset: 0,
            },
            allowed_nodes,
        )
        .await
        .map_err(|e| e.detail)?;

    let mut scanned = 0u64;
    let mut auto_resolved_benign = 0u64;
    let mut matched_malicious = 0u64;
    let mut rule_hits: BTreeMap<String, i64> = BTreeMap::new();

    for ev in &items {
        scanned += 1;
        let id = ev.id.as_str();
        let target_type = ev.target_type;
        let node_id = ev.node_id.as_str();
        let rule_id = ev.rule_id.as_str();
        let subject = ev.subject.as_str();
        let evidence = &ev.evidence;
        if id.is_empty() || rule_id.is_empty() {
            continue;
        }
        // Never auto-suppress multi-event incidents offline (could contain CHAIN-001 in payload rules).
        if target_type == "incident" {
            continue;
        }

        let dna_score_opt = extract_evidence_str(evidence, "script_dna_score")
            .and_then(|s| s.parse::<i64>().ok());

        let mut matched: Option<&KnowledgeRule> = None;
        for (kb_rule, _) in &rules {
            if !kb_rule.scope_node_id.trim().is_empty() && kb_rule.scope_node_id.trim() != node_id {
                continue;
            }
            if !kb_rule_matches_panel_event(kb_rule, rule_id, subject, evidence) {
                continue;
            }
            if (kb_rule.verdict == "benign" || kb_rule.action == "suppress_noise")
                && !kb_rule.override_lock
            {
                // Anti-bypass: if file-backed rule lacks Script DNA evidence (e.g. legacy agent / baseline_drift)
                // or has DNA malicious score >= 45, refuse non-human benign auto-archive!
                let is_file_sensitive_rule = matches!(
                    rule_id.to_ascii_uppercase().as_str(),
                    "PERSIST-001" | "FILE-002" | "FILE-003" | "FILE-004"
                );
                if dna_score_opt.is_some_and(|s| s >= NON_HUMAN_BENIGN_DNA_VETO_SCORE) {
                    continue;
                }
                if is_file_sensitive_rule && dna_score_opt.is_none() {
                    continue;
                }
            }
            matched = Some(kb_rule);
            break;
        }

        if let Some(kb_rule) = matched {
            if kb_rule.verdict == "benign"
                && kb_rule.action == "suppress_noise"
                && kb_rule.confidence >= 90
                && !rule_id.eq_ignore_ascii_case("CHAIN-001")
            {
                let reason = format!(
                    "[自学习引擎离线闭环 · {} ({}%)] {}",
                    kb_rule.id,
                    kb_rule.confidence,
                    if kb_rule.explanation_zh.trim().is_empty() {
                        &kb_rule.title
                    } else {
                        &kb_rule.explanation_zh
                    }
                );
                if state
                    .repo
                    .event_v2_review(
                        EventReviewV2Input {
                            target_type_str: target_type,
                            target_id: id,
                            state: "accepted",
                            reason: &reason,
                            reviewer_user_id: None,
                            reviewer_name: "local-engine",
                        },
                        allowed_nodes,
                    )
                    .await
                    .is_ok()
                {
                    auto_resolved_benign += 1;
                    *rule_hits.entry(kb_rule.id.clone()).or_insert(0) += 1;
                }
            } else if kb_rule.verdict == "malicious" {
                matched_malicious += 1;
                *rule_hits.entry(kb_rule.id.clone()).or_insert(0) += 1;
            }
        }
    }

    if auto_resolved_benign > 0 || !rule_hits.is_empty() {
        if let Ok(conn) = state.repo.connection.lock() {
            for (rid, delta) in &rule_hits {
                let _ = conn.execute(
                    "UPDATE security_knowledge_rules SET hit_count = hit_count + ?1 WHERE id = ?2",
                    params![delta, rid],
                );
            }
            increment_offline_resolved_counter(&conn, auto_resolved_benign);
        }
    }

    if auto_resolved_benign > 0 {
        invalidate_summary_cache(state);
        let _ = state.events.send(PanelStreamEvent::refresh_datasets(
            PanelRole::Public,
            vec!["summary", "findings", "baseline_drifts"],
        ));
    }

    Ok(json!({
        "scanned": scanned,
        "auto_resolved_benign": auto_resolved_benign,
        "matched_malicious": matched_malicious,
        "pack_version": pack_version,
    }))
}

fn extract_evidence_str<'a>(evidence: &'a Value, key: &str) -> Option<&'a str> {
    if let Some(arr) = evidence.as_array() {
        for item in arr {
            if item["key"]
                .as_str()
                .is_some_and(|k| k.eq_ignore_ascii_case(key))
            {
                if let Some(v) = item["value"].as_str() {
                    return Some(v);
                }
            }
        }
    } else if let Some(obj) = evidence.as_object() {
        for (k, v) in obj {
            if k.eq_ignore_ascii_case(key) {
                if let Some(s) = v.as_str() {
                    return Some(s);
                }
            }
        }
    }
    None
}

fn kb_rule_matches_panel_event(
    rule: &KnowledgeRule,
    event_rule_id: &str,
    subject: &str,
    evidence: &Value,
) -> bool {
    let spec = &rule.match_spec;

    if let Some(rid) = spec
        .rule_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "*")
    {
        if !event_rule_id.eq_ignore_ascii_case(rid) {
            return false;
        }
    }

    if let Some(sha) = spec
        .sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let ev_sha = extract_evidence_str(evidence, "script_dna_sha256")
            .or_else(|| extract_evidence_str(evidence, "sha256"))
            .or_else(|| extract_evidence_str(evidence, "quarantine_sha256"));
        if !ev_sha.is_some_and(|s| s.eq_ignore_ascii_case(sha)) {
            return false;
        }
    }

    if let Some(sh) = spec
        .simhash
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let Some(ev_sh) = extract_evidence_str(evidence, "script_dna_simhash") else {
            return false;
        };
        let max_dist = u32::from(spec.max_hamming_distance.unwrap_or(6));
        match simhash_hamming_distance(sh, ev_sh) {
            Some(d) if d <= max_dist => {}
            _ => return false,
        }
    }

    let path_candidate = extract_evidence_str(evidence, "path")
        .or_else(|| extract_evidence_str(evidence, "file_path"))
        .unwrap_or(subject);

    if let Some(pg) = spec
        .path_glob
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !(glob_match_pattern(pg, path_candidate) || glob_match_pattern(pg, subject)) {
            return false;
        }
    }

    if let Some(sub) = spec
        .subject_contains
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let sub_lower = sub.to_ascii_lowercase();
        let ev_text = evidence.to_string().to_ascii_lowercase();
        if !subject.to_ascii_lowercase().contains(&sub_lower)
            && !path_candidate.to_ascii_lowercase().contains(&sub_lower)
            && !ev_text.contains(&sub_lower)
        {
            return false;
        }
    }

    if let Some(min_e) = spec.min_entropy_x100 {
        let Some(ent_str) = extract_evidence_str(evidence, "script_dna_entropy") else {
            return false;
        };
        let Ok(ent_f) = ent_str.trim().parse::<f64>() else {
            return false;
        };
        if (ent_f * 100.0).round() < f64::from(min_e) {
            return false;
        }
    }

    if let Some(proc_pat) = spec
        .process_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let p_lower = proc_pat.to_ascii_lowercase();
        let proc_val = extract_evidence_str(evidence, "process")
            .or_else(|| extract_evidence_str(evidence, "process_name"))
            .or_else(|| extract_evidence_str(evidence, "comm"))
            .or_else(|| extract_evidence_str(evidence, "exe"))
            .or_else(|| extract_evidence_str(evidence, "exe_path"));
        let Some(pv) = proc_val else {
            return false;
        };
        if !pv.to_ascii_lowercase().contains(&p_lower) {
            return false;
        }
    }

    if !spec.content_tokens_all.is_empty() || !spec.content_tokens_any.is_empty() {
        let ev_text = format!(
            "{}\n{}",
            subject.to_ascii_lowercase(),
            evidence.to_string().to_ascii_lowercase()
        );
        for tok in &spec.content_tokens_all {
            let t = tok.trim().to_ascii_lowercase();
            if !t.is_empty() && !ev_text.contains(&t) {
                return false;
            }
        }
        if !spec.content_tokens_any.is_empty()
            && !spec.content_tokens_any.iter().any(|tok| {
                let t = tok.trim().to_ascii_lowercase();
                !t.is_empty() && ev_text.contains(&t)
            })
        {
            return false;
        }
    }

    if let Some(ip_pat) = spec
        .remote_ip
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let hit = ["source_ip", "remote_ip", "dst_ip", "ip"]
            .iter()
            .filter_map(|k| extract_evidence_str(evidence, k))
            .any(|v| v.trim().eq_ignore_ascii_case(ip_pat));
        if !hit {
            return false;
        }
    }

    true
}

/// Overview API for Frontend Security Brain tab (strictly node-scoped for restricted users).
pub(super) async fn knowledge_overview_get(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) = require_session(&state, &headers, &request_id).await?;
    let (_, signer_pub_hex) = ensure_control_signing_key(&state).map_err(|e| {
        V2ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "control_key_error",
            e,
            &request_id,
        )
    })?;

    let payload = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let (pack_version, auto_q_enabled, auto_q_threshold, offline_resolved_total) =
            read_kb_settings(&conn);
        let rules_with_hits = load_knowledge_rules_from_db(&conn, None, false)
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;

        let mut count_human = 0usize;
        let mut count_builtin = 0usize;
        let mut count_remote = 0usize;
        let mut count_ai = 0usize;
        let mut count_enabled = 0usize;
        let rules_json: Vec<Value> = rules_with_hits
            .iter()
            .filter(|(r, _)| r.scope_node_id.trim().is_empty() || user.allows_node(r.scope_node_id.trim()))
            .map(|(r, hits)| {
                if r.enabled {
                    count_enabled += 1;
                }
                match r.source.as_str() {
                    "human_locked" => count_human += 1,
                    "builtin" => count_builtin += 1,
                    "remote_feed" => count_remote += 1,
                    "ai_distilled" => count_ai += 1,
                    _ => {}
                }
                json!({
                    "id": r.id,
                    "title": r.title,
                    "kind": r.kind,
                    "source": r.source,
                    "verdict": r.verdict,
                    "action": r.action,
                    "confidence": r.confidence,
                    "priority": r.priority,
                    "scope_node_id": r.scope_node_id,
                    "match_spec": r.match_spec,
                    "explanation_zh": r.explanation_zh,
                    "enabled": r.enabled,
                    "override_lock": r.override_lock,
                    "hit_count": hits,
                    "created_by": r.created_by,
                    "updated_at": r.updated_at,
                })
            })
            .collect();

        // Fleet KB sync status & Quarantine Vault entries from active authorized nodes
        let mut nodes_sync = Vec::new();
        let mut quarantine_entries = Vec::new();
        let mut active_quarantined_total = 0u64;
        let mut agent_benign_suppressed_total = 0u64;
        let mut agent_quarantined_total = 0u64;
        let mut agent_dna_analyzed_total = 0u64;

        let mut node_stmt = conn
            .prepare(
                "SELECT n.node_id, COALESCE(NULLIF(m.display_name, ''), n.node_name),
                        n.agent_version, n.last_seen_at, COALESCE(m.status, 'active'),
                        COALESCE(m.capabilities_json, '{}')
                 FROM nodes n
                 LEFT JOIN node_meta m ON m.node_id = n.node_id
                 WHERE COALESCE(m.status, 'active') NOT IN ('archived', 'revoked')
                 ORDER BY LOWER(COALESCE(NULLIF(m.display_name, ''), n.node_name)) ASC",
            )
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let node_rows = node_stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                ))
            })
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;

        let now = Utc::now();
        for row in node_rows {
            let (nid, nname, agent_ver, last_seen, _st, caps_str) =
                row.map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
            if !user.allows_node(&nid) {
                continue;
            }
            let in_grace = crate::liveness_v2::is_in_boot_or_unseal_grace(&state, now);
            let liveness_policy = crate::liveness_v2::load_liveness_policy(&conn);
            let last_seen_val = json!(last_seen);
            let status = crate::liveness_v2::classify_node_liveness_status(
                &nname,
                &agent_ver,
                Some(&last_seen_val),
                now,
                &liveness_policy,
                in_grace,
            );
            let caps: Value = serde_json::from_str(&caps_str).unwrap_or_else(|_| json!({}));
            let lb = &caps["local_brain"];
            let node_pack_ver = lb["pack_version"].as_u64().unwrap_or(0);
            let stats = &lb["stats"];
            agent_benign_suppressed_total += stats["benign_suppressed"].as_u64().unwrap_or(0);
            agent_quarantined_total += stats["malicious_quarantined"].as_u64().unwrap_or(0);
            agent_dna_analyzed_total += stats["dna_analyzed_files"].as_u64().unwrap_or(0);

            nodes_sync.push(json!({
                "node_id": nid,
                "node_name": nname,
                "status": status,
                "agent_version": agent_ver,
                "pack_version": node_pack_ver,
                "pack_label": lb["pack_label"].as_str().unwrap_or(""),
                "rules_count": lb["rules_count"].as_u64().unwrap_or(0),
                "auto_quarantine_enabled": lb["auto_quarantine_enabled"].as_bool().unwrap_or(false),
                "auto_quarantine_threshold": lb["auto_quarantine_threshold"].as_u64().unwrap_or(95),
                "synced_at": lb["synced_at"],
                "last_error": lb["last_error"].as_str().unwrap_or(""),
                "up_to_date": node_pack_ver >= pack_version && pack_version > 0,
                "stats": stats,
            }));

            let q = &caps["quarantine"];
            active_quarantined_total += q["active_count"].as_u64().unwrap_or(0);
            if let Some(entries) = q["entries"].as_array() {
                for entry in entries {
                    let mut item = entry.clone();
                    if let Some(obj) = item.as_object_mut() {
                        obj.insert("node_id".to_string(), json!(nid));
                        obj.insert("node_name".to_string(), json!(nname));
                    }
                    quarantine_entries.push(item);
                }
            }
        }

        // Remote signed feeds (Admin only — avoids leaking internal URLs/errors to non-admins)
        let feeds: Vec<Value> = if user.role.can_manage_users() {
            let mut feed_stmt = conn
                .prepare(
                    "SELECT id, name, url, public_key_hex, allow_private_network, enabled,
                            last_pack_version, last_synced_at, last_status, last_error,
                            rules_imported, created_at, updated_at
                     FROM knowledge_remote_feeds
                     ORDER BY created_at DESC",
                )
                .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
            let rows: Vec<Value> = feed_stmt
                .query_map([], |r| {
                    Ok(json!({
                        "id": r.get::<_, String>(0)?,
                        "name": r.get::<_, String>(1)?,
                        "url": r.get::<_, String>(2)?,
                        "public_key_hex": r.get::<_, String>(3)?,
                        "allow_private_network": r.get::<_, i64>(4)? != 0,
                        "enabled": r.get::<_, i64>(5)? != 0,
                        "last_pack_version": r.get::<_, i64>(6)?,
                        "last_synced_at": r.get::<_, String>(7)?,
                        "last_status": r.get::<_, String>(8)?,
                        "last_error": r.get::<_, String>(9)?,
                        "rules_imported": r.get::<_, i64>(10)?,
                        "created_at": r.get::<_, String>(11)?,
                        "updated_at": r.get::<_, String>(12)?,
                    }))
                })
                .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?
                .filter_map(Result::ok)
                .collect();
            rows
        } else {
            Vec::new()
        };

        // Recent human corrections (filtered to actor's authorized nodes)
        let mut corr_stmt = conn
            .prepare(
                "SELECT id, event_id, node_id, rule_id, subject, previous_verdict, human_verdict,
                        created_kb_rule_id, superseded_rule_ids_json, restored_quarantine_id,
                        note, actor, created_at
                 FROM human_correction_log
                 ORDER BY created_at DESC LIMIT 60",
            )
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let recent_corrections: Vec<Value> = corr_stmt
            .query_map([], |r| {
                let sup_str: String = r.get(8)?;
                let sup: Value = serde_json::from_str(&sup_str).unwrap_or_else(|_| json!([]));
                let corr_node_id: String = r.get(2)?;
                Ok((
                    corr_node_id.clone(),
                    json!({
                        "id": r.get::<_, String>(0)?,
                        "event_id": r.get::<_, String>(1)?,
                        "node_id": corr_node_id,
                        "rule_id": r.get::<_, String>(3)?,
                        "subject": r.get::<_, String>(4)?,
                        "previous_verdict": r.get::<_, String>(5)?,
                        "human_verdict": r.get::<_, String>(6)?,
                        "created_kb_rule_id": r.get::<_, String>(7)?,
                        "superseded_rule_ids": sup,
                        "restored_quarantine_id": r.get::<_, String>(9)?,
                        "note": r.get::<_, String>(10)?,
                        "actor": r.get::<_, String>(11)?,
                        "created_at": r.get::<_, String>(12)?,
                    }),
                ))
            })
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?
            .filter_map(Result::ok)
            .filter(|(nid, _)| {
                if nid.trim().is_empty() {
                    user.allowed_node_list().is_none()
                } else {
                    user.allows_node(nid.trim())
                }
            })
            .take(30)
            .map(|(_, v)| v)
            .collect();

        let pack_label = format!("kb-{}.{:03}", now.format("%Y.%m.%d"), pack_version);
        let synced_nodes = nodes_sync
            .iter()
            .filter(|n| n["up_to_date"].as_bool() == Some(true))
            .count();

        json!({
            "pack_version": pack_version,
            "pack_label": pack_label,
            "signer_public_key_hex": signer_pub_hex,
            "auto_quarantine_enabled": auto_q_enabled,
            "auto_quarantine_threshold": auto_q_threshold,
            "counts": {
                "total": rules_json.len(),
                "enabled": count_enabled,
                "human_locked": count_human,
                "builtin": count_builtin,
                "remote_feed": count_remote,
                "ai_distilled": count_ai,
                "synced_nodes": synced_nodes,
                "total_nodes": nodes_sync.len(),
                "active_quarantined": active_quarantined_total,
            },
            "offline_metrics": {
                "panel_offline_resolved_total": offline_resolved_total,
                "agent_benign_suppressed_total": agent_benign_suppressed_total,
                "agent_quarantined_total": agent_quarantined_total,
                "agent_dna_analyzed_total": agent_dna_analyzed_total,
            },
            "nodes_sync": nodes_sync,
            "quarantine_entries": quarantine_entries,
            "rules": rules_json,
            "feeds": feeds,
            "recent_corrections": recent_corrections,
        })
    };

    Ok(json_with_request_id(&request_id, payload))
}

pub(super) async fn knowledge_settings_update(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<UpdateKbSettingsRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !user.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可修改全网自动隔离策略与阈值",
            &request_id,
        ));
    }
    let threshold = body.auto_quarantine_threshold.clamp(90, 100);
    let now = Utc::now().to_rfc3339();
    let new_ver = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        conn.execute(
            "INSERT INTO panel_settings (key, value, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            params![
                SETTING_KB_AUTO_QUARANTINE_ENABLED,
                if body.auto_quarantine_enabled { "true" } else { "false" },
                now
            ],
        )
        .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        conn.execute(
            "INSERT INTO panel_settings (key, value, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            params![SETTING_KB_AUTO_QUARANTINE_THRESHOLD, threshold.to_string(), now],
        )
        .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        bump_kb_pack_version(&conn)
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?
    };

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&user.id),
            actor: &user.username,
            action: "knowledge_settings_updated",
            target_type: "knowledge_pack",
            target_id: "settings",
            result: "success",
            detail: json!({
                "auto_quarantine_enabled": body.auto_quarantine_enabled,
                "auto_quarantine_threshold": threshold,
                "pack_version": new_ver,
            }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    Ok(json_with_request_id(
        &request_id,
        json!({
            "ok": true,
            "auto_quarantine_enabled": body.auto_quarantine_enabled,
            "auto_quarantine_threshold": threshold,
            "pack_version": new_ver,
        }),
    ))
}

pub(super) async fn knowledge_rule_create(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<CreateOrUpdateRuleRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !user.role.can_review() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden_role",
            "只读角色无权创建特征规则",
            &request_id,
        ));
    }
    let scope_clean = body.scope_node_id.trim();
    if scope_clean.is_empty() {
        if user.allowed_node_list().is_some() {
            return Err(V2ApiError::new(
                StatusCode::FORBIDDEN,
                "forbidden_node_scope",
                "受限节点账号无权创建全服范围知识库规则，请先选择授权服务器",
                &request_id,
            ));
        }
    } else if !user.allows_node(scope_clean) {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "node_access_denied",
            "无权为目标节点创建知识库规则",
            &request_id,
        ));
    }

    let id = if body.id.trim().is_empty() {
        format!("human-{}", &Uuid::new_v4().simple().to_string()[..10])
    } else {
        body.id.trim().to_string()
    };
    // Server-derived source, priority & override_lock (never trust client-supplied priority or source=builtin!)
    let source = "human_locked".to_string();
    let priority = PRIORITY_HUMAN_LOCKED;
    let override_lock = true;
    let now = Utc::now().to_rfc3339();
    let rule = KnowledgeRule {
        id: id.clone(),
        title: body.title.trim().to_string(),
        kind: body.kind.trim().to_string(),
        source,
        verdict: body.verdict.trim().to_string(),
        action: body.action.trim().to_string(),
        confidence: body.confidence.min(100),
        priority,
        scope_node_id: scope_clean.to_string(),
        match_spec: body.match_spec,
        explanation_zh: body.explanation_zh.trim().to_string(),
        enabled: body.enabled,
        override_lock,
        created_by: user.username.clone(),
        updated_at: now.clone(),
    };
    if let Err(err) = validate_knowledge_rule(&rule) {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_knowledge_rule",
            err,
            &request_id,
        ));
    }

    let match_json = serde_json::to_string(&rule.match_spec).unwrap_or_else(|_| "{}".to_string());
    let new_ver = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let exists: i64 = conn
            .query_row(
                "SELECT COUNT(1) FROM security_knowledge_rules WHERE id = ?1",
                params![rule.id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if exists > 0 {
            return Err(V2ApiError::new(
                StatusCode::CONFLICT,
                "rule_id_exists",
                format!("规则 ID '{}' 已存在，请更换 ID 或通过编辑接口修改", rule.id),
                &request_id,
            ));
        }
        conn.execute(
            "INSERT INTO security_knowledge_rules
               (id, title, kind, source, verdict, action, confidence, priority, scope_node_id,
                match_spec_json, explanation_zh, enabled, override_lock, hit_count,
                created_by, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 1, 0, ?13, ?14, ?14)",
            params![
                rule.id,
                rule.title,
                rule.kind,
                rule.source,
                rule.verdict,
                rule.action,
                i64::from(rule.confidence),
                rule.priority,
                rule.scope_node_id,
                match_json,
                rule.explanation_zh,
                if rule.enabled { 1 } else { 0 },
                rule.created_by,
                now,
            ],
        )
        .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        bump_kb_pack_version(&conn)
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?
    };

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&user.id),
            actor: &user.username,
            action: "knowledge_rule_saved",
            target_type: "knowledge_rule",
            target_id: &id,
            result: "success",
            detail: json!({ "verdict": rule.verdict, "action": rule.action, "scope_node_id": rule.scope_node_id, "pack_version": new_ver }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    Ok(json_with_request_id(
        &request_id,
        json!({ "ok": true, "rule": rule, "pack_version": new_ver }),
    ))
}

#[derive(Debug, Deserialize)]
pub(super) struct ToggleRuleRequest {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    explanation_zh: Option<String>,
    #[serde(default)]
    override_lock: Option<bool>,
}

pub(super) async fn knowledge_rule_patch(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<ToggleRuleRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !user.role.can_review() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden_role",
            "只读角色无权编辑特征规则",
            &request_id,
        ));
    }
    if let Some(ref title) = body.title {
        let t = title.trim();
        if t.is_empty() || t.chars().count() > 160 {
            return Err(V2ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_rule_title",
                "规则标题需为 1-160 个字符",
                &request_id,
            ));
        }
    }
    let now = Utc::now().to_rfc3339();
    let new_ver = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let existing_scope: Option<String> = conn
            .query_row(
                "SELECT scope_node_id FROM security_knowledge_rules WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let Some(scope) = existing_scope else {
            return Err(V2ApiError::new(
                StatusCode::NOT_FOUND,
                "rule_not_found",
                "未找到指定知识库规则",
                &request_id,
            ));
        };
        if (scope.trim().is_empty() && user.allowed_node_list().is_some())
            || (!scope.trim().is_empty() && !user.allows_node(scope.trim()))
        {
            return Err(V2ApiError::new(
                StatusCode::FORBIDDEN,
                "forbidden_node_scope",
                "无权修改超出授权范围的知识库规则",
                &request_id,
            ));
        }
        if let Some(en) = body.enabled {
            conn.execute(
                "UPDATE security_knowledge_rules SET enabled = ?1, updated_at = ?2 WHERE id = ?3",
                params![if en { 1 } else { 0 }, now, id],
            )
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        }
        if let Some(ref title) = body.title {
            conn.execute(
                "UPDATE security_knowledge_rules SET title = ?1, updated_at = ?2 WHERE id = ?3",
                params![title.trim(), now, id],
            )
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        }
        if let Some(ref expl) = body.explanation_zh {
            conn.execute(
                "UPDATE security_knowledge_rules SET explanation_zh = ?1, updated_at = ?2 WHERE id = ?3",
                params![expl.trim().chars().take(600).collect::<String>(), now, id],
            )
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        }
        if let Some(lock) = body.override_lock {
            conn.execute(
                "UPDATE security_knowledge_rules SET override_lock = ?1, updated_at = ?2 WHERE id = ?3",
                params![if lock { 1 } else { 0 }, now, id],
            )
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        }
        bump_kb_pack_version(&conn)
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?
    };

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&user.id),
            actor: &user.username,
            action: "knowledge_rule_updated",
            target_type: "knowledge_rule",
            target_id: &id,
            result: "success",
            detail: json!({ "enabled": body.enabled, "override_lock": body.override_lock, "pack_version": new_ver }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    Ok(json_with_request_id(
        &request_id,
        json!({ "ok": true, "id": id, "pack_version": new_ver }),
    ))
}

pub(super) async fn knowledge_rule_delete(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !user.role.can_review() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden_role",
            "只读角色无权删除知识库规则",
            &request_id,
        ));
    }
    let new_ver = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let existing_meta: Option<(String, String)> = conn
            .query_row(
                "SELECT scope_node_id, source FROM security_knowledge_rules WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        let Some((scope, source)) = existing_meta else {
            return Err(V2ApiError::new(
                StatusCode::NOT_FOUND,
                "rule_not_found",
                "未找到指定知识库规则",
                &request_id,
            ));
        };
        if source == "builtin" {
            return Err(V2ApiError::new(
                StatusCode::BAD_REQUEST,
                "cannot_delete_builtin",
                "官方内置规则不可删除，如需关闭请点击「停用」",
                &request_id,
            ));
        }
        if (scope.trim().is_empty() && user.allowed_node_list().is_some())
            || (!scope.trim().is_empty() && !user.allows_node(scope.trim()))
        {
            return Err(V2ApiError::new(
                StatusCode::FORBIDDEN,
                "forbidden_node_scope",
                "无权删除超出授权范围的知识库规则",
                &request_id,
            ));
        }
        conn.execute(
            "DELETE FROM security_knowledge_rules WHERE id = ?1",
            params![id],
        )
        .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
        bump_kb_pack_version(&conn)
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?
    };
    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&user.id),
            actor: &user.username,
            action: "knowledge_rule_deleted",
            target_type: "knowledge_rule",
            target_id: &id,
            result: "success",
            detail: json!({ "pack_version": new_ver }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;
    Ok(json_with_request_id(
        &request_id,
        json!({ "ok": true, "deleted": id, "pack_version": new_ver }),
    ))
}

fn clean_subject_for_path_glob(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_paren = trimmed
        .split_once(" (")
        .map(|(h, _)| h.trim())
        .unwrap_or(trimmed);
    let cleaned = if let Some((h, tail)) = without_paren.rsplit_once(':') {
        if !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()) && h.starts_with('/') {
            h
        } else {
            without_paren
        }
    } else {
        without_paren
    };
    // Escape glob metacharacters so literal brackets/wildcards in filenames match safely.
    sentinel_core::knowledge_pack::escape_glob_literal(cleaned)
}

/// Human authority override & correction endpoint:
/// Writes a priority=100 `human_locked` rule, disables conflicting AI/consensus rules within authorized scope,
/// resolves the event, optionally dispatches lossless quarantine restore, and pushes a new Knowledge Pack version.
pub(super) async fn knowledge_human_correct(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<HumanCorrectRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, session) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !user.role.can_review() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden_role",
            "只读角色无权执行人工纠偏",
            &request_id,
        ));
    }

    let human_verdict = body.verdict.trim().to_ascii_lowercase();
    if !matches!(human_verdict.as_str(), "benign" | "malicious") {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_verdict",
            "verdict 必须为 benign 或 malicious",
            &request_id,
        ));
    }

    let mut node_id = body.node_id.trim().to_string();
    let mut rule_id = body.rule_id.trim().to_string();
    let mut subject = body.subject.trim().to_string();
    let mut sha256 = body.sha256.trim().to_ascii_lowercase();
    let mut simhash = body.simhash.trim().to_ascii_lowercase();
    let mut quarantine_id = body.restore_quarantine_entry_id.trim().to_string();
    let mut previous_verdict = String::new();
    let mut resolved_target_type = body.target_type.trim().to_string();

    if !sha256.is_empty() && (sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit())) {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_sha256",
            "sha256 必须为 64 位十六进制摘要",
            &request_id,
        ));
    }
    if !simhash.is_empty() && (simhash.len() != 16 || !simhash.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_simhash",
            "simhash 必须为 16 位十六进制指纹",
            &request_id,
        ));
    }

    // Auto-extract context from the referenced event and enforce RBAC (never swallow errors!)
    if !body.event_id.trim().is_empty() {
        let allowed = user.allowed_node_list();
        let hint = Some(resolved_target_type.as_str()).filter(|s| !s.is_empty());
        let detail = state
            .repo
            .event_v2_detail(body.event_id.trim(), hint, allowed.as_deref())
            .await
            .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;
        if let Some(tt) = detail["target_type"].as_str() {
            resolved_target_type = tt.to_string();
        }
        if node_id.is_empty() {
            node_id = detail["node_id"].as_str().unwrap_or("").to_string();
        }
        if rule_id.is_empty() {
            rule_id = detail["rule_id"].as_str().unwrap_or("").to_string();
        }
        if subject.is_empty() {
            subject = detail["subject"].as_str().unwrap_or("").to_string();
        }
        let ev = &detail["evidence"];
        if sha256.is_empty() {
            let candidate = extract_evidence_str(ev, "script_dna_sha256")
                .or_else(|| extract_evidence_str(ev, "quarantine_sha256"))
                .or_else(|| extract_evidence_str(ev, "sha256"))
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if candidate.len() == 64 && candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
                sha256 = candidate;
            }
        }
        if simhash.is_empty() {
            let candidate = extract_evidence_str(ev, "script_dna_simhash")
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if candidate.len() == 16 && candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
                simhash = candidate;
            }
        }
        if quarantine_id.is_empty() {
            quarantine_id = extract_evidence_str(ev, "quarantine_entry_id")
                .unwrap_or("")
                .to_string();
        }
        previous_verdict = extract_evidence_str(ev, "local_brain_verdict")
            .unwrap_or("")
            .to_string();
    }

    // Enforce strict node-scope authorization (restricted operators MUST specify an authorized node_id)
    if user.allowed_node_list().is_some() {
        if node_id.is_empty() || !user.allows_node(&node_id) {
            return Err(V2ApiError::new(
                StatusCode::FORBIDDEN,
                "node_access_denied",
                "受限账号必须针对授权节点执行人工纠偏",
                &request_id,
            ));
        }
    } else if !node_id.is_empty() && !user.allows_node(&node_id) {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "node_access_denied",
            "无权操作目标节点",
            &request_id,
        ));
    }

    let now = Utc::now().to_rfc3339();
    let note_clean = if body.note.trim().is_empty() {
        if human_verdict == "benign" {
            "管理员人工纠偏确认为误报/正常业务，锁定最高优先级信任".to_string()
        } else {
            "管理员人工纠偏确认为恶意风险，锁定最高优先级特征拦截".to_string()
        }
    } else {
        body.note.trim().chars().take(400).collect()
    };

    let mut created_rule_id = String::new();
    let mut rule_skipped_reason = String::new();
    let mut superseded_ids: Vec<String> = Vec::new();
    let mut new_pack_version: u64 = 0;

    let effective_scope_node = if body.scope_all_nodes && user.allowed_node_list().is_none() {
        String::new()
    } else {
        node_id.clone()
    };

    let can_create_kb_rule =
        !(human_verdict == "benign" && rule_id.eq_ignore_ascii_case("CHAIN-001"));
    if can_create_kb_rule && (!sha256.is_empty() || !subject.is_empty()) {
        let mut spec = KnowledgeMatchSpec::default();
        if !rule_id.is_empty() {
            spec.rule_id = Some(rule_id.clone());
        }
        if !sha256.is_empty() {
            spec.sha256 = Some(sha256.clone());
        } else if !subject.is_empty() {
            if subject.starts_with('/') {
                spec.path_glob = Some(clean_subject_for_path_glob(&subject));
            } else {
                spec.subject_contains = Some(subject.clone());
            }
        }
        if human_verdict == "malicious" && !simhash.is_empty() && spec.sha256.is_none() {
            spec.simhash = Some(simhash.clone());
            spec.max_hamming_distance = Some(5);
        }

        let action = if human_verdict == "benign" {
            "suppress_noise".to_string()
        } else if spec.sha256.is_some()
            && !subject.is_empty()
            && !is_forbidden_quarantine_path(&subject)
        {
            "auto_quarantine".to_string()
        } else {
            "escalate_alert".to_string()
        };

        let kind = if spec.sha256.is_some() {
            "ioc_hash"
        } else if human_verdict == "benign" {
            "benign_baseline"
        } else {
            "behavior_pattern"
        };

        let kb_id = format!("human-{}", &Uuid::new_v4().simple().to_string()[..10]);
        let title_subj = if subject.is_empty() {
            format!("SHA256:{}", sha256.chars().take(12).collect::<String>())
        } else {
            subject.chars().take(64).collect::<String>()
        };
        let rule = KnowledgeRule {
            id: kb_id.clone(),
            title: if human_verdict == "benign" {
                format!("人工纠偏信任 · {title_subj}")
            } else {
                format!("人工纠偏拉黑 · {title_subj}")
            },
            kind: kind.to_string(),
            source: "human_locked".to_string(),
            verdict: human_verdict.clone(),
            action,
            confidence: 100,
            priority: PRIORITY_HUMAN_LOCKED,
            scope_node_id: effective_scope_node.clone(),
            match_spec: spec,
            explanation_zh: note_clean.clone(),
            enabled: true,
            override_lock: true,
            created_by: user.username.clone(),
            updated_at: now.clone(),
        };

        match validate_knowledge_rule(&rule) {
            Ok(()) => {
                let match_json =
                    serde_json::to_string(&rule.match_spec).unwrap_or_else(|_| "{}".to_string());
                let conn = state
                    .repo
                    .connection
                    .lock()
                    .map_err(sqlite_lock_error)
                    .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;

                // Disable conflicting lower-priority AI / consensus rules STRICTLY within actor's authorized scope!
                let existing = load_knowledge_rules_from_db(&conn, None, true).unwrap_or_default();
                for (er, _) in existing {
                    if er.override_lock
                        || er.source == "human_locked"
                        || er.verdict == human_verdict
                    {
                        continue;
                    }
                    let in_actor_scope = if er.scope_node_id.trim().is_empty() {
                        user.allowed_node_list().is_none()
                    } else {
                        user.allows_node(er.scope_node_id.trim())
                            && (effective_scope_node.is_empty()
                                || er.scope_node_id.trim() == effective_scope_node)
                    };
                    if !in_actor_scope {
                        continue;
                    }
                    let sha_conflict = !sha256.is_empty()
                        && er
                            .match_spec
                            .sha256
                            .as_deref()
                            .is_some_and(|s| s.eq_ignore_ascii_case(&sha256));
                    let subj_conflict = !subject.is_empty()
                        && (er.match_spec.path_glob.as_deref() == Some(subject.as_str())
                            || er.match_spec.subject_contains.as_deref() == Some(subject.as_str()));
                    if (sha_conflict || subj_conflict)
                        && matches!(er.source.as_str(), "ai_distilled" | "fleet_consensus")
                    {
                        let _ = conn.execute(
                            "UPDATE security_knowledge_rules SET enabled = 0, updated_at = ?1 WHERE id = ?2",
                            params![now, er.id],
                        );
                        superseded_ids.push(er.id);
                    }
                }

                conn.execute(
                    "INSERT INTO security_knowledge_rules
                       (id, title, kind, source, verdict, action, confidence, priority, scope_node_id,
                        match_spec_json, explanation_zh, enabled, override_lock, hit_count,
                        created_by, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 1, 1, 0, ?12, ?13, ?13)",
                    params![
                        rule.id,
                        rule.title,
                        rule.kind,
                        rule.source,
                        rule.verdict,
                        rule.action,
                        i64::from(rule.confidence),
                        rule.priority,
                        rule.scope_node_id,
                        match_json,
                        rule.explanation_zh,
                        rule.created_by,
                        now,
                    ],
                )
                .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
                new_pack_version = bump_kb_pack_version(&conn)
                    .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
                created_rule_id = kb_id;
            }
            Err(err) => {
                rule_skipped_reason = err;
            }
        }
    } else if !can_create_kb_rule {
        rule_skipped_reason =
            "CHAIN-001 属于多阶段入侵关联链，按防投毒底线仅归档本次告警而不写入永久静默规则"
                .to_string();
    }

    let event_review_state = if human_verdict == "benign" {
        "false_positive"
    } else {
        "confirmed"
    };
    if !body.event_id.trim().is_empty() {
        let allowed = user.allowed_node_list();
        let _ = state
            .repo
            .event_v2_review(
                EventReviewV2Input {
                    target_type_str: &resolved_target_type,
                    target_id: body.event_id.trim(),
                    state: event_review_state,
                    reason: &format!("[人工纠偏] {note_clean}"),
                    reviewer_user_id: Some(&user.id),
                    reviewer_name: &user.username,
                },
                allowed.as_deref(),
            )
            .await;
    }

    // Optional: if human marked benign and a quarantine entry exists, dispatch signed lossless restore and surface any error.
    let mut restore_command: Option<Value> = None;
    let mut restore_error = String::new();
    if human_verdict == "benign" && !quarantine_id.is_empty() && !node_id.is_empty() {
        match issue_signed_node_command(IssueSignedCommandInput {
            state: &state,
            actor: &user,
            session: &session,
            remote_ip: remote_addr.ip(),
            headers: &headers,
            node_id: &node_id,
            command_type: "remediate_risk",
            args: json!({
                "action": "restore_quarantined_file",
                "entry_id": quarantine_id,
                "overwrite": false,
            }),
            expires_in_seconds: Some(300),
            idempotency_key: &format!(
                "human-restore-{}",
                &Uuid::new_v4().simple().to_string()[..10]
            ),
            audit_action: "knowledge_human_restore_quarantine",
            request_id: &request_id,
        })
        .await
        {
            Ok(cmd) => restore_command = Some(cmd),
            Err(err) => restore_error = err.message,
        }
    }

    let corr_id = format!("corr-{}", &Uuid::new_v4().simple().to_string()[..12]);
    {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let sup_json = serde_json::to_string(&superseded_ids).unwrap_or_else(|_| "[]".to_string());
        let _ = conn.execute(
            "INSERT INTO human_correction_log
               (id, event_id, node_id, rule_id, subject, previous_verdict, human_verdict,
                created_kb_rule_id, superseded_rule_ids_json, restored_quarantine_id,
                note, actor, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                corr_id,
                body.event_id.trim(),
                node_id,
                rule_id,
                subject,
                previous_verdict,
                human_verdict,
                created_rule_id,
                sup_json,
                if restore_command.is_some() {
                    &quarantine_id
                } else {
                    ""
                },
                note_clean,
                user.username,
                now,
            ],
        );
    }

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&user.id),
            actor: &user.username,
            action: "knowledge_human_corrected",
            target_type: "knowledge_rule",
            target_id: if created_rule_id.is_empty() {
                body.event_id.trim()
            } else {
                &created_rule_id
            },
            result: "success",
            detail: json!({
                "human_verdict": human_verdict,
                "scope_node_id": effective_scope_node,
                "created_kb_rule_id": created_rule_id,
                "superseded_rule_ids": superseded_ids,
                "pack_version": new_pack_version,
                "restore_dispatched": restore_command.is_some(),
                "restore_error": restore_error,
            }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    invalidate_summary_cache(&state);
    let _ = state.events.send(PanelStreamEvent::refresh_datasets(
        PanelRole::Public,
        vec!["summary", "findings", "baseline_drifts"],
    ));

    Ok(json_with_request_id(
        &request_id,
        json!({
            "ok": true,
            "correction_id": corr_id,
            "scope_all_nodes": effective_scope_node.is_empty(),
            "created_kb_rule_id": created_rule_id,
            "rule_skipped_reason": rule_skipped_reason,
            "superseded_rule_ids": superseded_ids,
            "pack_version": new_pack_version,
            "restore_command": restore_command,
            "restore_error": restore_error,
        }),
    ))
}

/// One-click lossless restore of an Agent quarantined file.
/// Dispatches & authorizes the signed remote command FIRST, and ONLY THEN writes the P100 trust rule!
pub(super) async fn knowledge_quarantine_restore(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<QuarantineRestoreRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, session) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !user.role.can_review() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden_role",
            "只读角色无权还原隔离文件",
            &request_id,
        ));
    }
    let target_node_id = body.node_id.trim();
    if target_node_id.is_empty() || !user.allows_node(target_node_id) {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "node_access_denied",
            "无权操作目标节点隔离区",
            &request_id,
        ));
    }

    // 1. Authorize & dispatch the signed remote restore command FIRST (enforces can_block, remote_control_enabled, valid entry_id).
    let command = issue_signed_node_command(IssueSignedCommandInput {
        state: &state,
        actor: &user,
        session: &session,
        remote_ip: remote_addr.ip(),
        headers: &headers,
        node_id: target_node_id,
        command_type: "remediate_risk",
        args: json!({
            "action": "restore_quarantined_file",
            "entry_id": body.entry_id.trim(),
            "overwrite": body.overwrite,
        }),
        expires_in_seconds: Some(300),
        idempotency_key: &format!(
            "q-restore-{}-{}",
            body.entry_id.trim().chars().take(24).collect::<String>(),
            &Uuid::new_v4().simple().to_string()[..8]
        ),
        audit_action: "knowledge_quarantine_restored",
        request_id: &request_id,
    })
    .await?;

    // 2. Only after command succeeds, optionally write P100 human_locked SHA-256 trust rule (scoped safely so nodes never collide).
    let mut created_rule_id = String::new();
    let mut new_pack_version = 0u64;
    let clean_sha = body.sha256.trim().to_ascii_lowercase();
    let trust_scope_node = if user.allowed_node_list().is_some() {
        target_node_id.to_string()
    } else {
        String::new()
    };
    if body.trust_as_benign
        && clean_sha.len() == 64
        && clean_sha.bytes().all(|b| b.is_ascii_hexdigit())
    {
        let now = Utc::now().to_rfc3339();
        let kb_id = if trust_scope_node.is_empty() {
            format!("human-trust-{}", &clean_sha[..12])
        } else {
            let nshort: String = trust_scope_node
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                .take(12)
                .collect();
            format!("human-trust-{nshort}-{}", &clean_sha[..12])
        };
        let label = if body.original_path.trim().is_empty() {
            format!("隔离区还原文件 {}", &clean_sha[..12])
        } else {
            body.original_path.trim().chars().take(80).collect()
        };
        let rule = KnowledgeRule {
            id: kb_id.clone(),
            title: format!("人工还原并信任 · {label}"),
            kind: "ioc_hash".to_string(),
            source: "human_locked".to_string(),
            verdict: "benign".to_string(),
            action: "suppress_noise".to_string(),
            confidence: 100,
            priority: PRIORITY_HUMAN_LOCKED,
            scope_node_id: trust_scope_node.clone(),
            match_spec: KnowledgeMatchSpec {
                sha256: Some(clean_sha.clone()),
                ..Default::default()
            },
            explanation_zh: if body.note.trim().is_empty() {
                "管理员从安全隔离区一键还原该文件并标记为可信，引擎不再重复隔离此哈希。"
                    .to_string()
            } else {
                body.note.trim().chars().take(400).collect()
            },
            enabled: true,
            override_lock: true,
            created_by: user.username.clone(),
            updated_at: now.clone(),
        };
        if validate_knowledge_rule(&rule).is_ok() {
            let match_json =
                serde_json::to_string(&rule.match_spec).unwrap_or_else(|_| "{}".to_string());
            let conn = state
                .repo
                .connection
                .lock()
                .map_err(sqlite_lock_error)
                .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
            conn.execute(
                "INSERT INTO security_knowledge_rules
                   (id, title, kind, source, verdict, action, confidence, priority, scope_node_id,
                    match_spec_json, explanation_zh, enabled, override_lock, hit_count,
                    created_by, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 100, ?7, ?12, ?8, ?9, 1, 1, 0, ?10, ?11, ?11)
                 ON CONFLICT(id) DO UPDATE SET
                   enabled = 1, override_lock = 1, verdict = 'benign', action = 'suppress_noise',
                   priority = excluded.priority, updated_at = excluded.updated_at",
                params![
                    rule.id,
                    rule.title,
                    rule.kind,
                    rule.source,
                    rule.verdict,
                    rule.action,
                    rule.priority,
                    match_json,
                    rule.explanation_zh,
                    rule.created_by,
                    now,
                    rule.scope_node_id,
                ],
            )
            .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
            new_pack_version = bump_kb_pack_version(&conn)
                .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
            created_rule_id = kb_id;
        }
    }

    Ok(json_with_request_id(
        &request_id,
        json!({
            "ok": true,
            "command": command,
            "trusted_rule_id": created_rule_id,
            "pack_version": new_pack_version,
        }),
    ))
}

pub(super) async fn knowledge_offline_sweep_trigger(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !user.role.can_review() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden_role",
            "只读角色无权触发离线知识库自检",
            &request_id,
        ));
    }
    let allowed = user.allowed_node_list();
    let summary = run_offline_knowledge_sweep(&state, allowed.as_deref(), None)
        .await
        .map_err(|e| {
            V2ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "offline_sweep_failed",
                e,
                &request_id,
            )
        })?;
    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&user.id),
            actor: &user.username,
            action: "knowledge_offline_sweep_triggered",
            target_type: "knowledge_pack",
            target_id: "offline_sweep",
            result: "success",
            detail: summary.clone(),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;
    Ok(json_with_request_id(
        &request_id,
        json!({ "ok": true, "summary": summary }),
    ))
}

pub(super) async fn knowledge_feed_create(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<CreateRemoteFeedRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !user.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可配置远程签名特征库订阅源",
            &request_id,
        ));
    }
    let name = body.name.trim();
    let url = body.url.trim();
    if name.is_empty() || name.chars().count() > 80 {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_feed_name",
            "订阅源名称需为 1-80 个字符",
            &request_id,
        ));
    }
    validate_intel_or_ai_url_and_resolve(
        url,
        body.allow_private_network,
        "kb_feed_ssrf_blocked",
        "kb_feed_dns_failed",
    )
    .await
    .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;

    let pub_hex = body.public_key_hex.trim().to_ascii_lowercase();
    if !pub_hex.is_empty()
        && (pub_hex.len() != 64 || !pub_hex.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_public_key",
            "Ed25519 公钥必须为 64 位十六进制字符串（留空表示不强制验签）",
            &request_id,
        ));
    }

    let id = format!("kbfeed-{}", &Uuid::new_v4().simple().to_string()[..10]);
    let now = Utc::now().to_rfc3339();
    {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        conn.execute(
            "INSERT INTO knowledge_remote_feeds
               (id, name, url, public_key_hex, allow_private_network, enabled, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
            params![
                id,
                name,
                url,
                pub_hex,
                if body.allow_private_network { 1 } else { 0 },
                if body.enabled { 1 } else { 0 },
                now,
            ],
        )
        .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?;
    }

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&user.id),
            actor: &user.username,
            action: "knowledge_feed_created",
            target_type: "knowledge_feed",
            target_id: &id,
            result: "success",
            detail: json!({ "name": name, "url": url, "has_ed25519_key": !pub_hex.is_empty() }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    Ok(json_with_request_id(
        &request_id,
        json!({ "ok": true, "id": id, "name": name, "url": url }),
    ))
}

pub(super) async fn knowledge_feed_delete(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !user.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可删除特征库订阅源",
            &request_id,
        ));
    }
    let deleted = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        conn.execute(
            "DELETE FROM knowledge_remote_feeds WHERE id = ?1",
            params![id],
        )
        .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?
    };
    if deleted == 0 {
        return Err(V2ApiError::new(
            StatusCode::NOT_FOUND,
            "feed_not_found",
            "未找到指定订阅源",
            &request_id,
        ));
    }
    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&user.id),
            actor: &user.username,
            action: "knowledge_feed_deleted",
            target_type: "knowledge_feed",
            target_id: &id,
            result: "success",
            detail: json!({}),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;
    Ok(json_with_request_id(&request_id, json!({ "ok": true })))
}

pub(super) async fn knowledge_feed_sync(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !user.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可同步远程特征库",
            &request_id,
        ));
    }

    let (name, url, pub_hex, allow_priv, last_ver): (String, String, String, bool, u64) = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        conn.query_row(
            "SELECT name, url, public_key_hex, allow_private_network, last_pack_version
             FROM knowledge_remote_feeds WHERE id = ?1",
            params![id],
            |r| {
                let lv: i64 = r.get(4)?;
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get::<_, i64>(3)? != 0,
                    lv.max(0) as u64,
                ))
            },
        )
        .optional()
        .map_err(|e| V2ApiError::from_panel_error(e.into(), &request_id))?
        .ok_or_else(|| {
            V2ApiError::new(
                StatusCode::NOT_FOUND,
                "feed_not_found",
                "未找到指定特征库订阅源",
                &request_id,
            )
        })?
    };

    let sync_result =
        fetch_and_import_remote_feed(&state, &id, &name, &url, &pub_hex, allow_priv, last_ver)
            .await;
    let now = Utc::now().to_rfc3339();
    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    match sync_result {
        Ok((imported, rejected, remote_ver, new_pack_ver)) => {
            if let Ok(conn) = state.repo.connection.lock() {
                let clamped_ver = remote_ver.min(i64::MAX as u64) as i64;
                let _ = conn.execute(
                    "UPDATE knowledge_remote_feeds
                     SET last_pack_version = ?1, last_synced_at = ?2, last_status = 'ok',
                         last_error = '', rules_imported = ?3, updated_at = ?2
                     WHERE id = ?4",
                    params![clamped_ver, now, imported as i64, id],
                );
            }
            let _ = state
                .repo
                .append_audit_log(AuditLogEntry {
                    actor_user_id: Some(&user.id),
                    actor: &user.username,
                    action: "knowledge_feed_synced",
                    target_type: "knowledge_feed",
                    target_id: &id,
                    result: "success",
                    detail: json!({
                        "imported": imported,
                        "rejected": rejected,
                        "remote_pack_version": remote_ver,
                        "pack_version": new_pack_ver,
                    }),
                    source_ip: &client_ip,
                    request_id: &request_id,
                })
                .await;
            Ok(json_with_request_id(
                &request_id,
                json!({
                    "ok": true,
                    "imported": imported,
                    "rejected": rejected,
                    "remote_pack_version": remote_ver,
                    "pack_version": new_pack_ver,
                }),
            ))
        }
        Err(err) => {
            if let Ok(conn) = state.repo.connection.lock() {
                let _ = conn.execute(
                    "UPDATE knowledge_remote_feeds
                     SET last_synced_at = ?1, last_status = 'error', last_error = ?2, updated_at = ?1
                     WHERE id = ?3",
                    params![now, err.chars().take(300).collect::<String>(), id],
                );
            }
            let _ = state
                .repo
                .append_audit_log(AuditLogEntry {
                    actor_user_id: Some(&user.id),
                    actor: &user.username,
                    action: "knowledge_feed_synced",
                    target_type: "knowledge_feed",
                    target_id: &id,
                    result: "failed",
                    detail: json!({ "error": err }),
                    source_ip: &client_ip,
                    request_id: &request_id,
                })
                .await;
            Err(V2ApiError::new(
                StatusCode::BAD_GATEWAY,
                "knowledge_feed_sync_failed",
                err,
                &request_id,
            ))
        }
    }
}

async fn fetch_and_import_remote_feed(
    state: &AppState,
    feed_id: &str,
    feed_name: &str,
    url: &str,
    pub_hex: &str,
    allow_private_network: bool,
    last_pack_version: u64,
) -> Result<(usize, usize, u64, u64), String> {
    let (parsed, resolved_addrs) = validate_intel_or_ai_url_and_resolve(
        url,
        allow_private_network,
        "kb_feed_ssrf_blocked",
        "kb_feed_dns_failed",
    )
    .await
    .map_err(|e| format!("URL 校验失败: {}", e.detail))?;

    let host_clean = parsed
        .host_str()
        .unwrap_or("")
        .trim_matches(['[', ']']);
    let mut builder = reqwest::Client::builder()
        .redirect(Policy::none())
        .timeout(StdDuration::from_secs(20))
        .user_agent(format!("liteguard-panel/{}", env!("CARGO_PKG_VERSION")));
    if !host_clean.is_empty()
        && host_clean.parse::<IpAddr>().is_err()
        && !resolved_addrs.is_empty()
    {
        builder = builder.resolve_to_addrs(host_clean, &resolved_addrs);
    }
    let client = builder.build().map_err(|e| e.to_string())?;
    let mut resp = client
        .get(parsed)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|e| format!("拉取远程特征库失败: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("远程特征库返回 HTTP {}", resp.status()));
    }
    if let Some(len) = resp.content_length() {
        if len > MAX_REMOTE_KB_FEED_BYTES as u64 {
            return Err("远程特征库体积超过 2 MiB 上限".to_string());
        }
    }
    // Stream response chunks with a hard 2 MiB memory cap (defends against chunked OOM DoS).
    let mut bytes = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        if bytes.len().saturating_add(chunk.len()) > MAX_REMOTE_KB_FEED_BYTES {
            return Err("远程特征库体积超过 2 MiB 上限".to_string());
        }
        bytes.extend_from_slice(&chunk);
    }

    let (remote_ver, raw_rules): (u64, Vec<KnowledgeRule>) = if !pub_hex.trim().is_empty() {
        let env: SignedKnowledgePackEnvelope = serde_json::from_slice(&bytes)
            .map_err(|e| format!("已配置公钥但远程响应不是有效的 SignedKnowledgePackEnvelope: {e}"))?;
        verify_knowledge_pack_ed25519(&env, pub_hex)
            .map_err(|e| format!("Ed25519 签名校验失败: {e}"))?;
        if env.pack.pack_version > 0 && env.pack.pack_version < last_pack_version {
            return Err(format!(
                "防降级校验拒绝远程特征库：v{} < 已同步版本 v{}",
                env.pack.pack_version, last_pack_version
            ));
        }
        (env.pack.pack_version, env.pack.rules)
    } else if let Ok(env) = serde_json::from_slice::<SignedKnowledgePackEnvelope>(&bytes) {
        (env.pack.pack_version, env.pack.rules)
    } else if let Ok(pack) = serde_json::from_slice::<KnowledgePack>(&bytes) {
        (pack.pack_version, pack.rules)
    } else {
        let wrapped: GenericRulesWrapper = serde_json::from_slice(&bytes)
            .map_err(|e| format!("无法解析远程特征库 JSON: {e}"))?;
        (wrapped.pack_version, wrapped.rules)
    };

    let feed_prefix = format!(
        "feed-{}-",
        feed_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .take(16)
            .collect::<String>()
    );
    let mut imported = 0usize;
    let mut rejected = 0usize;
    let conn = state.repo.connection.lock().map_err(|e| e.to_string())?;
    let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
    for mut rule in raw_rules.into_iter().take(MAX_RULES_PER_REMOTE_FEED) {
        // Unconditionally namespace every imported rule under THIS feed's prefix so Feed B cannot hijack Feed A!
        let base_id = rule
            .id
            .strip_prefix(&feed_prefix)
            .unwrap_or(rule.id.as_str());
        rule.id = format!(
            "{feed_prefix}{}",
            base_id.chars().take(60).collect::<String>()
        );
        rule.source = "remote_feed".to_string();
        rule.priority = PRIORITY_REMOTE_FEED;
        rule.scope_node_id.clear();
        rule.override_lock = false;
        rule.created_by = format!("feed:{feed_name}");
        match upsert_non_human_knowledge_rule_no_bump(&tx, rule) {
            Ok(_) => imported += 1,
            Err(_) => rejected += 1,
        }
    }
    let final_pack_ver = if imported > 0 {
        bump_kb_pack_version(&tx).map_err(|e| e.to_string())?
    } else {
        read_kb_settings(&tx).0
    };
    tx.commit().map_err(|e| e.to_string())?;
    Ok((imported, rejected, remote_ver, final_pack_ver))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;
    use sentinel_core::knowledge_pack::PRIORITY_AI_DISTILLED;

    fn setup_kb_conn() -> Connection {
        let conn = Connection::open_in_memory().expect("in-memory sqlite");
        conn.execute_batch(
            "CREATE TABLE panel_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);
             CREATE TABLE security_knowledge_rules (
               id TEXT PRIMARY KEY,
               title TEXT NOT NULL,
               kind TEXT NOT NULL DEFAULT 'script_dna',
               source TEXT NOT NULL DEFAULT 'builtin',
               verdict TEXT NOT NULL DEFAULT 'malicious',
               action TEXT NOT NULL DEFAULT 'escalate_alert',
               confidence INTEGER NOT NULL DEFAULT 80,
               priority INTEGER NOT NULL DEFAULT 75,
               scope_node_id TEXT NOT NULL DEFAULT '',
               match_spec_json TEXT NOT NULL DEFAULT '{}',
               explanation_zh TEXT NOT NULL DEFAULT '',
               enabled INTEGER NOT NULL DEFAULT 1,
               override_lock INTEGER NOT NULL DEFAULT 0,
               hit_count INTEGER NOT NULL DEFAULT 0,
               created_by TEXT NOT NULL DEFAULT '',
               created_at TEXT NOT NULL,
               updated_at TEXT NOT NULL
             );",
        )
        .expect("schema");
        ensure_builtin_knowledge_seeded(&conn).expect("seed");
        conn
    }

    #[test]
    fn human_locked_builtin_and_disabled_rules_cannot_be_overwritten_by_ai_or_feed() {
        let conn = setup_kb_conn();
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO security_knowledge_rules
               (id, title, kind, source, verdict, action, confidence, priority, scope_node_id,
                match_spec_json, explanation_zh, enabled, override_lock, hit_count,
                created_by, created_at, updated_at)
             VALUES ('rule-locked-1', '人工锁定信任', 'benign_baseline', 'human_locked', 'benign',
                     'suppress_noise', 100, 100, '', '{\"subject_contains\":\"my-app\"}',
                     'human locked', 1, 1, 0, 'admin', ?1, ?1)",
            params![now],
        )
        .expect("insert human locked");

        let ai_attempt = KnowledgeRule {
            id: "rule-locked-1".to_string(),
            title: "AI 尝试改写人工锁定规则".to_string(),
            kind: "behavior_pattern".to_string(),
            source: "ai_distilled".to_string(),
            verdict: "malicious".to_string(),
            action: "escalate_alert".to_string(),
            confidence: 95,
            priority: PRIORITY_AI_DISTILLED,
            scope_node_id: String::new(),
            match_spec: KnowledgeMatchSpec {
                subject_contains: Some("my-app".to_string()),
                ..Default::default()
            },
            explanation_zh: "attempt overwrite".to_string(),
            enabled: true,
            override_lock: false,
            created_by: "ai".to_string(),
            updated_at: now.clone(),
        };
        let err = upsert_non_human_knowledge_rule(&conn, ai_attempt).unwrap_err();
        assert!(err.contains("人工纠偏锁定"), "unexpected error: {err}");

        // Attempt to overwrite builtin rule must fail!
        let builtin_attempt = KnowledgeRule {
            id: "builtin-ws-php-eval-b64".to_string(),
            title: "AI 尝试覆盖内置规则".to_string(),
            kind: "benign_baseline".to_string(),
            source: "ai_distilled".to_string(),
            verdict: "benign".to_string(),
            action: "suppress_noise".to_string(),
            confidence: 95,
            priority: PRIORITY_AI_DISTILLED,
            scope_node_id: String::new(),
            match_spec: KnowledgeMatchSpec {
                subject_contains: Some("eval-override".to_string()),
                ..Default::default()
            },
            explanation_zh: "attempt".to_string(),
            enabled: true,
            override_lock: false,
            created_by: "ai".to_string(),
            updated_at: now.clone(),
        };
        assert!(upsert_non_human_knowledge_rule(&conn, builtin_attempt).is_err());

        // Valid new AI distilled rule succeeds and bumps pack version
        let ai_good = KnowledgeRule {
            id: "ai-new-rule-1".to_string(),
            title: "AI 蒸馏合法业务端口".to_string(),
            kind: "benign_baseline".to_string(),
            source: "ai_distilled".to_string(),
            verdict: "benign".to_string(),
            action: "suppress_noise".to_string(),
            confidence: 94,
            priority: PRIORITY_AI_DISTILLED,
            scope_node_id: String::new(),
            match_spec: KnowledgeMatchSpec {
                rule_id: Some("SERVICE-001".to_string()),
                subject_contains: Some("port:10055".to_string()),
                ..Default::default()
            },
            explanation_zh: "DERP 业务端口".to_string(),
            enabled: true,
            override_lock: false,
            created_by: "ai-butler".to_string(),
            updated_at: now.clone(),
        };
        let (created, new_ver, rid) =
            upsert_non_human_knowledge_rule(&conn, ai_good.clone()).expect("distill good rule");
        assert!(created);
        assert_eq!(rid, "ai-new-rule-1");
        assert_eq!(new_ver, 2);

        // Once human disables an AI rule, AI cannot silently re-enable it!
        conn.execute(
            "UPDATE security_knowledge_rules SET enabled = 0 WHERE id = 'ai-new-rule-1'",
            [],
        )
        .unwrap();
        assert!(upsert_non_human_knowledge_rule(&conn, ai_good).is_err());
    }

    #[test]
    fn panel_event_matching_enforces_process_name_entropy_and_glob() {
        let proc_rule = KnowledgeRule {
            id: "r-proc".to_string(),
            title: "nginx benign".to_string(),
            kind: "benign_baseline".to_string(),
            source: "human_locked".to_string(),
            verdict: "benign".to_string(),
            action: "suppress_noise".to_string(),
            confidence: 96,
            priority: 100,
            scope_node_id: String::new(),
            match_spec: KnowledgeMatchSpec {
                process_name: Some("nginx".to_string()),
                ..Default::default()
            },
            explanation_zh: String::new(),
            enabled: true,
            override_lock: true,
            created_by: "admin".to_string(),
            updated_at: String::new(),
        };
        // Event WITHOUT process evidence MUST NOT match!
        assert!(!kb_rule_matches_panel_event(
            &proc_rule,
            "SSH-003",
            "1.2.3.4",
            &json!([{ "key": "source_ip", "value": "1.2.3.4" }])
        ));
        // Event WITH matching process evidence DOES match!
        assert!(kb_rule_matches_panel_event(
            &proc_rule,
            "PROC-001",
            "/usr/sbin/nginx",
            &json!([{ "key": "process_name", "value": "nginx" }])
        ));

        let rule = KnowledgeRule {
            id: "r1".to_string(),
            title: "test".to_string(),
            kind: "benign_baseline".to_string(),
            source: "builtin".to_string(),
            verdict: "benign".to_string(),
            action: "suppress_noise".to_string(),
            confidence: 96,
            priority: 80,
            scope_node_id: String::new(),
            match_spec: KnowledgeMatchSpec {
                rule_id: Some("PERSIST-001".to_string()),
                path_glob: Some("/etc/bash.bashrc".to_string()),
                content_tokens_all: vec!["liteguard dangerous command guard".to_string()],
                ..Default::default()
            },
            explanation_zh: String::new(),
            enabled: true,
            override_lock: false,
            created_by: "official".to_string(),
            updated_at: String::new(),
        };
        let ev_match = json!([
            { "key": "path", "value": "/etc/bash.bashrc" },
            { "key": "summary", "value": "# LiteGuard Dangerous Command Guard" }
        ]);
        assert!(kb_rule_matches_panel_event(
            &rule,
            "PERSIST-001",
            "/etc/bash.bashrc",
            &ev_match
        ));
        let ev_miss = json!([
            { "key": "path", "value": "/etc/bash.bashrc" },
            { "key": "summary", "value": "unknown rootkit" }
        ]);
        assert!(!kb_rule_matches_panel_event(
            &rule,
            "PERSIST-001",
            "/etc/bash.bashrc",
            &ev_miss
        ));
    }
}
