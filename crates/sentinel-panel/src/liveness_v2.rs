use super::auth_handlers::{
    json_with_request_id, request_id_from_headers, require_session, require_session_write,
    V2ApiError,
};
use super::auth_repo::AuditLogEntry;
use super::auth_v2::effective_client_ip;
use super::notify_v2::{enqueue_event_notifications, EventNotifyInput};
use super::{invalidate_summary_cache, sqlite_lock_error, AppState, PanelRole, PanelStreamEvent};
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::time::Duration as StdDuration;
use tracing::{info, warn};

const SETTING_LIVENESS_POLICY: &str = "node_liveness_policy_json";
const SETTING_MAINTENANCE_QUIET_UNTIL: &str = "ai_maintenance_quiet_until";
const CENTER_FLAP_NODE_ID: &str = "__panel_center__";

/// Configurable, anti-flap node liveness & offline notification policy.
/// Defaults:
/// - 0 ~ 120s (2 min): online (fresh)
/// - 120 ~ 300s (2 ~ 5 min): suspect/fluctuating (yellow badge only, NO notification)
/// - >= 300s (5 min): confirmed offline -> notify + audit + UI alert
/// - Boot / KMS unseal grace: 180s (3 min) silence window
/// - Mass-outage guard: >= 60% (and >= 3) active nodes offline at once -> panel network flap
/// - Per-node cooldown: 1800s (30 min) to avoid storming on flapping links
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct NodeLivenessPolicy {
    pub suspect_after_seconds: i64,
    pub offline_after_seconds: i64,
    pub notify_enabled: bool,
    pub notify_recovery: bool,
    pub cooldown_seconds: i64,
    pub boot_grace_seconds: i64,
    pub mass_outage_ratio_percent: u8,
    pub mass_outage_min_nodes: usize,
}

impl Default for NodeLivenessPolicy {
    fn default() -> Self {
        Self {
            suspect_after_seconds: 120,
            offline_after_seconds: 300,
            notify_enabled: true,
            notify_recovery: true,
            cooldown_seconds: 1800,
            boot_grace_seconds: 180,
            mass_outage_ratio_percent: 60,
            mass_outage_min_nodes: 3,
        }
    }
}

impl NodeLivenessPolicy {
    pub(crate) fn normalized(self) -> Self {
        let suspect = self.suspect_after_seconds.clamp(60, 3600);
        let offline = self
            .offline_after_seconds
            .clamp(suspect.saturating_add(60), 7200);
        Self {
            suspect_after_seconds: suspect,
            offline_after_seconds: offline,
            notify_enabled: self.notify_enabled,
            notify_recovery: self.notify_recovery,
            cooldown_seconds: self.cooldown_seconds.clamp(300, 86_400),
            boot_grace_seconds: self.boot_grace_seconds.clamp(60, 1800),
            mass_outage_ratio_percent: self.mass_outage_ratio_percent.clamp(50, 100),
            mass_outage_min_nodes: self.mass_outage_min_nodes.clamp(2, 20),
        }
    }
}

/// Returns true when the panel is KMS-sealed or within `boot_grace_seconds` of startup / last KMS unseal.
pub(crate) fn is_in_boot_or_unseal_grace(state: &AppState, now: DateTime<Utc>) -> bool {
    let policy = state
        .liveness_policy
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();
    let vault = state.master_key.status();
    if vault.sealed {
        return true;
    }
    let boot_age = now.signed_duration_since(state.started_at).num_seconds();
    let unseal_age = vault
        .last_unsealed_at
        .map(|ts| now.signed_duration_since(ts).num_seconds())
        .unwrap_or(boot_age);
    boot_age < policy.boot_grace_seconds || unseal_age < policy.boot_grace_seconds
}

/// Classify a v2 active node's live status using the configurable liveness policy.
/// Tolerates small clock skew (up to 5 minutes ahead) without falsely flagging "retired".
/// During the panel boot / KMS-unseal grace window (`in_grace_window == true`), recently active
/// nodes (< 24h old) are shown as `"stale"` (reconnecting / suspect) instead of flashing red `"offline"`.
pub(crate) fn classify_node_liveness_status(
    node_name: &str,
    agent_version: &str,
    last_seen_at: Option<&Value>,
    now: DateTime<Utc>,
    policy: &NodeLivenessPolicy,
    in_grace_window: bool,
) -> &'static str {
    if node_name.trim().is_empty()
        || node_name.eq_ignore_ascii_case("local-host")
        || agent_version.to_ascii_lowercase().contains("smoke")
    {
        return "retired";
    }
    let Some(raw) = last_seen_at.and_then(Value::as_str) else {
        return "offline";
    };
    let Ok(parsed) = DateTime::parse_from_rfc3339(raw) else {
        return "offline";
    };
    let age_secs = now
        .signed_duration_since(parsed.with_timezone(&Utc))
        .num_seconds();
    if age_secs < -300 {
        return "stale";
    }
    if age_secs >= policy.offline_after_seconds {
        if in_grace_window && age_secs < 24 * 3600 {
            "stale"
        } else {
            "offline"
        }
    } else if age_secs >= policy.suspect_after_seconds {
        "stale"
    } else {
        "fresh"
    }
}

pub(crate) fn ensure_liveness_table(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS node_liveness_state (
            node_id TEXT PRIMARY KEY,
            state TEXT NOT NULL DEFAULT 'online',
            offline_since TEXT,
            last_notified_offline_at TEXT,
            last_recovered_at TEXT,
            flap_count_1h INTEGER NOT NULL DEFAULT 0,
            flap_window_start TEXT,
            updated_at TEXT NOT NULL
        );",
    )
}

pub(crate) fn load_liveness_policy(conn: &Connection) -> NodeLivenessPolicy {
    let raw: Option<String> = conn
        .query_row(
            "SELECT value FROM panel_settings WHERE key = ?1",
            params![SETTING_LIVENESS_POLICY],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten();
    raw.and_then(|s| serde_json::from_str::<NodeLivenessPolicy>(&s).ok())
        .map(NodeLivenessPolicy::normalized)
        .unwrap_or_default()
}

pub(crate) fn save_liveness_policy(
    conn: &Connection,
    policy: NodeLivenessPolicy,
) -> anyhow::Result<NodeLivenessPolicy> {
    let clean = policy.normalized();
    let now_str = Utc::now().to_rfc3339();
    let val = serde_json::to_string(&clean)?;
    conn.execute(
        "INSERT INTO panel_settings (key, value, updated_at)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        params![SETTING_LIVENESS_POLICY, val, now_str],
    )?;
    Ok(clean)
}

fn is_global_maintenance_active(conn: &Connection, now: DateTime<Utc>) -> bool {
    let until_raw: Option<String> = conn
        .query_row(
            "SELECT value FROM panel_settings WHERE key = ?1",
            params![SETTING_MAINTENANCE_QUIET_UNTIL],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten();
    until_raw
        .as_deref()
        .and_then(|s| DateTime::parse_from_rfc3339(s.trim()).ok())
        .is_some_and(|dt| dt.with_timezone(&Utc) > now)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LivenessTransitionEvent {
    ConfirmedOffline {
        node_id: String,
        node_name: String,
        last_seen_at: String,
        offline_seconds: i64,
        flap_count_1h: i64,
    },
    Recovered {
        node_id: String,
        node_name: String,
        downtime_seconds: i64,
        flap_count_1h: i64,
    },
    MassOutageSuppressed {
        offline_count: usize,
        total_active: usize,
        node_names: Vec<String>,
    },
}

#[derive(Debug, Clone, Default)]
pub(crate) struct LivenessCycleOutcome {
    pub grace_suppressed: bool,
    pub maintenance_suppressed: bool,
    pub mass_outage_suppressed: bool,
    pub state_changed: bool,
    pub events: Vec<LivenessTransitionEvent>,
}

#[derive(Debug, Clone)]
struct StoredLivenessRow {
    state: String,
    offline_since: Option<String>,
    last_notified_offline_at: Option<String>,
    last_recovered_at: Option<String>,
    flap_count_1h: i64,
    flap_window_start: Option<String>,
}

fn load_stored_liveness(conn: &Connection, node_id: &str) -> Option<StoredLivenessRow> {
    conn.query_row(
        "SELECT state, offline_since, last_notified_offline_at, last_recovered_at, flap_count_1h, flap_window_start
         FROM node_liveness_state WHERE node_id = ?1",
        params![node_id],
        |r| {
            Ok(StoredLivenessRow {
                state: r.get(0)?,
                offline_since: r.get(1)?,
                last_notified_offline_at: r.get(2)?,
                last_recovered_at: r.get(3)?,
                flap_count_1h: r.get(4)?,
                flap_window_start: r.get(5)?,
            })
        },
    )
    .optional()
    .ok()
    .flatten()
}

fn upsert_liveness_row(
    conn: &Connection,
    node_id: &str,
    row: &StoredLivenessRow,
    now_str: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO node_liveness_state
         (node_id, state, offline_since, last_notified_offline_at, last_recovered_at, flap_count_1h, flap_window_start, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(node_id) DO UPDATE SET
           state = excluded.state,
           offline_since = excluded.offline_since,
           last_notified_offline_at = excluded.last_notified_offline_at,
           last_recovered_at = excluded.last_recovered_at,
           flap_count_1h = excluded.flap_count_1h,
           flap_window_start = excluded.flap_window_start,
           updated_at = excluded.updated_at",
        params![
            node_id,
            row.state,
            row.offline_since,
            row.last_notified_offline_at,
            row.last_recovered_at,
            row.flap_count_1h,
            row.flap_window_start,
            now_str
        ],
    )?;
    Ok(())
}

fn cooldown_expired(last_notified_at: Option<&str>, now: DateTime<Utc>, cooldown_secs: i64) -> bool {
    let Some(raw) = last_notified_at.filter(|s| !s.trim().is_empty()) else {
        return true;
    };
    let Ok(parsed) = DateTime::parse_from_rfc3339(raw) else {
        return true;
    };
    now.signed_duration_since(parsed.with_timezone(&Utc))
        .num_seconds()
        >= cooldown_secs
}

pub(crate) fn format_duration_zh(seconds: i64) -> String {
    let secs = seconds.max(0);
    let hours = secs / 3600;
    let mins = (secs % 3600) / 60;
    let rem = secs % 60;
    if hours > 0 {
        format!("{hours} 小时 {mins} 分")
    } else if mins > 0 {
        format!("{mins} 分 {rem} 秒")
    } else {
        format!("{rem} 秒")
    }
}

/// Deterministic, side-effect-isolated liveness evaluation cycle across all active nodes.
pub(crate) fn evaluate_fleet_liveness_cycle(
    conn: &Connection,
    policy: &NodeLivenessPolicy,
    now: DateTime<Utc>,
    panel_started_at: DateTime<Utc>,
    last_unsealed_at: Option<DateTime<Utc>>,
    kms_sealed: bool,
) -> LivenessCycleOutcome {
    let mut outcome = LivenessCycleOutcome::default();
    if ensure_liveness_table(conn).is_err() {
        return outcome;
    }

    // 1. Sealed KMS or Boot/Unseal Grace Window -> never emit false offline alerts
    let boot_age = now.signed_duration_since(panel_started_at).num_seconds();
    let unseal_age = last_unsealed_at
        .map(|ts| now.signed_duration_since(ts).num_seconds())
        .unwrap_or(boot_age);
    if kms_sealed
        || boot_age < policy.boot_grace_seconds
        || unseal_age < policy.boot_grace_seconds
    {
        outcome.grace_suppressed = true;
        return outcome;
    }

    // 2. Global maintenance quiet window -> suppress offline alerts cleanly
    if is_global_maintenance_active(conn, now) {
        outcome.maintenance_suppressed = true;
        return outcome;
    }

    let now_str = now.to_rfc3339();
    let Ok(mut stmt) = conn.prepare(
        "SELECT n.node_id,
                COALESCE(NULLIF(m.display_name, ''), n.node_name),
                n.node_name,
                n.agent_version,
                n.last_seen_at,
                COALESCE(m.status, 'active')
         FROM nodes n
         LEFT JOIN node_meta m ON m.node_id = n.node_id",
    ) else {
        return outcome;
    };
    let active_nodes: Vec<(String, String, String, String, String)> = stmt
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
        .ok()
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter(|(_, _, node_name, agent_ver, _, meta_status)| {
            meta_status != "archived"
                && meta_status != "revoked"
                && !node_name.trim().is_empty()
                && !node_name.eq_ignore_ascii_case("local-host")
                && !agent_ver.to_ascii_lowercase().contains("smoke")
        })
        .map(|(id, eff, nn, ver, seen, _)| (id, eff, nn, ver, seen))
        .collect();
    drop(stmt);

    if active_nodes.is_empty() {
        return outcome;
    }

    // Classify every active node with current policy
    struct ClassifiedNode {
        node_id: String,
        display_name: String,
        last_seen_at: String,
        age_secs: i64,
        live_state: &'static str, // "online" | "suspect" | "offline"
    }

    let mut classified = Vec::with_capacity(active_nodes.len());
    let mut offline_nodes = Vec::new();
    for (node_id, display_name, node_name, agent_ver, last_seen_at) in active_nodes {
        let last_seen_val = Value::String(last_seen_at.clone());
        let status = classify_node_liveness_status(
            &node_name,
            &agent_ver,
            Some(&last_seen_val),
            now,
            policy,
            false,
        );
        let age_secs = DateTime::parse_from_rfc3339(&last_seen_at)
            .map(|dt| now.signed_duration_since(dt.with_timezone(&Utc)).num_seconds())
            .unwrap_or(policy.offline_after_seconds);
        let live_state = match status {
            "fresh" => "online",
            "stale" => "suspect",
            _ => "offline",
        };
        if live_state == "offline" {
            offline_nodes.push(display_name.clone());
        }
        classified.push(ClassifiedNode {
            node_id,
            display_name,
            last_seen_at,
            age_secs: age_secs.max(0),
            live_state,
        });
    }

    // 3. Mass-outage / Center Network Flap Guard:
    // If >= ratio% (and >= min_nodes) of active fleet simultaneously lost heartbeats,
    // suppress per-node offline alerts to prevent false alert storms caused by panel host network issues.
    let total_active = classified.len();
    let offline_count = offline_nodes.len();
    if total_active >= policy.mass_outage_min_nodes
        && offline_count >= policy.mass_outage_min_nodes
        && (offline_count * 100) >= (total_active * usize::from(policy.mass_outage_ratio_percent))
    {
        outcome.mass_outage_suppressed = true;
        let prev_center = load_stored_liveness(conn, CENTER_FLAP_NODE_ID);
        let should_notify = policy.notify_enabled
            && cooldown_expired(
                prev_center
                    .as_ref()
                    .and_then(|r| r.last_notified_offline_at.as_deref()),
                now,
                policy.cooldown_seconds,
            );
        if should_notify {
            let next_center = StoredLivenessRow {
                state: "mass_outage".to_string(),
                offline_since: Some(now_str.clone()),
                last_notified_offline_at: Some(now_str.clone()),
                last_recovered_at: prev_center.and_then(|r| r.last_recovered_at),
                flap_count_1h: 1,
                flap_window_start: Some(now_str.clone()),
            };
            let _ = upsert_liveness_row(conn, CENTER_FLAP_NODE_ID, &next_center, &now_str);
            outcome
                .events
                .push(LivenessTransitionEvent::MassOutageSuppressed {
                    offline_count,
                    total_active,
                    node_names: offline_nodes,
                });
        }
        return outcome;
    }

    // 4. Individual node state machine transitions
    for item in classified {
        let prev = load_stored_liveness(conn, &item.node_id).unwrap_or(StoredLivenessRow {
            state: "online".to_string(),
            offline_since: None,
            last_notified_offline_at: None,
            last_recovered_at: None,
            flap_count_1h: 0,
            flap_window_start: None,
        });

        let mut next = prev.clone();
        // Reset rolling 1-hour flap counter if window expired
        if let Some(ref win_start) = prev.flap_window_start {
            if let Ok(dt) = DateTime::parse_from_rfc3339(win_start) {
                if now.signed_duration_since(dt.with_timezone(&Utc)) > Duration::hours(1) {
                    next.flap_count_1h = 0;
                    next.flap_window_start = None;
                }
            }
        }

        if prev.state != item.live_state {
            outcome.state_changed = true;
        }

        match (prev.state.as_str(), item.live_state) {
            (_, "offline") => {
                next.state = "offline".to_string();
                if prev.state != "offline" {
                    next.offline_since = Some(item.last_seen_at.clone());
                    next.flap_count_1h = next.flap_count_1h.saturating_add(1);
                    if next.flap_window_start.is_none() {
                        next.flap_window_start = Some(now_str.clone());
                    }
                }
                let can_notify = policy.notify_enabled
                    && (prev.state != "offline"
                        || cooldown_expired(
                            prev.last_notified_offline_at.as_deref(),
                            now,
                            policy.cooldown_seconds,
                        ));
                if can_notify
                    && cooldown_expired(
                        prev.last_notified_offline_at.as_deref(),
                        now,
                        policy.cooldown_seconds,
                    )
                {
                    next.last_notified_offline_at = Some(now_str.clone());
                    outcome
                        .events
                        .push(LivenessTransitionEvent::ConfirmedOffline {
                            node_id: item.node_id.clone(),
                            node_name: item.display_name.clone(),
                            last_seen_at: item.last_seen_at.clone(),
                            offline_seconds: item.age_secs,
                            flap_count_1h: next.flap_count_1h,
                        });
                }
            }
            ("offline", "online") => {
                next.state = "online".to_string();
                let downtime_seconds = prev
                    .offline_since
                    .as_deref()
                    .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                    .map(|dt| now.signed_duration_since(dt.with_timezone(&Utc)).num_seconds())
                    .unwrap_or(policy.offline_after_seconds)
                    .max(0);
                next.offline_since = None;
                next.last_recovered_at = Some(now_str.clone());
                // Only send recovery alert if node had been notified or confirmed offline long enough
                if policy.notify_enabled
                    && policy.notify_recovery
                    && (prev.last_notified_offline_at.is_some()
                        || downtime_seconds >= policy.offline_after_seconds)
                {
                    outcome.events.push(LivenessTransitionEvent::Recovered {
                        node_id: item.node_id.clone(),
                        node_name: item.display_name.clone(),
                        downtime_seconds,
                        flap_count_1h: next.flap_count_1h,
                    });
                }
            }
            (_, "suspect") => {
                // Fluctuating / suspect state: update badge state, NEVER send alert!
                next.state = "suspect".to_string();
            }
            (_, "online") => {
                next.state = "online".to_string();
                next.offline_since = None;
            }
            _ => {}
        }

        if prev.state != next.state
            || prev.last_notified_offline_at != next.last_notified_offline_at
            || prev.last_recovered_at != next.last_recovered_at
            || prev.flap_count_1h != next.flap_count_1h
        {
            let _ = upsert_liveness_row(conn, &item.node_id, &next, &now_str);
        }
    }

    outcome
}

/// Spawn background 30s node liveness monitor that drives active offline/recovery notifications.
pub(crate) fn spawn_node_liveness_monitor(state: AppState) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(StdDuration::from_secs(30));
        ticker.tick().await; // skip immediate boot tick
        loop {
            ticker.tick().await;
            if state.master_key.is_sealed() {
                continue;
            }
            let now = Utc::now();
            let policy = state
                .liveness_policy
                .read()
                .map(|g| g.clone())
                .unwrap_or_default();
            let vault = state.master_key.status();
            let outcome = {
                let Ok(conn) = state.repo.connection.lock() else {
                    continue;
                };
                evaluate_fleet_liveness_cycle(
                    &conn,
                    &policy,
                    now,
                    state.started_at,
                    vault.last_unsealed_at,
                    vault.sealed,
                )
            };

            if outcome.state_changed || !outcome.events.is_empty() {
                invalidate_summary_cache(&state);
                let _ = state.events.send(PanelStreamEvent::refresh_datasets(
                    PanelRole::Public,
                    vec!["summary", "nodes"],
                ));
            }

            for event in outcome.events {
                match event {
                    LivenessTransitionEvent::ConfirmedOffline {
                        node_id,
                        node_name,
                        last_seen_at,
                        offline_seconds,
                        flap_count_1h,
                    } => {
                        let dur_text = format_duration_zh(offline_seconds);
                        let flap_hint = if flap_count_1h >= 2 {
                            format!("（近 1 小时已波动/掉线 {flap_count_1h} 次，疑似线路不稳）")
                        } else {
                            String::new()
                        };
                        let summary = format!(
                            "服务器 {node_name} 已连续 {dur_text} 未收到心跳（最后在线：{last_seen_at}），已确认离线{flap_hint}。请检查电源、网络或 vps-sentinel 服务状态。"
                        );
                        warn!(
                            node_id = %node_id,
                            node_name = %node_name,
                            offline_seconds,
                            flap_count_1h,
                            "confirmed node offline; dispatching notification"
                        );
                        enqueue_event_notifications(
                            &state,
                            EventNotifyInput {
                                node_id: &node_id,
                                node_name: &node_name,
                                rule_id: "NODE-OFFLINE",
                                target_type: "node_liveness",
                                target_id: &node_id,
                                severity: "critical",
                                category: "availability",
                                summary: &summary,
                            },
                        )
                        .await;
                        let _ = state
                            .repo
                            .append_audit_log(AuditLogEntry {
                                actor_user_id: None,
                                actor: "liveness-monitor",
                                action: "node_confirmed_offline",
                                target_type: "node",
                                target_id: &node_id,
                                result: "alert",
                                detail: json!({
                                    "node_name": node_name,
                                    "offline_seconds": offline_seconds,
                                    "last_seen_at": last_seen_at,
                                    "flap_count_1h": flap_count_1h,
                                }),
                                source_ip: "panel",
                                request_id: "liveness-monitor",
                            })
                            .await;
                    }
                    LivenessTransitionEvent::Recovered {
                        node_id,
                        node_name,
                        downtime_seconds,
                        flap_count_1h,
                    } => {
                        let dur_text = format_duration_zh(downtime_seconds);
                        let flap_hint = if flap_count_1h >= 2 {
                            format!("（近 1 小时波动 {flap_count_1h} 次）")
                        } else {
                            String::new()
                        };
                        let summary = format!(
                            "服务器 {node_name} 已恢复在线心跳！本次离线总时长约 {dur_text}{flap_hint}。"
                        );
                        info!(
                            node_id = %node_id,
                            node_name = %node_name,
                            downtime_seconds,
                            "node recovered online; dispatching recovery notification"
                        );
                        enqueue_event_notifications(
                            &state,
                            EventNotifyInput {
                                node_id: &node_id,
                                node_name: &node_name,
                                rule_id: "NODE-RECOVERED",
                                target_type: "node_liveness",
                                target_id: &node_id,
                                severity: "high",
                                category: "availability",
                                summary: &summary,
                            },
                        )
                        .await;
                        let _ = state
                            .repo
                            .append_audit_log(AuditLogEntry {
                                actor_user_id: None,
                                actor: "liveness-monitor",
                                action: "node_recovered_online",
                                target_type: "node",
                                target_id: &node_id,
                                result: "recovered",
                                detail: json!({
                                    "node_name": node_name,
                                    "downtime_seconds": downtime_seconds,
                                    "flap_count_1h": flap_count_1h,
                                }),
                                source_ip: "panel",
                                request_id: "liveness-monitor",
                            })
                            .await;
                    }
                    LivenessTransitionEvent::MassOutageSuppressed {
                        offline_count,
                        total_active,
                        node_names,
                    } => {
                        let summary = format!(
                            "检测到 {offline_count}/{total_active} 台活跃主机同时失联（{}），已自动触发防误报熔断，疑似控制中心网络或宿主机波动，已抑制单机离线告警风暴。",
                            node_names.join("、")
                        );
                        warn!(
                            offline_count,
                            total_active,
                            "mass outage guard triggered; suppressing per-node offline alerts"
                        );
                        enqueue_event_notifications(
                            &state,
                            EventNotifyInput {
                                node_id: CENTER_FLAP_NODE_ID,
                                node_name: "控制中心",
                                rule_id: "CENTER-NETWORK-FLAP",
                                target_type: "system",
                                target_id: CENTER_FLAP_NODE_ID,
                                severity: "high",
                                category: "availability",
                                summary: &summary,
                            },
                        )
                        .await;
                    }
                }
            }
        }
    });
}

// ============================================================================
// HTTP Handlers: GET / PUT /api/v2/system/liveness
// ============================================================================

#[derive(Debug, Deserialize)]
pub(super) struct UpdateLivenessPolicyRequest {
    pub suspect_after_seconds: Option<i64>,
    pub offline_after_seconds: Option<i64>,
    pub notify_enabled: Option<bool>,
    pub notify_recovery: Option<bool>,
    pub cooldown_seconds: Option<i64>,
    pub boot_grace_seconds: Option<i64>,
    pub mass_outage_ratio_percent: Option<u8>,
    pub mass_outage_min_nodes: Option<usize>,
}

fn build_liveness_status_json(state: &AppState, conn: &Connection) -> Value {
    let policy = state
        .liveness_policy
        .read()
        .map(|g| g.clone())
        .unwrap_or_else(|_| load_liveness_policy(conn));
    let _ = ensure_liveness_table(conn);
    let now = Utc::now();
    let vault = state.master_key.status();
    let boot_age = now.signed_duration_since(state.started_at).num_seconds();
    let unseal_age = vault
        .last_unsealed_at
        .map(|ts| now.signed_duration_since(ts).num_seconds())
        .unwrap_or(boot_age);
    let boot_grace_remaining = (policy.boot_grace_seconds - boot_age.min(unseal_age)).max(0);

    let enabled_channels: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM notification_channels WHERE enabled = 1",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);

    let mut nodes_state = Vec::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT s.node_id,
                COALESCE(NULLIF(m.display_name, ''), n.node_name, s.node_id),
                s.state,
                s.offline_since,
                s.last_notified_offline_at,
                s.last_recovered_at,
                s.flap_count_1h,
                s.updated_at
         FROM node_liveness_state s
         LEFT JOIN nodes n ON n.node_id = s.node_id
         LEFT JOIN node_meta m ON m.node_id = s.node_id
         WHERE s.node_id != ?1
         ORDER BY s.updated_at DESC",
    ) {
        if let Ok(rows) = stmt.query_map(params![CENTER_FLAP_NODE_ID], |r| {
            Ok(json!({
                "node_id": r.get::<_, String>(0)?,
                "node_name": r.get::<_, String>(1)?,
                "state": r.get::<_, String>(2)?,
                "offline_since": r.get::<_, Option<String>>(3)?,
                "last_notified_offline_at": r.get::<_, Option<String>>(4)?,
                "last_recovered_at": r.get::<_, Option<String>>(5)?,
                "flap_count_1h": r.get::<_, i64>(6)?,
                "updated_at": r.get::<_, String>(7)?,
            }))
        }) {
            for item in rows.flatten() {
                nodes_state.push(item);
            }
        }
    }

    json!({
        "policy": policy,
        "enabled_notification_channels": enabled_channels,
        "runtime": {
            "kms_sealed": vault.sealed,
            "boot_grace_remaining_seconds": boot_grace_remaining,
            "maintenance_active": is_global_maintenance_active(conn, now),
            "monitor_interval_seconds": 30,
        },
        "nodes": nodes_state,
    })
}

pub(super) async fn system_liveness_get(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) = require_session(&state, &headers, &request_id).await?;
    if !actor.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可查看节点在线检测与防误报策略",
            &request_id,
        ));
    }
    let payload = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        build_liveness_status_json(&state, &conn)
    };
    Ok(json_with_request_id(&request_id, payload))
}

pub(super) async fn system_liveness_update(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<UpdateLivenessPolicyRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (actor, _) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, false).await?;
    if !actor.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可修改节点在线检测与防误报策略",
            &request_id,
        ));
    }

    let (saved, payload) = {
        let conn = state
            .repo
            .connection
            .lock()
            .map_err(sqlite_lock_error)
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        let current = load_liveness_policy(&conn);
        let next = NodeLivenessPolicy {
            suspect_after_seconds: body
                .suspect_after_seconds
                .unwrap_or(current.suspect_after_seconds),
            offline_after_seconds: body
                .offline_after_seconds
                .unwrap_or(current.offline_after_seconds),
            notify_enabled: body.notify_enabled.unwrap_or(current.notify_enabled),
            notify_recovery: body.notify_recovery.unwrap_or(current.notify_recovery),
            cooldown_seconds: body.cooldown_seconds.unwrap_or(current.cooldown_seconds),
            boot_grace_seconds: body
                .boot_grace_seconds
                .unwrap_or(current.boot_grace_seconds),
            mass_outage_ratio_percent: body
                .mass_outage_ratio_percent
                .unwrap_or(current.mass_outage_ratio_percent),
            mass_outage_min_nodes: body
                .mass_outage_min_nodes
                .unwrap_or(current.mass_outage_min_nodes),
        };
        let saved = save_liveness_policy(&conn, next).map_err(|e| {
            V2ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "liveness_save_failed",
                format!("保存在线检测策略失败: {e}"),
                &request_id,
            )
        })?;
        if let Ok(mut guard) = state.liveness_policy.write() {
            *guard = saved.clone();
        }
        let status = build_liveness_status_json(&state, &conn);
        (saved, status)
    };

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&actor.id),
            actor: &actor.username,
            action: "liveness_policy_updated",
            target_type: "system_settings",
            target_id: "node_liveness_policy",
            result: "success",
            detail: json!(saved),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    invalidate_summary_cache(&state);
    let _ = state.events.send(PanelStreamEvent::refresh_datasets(
        PanelRole::Public,
        vec!["summary", "nodes"],
    ));

    Ok(json_with_request_id(&request_id, payload))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup_mem_db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE panel_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);
             CREATE TABLE nodes (node_id TEXT PRIMARY KEY, node_name TEXT NOT NULL, agent_version TEXT NOT NULL, last_seen_at TEXT NOT NULL);
             CREATE TABLE node_meta (node_id TEXT PRIMARY KEY, display_name TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'active');",
        )
        .unwrap();
        conn
    }

    #[test]
    fn anti_flap_state_machine_absorbs_suspect_notifies_confirmed_offline_and_recovers() {
        let conn = setup_mem_db();
        let policy = NodeLivenessPolicy::default(); // 120s suspect, 300s offline
        let boot = Utc::now() - Duration::minutes(30);
        let now = Utc::now();

        // Seed 3 active nodes: n1 & n2 online, n3 fluctuating
        for (id, name, age_s) in [("n1", "host-1", 20), ("n2", "host-2", 25), ("n3", "dmit", 150)] {
            let ts = (now - Duration::seconds(age_s)).to_rfc3339();
            conn.execute(
                "INSERT INTO nodes (node_id, node_name, agent_version, last_seen_at) VALUES (?1, ?2, '0.10.1', ?3)",
                params![id, name, ts],
            )
            .unwrap();
        }

        // 1. At 150s age: n3 is in suspect window (120..300s) -> NO alert emitted!
        let r1 = evaluate_fleet_liveness_cycle(&conn, &policy, now, boot, Some(boot), false);
        assert!(r1.events.is_empty(), "suspect window must never fire offline alert");
        assert_eq!(load_stored_liveness(&conn, "n3").unwrap().state, "suspect");

        // 2. If n3 recovers before 300s -> returns to online with ZERO alerts!
        let fresh_ts = now.to_rfc3339();
        conn.execute("UPDATE nodes SET last_seen_at = ?1 WHERE node_id = 'n3'", params![fresh_ts]).unwrap();
        let r2 = evaluate_fleet_liveness_cycle(&conn, &policy, now + Duration::seconds(10), boot, Some(boot), false);
        assert!(r2.events.is_empty(), "transient network dip must produce zero alerts");
        assert_eq!(load_stored_liveness(&conn, "n3").unwrap().state, "online");

        // 3. Now n3 goes offline for 330s (> 300s) -> ConfirmedOffline fires ONCE
        let dead_ts = (now - Duration::seconds(330)).to_rfc3339();
        conn.execute("UPDATE nodes SET last_seen_at = ?1 WHERE node_id = 'n3'", params![dead_ts]).unwrap();
        let r3 = evaluate_fleet_liveness_cycle(&conn, &policy, now, boot, Some(boot), false);
        assert_eq!(r3.events.len(), 1);
        assert!(matches!(r3.events[0], LivenessTransitionEvent::ConfirmedOffline { .. }));

        // 4. Next tick 30s later -> cooldown suppresses duplicate notification
        let r4 = evaluate_fleet_liveness_cycle(&conn, &policy, now + Duration::seconds(30), boot, Some(boot), false);
        assert!(r4.events.is_empty(), "cooldown must suppress repeat offline alert");

        // 5. n3 comes back online -> Recovered notification fires!
        let back_ts = (now + Duration::seconds(60)).to_rfc3339();
        conn.execute("UPDATE nodes SET last_seen_at = ?1 WHERE node_id = 'n3'", params![back_ts]).unwrap();
        let r5 = evaluate_fleet_liveness_cycle(&conn, &policy, now + Duration::seconds(65), boot, Some(boot), false);
        assert_eq!(r5.events.len(), 1);
        assert!(matches!(r5.events[0], LivenessTransitionEvent::Recovered { .. }));
    }

    #[test]
    fn mass_outage_and_boot_grace_suppress_false_alarms() {
        let conn = setup_mem_db();
        let policy = NodeLivenessPolicy::default();
        let now = Utc::now();
        let dead_ts = (now - Duration::seconds(400)).to_rfc3339();
        for (id, name) in [("n1", "h1"), ("n2", "h2"), ("n3", "h3")] {
            conn.execute(
                "INSERT INTO nodes (node_id, node_name, agent_version, last_seen_at) VALUES (?1, ?2, '0.10.1', ?3)",
                params![id, name, dead_ts],
            )
            .unwrap();
        }

        // Within 180s boot/unseal grace window -> suppressed completely
        let recent_unseal = now - Duration::seconds(60);
        let r_grace = evaluate_fleet_liveness_cycle(&conn, &policy, now, now - Duration::hours(1), Some(recent_unseal), false);
        assert!(r_grace.grace_suppressed);
        assert!(r_grace.events.is_empty());

        // After grace window, 3/3 (100% >= 60%) offline -> MassOutageSuppressed (1 consolidated alert, NOT 3 node alerts)
        let old_boot = now - Duration::hours(1);
        let r_mass = evaluate_fleet_liveness_cycle(&conn, &policy, now, old_boot, Some(old_boot), false);
        assert!(r_mass.mass_outage_suppressed);
        assert_eq!(r_mass.events.len(), 1);
        assert!(matches!(
            r_mass.events[0],
            LivenessTransitionEvent::MassOutageSuppressed { offline_count: 3, total_active: 3, .. }
        ));
    }
}
