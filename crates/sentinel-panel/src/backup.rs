use super::auth_v2::MasterKey;
use super::sqlite_path_from_url;
use crate::Repository;
use anyhow::{anyhow, Context, Result};
use chrono::{Duration, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Serialize, Deserialize)]
struct EncryptedBackupEnvelope {
    format: String,
    created_at: String,
    sha256_plaintext: String,
    ciphertext: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackupReport {
    pub output_path: PathBuf,
    pub sha256: String,
    pub bytes: u64,
    pub encrypted: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PruneReport {
    pub sessions_deleted: usize,
    pub challenges_deleted: usize,
    pub nonces_deleted: usize,
    pub jobs_deleted: usize,
    pub heartbeats_deleted: usize,
    pub findings_deleted: usize,
}

/// Perform an online consistent SQLite snapshot using `VACUUM INTO`, verify `PRAGMA integrity_check`,
/// compute SHA-256, and optionally encrypt the archive under `MasterKey` (AT-22).
pub async fn backup_sqlite(
    repo: &Repository,
    database_url: &str,
    master_key: Option<&MasterKey>,
    output: &Path,
) -> Result<BackupReport> {
    let src_path = sqlite_path_from_url(database_url);
    if src_path == ":memory:" {
        return Err(anyhow!("cannot back up :memory: sqlite database"));
    }
    if let Some(parent) = output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let tmp_plain = output.with_extension("sqlite.tmp");
    if tmp_plain.exists() {
        let _ = fs::remove_file(&tmp_plain);
    }

    {
        let conn = repo
            .connection
            .lock()
            .map_err(|_| anyhow!("database lock poisoned"))?;
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        conn.execute(
            "VACUUM INTO ?1",
            params![tmp_plain.to_string_lossy().as_ref()],
        )?;
    }

    // Verify integrity of standalone snapshot before committing output
    {
        let verify_conn = Connection::open(&tmp_plain)?;
        #[cfg(feature = "sqlcipher")]
        if let Some(key) = master_key {
            if !super::repository::sqlite_file_is_plaintext(&tmp_plain) {
                super::repository::apply_sqlcipher_key_pragma(
                    &verify_conn,
                    &key.derive_sqlcipher_hex_key(),
                )?;
            }
        }
        let integrity: String =
            verify_conn.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        if !integrity.eq_ignore_ascii_case("ok") {
            let _ = fs::remove_file(&tmp_plain);
            return Err(anyhow!(
                "backup integrity_check failed immediately after snapshot: {integrity}"
            ));
        }
    }

    let raw_bytes = fs::read(&tmp_plain)?;
    let plain_sha = hex_sha256(&raw_bytes);

    let (final_bytes, encrypted) = if let Some(key) = master_key {
        let ciphertext = key
            .encrypt_with_aad("liteguard-sqlite-backup-v1", &raw_bytes)
            .map_err(|e| anyhow!("encrypt backup failed: {e}"))?;
        let env = EncryptedBackupEnvelope {
            format: "liteguard-backup-v1".to_string(),
            created_at: Utc::now().to_rfc3339(),
            sha256_plaintext: plain_sha.clone(),
            ciphertext,
        };
        let encoded = serde_json::to_vec_pretty(&env)?;
        (encoded, true)
    } else {
        (raw_bytes, false)
    };
    let _ = fs::remove_file(&tmp_plain);

    let final_sha = hex_sha256(&final_bytes);
    let tmp_out = output.with_extension("out.tmp");
    fs::write(&tmp_out, &final_bytes)?;
    fs::rename(&tmp_out, output)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(output, fs::Permissions::from_mode(0o600));
    }

    let sidecar = PathBuf::from(format!("{}.sha256", output.display()));
    let _ = fs::write(&sidecar, format!("{final_sha}  {}\n", output.display()));

    Ok(BackupReport {
        output_path: output.to_path_buf(),
        sha256: final_sha,
        bytes: final_bytes.len() as u64,
        encrypted,
    })
}

/// Validate backup envelope (optional AEAD decrypt + SHA-256 + `PRAGMA integrity_check` + core
/// table presence) BEFORE atomically staging the old DB and restoring cleanly (AT-22).
pub fn restore_sqlite(
    database_url: &str,
    master_key: Option<&MasterKey>,
    input: &Path,
) -> Result<PathBuf> {
    let dest_path_str = sqlite_path_from_url(database_url);
    if dest_path_str == ":memory:" {
        return Err(anyhow!("cannot restore onto :memory: sqlite database"));
    }
    let dest_path = PathBuf::from(&dest_path_str);
    let raw =
        fs::read(input).with_context(|| format!("failed to read backup {}", input.display()))?;

    let plain_sqlite_bytes = if raw.starts_with(b"SQLite format 3\0") {
        raw
    } else {
        let env: EncryptedBackupEnvelope = serde_json::from_slice(&raw)
            .map_err(|_| anyhow!("backup is neither raw SQLite nor valid encrypted envelope"))?;
        if env.format != "liteguard-backup-v1" {
            return Err(anyhow!("unsupported backup format: {}", env.format));
        }
        let key = master_key.ok_or_else(|| {
            anyhow!("encrypted backup requires PANEL_MASTER_KEY / PANEL_MASTER_KEY_FILE")
        })?;
        let decrypted = key
            .decrypt_with_aad("liteguard-sqlite-backup-v1", &env.ciphertext)
            .map_err(|e| {
                anyhow!("backup authentication/decryption failed (wrong key or tampered file): {e}")
            })?;
        let actual_sha = hex_sha256(&decrypted);
        if actual_sha != env.sha256_plaintext {
            return Err(anyhow!("decrypted backup checksum mismatch"));
        }
        decrypted
    };

    let tmp_stage = dest_path.with_extension("restore.tmp");
    if let Some(parent) = dest_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(&tmp_stage, &plain_sqlite_bytes)?;

    // Validate SQLite integrity and required LiteGuard schema tables BEFORE touching active DB
    let integrity_res = (|| -> Result<()> {
        let conn = Connection::open(&tmp_stage)?;
        #[cfg(feature = "sqlcipher")]
        if let Some(key) = master_key {
            if !super::repository::sqlite_file_is_plaintext(&tmp_stage) {
                super::repository::apply_sqlcipher_key_pragma(
                    &conn,
                    &key.derive_sqlcipher_hex_key(),
                )?;
            }
        }
        let integrity: String = conn.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        if !integrity.eq_ignore_ascii_case("ok") {
            return Err(anyhow!("backup failed SQLite integrity_check: {integrity}"));
        }
        for table in ["users", "nodes", "findings", "audit_log"] {
            let exists: Option<String> = conn
                .query_row(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name=?1",
                    params![table],
                    |r| r.get(0),
                )
                .ok();
            if exists.is_none() {
                return Err(anyhow!("backup missing required LiteGuard table '{table}'"));
            }
        }
        Ok(())
    })();
    if let Err(err) = integrity_res {
        let _ = fs::remove_file(&tmp_stage);
        return Err(err);
    }

    let preserved_backup = dest_path.with_extension(format!(
        "pre-restore.{}.bak",
        Utc::now().format("%Y%m%d%H%M%S")
    ));
    if dest_path.exists() {
        fs::rename(&dest_path, &preserved_backup)?;
    }
    for suffix in ["-wal", "-shm"] {
        let side = PathBuf::from(format!("{}{}", dest_path.display(), suffix));
        if side.exists() {
            let _ = fs::remove_file(side);
        }
    }
    if let Err(err) = fs::rename(&tmp_stage, &dest_path) {
        if preserved_backup.exists() {
            let _ = fs::rename(&preserved_backup, &dest_path);
        }
        let _ = fs::remove_file(&tmp_stage);
        return Err(anyhow!("atomic restore rename failed: {err}"));
    }
    Ok(preserved_backup)
}

/// Bounded server SQLite retention pruning preserving identities, TOTP, policy, and audit_log (AT-21).
pub fn prune_panel_retention(conn: &Connection, retention_days: i64) -> Result<PruneReport> {
    let now = Utc::now();
    let now_str = now.to_rfc3339();
    let now_unix = now.timestamp();
    let cutoff = (now - Duration::days(retention_days.max(7))).to_rfc3339();
    let job_cutoff = (now - Duration::days(14)).to_rfc3339();

    let sessions_deleted = conn.execute(
        "DELETE FROM sessions WHERE expires_at < ?1 OR (revoked_at IS NOT NULL AND revoked_at < ?2)",
        params![now_str, job_cutoff],
    )?;
    let challenges_deleted = conn.execute(
        "DELETE FROM mfa_challenges WHERE expires_at < ?1",
        params![now_str],
    )?;
    let nonces_deleted = conn.execute(
        "DELETE FROM ingest_nonces WHERE expires_at < ?1",
        params![now_unix],
    )?;
    let jobs_deleted = conn.execute(
        "DELETE FROM notification_jobs WHERE state IN ('sent', 'suppressed', 'failed') AND updated_at < ?1",
        params![job_cutoff],
    )?;
    let heartbeats_deleted = conn.execute(
        "DELETE FROM heartbeats WHERE received_at < ?1",
        params![cutoff],
    )?;
    let findings_deleted = conn.execute(
        "DELETE FROM findings WHERE received_at < ?1 AND severity IN ('low', 'info')",
        params![cutoff],
    )?;

    Ok(PruneReport {
        sessions_deleted,
        challenges_deleted,
        nonces_deleted,
        jobs_deleted,
        heartbeats_deleted,
        findings_deleted,
    })
}

const SETTING_RETENTION_AUTO_ENABLED: &str = "retention_auto_enabled";
const SETTING_RETENTION_HEARTBEATS_DAYS: &str = "retention_heartbeats_days";
const SETTING_RETENTION_EVENTS_DAYS: &str = "retention_resolved_events_days";
const SETTING_RETENTION_COMMANDS_AI_DAYS: &str = "retention_commands_and_ai_days";
const SETTING_RETENTION_AUDIT_DAYS: &str = "retention_audit_days";
const SETTING_RETENTION_LAST_RUN_AT: &str = "retention_last_run_at";
const SETTING_RETENTION_LAST_SUMMARY: &str = "retention_last_summary_json";

/// Configurable panel-side rolling retention policy.
/// Never deletes unresolved medium/high/critical alerts, pending AI proposals,
/// security memories, suppression rules, whitelists, knowledge rules, or accounts.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PanelRetentionPolicy {
    pub auto_enabled: bool,
    pub heartbeats_days: i64,
    pub resolved_events_days: i64,
    pub commands_and_ai_days: i64,
    pub audit_days: i64,
}

impl Default for PanelRetentionPolicy {
    fn default() -> Self {
        Self {
            auto_enabled: true,
            heartbeats_days: 1,
            resolved_events_days: 30,
            commands_and_ai_days: 30,
            audit_days: 90,
        }
    }
}

impl PanelRetentionPolicy {
    pub fn normalized(self) -> Self {
        Self {
            auto_enabled: self.auto_enabled,
            heartbeats_days: self.heartbeats_days.clamp(1, 30),
            resolved_events_days: self.resolved_events_days.clamp(7, 365),
            commands_and_ai_days: self.commands_and_ai_days.clamp(7, 365),
            audit_days: self.audit_days.clamp(30, 3650),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FullRetentionCleanupReport {
    pub ran_at: String,
    pub trigger: String,
    pub sessions_deleted: usize,
    pub challenges_deleted: usize,
    pub nonces_deleted: usize,
    pub jobs_deleted: usize,
    pub heartbeats_deleted: usize,
    pub findings_deleted: usize,
    pub incidents_deleted: usize,
    pub drifts_deleted: usize,
    pub reviews_deleted: usize,
    pub commands_deleted: usize,
    pub ai_records_deleted: usize,
    pub audit_logs_deleted: usize,
    pub probe_sources_deleted: usize,
    pub total_deleted: usize,
    pub vacuumed: bool,
    pub db_bytes_before: u64,
    pub db_bytes_after: u64,
}

fn read_setting(conn: &Connection, key: &str) -> Option<String> {
    conn.query_row(
        "SELECT value FROM panel_settings WHERE key = ?1",
        params![key],
        |r| r.get::<_, String>(0),
    )
    .optional()
    .ok()
    .flatten()
}

fn write_setting(conn: &Connection, key: &str, value: &str, now: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO panel_settings (key, value, updated_at)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        params![key, value, now],
    )?;
    Ok(())
}

pub fn load_retention_policy(conn: &Connection) -> PanelRetentionPolicy {
    let def = PanelRetentionPolicy::default();
    let auto_enabled = read_setting(conn, SETTING_RETENTION_AUTO_ENABLED)
        .map(|v| v != "false" && v != "0")
        .unwrap_or(def.auto_enabled);
    let heartbeats_days = read_setting(conn, SETTING_RETENTION_HEARTBEATS_DAYS)
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(def.heartbeats_days);
    let resolved_events_days = read_setting(conn, SETTING_RETENTION_EVENTS_DAYS)
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(def.resolved_events_days);
    let commands_and_ai_days = read_setting(conn, SETTING_RETENTION_COMMANDS_AI_DAYS)
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(def.commands_and_ai_days);
    let audit_days = read_setting(conn, SETTING_RETENTION_AUDIT_DAYS)
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(def.audit_days);
    PanelRetentionPolicy {
        auto_enabled,
        heartbeats_days,
        resolved_events_days,
        commands_and_ai_days,
        audit_days,
    }
    .normalized()
}

pub fn save_retention_policy(
    conn: &Connection,
    policy: PanelRetentionPolicy,
) -> Result<PanelRetentionPolicy> {
    let clean = policy.normalized();
    let now = Utc::now().to_rfc3339();
    write_setting(
        conn,
        SETTING_RETENTION_AUTO_ENABLED,
        if clean.auto_enabled { "true" } else { "false" },
        &now,
    )?;
    write_setting(
        conn,
        SETTING_RETENTION_HEARTBEATS_DAYS,
        &clean.heartbeats_days.to_string(),
        &now,
    )?;
    write_setting(
        conn,
        SETTING_RETENTION_EVENTS_DAYS,
        &clean.resolved_events_days.to_string(),
        &now,
    )?;
    write_setting(
        conn,
        SETTING_RETENTION_COMMANDS_AI_DAYS,
        &clean.commands_and_ai_days.to_string(),
        &now,
    )?;
    write_setting(
        conn,
        SETTING_RETENTION_AUDIT_DAYS,
        &clean.audit_days.to_string(),
        &now,
    )?;
    Ok(clean)
}

fn sqlite_db_bytes(conn: &Connection) -> (u64, u64) {
    let db_path: Option<PathBuf> = conn
        .prepare("PRAGMA database_list")
        .ok()
        .and_then(|mut stmt| {
            stmt.query_map([], |r| Ok((r.get::<_, String>(1)?, r.get::<_, String>(2)?)))
                .ok()?
                .flatten()
                .find(|(name, _)| name == "main")
                .map(|(_, file)| PathBuf::from(file))
        })
        .filter(|p| !p.as_os_str().is_empty());

    if let Some(path) = db_path {
        let main_bytes = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        let wal_path = PathBuf::from(format!("{}-wal", path.display()));
        let wal_bytes = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
        return (main_bytes, wal_bytes);
    }

    let pages = conn
        .query_row("PRAGMA page_count", [], |r| r.get::<_, i64>(0))
        .unwrap_or(0)
        .max(0) as u64;
    let page_size = conn
        .query_row("PRAGMA page_size", [], |r| r.get::<_, i64>(0))
        .unwrap_or(4096)
        .max(512) as u64;
    (pages.saturating_mul(page_size), 0)
}

fn dir_files_bytes(dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0_u64;
    for entry in entries.flatten() {
        if let Ok(meta) = entry.metadata() {
            if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

fn count_query(conn: &Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap_or(0)
}

/// Build the full retention settings + live storage footprint payload for Settings UI.
pub fn build_retention_status_json(conn: &Connection, releases_dir: &Path) -> Value {
    let policy = load_retention_policy(conn);
    let last_run_at = read_setting(conn, SETTING_RETENTION_LAST_RUN_AT).unwrap_or_default();
    let last_summary: Value = read_setting(conn, SETTING_RETENTION_LAST_SUMMARY)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or(Value::Null);
    let (db_bytes, wal_bytes) = sqlite_db_bytes(conn);
    let agent_releases_bytes = dir_files_bytes(releases_dir);
    let freelist_pages = count_query(conn, "PRAGMA freelist_count");
    let page_size = count_query(conn, "PRAGMA page_size").max(4096);
    let reclaimable_bytes = (freelist_pages.max(0) as u64).saturating_mul(page_size as u64);

    json!({
        "policy": policy,
        "last_run_at": last_run_at,
        "last_summary": last_summary,
        "storage": {
            "db_bytes": db_bytes,
            "wal_bytes": wal_bytes,
            "reclaimable_bytes": reclaimable_bytes,
            "agent_releases_bytes": agent_releases_bytes,
            "heartbeats_count": count_query(conn, "SELECT COUNT(*) FROM heartbeats"),
            "findings_count": count_query(conn, "SELECT COUNT(*) FROM findings"),
            "incidents_count": count_query(conn, "SELECT COUNT(*) FROM incidents"),
            "drifts_count": count_query(conn, "SELECT COUNT(*) FROM baseline_drifts"),
            "commands_count": count_query(conn, "SELECT COUNT(*) FROM commands"),
            "audit_log_count": count_query(conn, "SELECT COUNT(*) FROM audit_log"),
            "ai_records_count": count_query(conn, "SELECT COUNT(*) FROM ai_analyses")
                + count_query(conn, "SELECT COUNT(*) FROM ai_bot_proposals"),
        }
    })
}

/// Execute comprehensive safe rolling retention cleanup across panel tables.
/// Strictly preserves unresolved medium/high/critical alerts, pending AI proposals,
/// long-term security memories, suppression rules, whitelists, knowledge rules, and accounts.
pub fn run_panel_retention_cleanup(
    conn: &Connection,
    policy: &PanelRetentionPolicy,
    trigger: &str,
    force_vacuum: bool,
) -> Result<FullRetentionCleanupReport> {
    let clean = policy.clone().normalized();
    let now = Utc::now();
    let now_str = now.to_rfc3339();
    let now_unix = now.timestamp();
    let job_cutoff = (now - Duration::days(14)).to_rfc3339();
    let hb_cutoff = (now - Duration::days(clean.heartbeats_days)).to_rfc3339();
    let events_cutoff = (now - Duration::days(clean.resolved_events_days)).to_rfc3339();
    let cmd_cutoff = (now - Duration::days(clean.commands_and_ai_days)).to_rfc3339();
    let audit_cutoff = (now - Duration::days(clean.audit_days)).to_rfc3339();

    let (db_before, wal_before) = sqlite_db_bytes(conn);
    let db_bytes_before = db_before.saturating_add(wal_before);

    let sessions_deleted = conn.execute(
        "DELETE FROM sessions WHERE expires_at < ?1 OR (revoked_at IS NOT NULL AND revoked_at < ?2)",
        params![now_str, job_cutoff],
    )?;
    let challenges_deleted = conn.execute(
        "DELETE FROM mfa_challenges WHERE expires_at < ?1",
        params![now_str],
    )?;
    let nonces_deleted = conn.execute(
        "DELETE FROM ingest_nonces WHERE expires_at < ?1",
        params![now_unix],
    )?;
    let jobs_deleted = conn.execute(
        "DELETE FROM notification_jobs WHERE state IN ('sent', 'suppressed', 'failed') AND updated_at < ?1",
        params![job_cutoff],
    )?;
    let heartbeats_deleted = conn.execute(
        "DELETE FROM heartbeats WHERE received_at < ?1",
        params![hb_cutoff],
    )?;

    // Findings: prune old low/info OR already-triaged/closed/accepted/false_positive alerts.
    // Unresolved medium/high/critical findings are NEVER auto-deleted.
    let findings_deleted = conn.execute(
        "DELETE FROM findings
         WHERE received_at < ?1
           AND (
             LOWER(severity) IN ('low', 'info')
             OR EXISTS (
               SELECT 1 FROM event_reviews r
               WHERE r.target_type = 'finding' AND r.target_id = findings.id
                 AND r.state IN ('accepted', 'false_positive', 'closed', 'resolved')
                 AND NOT EXISTS (
                   SELECT 1 FROM event_reviews r2
                   WHERE r2.target_type = 'finding' AND r2.target_id = findings.id
                     AND (r2.created_at > r.created_at OR (r2.created_at = r.created_at AND r2.id > r.id))
                 )
             )
             OR EXISTS (
               SELECT 1 FROM finding_reviews fr WHERE fr.finding_id = findings.id
             )
           )",
        params![events_cutoff],
    )?;

    let incidents_deleted = conn.execute(
        "DELETE FROM incidents
         WHERE received_at < ?1
           AND (
             LOWER(severity) IN ('low', 'info')
             OR EXISTS (
               SELECT 1 FROM event_reviews r
               WHERE r.target_type = 'incident' AND r.target_id = incidents.id
                 AND r.state IN ('accepted', 'false_positive', 'closed', 'resolved')
                 AND NOT EXISTS (
                   SELECT 1 FROM event_reviews r2
                   WHERE r2.target_type = 'incident' AND r2.target_id = incidents.id
                     AND (r2.created_at > r.created_at OR (r2.created_at = r.created_at AND r2.id > r.id))
                 )
             )
           )",
        params![events_cutoff],
    )?;

    let drifts_deleted = conn.execute(
        "DELETE FROM baseline_drifts
         WHERE received_at < ?1
           AND (
             LOWER(severity) IN ('low', 'info')
             OR EXISTS (
               SELECT 1 FROM event_reviews r
               WHERE r.target_type = 'baseline_drift' AND r.target_id = baseline_drifts.id
                 AND r.state IN ('accepted', 'false_positive', 'closed', 'resolved')
                 AND NOT EXISTS (
                   SELECT 1 FROM event_reviews r2
                   WHERE r2.target_type = 'baseline_drift' AND r2.target_id = baseline_drifts.id
                     AND (r2.created_at > r.created_at OR (r2.created_at = r.created_at AND r2.id > r.id))
                 )
             )
           )",
        params![events_cutoff],
    )?;

    // Clean orphaned review rows whose parent event was pruned.
    let mut reviews_deleted = 0usize;
    reviews_deleted += conn.execute(
        "DELETE FROM event_reviews
         WHERE created_at < ?1
           AND (
             (target_type = 'finding' AND NOT EXISTS (SELECT 1 FROM findings f WHERE f.id = event_reviews.target_id))
             OR (target_type = 'incident' AND NOT EXISTS (SELECT 1 FROM incidents i WHERE i.id = event_reviews.target_id))
             OR (target_type = 'baseline_drift' AND NOT EXISTS (SELECT 1 FROM baseline_drifts d WHERE d.id = event_reviews.target_id))
           )",
        params![events_cutoff],
    )?;
    reviews_deleted += conn.execute(
        "DELETE FROM finding_reviews
         WHERE NOT EXISTS (SELECT 1 FROM findings f WHERE f.id = finding_reviews.finding_id)",
        [],
    )?;

    let probe_sources_deleted = conn.execute(
        "DELETE FROM probe_sources WHERE last_seen < ?1 AND block_status = 'observed'",
        params![events_cutoff],
    )?;

    // Completed / terminal remote commands (cascades to command_results).
    let commands_deleted = conn.execute(
        "DELETE FROM commands
         WHERE updated_at < ?1
           AND state IN ('succeeded', 'failed', 'rejected', 'expired', 'canceled')",
        params![cmd_cutoff],
    )?;
    let _ = conn.execute(
        "DELETE FROM command_results
         WHERE NOT EXISTS (SELECT 1 FROM commands c WHERE c.id = command_results.command_id)",
        [],
    );

    // Historical AI analyses & resolved/terminal AI proposals (NEVER deletes pending proposals or memories).
    let mut ai_records_deleted = 0usize;
    ai_records_deleted += conn.execute(
        "DELETE FROM ai_analyses WHERE created_at < ?1",
        params![cmd_cutoff],
    )?;
    ai_records_deleted += conn
        .execute(
            "DELETE FROM ai_bot_proposals
             WHERE updated_at < ?1
               AND status IN ('executed', 'rejected', 'failed', 'expired', 'approved', 'auto_executed')",
            params![cmd_cutoff],
        )
        .unwrap_or(0);

    // Rolling audit log retention.
    let mut audit_logs_deleted = conn.execute(
        "DELETE FROM audit_log WHERE created_at < ?1",
        params![audit_cutoff],
    )?;
    audit_logs_deleted += conn
        .execute(
            "DELETE FROM panel_audit_logs WHERE created_at < ?1",
            params![audit_cutoff],
        )
        .unwrap_or(0);

    let total_deleted = sessions_deleted
        + challenges_deleted
        + nonces_deleted
        + jobs_deleted
        + heartbeats_deleted
        + findings_deleted
        + incidents_deleted
        + drifts_deleted
        + reviews_deleted
        + commands_deleted
        + ai_records_deleted
        + audit_logs_deleted
        + probe_sources_deleted;

    let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    let freelist_pages = count_query(conn, "PRAGMA freelist_count");
    let mut vacuumed = false;
    // Reclaim physical disk blocks via VACUUM on manual cleanup or when >= 2 MiB of free pages accumulate.
    if (force_vacuum || freelist_pages >= 512)
        && conn
            .execute_batch("VACUUM; PRAGMA wal_checkpoint(TRUNCATE);")
            .is_ok()
    {
        vacuumed = true;
    }
    let _ = conn.execute_batch("PRAGMA optimize; PRAGMA shrink_memory;");

    let (db_after, wal_after) = sqlite_db_bytes(conn);
    let db_bytes_after = db_after.saturating_add(wal_after);

    let report = FullRetentionCleanupReport {
        ran_at: now_str.clone(),
        trigger: trigger.to_string(),
        sessions_deleted,
        challenges_deleted,
        nonces_deleted,
        jobs_deleted,
        heartbeats_deleted,
        findings_deleted,
        incidents_deleted,
        drifts_deleted,
        reviews_deleted,
        commands_deleted,
        ai_records_deleted,
        audit_logs_deleted,
        probe_sources_deleted,
        total_deleted,
        vacuumed,
        db_bytes_before,
        db_bytes_after,
    };

    let _ = write_setting(conn, SETTING_RETENTION_LAST_RUN_AT, &now_str, &now_str);
    if let Ok(summary_txt) = serde_json::to_string(&report) {
        let _ = write_setting(conn, SETTING_RETENTION_LAST_SUMMARY, &summary_txt, &now_str);
    }

    Ok(report)
}

fn hex_sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    sentinel_core::control_plane::hex_encode(&hasher.finalize())
}
