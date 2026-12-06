use super::auth_v2::MasterKey;
use super::sqlite_path_from_url;
use crate::Repository;
use anyhow::{anyhow, Context, Result};
use chrono::{Duration, Utc};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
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

fn hex_sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    sentinel_core::control_plane::hex_encode(&hasher.finalize())
}
