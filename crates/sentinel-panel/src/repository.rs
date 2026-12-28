use super::*;

pub(crate) const SQLITE_PLAINTEXT_HEADER: &[u8; 16] = b"SQLite format 3\0";

pub(crate) fn is_sqlite_file_backed(url: &str) -> bool {
    let path = sqlite_path_from_url(url);
    path != ":memory:" && !path.starts_with("file::memory:")
}

pub(crate) fn sqlite_file_is_plaintext(path: &Path) -> bool {
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    let mut header = [0u8; 16];
    std::io::Read::read_exact(&mut file, &mut header).is_ok() && &header == SQLITE_PLAINTEXT_HEADER
}

pub(crate) fn sqlite_file_is_encrypted(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if meta.len() < 16 {
        return false;
    }
    !sqlite_file_is_plaintext(path)
}

pub(crate) fn sqlcipher_compiled() -> bool {
    cfg!(feature = "sqlcipher")
}

#[cfg(feature = "sqlcipher")]
pub(crate) fn escape_sql_single_quotes(raw: &str) -> String {
    raw.replace('\'', "''")
}

#[cfg(feature = "sqlcipher")]
pub(crate) fn apply_sqlcipher_key_pragma(conn: &Connection, hex_key: &str) -> Result<()> {
    let escaped = escape_sql_single_quotes(hex_key);
    conn.execute_batch(&format!("PRAGMA key = \"{escaped}\";"))
        .context("failed to apply SQLCipher PRAGMA key")?;
    Ok(())
}

#[cfg(feature = "sqlcipher")]
pub(crate) fn rekey_sqlcipher_connection(conn: &Connection, new_hex_key: &str) -> Result<()> {
    let escaped = escape_sql_single_quotes(new_hex_key);
    // Execute each PRAGMA in its own finalized statement so no SQLite schema/table lock lingers
    // across journal_mode transitions and SQLCipher `PRAGMA rekey`.
    let _ = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))
    });
    let _ = conn.query_row("PRAGMA journal_mode = DELETE;", [], |r| {
        r.get::<_, String>(0)
    });
    conn.execute_batch(&format!("PRAGMA rekey = \"{escaped}\";"))
        .context("failed to rekey SQLCipher database")?;
    let _ = conn.query_row("PRAGMA journal_mode = WAL;", [], |r| {
        r.get::<_, String>(0)
    });
    let _ = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))
    });
    Ok(())
}

#[cfg(not(feature = "sqlcipher"))]
#[allow(dead_code)]
pub(crate) fn rekey_sqlcipher_connection(_conn: &Connection, _new_hex_key: &str) -> Result<()> {
    Ok(())
}

pub(crate) fn query_sqlcipher_version(conn: &Connection) -> Option<String> {
    conn.query_row("PRAGMA cipher_version;", [], |r| r.get::<_, String>(0))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub(crate) fn db_encryption_status_json(database_url: &str, conn: Option<&Connection>) -> Value {
    let file_backed = is_sqlite_file_backed(database_url);
    let path_str = sqlite_path_from_url(database_url);
    let path = Path::new(&path_str);
    let db_encrypted_on_disk = file_backed && sqlite_file_is_encrypted(path);
    let cipher_version = conn.and_then(query_sqlcipher_version);
    json!({
        "sqlcipher_compiled": sqlcipher_compiled(),
        "file_backed": file_backed,
        "db_encrypted_on_disk": db_encrypted_on_disk,
        "cipher_version": cipher_version,
        "algorithm": if db_encrypted_on_disk { "SQLCipher 4 (AES-256-CBC + HMAC-SHA512)" } else { "field-level ChaCha20-Poly1305" },
    })
}

fn apply_standard_sqlite_pragmas(conn: &Connection, path: &str, encrypted: bool) -> Result<()> {
    let temp_store = if encrypted { "MEMORY" } else { "FILE" };
    conn.execute_batch(&format!(
        "PRAGMA foreign_keys = ON;
         PRAGMA journal_mode = WAL;
         PRAGMA busy_timeout = 5000;
         PRAGMA cache_size = -1024;
         PRAGMA temp_store = {temp_store};
         PRAGMA journal_size_limit = 8388608;
         PRAGMA mmap_size = 0;"
    ))
    .with_context(|| format!("configure sqlite pragmas: {path}"))?;
    Ok(())
}

#[cfg(feature = "sqlcipher")]
fn secure_wipe_header_and_remove(path: &Path) {
    if let Ok(mut file) = fs::OpenOptions::new().write(true).open(path) {
        use std::io::Write;
        let zeros = vec![0u8; 64 * 1024];
        let _ = file.write_all(&zeros);
        let _ = file.sync_all();
    }
    let _ = fs::remove_file(path);
}

/// Atomically migrate an existing legacy plaintext SQLite file to a SQLCipher 4 encrypted database
/// using `sqlcipher_export`, verifying `PRAGMA quick_check` and table count BEFORE swapping files
/// and securely wiping the old plaintext file.
#[cfg(feature = "sqlcipher")]
fn migrate_plaintext_sqlite_to_sqlcipher(path: &Path, hex_key: &str) -> Result<()> {
    let path_str = path.to_string_lossy().to_string();
    let tmp_enc = PathBuf::from(format!("{path_str}.sqlcipher.tmp"));
    let old_plain = PathBuf::from(format!("{path_str}.plaintext.migrating"));
    for stale in [&tmp_enc, &old_plain] {
        if stale.exists() {
            let _ = fs::remove_file(stale);
        }
    }

    let orig_table_count: i64 = {
        let plain_conn = Connection::open(path)
            .with_context(|| format!("open plaintext sqlite for SQLCipher migration: {path_str}"))?;
        plain_conn.execute_batch("PRAGMA busy_timeout = 5000; PRAGMA wal_checkpoint(TRUNCATE);")?;
        let qc: String = plain_conn.query_row("PRAGMA quick_check;", [], |r| r.get(0))?;
        if !qc.eq_ignore_ascii_case("ok") {
            return Err(anyhow!(
                "refusing SQLCipher migration: plaintext database quick_check failed ({qc})"
            ));
        }
        let table_count: i64 = plain_conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'",
            [],
            |r| r.get(0),
        )?;
        let escaped_tmp = escape_sql_single_quotes(&tmp_enc.to_string_lossy());
        let escaped_key = escape_sql_single_quotes(hex_key);
        plain_conn
            .execute_batch(&format!(
                "ATTACH DATABASE '{escaped_tmp}' AS encrypted KEY \"{escaped_key}\";
                 SELECT sqlcipher_export('encrypted');
                 DETACH DATABASE encrypted;"
            ))
            .context("sqlcipher_export failed during plaintext->SQLCipher migration")?;
        table_count
    };

    // Verify exported file is genuinely encrypted, readable with key, intact, and preserves all tables.
    if sqlite_file_is_plaintext(&tmp_enc) || !sqlite_file_is_encrypted(&tmp_enc) {
        let _ = fs::remove_file(&tmp_enc);
        return Err(anyhow!(
            "SQLCipher migration verification failed: output file still appears plaintext"
        ));
    }
    {
        let verify_conn = Connection::open(&tmp_enc)?;
        apply_sqlcipher_key_pragma(&verify_conn, hex_key)?;
        let qc: String = verify_conn.query_row("PRAGMA quick_check;", [], |r| r.get(0))?;
        if !qc.eq_ignore_ascii_case("ok") {
            let _ = fs::remove_file(&tmp_enc);
            return Err(anyhow!(
                "SQLCipher migration verification failed: encrypted quick_check={qc}"
            ));
        }
        let enc_table_count: i64 = verify_conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'",
            [],
            |r| r.get(0),
        )?;
        if enc_table_count != orig_table_count {
            let _ = fs::remove_file(&tmp_enc);
            return Err(anyhow!(
                "SQLCipher migration table count mismatch: orig={orig_table_count}, enc={enc_table_count}"
            ));
        }
    }

    // Remove legacy plaintext WAL/SHM before atomic swap (no connections are open).
    for suffix in ["-wal", "-shm"] {
        let side = PathBuf::from(format!("{path_str}{suffix}"));
        if side.exists() {
            secure_wipe_header_and_remove(&side);
        }
    }
    fs::rename(path, &old_plain)
        .with_context(|| format!("stage legacy plaintext db {path_str}"))?;
    if let Err(err) = fs::rename(&tmp_enc, path) {
        let _ = fs::rename(&old_plain, path);
        let _ = fs::remove_file(&tmp_enc);
        return Err(anyhow!("atomic rename of SQLCipher database failed: {err}"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    // Securely wipe header and delete legacy plaintext file so zero plaintext copy remains on disk.
    secure_wipe_header_and_remove(&old_plain);
    tracing::info!(
        path = %path_str,
        tables = orig_table_count,
        "successfully migrated panel.db from plaintext SQLite to SQLCipher 4 full-database encryption"
    );
    Ok(())
}

impl Repository {
    /// Open an empty in-memory placeholder used while ZeroGate KMS is sealed (423 Locked),
    /// ensuring the encrypted `panel.db` on disk is never opened or decrypted in RAM until unseal.
    pub(super) fn sealed_placeholder() -> Result<Self> {
        let connection = Connection::open_in_memory()
            .context("open in-memory sealed placeholder sqlite connection")?;
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
        })
    }

    pub(super) fn open_connection_with_key(
        url: &str,
        master_key: Option<&auth_v2::MasterKey>,
    ) -> Result<Connection> {
        let path_str = sqlite_path_from_url(url);
        let file_backed = is_sqlite_file_backed(url);

        #[cfg(feature = "sqlcipher")]
        if file_backed {
            if let Some(mk) = master_key {
                let path = Path::new(&path_str);
                if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    fs::create_dir_all(parent)?;
                }
                let hex_key = mk.derive_sqlcipher_hex_key();
                if path.exists() && sqlite_file_is_plaintext(path) {
                    migrate_plaintext_sqlite_to_sqlcipher(path, &hex_key)?;
                }
                let connection = Connection::open(&path_str)
                    .with_context(|| format!("connect sqlcipher database: {path_str}"))?;
                apply_sqlcipher_key_pragma(&connection, &hex_key)?;
                // Verify key immediately so wrong keys fail fast with a clear error.
                connection
                    .query_row("SELECT count(*) FROM sqlite_master;", [], |r| {
                        r.get::<_, i64>(0)
                    })
                    .with_context(|| {
                        format!(
                            "failed to unlock SQLCipher database {path_str} (wrong master key or corrupted file)"
                        )
                    })?;
                apply_standard_sqlite_pragmas(&connection, &path_str, true)?;
                return Ok(connection);
            }
        }

        let _ = (file_backed, master_key);
        let connection = Connection::open(&path_str)
            .with_context(|| format!("connect sqlite database: {path_str}"))?;
        apply_standard_sqlite_pragmas(&connection, &path_str, false)?;
        Ok(connection)
    }

    pub(super) async fn connect_with_key(
        _backend: DatabaseBackend,
        url: &str,
        master_key: Option<&auth_v2::MasterKey>,
    ) -> Result<Self> {
        let connection = Self::open_connection_with_key(url, master_key)?;
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
        })
    }

    #[cfg(test)]
    pub(super) async fn connect(backend: DatabaseBackend, url: &str) -> Result<Self> {
        Self::connect_with_key(backend, url, None).await
    }

    /// Replace the live SQLite connection handle atomically (used on KMS unseal to attach the
    /// decrypted SQLCipher database handle).
    pub(crate) fn swap_connection(&self, next: Connection) -> Result<()> {
        let mut guard = self
            .connection
            .lock()
            .map_err(|err| anyhow!("sqlite connection lock poisoned: {err}"))?;
        let _ = guard.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA shrink_memory;");
        *guard = next;
        Ok(())
    }

    /// Close the file-backed SQLite/SQLCipher handle and drop all in-memory page caches & cipher
    /// state immediately when ZeroGate KMS seals/freezes the vault.
    pub(crate) fn seal_and_close_file_db(&self, database_url: &str) {
        if !is_sqlite_file_backed(database_url) {
            return;
        }
        if let Ok(mut guard) = self.connection.lock() {
            let _ = guard.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA shrink_memory;");
            if let Ok(placeholder) = Connection::open_in_memory() {
                *guard = placeholder;
            }
        }
        sentinel_core::mem_tune::trim_heap_to_os();
    }

    pub(super) async fn init_schema(&self) -> Result<()> {
        let schema = include_str!("../../../panel/self-host/schema.sqlite.sql");
        {
            let connection = self
                .connection
                .lock()
                .map_err(|err| anyhow!("sqlite connection lock poisoned: {err}"))?;
            for statement in schema
                .split(';')
                .map(str::trim)
                .filter(|item| !item.is_empty())
            {
                if let Err(err) = connection.execute_batch(&format!("{statement};")) {
                    if !is_sqlite_missing_compat_index(&err, statement) {
                        return Err(err.into());
                    }
                }
            }
        }
        self.ensure_compat_schema().await?;
        Ok(())
    }

    pub(super) async fn ensure_compat_schema(&self) -> Result<()> {
        for (table, column, sqlite_definition) in [
            ("nodes", "metrics_json", "TEXT NOT NULL DEFAULT '{}'"),
            (
                "baseline_drifts",
                "category",
                "TEXT NOT NULL DEFAULT 'system'",
            ),
            ("findings", "review_signature", "TEXT NOT NULL DEFAULT ''"),
            ("incidents", "review_signature", "TEXT NOT NULL DEFAULT ''"),
            (
                "baseline_drifts",
                "review_signature",
                "TEXT NOT NULL DEFAULT ''",
            ),
            (
                "panel_reviews",
                "review_signature",
                "TEXT NOT NULL DEFAULT ''",
            ),
            (
                "ai_analyses",
                "recommended_actions_json",
                "TEXT NOT NULL DEFAULT '[]'",
            ),
            (
                "ai_providers",
                "endpoint_mode",
                "TEXT NOT NULL DEFAULT 'auto'",
            ),
            (
                "ai_providers",
                "context_window",
                "INTEGER NOT NULL DEFAULT 262144",
            ),
            ("ai_providers", "top_p", "REAL NOT NULL DEFAULT 1.0"),
            (
                "ai_providers",
                "timeout_seconds",
                "INTEGER NOT NULL DEFAULT 120",
            ),
            (
                "ai_providers",
                "max_tool_turns",
                "INTEGER NOT NULL DEFAULT 2",
            ),
            ("ai_providers", "system_prompt", "TEXT NOT NULL DEFAULT ''"),
            ("ai_providers", "priority", "INTEGER NOT NULL DEFAULT 100"),
            ("ai_providers", "is_fallback", "INTEGER NOT NULL DEFAULT 1"),
            (
                "ai_providers",
                "consecutive_failures",
                "INTEGER NOT NULL DEFAULT 0",
            ),
            ("ai_providers", "cooldown_until", "TEXT NOT NULL DEFAULT ''"),
            ("ai_providers", "total_requests", "INTEGER NOT NULL DEFAULT 0"),
            (
                "ai_providers",
                "total_successes",
                "INTEGER NOT NULL DEFAULT 0",
            ),
            (
                "ai_providers",
                "total_failovers_from",
                "INTEGER NOT NULL DEFAULT 0",
            ),
            ("ai_providers", "last_error", "TEXT NOT NULL DEFAULT ''"),
            ("ai_providers", "last_latency_ms", "INTEGER NOT NULL DEFAULT 0"),
        ] {
            self.ensure_column(table, column, sqlite_definition).await?;
        }
        for (name, table, columns) in [
            (
                "idx_findings_review_signature",
                "findings",
                "review_signature",
            ),
            (
                "idx_incidents_review_signature",
                "incidents",
                "review_signature",
            ),
            (
                "idx_baseline_review_signature",
                "baseline_drifts",
                "review_signature",
            ),
            (
                "idx_panel_reviews_signature",
                "panel_reviews",
                "target_type, review_signature, verdict, reviewed_at",
            ),
            (
                "idx_panel_action_requests_node_status",
                "panel_action_requests",
                "node_name, status, requested_at",
            ),
            (
                "idx_attack_fingerprints_verdict",
                "attack_fingerprints",
                "verdict, last_seen_at",
            ),
            ("idx_incidents_score_time", "incidents", "score, last_seen"),
            (
                "idx_intel_indicators_value",
                "threat_intel_indicators",
                "value",
            ),
            (
                "idx_intel_indicators_feed",
                "threat_intel_indicators",
                "feed_id, indicator_type",
            ),
            (
                "idx_ai_analyses_scope",
                "ai_analyses",
                "scope, target_id, created_at DESC",
            ),
            ("idx_ai_analyses_created", "ai_analyses", "created_at DESC"),
            (
                "idx_node_live_network_node",
                "node_live_network",
                "node_id, direction, updated_at",
            ),
            (
                "idx_heartbeats_received_at",
                "heartbeats",
                "received_at DESC",
            ),
            (
                "idx_heartbeats_node_received",
                "heartbeats",
                "node_id, received_at DESC",
            ),
        ] {
            self.ensure_index(name, table, columns).await?;
        }
        self.ensure_table_panel_settings().await?;
        self.ensure_table_review_suppressions().await?;
        self.ensure_table_ai_bot_tables().await?;
        self.ensure_table_knowledge_engine_tables().await?;
        self.ensure_table_node_live_processes().await?;
        self.ensure_table_cve_tables().await?;
        for (col, def) in [
            ("candidate_version", "TEXT NOT NULL DEFAULT ''"),
            ("fixable_now", "INTEGER NOT NULL DEFAULT 0"),
            ("impact_tier", "TEXT NOT NULL DEFAULT 'L1'"),
            ("patch_blocker", "TEXT NOT NULL DEFAULT ''"),
        ] {
            self.ensure_column("node_vulnerabilities", col, def).await?;
        }
        self.ensure_column(
            "ai_bot_messages",
            "tool_trace_json",
            "TEXT NOT NULL DEFAULT '[]'",
        )
        .await?;
        self.migrate_commands_check_constraint().await?;
        Ok(())
    }

    async fn ensure_table_panel_settings(&self) -> Result<()> {
        let connection = self
            .connection
            .lock()
            .map_err(|err| anyhow!("sqlite connection lock poisoned: {err}"))?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS panel_settings (
               key TEXT PRIMARY KEY,
               value TEXT NOT NULL,
               updated_at TEXT NOT NULL
             );",
        )?;
        Ok(())
    }

    async fn ensure_table_node_live_processes(&self) -> Result<()> {
        let connection = self
            .connection
            .lock()
            .map_err(|err| anyhow!("sqlite connection lock poisoned: {err}"))?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS node_live_processes (
               node_id TEXT PRIMARY KEY,
               summary_json TEXT NOT NULL DEFAULT '{}',
               items_json TEXT NOT NULL DEFAULT '[]',
               updated_at TEXT NOT NULL
             );",
        )?;
        Ok(())
    }

    async fn ensure_table_cve_tables(&self) -> Result<()> {
        let connection = self
            .connection
            .lock()
            .map_err(|err| anyhow!("sqlite connection lock poisoned: {err}"))?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS cve_kev_catalog (
               cve_id TEXT PRIMARY KEY,
               vendor_project TEXT NOT NULL DEFAULT '',
               product TEXT NOT NULL DEFAULT '',
               vulnerability_name TEXT NOT NULL DEFAULT '',
               date_added TEXT NOT NULL DEFAULT '',
               due_date TEXT NOT NULL DEFAULT '',
               short_description TEXT NOT NULL DEFAULT '',
               required_action TEXT NOT NULL DEFAULT '',
               known_ransomware TEXT NOT NULL DEFAULT '',
               updated_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS node_vulnerabilities (
               id TEXT PRIMARY KEY,
               node_id TEXT NOT NULL,
               cve_id TEXT NOT NULL,
               osv_id TEXT NOT NULL DEFAULT '',
               ecosystem TEXT NOT NULL DEFAULT '',
               package_name TEXT NOT NULL,
               installed_version TEXT NOT NULL DEFAULT '',
               fixed_version TEXT NOT NULL DEFAULT '',
               severity TEXT NOT NULL DEFAULT 'medium',
               is_kev INTEGER NOT NULL DEFAULT 0,
               summary TEXT NOT NULL DEFAULT '',
               reference_url TEXT NOT NULL DEFAULT '',
               status TEXT NOT NULL DEFAULT 'open',
               first_seen_at TEXT NOT NULL,
               last_seen_at TEXT NOT NULL,
               UNIQUE(node_id, cve_id, package_name)
             );
             CREATE INDEX IF NOT EXISTS idx_node_vulns_node_status
               ON node_vulnerabilities(node_id, status, is_kev DESC);
             CREATE INDEX IF NOT EXISTS idx_node_vulns_kev
               ON node_vulnerabilities(is_kev DESC, severity, last_seen_at DESC);",
        )?;
        Ok(())
    }

    async fn ensure_table_review_suppressions(&self) -> Result<()> {
        let connection = self
            .connection
            .lock()
            .map_err(|err| anyhow!("sqlite connection lock poisoned: {err}"))?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS review_suppressions (
               id TEXT PRIMARY KEY,
               node_id TEXT NOT NULL,
               rule_id TEXT NOT NULL,
               subject_pattern TEXT NOT NULL,
               action_state TEXT NOT NULL,
               reason TEXT NOT NULL DEFAULT '',
               created_by TEXT NOT NULL DEFAULT '',
               created_at TEXT NOT NULL,
               hit_count INTEGER NOT NULL DEFAULT 0,
               last_hit_at TEXT NOT NULL DEFAULT ''
             );
             CREATE INDEX IF NOT EXISTS idx_review_suppressions_lookup
               ON review_suppressions(rule_id, node_id);",
        )?;
        Ok(())
    }

    async fn ensure_table_ai_bot_tables(&self) -> Result<()> {
        let connection = self
            .connection
            .lock()
            .map_err(|err| anyhow!("sqlite connection lock poisoned: {err}"))?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS ai_bot_sessions (
               id TEXT PRIMARY KEY,
               owner_user_id TEXT NOT NULL DEFAULT '',
               owner_username TEXT NOT NULL DEFAULT '',
               title TEXT NOT NULL DEFAULT '',
               node_scope TEXT NOT NULL DEFAULT '',
               summary_text TEXT NOT NULL DEFAULT '',
               created_at TEXT NOT NULL,
               updated_at TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_ai_bot_sessions_updated
               ON ai_bot_sessions(updated_at DESC);

             CREATE TABLE IF NOT EXISTS ai_bot_messages (
               id TEXT PRIMARY KEY,
               session_id TEXT NOT NULL,
               role TEXT NOT NULL,
               content TEXT NOT NULL,
               tool_calls_count INTEGER NOT NULL DEFAULT 0,
               provider_name TEXT NOT NULL DEFAULT '',
               model_name TEXT NOT NULL DEFAULT '',
               created_at TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_ai_bot_messages_session
               ON ai_bot_messages(session_id, created_at ASC);

             CREATE TABLE IF NOT EXISTS ai_bot_proposals (
               id TEXT PRIMARY KEY,
               session_id TEXT NOT NULL DEFAULT '',
               message_id TEXT NOT NULL DEFAULT '',
               source TEXT NOT NULL DEFAULT 'chat',
               node_id TEXT NOT NULL DEFAULT '',
               node_name TEXT NOT NULL DEFAULT '',
               title TEXT NOT NULL,
               plain_reason TEXT NOT NULL DEFAULT '',
               impact_summary TEXT NOT NULL DEFAULT '',
               rollback_hint TEXT NOT NULL DEFAULT '',
               risk_tier TEXT NOT NULL DEFAULT 'L1',
               action_kind TEXT NOT NULL DEFAULT 'node_command',
               command_type TEXT NOT NULL DEFAULT '',
               args_json TEXT NOT NULL DEFAULT '{}',
               status TEXT NOT NULL DEFAULT 'pending',
               command_id TEXT NOT NULL DEFAULT '',
               result_detail TEXT NOT NULL DEFAULT '',
               decided_by TEXT NOT NULL DEFAULT '',
               decided_at TEXT NOT NULL DEFAULT '',
               created_at TEXT NOT NULL,
               updated_at TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_ai_bot_proposals_status
               ON ai_bot_proposals(status, updated_at DESC);
             CREATE INDEX IF NOT EXISTS idx_ai_bot_proposals_session
               ON ai_bot_proposals(session_id, created_at ASC);

             CREATE TABLE IF NOT EXISTS ai_bot_memories (
               id TEXT PRIMARY KEY,
               node_id TEXT NOT NULL DEFAULT '',
               category TEXT NOT NULL DEFAULT 'general',
               fact_text TEXT NOT NULL,
               source TEXT NOT NULL DEFAULT 'user',
               created_by TEXT NOT NULL DEFAULT '',
               created_at TEXT NOT NULL,
               updated_at TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_ai_bot_memories_node
               ON ai_bot_memories(node_id, updated_at DESC);

             CREATE TABLE IF NOT EXISTS ai_threat_kb_entries (
               id TEXT PRIMARY KEY,
               pattern_key TEXT NOT NULL UNIQUE,
               category TEXT NOT NULL DEFAULT 'general',
               scenario TEXT NOT NULL DEFAULT '',
               risk_level TEXT NOT NULL DEFAULT 'high',
               title TEXT NOT NULL,
               summary_plain TEXT NOT NULL DEFAULT '',
               indicators_json TEXT NOT NULL DEFAULT '[]',
               countermeasure TEXT NOT NULL DEFAULT '',
               confidence TEXT NOT NULL DEFAULT 'high',
               source TEXT NOT NULL DEFAULT 'ai_butler',
               hit_count INTEGER NOT NULL DEFAULT 0,
               updated_at TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_ai_threat_kb_updated
               ON ai_threat_kb_entries(updated_at DESC);",
        )?;
        Ok(())
    }

    async fn ensure_table_knowledge_engine_tables(&self) -> Result<()> {
        let connection = self
            .connection
            .lock()
            .map_err(|err| anyhow!("sqlite connection lock poisoned: {err}"))?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS security_knowledge_rules (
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
             );
             CREATE INDEX IF NOT EXISTS idx_sec_kb_rules_priority
               ON security_knowledge_rules(enabled, priority DESC, updated_at DESC);

             CREATE TABLE IF NOT EXISTS knowledge_remote_feeds (
               id TEXT PRIMARY KEY,
               name TEXT NOT NULL,
               url TEXT NOT NULL,
               public_key_hex TEXT NOT NULL DEFAULT '',
               allow_private_network INTEGER NOT NULL DEFAULT 0,
               enabled INTEGER NOT NULL DEFAULT 1,
               last_pack_version INTEGER NOT NULL DEFAULT 0,
               last_synced_at TEXT NOT NULL DEFAULT '',
               last_status TEXT NOT NULL DEFAULT 'never',
               last_error TEXT NOT NULL DEFAULT '',
               rules_imported INTEGER NOT NULL DEFAULT 0,
               created_at TEXT NOT NULL,
               updated_at TEXT NOT NULL
             );

             CREATE TABLE IF NOT EXISTS human_correction_log (
               id TEXT PRIMARY KEY,
               event_id TEXT NOT NULL DEFAULT '',
               node_id TEXT NOT NULL DEFAULT '',
               rule_id TEXT NOT NULL DEFAULT '',
               subject TEXT NOT NULL DEFAULT '',
               previous_verdict TEXT NOT NULL DEFAULT '',
               human_verdict TEXT NOT NULL,
               created_kb_rule_id TEXT NOT NULL DEFAULT '',
               superseded_rule_ids_json TEXT NOT NULL DEFAULT '[]',
               restored_quarantine_id TEXT NOT NULL DEFAULT '',
               note TEXT NOT NULL DEFAULT '',
               actor TEXT NOT NULL DEFAULT '',
               created_at TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_human_correction_created
               ON human_correction_log(created_at DESC);",
        )?;
        crate::knowledge_v2::ensure_builtin_knowledge_seeded(&connection)?;
        Ok(())
    }

    pub(super) async fn get_display_timezone(
        &self,
        default_timezone: &str,
    ) -> Result<String, PanelApiError> {
        let fallback = crate::timezone::normalize_timezone(default_timezone)
            .unwrap_or_else(|_| crate::timezone::DEFAULT_DISPLAY_TIMEZONE.to_string());
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let stored: Option<String> = connection
            .query_row(
                "SELECT value FROM panel_settings WHERE key = ?1",
                rusqlite::params![crate::timezone::SETTING_KEY_DISPLAY_TIMEZONE],
                |row| row.get(0),
            )
            .optional()?;
        match stored {
            Some(val) => Ok(crate::timezone::normalize_timezone(&val).unwrap_or(fallback)),
            None => Ok(fallback),
        }
    }

    pub(super) async fn set_display_timezone(
        &self,
        timezone: &str,
    ) -> Result<String, PanelApiError> {
        let canonical = crate::timezone::normalize_timezone(timezone)
            .map_err(|msg| PanelApiError::detail(StatusCode::BAD_REQUEST, "invalid_timezone", msg))?;
        let now = Utc::now().to_rfc3339();
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        connection.execute(
            "INSERT INTO panel_settings (key, value, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            rusqlite::params![
                crate::timezone::SETTING_KEY_DISPLAY_TIMEZONE,
                canonical,
                now
            ],
        )?;
        Ok(canonical)
    }

    async fn migrate_commands_check_constraint(&self) -> Result<()> {
        let connection = self
            .connection
            .lock()
            .map_err(|err| anyhow!("sqlite connection lock poisoned: {err}"))?;
        let existing_sql: Option<String> = connection
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'commands'",
                [],
                |row| row.get(0),
            )
            .ok();
        let Some(sql) = existing_sql else {
            return Ok(());
        };
        if sql.contains("'contain_ip'")
            && sql.contains("'remediate_risk'")
            && sql.contains("'upgrade_agent'")
            && sql.contains("'inspect_forensics'")
        {
            return Ok(());
        }
        connection.execute_batch(
            "PRAGMA foreign_keys = OFF;
             BEGIN IMMEDIATE;
             CREATE TABLE commands_migrated (
               id TEXT PRIMARY KEY,
               node_id TEXT NOT NULL,
               command_type TEXT NOT NULL CHECK (command_type IN ('temp_ban_ip', 'contain_ip', 'unban_ip', 'apply_policy', 'run_checks', 'remediate_risk', 'upgrade_agent', 'inspect_forensics')),
               args_json TEXT NOT NULL,
               state TEXT NOT NULL CHECK (state IN ('queued', 'delivered', 'accepted', 'running', 'succeeded', 'failed', 'rejected', 'expired', 'canceled')),
               idempotency_key TEXT NOT NULL DEFAULT '',
               signature_hex TEXT NOT NULL DEFAULT '',
               requested_by TEXT NOT NULL,
               approved_by TEXT,
               expires_at TEXT NOT NULL,
               created_at TEXT NOT NULL,
               updated_at TEXT NOT NULL
             );
             INSERT INTO commands_migrated SELECT id, node_id, command_type, args_json, state, idempotency_key, signature_hex, requested_by, approved_by, expires_at, created_at, updated_at FROM commands;
             DROP TABLE commands;
             ALTER TABLE commands_migrated RENAME TO commands;
             CREATE INDEX IF NOT EXISTS idx_commands_node_state ON commands(node_id, state, expires_at);
             COMMIT;
             PRAGMA foreign_keys = ON;",
        )?;
        Ok(())
    }

    pub(super) async fn ensure_column(
        &self,
        table: &str,
        column: &str,
        sqlite_definition: &str,
    ) -> Result<()> {
        let connection = self
            .connection
            .lock()
            .map_err(|err| anyhow!("sqlite connection lock poisoned: {err}"))?;
        let mut stmt = connection.prepare(&format!("PRAGMA table_info({table})"))?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let name: String = row.get(1)?;
            if name == column {
                return Ok(());
            }
        }
        connection.execute(
            &format!("ALTER TABLE {table} ADD COLUMN {column} {sqlite_definition}"),
            [],
        )?;
        Ok(())
    }

    pub(super) async fn ensure_index(&self, name: &str, table: &str, columns: &str) -> Result<()> {
        let connection = self
            .connection
            .lock()
            .map_err(|err| anyhow!("sqlite connection lock poisoned: {err}"))?;
        connection.execute(
            &format!("CREATE INDEX IF NOT EXISTS {name} ON {table}({columns})"),
            [],
        )?;
        Ok(())
    }

    pub(super) fn upsert_sql(
        &self,
        table: &str,
        columns: &[&str],
        conflict_columns: &[&str],
        update_columns: &[&str],
    ) -> String {
        let column_list = columns.join(", ");
        let placeholders = self.placeholders(columns.len());
        let updates = update_columns
            .iter()
            .map(|column| format!("{column} = excluded.{column}"))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "INSERT INTO {table} ({column_list}) VALUES ({placeholders}) ON CONFLICT({}) DO UPDATE SET {updates}",
            conflict_columns.join(", ")
        )
    }

    pub(super) fn placeholders(&self, count: usize) -> String {
        std::iter::repeat("?")
            .take(count)
            .collect::<Vec<_>>()
            .join(", ")
    }

    pub(super) fn placeholder(&self, _index: usize) -> String {
        "?".to_string()
    }

    pub(super) async fn execute_write(
        &self,
        sql: &str,
        values: &[DbValue],
    ) -> Result<(), PanelApiError> {
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let sqlite_values = values.iter().map(sqlite_value).collect::<Vec<_>>();
        connection.execute(sql, rusqlite::params_from_iter(sqlite_values))?;
        Ok(())
    }

    pub(super) async fn query_all(&self, sql: &str) -> Result<Value, PanelApiError> {
        self.query_all_with_values(sql, &[]).await
    }

    pub(super) async fn query_all_with_values(
        &self,
        sql: &str,
        values: &[DbValue],
    ) -> Result<Value, PanelApiError> {
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let mut statement = connection.prepare(sql)?;
        let column_names = statement
            .column_names()
            .into_iter()
            .map(str::to_string)
            .collect::<Vec<_>>();
        let sqlite_values = values.iter().map(sqlite_value).collect::<Vec<_>>();
        let rows = statement.query_map(rusqlite::params_from_iter(sqlite_values), |row| {
            let mut map = serde_json::Map::new();
            for (index, name) in column_names.iter().enumerate() {
                map.insert(name.clone(), sqlite_ref_to_json(row.get_ref(index)?));
            }
            Ok(Value::Object(map))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(Value::Array(out))
    }

    pub(super) async fn query_page(
        &self,
        dataset: PanelDataset,
        request: &PageRequest,
        role: PanelRole,
        allowed_nodes: Option<&[String]>,
    ) -> Result<(Value, i64), PanelApiError> {
        if dataset.table == "attack_fingerprints" {
            if let Some(allowed) = allowed_nodes {
                let (where_sql, values) = self.page_where_clause(dataset, request, None);
                let columns = dataset.columns.join(", ");
                let sql = format!(
                    "SELECT {columns}, nodes_json FROM {}{where_sql} ORDER BY {} DESC LIMIT 1000",
                    dataset.table, dataset.order_column
                );
                let raw = self.query_all_with_values(&sql, &values).await?;
                let mut filtered = Vec::new();
                if let Value::Array(rows) = raw {
                    for mut row in rows {
                        if fingerprint_row_matches_nodes(&mut row, allowed) {
                            filtered.push(row);
                        }
                    }
                }
                let total = filtered.len() as i64;
                let start = request.offset.min(filtered.len());
                let end = (start + request.limit).min(filtered.len());
                let mut items = Value::Array(filtered[start..end].to_vec());
                expand_dataset_json_columns(dataset.table, &mut items);
                if should_redact_dataset(dataset.table, role) {
                    redact_panel_value(&mut items);
                }
                return Ok((items, total));
            }
        }

        let scope_nodes = if dataset.table == "panel_audit_logs" {
            None
        } else {
            allowed_nodes
        };
        let (where_sql, mut values) = self.page_where_clause(dataset, request, scope_nodes);
        let count_sql = format!("SELECT COUNT(*) AS count FROM {}{where_sql}", dataset.table);
        let total = self.count_sql(&count_sql, &values).await?;

        let limit_placeholder = self.placeholder(values.len() + 1);
        let offset_placeholder = self.placeholder(values.len() + 2);
        values.push(DbValue::Integer(request.limit as i64));
        values.push(DbValue::Integer(request.offset as i64));
        let columns = dataset.columns.join(", ");
        let sql = format!(
            "SELECT {columns} FROM {}{where_sql} ORDER BY {} DESC LIMIT {limit_placeholder} OFFSET {offset_placeholder}",
            dataset.table, dataset.order_column
        );
        let mut items = self.query_all_with_values(&sql, &values).await?;
        expand_dataset_json_columns(dataset.table, &mut items);
        if should_redact_dataset(dataset.table, role) {
            redact_panel_value(&mut items);
        }
        Ok((items, total))
    }

    pub(super) async fn probe_sources_page(
        &self,
        request: &PageRequest,
        role: PanelRole,
        allowed_nodes: Option<&[String]>,
    ) -> Result<(Value, i64), PanelApiError> {
        let (where_sql, mut values) = self.probe_sources_where_clause(request, role, allowed_nodes);
        let count_sql = format!(
            "SELECT COUNT(*) AS count FROM (SELECT source_ip FROM probe_sources{where_sql} GROUP BY source_ip) grouped_sources"
        );
        let total = self.count_sql(&count_sql, &values).await?;

        let limit_placeholder = self.placeholder(values.len() + 1);
        let offset_placeholder = self.placeholder(values.len() + 2);
        values.push(DbValue::Integer(request.limit as i64));
        values.push(DbValue::Integer(request.offset as i64));

        let columns = [
            "MAX(last_seen) AS last_seen",
            "MIN(first_seen) AS first_seen",
            "MAX(node_id) AS node_name",
            "source_ip",
            "MAX(ip_version) AS ip_version",
            "MAX(CASE WHEN network_prefix IS NOT NULL AND network_prefix <> '' AND LOWER(network_prefix) <> 'unknown' THEN network_prefix ELSE '' END) AS network_prefix",
            "SUM(seen_count) AS seen_count",
            "CASE
                WHEN SUM(CASE WHEN LOWER(COALESCE(block_status, '')) LIKE '%permanent%' THEN 1 ELSE 0 END) > 0 THEN 'permanent_block'
                WHEN SUM(CASE WHEN LOWER(COALESCE(block_status, '')) LIKE '%block%' OR LOWER(COALESCE(block_status, '')) IN ('temporary', 'blocked') THEN 1 ELSE 0 END) > 0 THEN 'temporary_block'
                ELSE MAX(block_status)
             END AS block_status",
            "COALESCE(NULLIF(MAX(CASE WHEN country IS NOT NULL AND country <> '' AND LOWER(country) <> 'unknown' THEN country ELSE '' END), ''), 'unknown') AS country",
            "COALESCE(NULLIF(MAX(CASE WHEN asn IS NOT NULL AND asn <> '' AND LOWER(asn) <> 'unknown' THEN asn ELSE '' END), ''), 'unknown') AS asn",
            "COALESCE(NULLIF(MAX(CASE WHEN organization IS NOT NULL AND organization <> '' AND LOWER(organization) <> 'unknown' THEN organization ELSE '' END), ''), 'unknown') AS organization",
            "MAX(CASE WHEN categories_json IS NOT NULL AND categories_json <> '' AND categories_json <> '[]' THEN categories_json ELSE '' END) AS categories_json",
            "MAX(CASE WHEN rule_ids_json IS NOT NULL AND rule_ids_json <> '' AND rule_ids_json <> '[]' THEN rule_ids_json ELSE '' END) AS rule_ids_json",
            "MAX(CASE WHEN latest_reason IS NOT NULL AND latest_reason <> '' THEN latest_reason ELSE '' END) AS latest_reason",
            "MAX(CASE WHEN block_reason IS NOT NULL AND block_reason <> '' THEN block_reason ELSE '' END) AS block_reason",
        ];
        let sql = format!(
            "SELECT {} FROM probe_sources{where_sql} GROUP BY source_ip ORDER BY last_seen DESC LIMIT {limit_placeholder} OFFSET {offset_placeholder}",
            columns.join(", ")
        );
        let mut items = self.query_all_with_values(&sql, &values).await?;
        expand_dataset_json_columns("probe_sources", &mut items);
        if should_redact_dataset("probe_sources", role) {
            redact_panel_value(&mut items);
        }
        Ok((items, total))
    }

    pub(super) async fn latest_nodes_page(
        &self,
        columns: &'static [&'static str],
        request: &PageRequest,
        role: PanelRole,
        allowed_nodes: Option<&[String]>,
    ) -> Result<(Value, i64), PanelApiError> {
        let rows = self
            .latest_node_rows(columns, Some(request), role, allowed_nodes)
            .await?;
        let total = rows.len() as i64;
        let start = request.offset.min(rows.len());
        let end = (start + request.limit).min(rows.len());
        let mut items = Value::Array(rows[start..end].to_vec());
        expand_dataset_json_columns("nodes", &mut items);
        attach_node_statuses(&mut items);
        if should_redact_dataset("nodes", role) {
            redact_panel_value(&mut items);
        }
        Ok((items, total))
    }

    pub(super) async fn latest_node_rows(
        &self,
        columns: &'static [&'static str],
        request: Option<&PageRequest>,
        role: PanelRole,
        allowed_nodes: Option<&[String]>,
    ) -> Result<Vec<Value>, PanelApiError> {
        let (where_sql, values) = if let Some(request) = request {
            self.page_where_clause(
                PanelDataset {
                    table: "nodes",
                    order_column: "last_seen_at",
                    active_filter: None,
                    search_columns: node_search_columns(role),
                    columns,
                },
                request,
                allowed_nodes,
            )
        } else {
            let mut parts = Vec::new();
            let mut values = Vec::new();
            append_node_scope_clause(&mut parts, &mut values, "node_id", allowed_nodes);
            if parts.is_empty() {
                (String::new(), values)
            } else {
                (format!(" WHERE {}", parts.join(" AND ")), values)
            }
        };
        let sql = format!(
            "SELECT {} FROM nodes{where_sql} ORDER BY last_seen_at DESC",
            columns.join(", ")
        );
        let rows = self.query_all_with_values(&sql, &values).await?;
        let Value::Array(rows) = rows else {
            return Ok(Vec::new());
        };
        let mut latest = BTreeMap::<String, Value>::new();
        for row in rows {
            let node_name = row
                .get("node_name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .unwrap_or("unnamed-node")
                .to_string();
            let agent_version = row
                .get("agent_version")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if is_panel_placeholder_node(&node_name, agent_version) {
                continue;
            }
            let replace = latest
                .get(&node_name)
                .map(|existing| panel_row_is_newer(&row, existing, "last_seen_at"))
                .unwrap_or(true);
            if replace {
                latest.insert(node_name, row);
            }
        }
        let mut rows = latest.into_values().collect::<Vec<_>>();
        rows.sort_by_key(panel_node_sort_key);
        Ok(rows)
    }

    pub(super) async fn finding_detail(
        &self,
        id: &str,
        role: PanelRole,
        allowed_nodes: Option<&[String]>,
    ) -> Result<Value, PanelApiError> {
        let columns = [
            "id",
            "node_id",
            "node_id AS node_name",
            "rule_id",
            "title",
            "severity",
            "confidence",
            "category",
            "subject",
            "review_signature",
            "timestamp",
            "dedup_key",
            "evidence_json",
            "impact_json",
            "recommendations_json",
            "received_at",
        ];
        let sql = format!(
            "SELECT {} FROM findings WHERE id = {}",
            columns.join(", "),
            self.placeholder(1)
        );
        let Some(mut detail) = self
            .query_one_with_values(&sql, &[DbValue::Text(id.to_string())])
            .await?
        else {
            return Err(PanelApiError::new(
                StatusCode::NOT_FOUND,
                "finding_not_found",
            ));
        };
        let raw_node_id = detail
            .get("node_id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if !node_allowed(&raw_node_id, allowed_nodes) {
            return Err(PanelApiError::new(
                StatusCode::FORBIDDEN,
                "forbidden_node_scope",
            ));
        }
        if let Some(obj) = detail.as_object_mut() {
            obj.remove("node_id");
        }
        expand_json_column(&mut detail, "evidence_json", "evidence");
        expand_json_column(&mut detail, "impact_json", "impact");
        expand_json_column(&mut detail, "recommendations_json", "recommendations");
        if role == PanelRole::Private {
            let signature = detail
                .get("review_signature")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            detail["review"] = self
                .panel_review_value(ReviewTargetType::Finding, id)
                .await?
                .or(self
                    .panel_review_by_signature(ReviewTargetType::Finding, &signature)
                    .await?)
                .or(self.finding_review_value(id).await?)
                .unwrap_or(Value::Null);
        }
        if should_redact_dataset("findings", role) {
            redact_panel_value(&mut detail);
        }
        scope_panel_value(&mut detail, role);
        Ok(detail)
    }

    pub(super) async fn incident_detail(
        &self,
        id: &str,
        role: PanelRole,
        allowed_nodes: Option<&[String]>,
    ) -> Result<Value, PanelApiError> {
        let columns = [
            "id",
            "node_id",
            "node_id AS node_name",
            "title",
            "severity",
            "score",
            "first_seen",
            "last_seen",
            "summary",
            "review_signature",
            "payload_json",
            "received_at",
        ];
        let sql = format!(
            "SELECT {} FROM incidents WHERE id = {}",
            columns.join(", "),
            self.placeholder(1)
        );
        let Some(mut detail) = self
            .query_one_with_values(&sql, &[DbValue::Text(id.to_string())])
            .await?
        else {
            return Err(PanelApiError::new(
                StatusCode::NOT_FOUND,
                "incident_not_found",
            ));
        };
        let raw_node_id = detail
            .get("node_id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if !node_allowed(&raw_node_id, allowed_nodes) {
            return Err(PanelApiError::new(
                StatusCode::FORBIDDEN,
                "forbidden_node_scope",
            ));
        }
        if let Some(obj) = detail.as_object_mut() {
            obj.remove("node_id");
        }
        expand_json_column(&mut detail, "payload_json", "payload");
        if role == PanelRole::Private {
            let signature = detail
                .get("review_signature")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            detail["review"] = self
                .panel_review_value(ReviewTargetType::Incident, id)
                .await?
                .or(self
                    .panel_review_by_signature(ReviewTargetType::Incident, &signature)
                    .await?)
                .unwrap_or(Value::Null);
        }
        if should_redact_dataset("incidents", role) {
            redact_panel_value(&mut detail);
        }
        scope_panel_value(&mut detail, role);
        Ok(detail)
    }

    pub(super) async fn trend_points(
        &self,
        request: &PageRequest,
        allowed_nodes: Option<&[String]>,
        display_timezone: &str,
        default_timezone: &str,
    ) -> Result<Value, PanelApiError> {
        let mut values = Vec::new();
        let mut filters = vec![review_not_false_positive_filter(
            "findings",
            ReviewTargetType::Finding,
        )];
        append_node_scope_clause(&mut filters, &mut values, "node_id", allowed_nodes);
        if let Some(from) = request.from {
            filters.push(format!(
                "timestamp >= {}",
                self.placeholder(values.len() + 1)
            ));
            values.push(DbValue::Text(from.to_rfc3339()));
        }
        if let Some(to) = request.to {
            filters.push(format!(
                "timestamp <= {}",
                self.placeholder(values.len() + 1)
            ));
            values.push(DbValue::Text(to.to_rfc3339()));
        }
        let where_sql = format!(" WHERE {}", filters.join(" AND "));
        let sql = format!(
            "SELECT timestamp, severity
             FROM findings{where_sql}
             ORDER BY timestamp ASC"
        );
        let rows = self.query_all_with_values(&sql, &values).await?;
        let Value::Array(rows) = rows else {
            return Ok(Value::Array(Vec::new()));
        };
        let mut buckets: BTreeMap<(i64, String), BTreeMap<String, i64>> = BTreeMap::new();
        for row in rows {
            let timestamp = row
                .get("timestamp")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let Some(key) = crate::timezone::bucket_for_timestamp(
                timestamp,
                display_timezone,
                true,
                default_timezone,
            ) else {
                continue;
            };
            let severity = row
                .get("severity")
                .and_then(Value::as_str)
                .unwrap_or("Unknown")
                .to_string();
            *buckets
                .entry(key)
                .or_default()
                .entry(severity)
                .or_default() += 1;
        }
        let limit = request.limit.min(500);
        let items = buckets
            .into_iter()
            .take(limit)
            .map(|((_, bucket), severities)| {
                let total = severities.values().sum::<i64>();
                json!({
                    "bucket": bucket,
                    "total": total,
                    "severity": severities
                })
            })
            .collect::<Vec<_>>();
        Ok(Value::Array(items))
    }

    pub(super) async fn finding_review_value(
        &self,
        finding_id: &str,
    ) -> Result<Option<Value>, PanelApiError> {
        let columns = ["finding_id", "verdict", "note", "reviewer", "reviewed_at"];
        let sql = format!(
            "SELECT {} FROM finding_reviews WHERE finding_id = {}",
            columns.join(", "),
            self.placeholder(1)
        );
        self.query_one_with_values(&sql, &[DbValue::Text(finding_id.to_string())])
            .await
    }

    pub(super) async fn panel_review_value(
        &self,
        target_type: ReviewTargetType,
        target_id: &str,
    ) -> Result<Option<Value>, PanelApiError> {
        let columns = [
            "target_type",
            "target_id",
            "review_signature",
            "verdict",
            "note",
            "reviewer",
            "reviewed_at",
        ];
        let sql = format!(
            "SELECT {} FROM panel_reviews WHERE target_type = {} AND target_id = {}",
            columns.join(", "),
            self.placeholder(1),
            self.placeholder(2)
        );
        self.query_one_with_values(
            &sql,
            &[
                DbValue::Text(target_type.as_str().to_string()),
                DbValue::Text(target_id.to_string()),
            ],
        )
        .await
    }

    pub(super) async fn attach_panel_reviews(
        &self,
        target_type: ReviewTargetType,
        rows: &mut Value,
        role: PanelRole,
    ) -> Result<(), PanelApiError> {
        let Value::Array(items) = rows else {
            return Ok(());
        };
        for item in items {
            let Some(target_id) = item.get("id").and_then(Value::as_str).map(str::to_string) else {
                continue;
            };
            let signature = item
                .get("review_signature")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            if let Some(review) = self
                .panel_review_value(target_type, &target_id)
                .await?
                .or(self
                    .panel_review_by_signature(target_type, &signature)
                    .await?)
            {
                let verdict = review
                    .get("verdict")
                    .and_then(Value::as_str)
                    .unwrap_or("needs_review")
                    .to_string();
                item["review_verdict"] = Value::String(verdict);
                item["status"] = item["review_verdict"].clone();
                if role == PanelRole::Private {
                    item["review"] = review;
                }
            } else {
                item["review_verdict"] = Value::String("needs_review".to_string());
                item["status"] = Value::String("needs_review".to_string());
            }
        }
        Ok(())
    }

    pub(super) async fn query_one_with_values(
        &self,
        sql: &str,
        values: &[DbValue],
    ) -> Result<Option<Value>, PanelApiError> {
        let rows = self.query_all_with_values(sql, values).await?;
        let Value::Array(mut rows) = rows else {
            return Ok(None);
        };
        Ok(rows.pop())
    }

    pub(super) async fn upsert_finding_review(
        &self,
        review: &FindingReview,
    ) -> Result<PanelReview, PanelApiError> {
        let exists_sql = format!(
            "SELECT COUNT(*) AS count FROM findings WHERE id = {}",
            self.placeholder(1)
        );
        if self
            .count_sql(&exists_sql, &[DbValue::Text(review.finding_id.clone())])
            .await?
            == 0
        {
            return Err(PanelApiError::new(
                StatusCode::NOT_FOUND,
                "finding_not_found",
            ));
        }
        self.write_finding_review_row(review).await?;
        let panel_review = PanelReview {
            target_type: ReviewTargetType::Finding,
            target_id: review.finding_id.clone(),
            review_signature: self
                .target_review_signature(ReviewTargetType::Finding, &review.finding_id)
                .await?,
            verdict: review.verdict.clone(),
            note: review.note.clone(),
            reviewer: review.reviewer.clone(),
            reviewed_at: review.reviewed_at,
        };
        self.write_panel_review_row(&panel_review).await?;
        self.sync_review_feedback(&panel_review).await?;
        self.insert_audit_log(
            "finding_review",
            &review.reviewer,
            "finding",
            &review.finding_id,
            json!({
                "verdict": review.verdict,
                "note_present": !review.note.is_empty()
            }),
            review.reviewed_at,
        )
        .await?;
        Ok(panel_review)
    }

    pub(super) async fn upsert_panel_review(
        &self,
        review: &PanelReview,
    ) -> Result<PanelReview, PanelApiError> {
        let exists_sql = format!(
            "SELECT COUNT(*) AS count FROM {} WHERE {} = {}",
            review.target_type.table(),
            review.target_type.id_column(),
            self.placeholder(1)
        );
        if self
            .count_sql(&exists_sql, &[DbValue::Text(review.target_id.clone())])
            .await?
            == 0
        {
            return Err(PanelApiError::new(
                StatusCode::NOT_FOUND,
                review.target_type.not_found_error(),
            ));
        }
        let scoped_review = PanelReview {
            review_signature: self
                .target_review_signature(review.target_type, &review.target_id)
                .await?,
            ..review.clone()
        };
        self.write_panel_review_row(&scoped_review).await?;
        if scoped_review.target_type == ReviewTargetType::Finding {
            let legacy_review = FindingReview {
                finding_id: scoped_review.target_id.clone(),
                verdict: scoped_review.verdict.clone(),
                note: scoped_review.note.clone(),
                reviewer: scoped_review.reviewer.clone(),
                reviewed_at: scoped_review.reviewed_at,
            };
            self.write_finding_review_row(&legacy_review).await?;
        }
        self.sync_review_feedback(&scoped_review).await?;
        self.insert_audit_log(
            "panel_review",
            &scoped_review.reviewer,
            scoped_review.target_type.as_str(),
            &scoped_review.target_id,
            json!({
                "verdict": scoped_review.verdict,
                "note_present": !scoped_review.note.is_empty(),
                "similar_scope": !scoped_review.review_signature.is_empty()
            }),
            scoped_review.reviewed_at,
        )
        .await?;
        Ok(scoped_review)
    }

    pub(super) async fn sync_review_feedback(
        &self,
        review: &PanelReview,
    ) -> Result<(), PanelApiError> {
        if review.target_type != ReviewTargetType::Finding {
            return Ok(());
        }
        let Some(verdict) = fingerprint_verdict_from_review(&review.verdict) else {
            return Ok(());
        };
        let sql = format!(
            "SELECT node_id, evidence_json FROM findings WHERE id = {}",
            self.placeholder(1)
        );
        let Some(row) = self
            .query_one_with_values(&sql, &[DbValue::Text(review.target_id.clone())])
            .await?
        else {
            return Ok(());
        };
        let Some(fingerprint_id) =
            evidence_value_from_json(row.get("evidence_json"), "attack_fingerprint_id")
        else {
            return Ok(());
        };
        if fingerprint_id.trim().is_empty() {
            return Ok(());
        }
        let updated = self
            .update_attack_fingerprint_verdict(&fingerprint_id, verdict)
            .await?;
        if updated {
            self.insert_audit_log(
                "fingerprint_feedback",
                &review.reviewer,
                "attack_fingerprint",
                &fingerprint_id,
                json!({
                    "source_review_target": &review.target_id,
                    "source_review_signature": &review.review_signature,
                    "review_verdict": &review.verdict,
                    "fingerprint_verdict": verdict
                }),
                review.reviewed_at,
            )
            .await?;
        }
        Ok(())
    }

    pub(super) async fn update_attack_fingerprint_verdict(
        &self,
        fingerprint_id: &str,
        verdict: &str,
    ) -> Result<bool, PanelApiError> {
        let existing = self
            .query_one_with_values(
                &format!(
                    "SELECT verdict FROM attack_fingerprints WHERE id = {}",
                    self.placeholder(1)
                ),
                &[DbValue::Text(fingerprint_id.to_string())],
            )
            .await?;
        let Some(existing) = existing else {
            return Ok(false);
        };
        let merged = strongest_fingerprint_verdict(
            existing
                .get("verdict")
                .and_then(Value::as_str)
                .unwrap_or("unknown"),
            verdict,
        );
        self.execute_write(
            &format!(
                "UPDATE attack_fingerprints SET verdict = {}, updated_at = {} WHERE id = {}",
                self.placeholder(1),
                self.placeholder(2),
                self.placeholder(3)
            ),
            &[
                DbValue::Text(merged),
                DbValue::Text(Utc::now().to_rfc3339()),
                DbValue::Text(fingerprint_id.to_string()),
            ],
        )
        .await?;
        Ok(true)
    }

    pub(super) async fn review_feedback_summary(&self) -> Result<Value, PanelApiError> {
        self.query_all(
            "SELECT target_type, verdict, COUNT(*) AS count
             FROM panel_reviews
             GROUP BY target_type, verdict
             ORDER BY target_type ASC, verdict ASC",
        )
        .await
    }

    pub(super) async fn write_finding_review_row(
        &self,
        review: &FindingReview,
    ) -> Result<(), PanelApiError> {
        let columns = ["finding_id", "verdict", "note", "reviewer", "reviewed_at"];
        let sql = self.upsert_sql(
            "finding_reviews",
            &columns,
            &["finding_id"],
            &["verdict", "note", "reviewer", "reviewed_at"],
        );
        self.execute_write(
            &sql,
            &[
                DbValue::Text(review.finding_id.clone()),
                DbValue::Text(review.verdict.clone()),
                DbValue::Text(review.note.clone()),
                DbValue::Text(review.reviewer.clone()),
                DbValue::Text(review.reviewed_at.to_rfc3339()),
            ],
        )
        .await
    }

    pub(super) async fn write_panel_review_row(
        &self,
        review: &PanelReview,
    ) -> Result<(), PanelApiError> {
        let columns = [
            "target_type",
            "target_id",
            "review_signature",
            "verdict",
            "note",
            "reviewer",
            "reviewed_at",
        ];
        let sql = self.upsert_sql(
            "panel_reviews",
            &columns,
            &["target_type", "target_id"],
            &[
                "review_signature",
                "verdict",
                "note",
                "reviewer",
                "reviewed_at",
            ],
        );
        self.execute_write(
            &sql,
            &[
                DbValue::Text(review.target_type.as_str().to_string()),
                DbValue::Text(review.target_id.clone()),
                DbValue::Text(review.review_signature.clone()),
                DbValue::Text(review.verdict.clone()),
                DbValue::Text(review.note.clone()),
                DbValue::Text(review.reviewer.clone()),
                DbValue::Text(review.reviewed_at.to_rfc3339()),
            ],
        )
        .await
    }

    pub(super) async fn target_review_signature(
        &self,
        target_type: ReviewTargetType,
        target_id: &str,
    ) -> Result<String, PanelApiError> {
        let columns = match target_type {
            ReviewTargetType::Finding => {
                "node_id, rule_id, category, subject, title, review_signature"
            }
            ReviewTargetType::Incident => "node_id, severity, title, summary, review_signature",
            ReviewTargetType::BaselineDrift => {
                "node_id, rule_id, category, subject, tier, review_signature"
            }
        };
        let sql = format!(
            "SELECT {columns} FROM {} WHERE {} = {}",
            target_type.table(),
            target_type.id_column(),
            self.placeholder(1)
        );
        let Some(row) = self
            .query_one_with_values(&sql, &[DbValue::Text(target_id.to_string())])
            .await?
        else {
            return Err(PanelApiError::new(
                StatusCode::NOT_FOUND,
                target_type.not_found_error(),
            ));
        };
        let existing = row
            .get("review_signature")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim()
            .to_string();
        if !existing.is_empty() {
            return Ok(existing);
        }
        let signature = review_signature_from_row(target_type, &row);
        self.execute_write(
            &format!(
                "UPDATE {} SET review_signature = {} WHERE {} = {}",
                target_type.table(),
                self.placeholder(1),
                target_type.id_column(),
                self.placeholder(2)
            ),
            &[
                DbValue::Text(signature.clone()),
                DbValue::Text(target_id.to_string()),
            ],
        )
        .await?;
        Ok(signature)
    }

    pub(super) async fn panel_review_by_signature(
        &self,
        target_type: ReviewTargetType,
        signature: &str,
    ) -> Result<Option<Value>, PanelApiError> {
        if signature.trim().is_empty() {
            return Ok(None);
        }
        let columns = [
            "target_type",
            "target_id",
            "review_signature",
            "verdict",
            "note",
            "reviewer",
            "reviewed_at",
        ];
        let sql = format!(
            "SELECT {} FROM panel_reviews
             WHERE target_type = {} AND review_signature = {}
             ORDER BY reviewed_at DESC LIMIT 1",
            columns.join(", "),
            self.placeholder(1),
            self.placeholder(2)
        );
        self.query_one_with_values(
            &sql,
            &[
                DbValue::Text(target_type.as_str().to_string()),
                DbValue::Text(signature.to_string()),
            ],
        )
        .await
    }

    pub(super) async fn insert_audit_log(
        &self,
        action: &str,
        actor: &str,
        target_type: &str,
        target_id: &str,
        detail: Value,
        created_at: DateTime<Utc>,
    ) -> Result<(), PanelApiError> {
        let columns = [
            "id",
            "action",
            "actor",
            "target_type",
            "target_id",
            "detail_json",
            "created_at",
        ];
        let timestamp_key = created_at
            .timestamp_nanos_opt()
            .map(|value| value.to_string())
            .unwrap_or_else(|| created_at.timestamp_millis().to_string());
        let id = format!("{action}:{target_type}:{target_id}:{timestamp_key}");
        let sql = format!(
            "INSERT INTO panel_audit_logs ({}) VALUES ({})",
            columns.join(", "),
            self.placeholders(columns.len())
        );
        self.execute_write(
            &sql,
            &[
                DbValue::Text(id),
                DbValue::Text(action.to_string()),
                DbValue::Text(if actor.trim().is_empty() {
                    "panel".to_string()
                } else {
                    actor.to_string()
                }),
                DbValue::Text(target_type.to_string()),
                DbValue::Text(target_id.to_string()),
                DbValue::Text(json_string(detail)?),
                DbValue::Text(created_at.to_rfc3339()),
            ],
        )
        .await
    }

    pub(super) async fn target_node_id(
        &self,
        target_type: ReviewTargetType,
        target_id: &str,
    ) -> Result<Option<String>, PanelApiError> {
        let sql = format!(
            "SELECT node_id FROM {} WHERE {} = {}",
            target_type.table(),
            target_type.id_column(),
            self.placeholder(1)
        );
        let Some(row) = self
            .query_one_with_values(&sql, &[DbValue::Text(target_id.to_string())])
            .await?
        else {
            return Ok(None);
        };
        Ok(row
            .get("node_id")
            .and_then(Value::as_str)
            .map(str::to_string))
    }

    pub(super) async fn count_scoped(
        &self,
        table: &str,
        extra_where: Option<&str>,
        allowed_nodes: Option<&[String]>,
    ) -> Result<i64, PanelApiError> {
        let mut parts = Vec::new();
        let mut values = Vec::new();
        if let Some(where_clause) = extra_where {
            parts.push(where_clause.to_string());
        }
        append_node_scope_clause(&mut parts, &mut values, "node_id", allowed_nodes);
        let sql = if parts.is_empty() {
            format!("SELECT COUNT(*) AS count FROM {table}")
        } else {
            format!(
                "SELECT COUNT(*) AS count FROM {table} WHERE {}",
                parts.join(" AND ")
            )
        };
        self.count_sql(&sql, &values).await
    }

    pub(super) async fn count_distinct_scoped(
        &self,
        table: &str,
        column: &str,
        extra_where: Option<&str>,
        allowed_nodes: Option<&[String]>,
    ) -> Result<i64, PanelApiError> {
        let mut parts = Vec::new();
        let mut values = Vec::new();
        if let Some(where_clause) = extra_where {
            parts.push(where_clause.to_string());
        }
        append_node_scope_clause(&mut parts, &mut values, "node_id", allowed_nodes);
        let sql = if parts.is_empty() {
            format!("SELECT COUNT(DISTINCT {column}) AS count FROM {table}")
        } else {
            format!(
                "SELECT COUNT(DISTINCT {column}) AS count FROM {table} WHERE {}",
                parts.join(" AND ")
            )
        };
        self.count_sql(&sql, &values).await
    }

    pub(super) async fn count_attack_fingerprints_scoped(
        &self,
        allowed_nodes: Option<&[String]>,
    ) -> Result<i64, PanelApiError> {
        let Some(allowed) = allowed_nodes else {
            return self.count("attack_fingerprints", None).await;
        };
        if allowed.is_empty() {
            return Ok(0);
        }
        let rows = self
            .query_all("SELECT nodes_json FROM attack_fingerprints")
            .await?;
        let Value::Array(items) = rows else {
            return Ok(0);
        };
        let count = items
            .into_iter()
            .filter(|row| {
                row.get("nodes_json")
                    .and_then(Value::as_str)
                    .and_then(|text| serde_json::from_str::<Vec<String>>(text).ok())
                    .is_some_and(|nodes| nodes.iter().any(|n| allowed.iter().any(|a| a == n)))
            })
            .count();
        Ok(count as i64)
    }

    pub(super) fn page_where_clause(
        &self,
        dataset: PanelDataset,
        request: &PageRequest,
        allowed_nodes: Option<&[String]>,
    ) -> (String, Vec<DbValue>) {
        let mut parts = Vec::new();
        let mut values = Vec::new();
        if let Some(filter) = dataset.active_filter {
            parts.push(filter.to_string());
        }
        append_node_scope_clause(&mut parts, &mut values, "node_id", allowed_nodes);
        if let Some(from) = request.from {
            values.push(DbValue::Text(from.to_rfc3339()));
            parts.push(format!(
                "{} >= {}",
                dataset.order_column,
                self.placeholder(values.len())
            ));
        }
        if let Some(to) = request.to {
            values.push(DbValue::Text(to.to_rfc3339()));
            parts.push(format!(
                "{} <= {}",
                dataset.order_column,
                self.placeholder(values.len())
            ));
        }
        self.push_search_clause(&mut parts, &mut values, dataset.search_columns, request);
        if parts.is_empty() {
            (String::new(), values)
        } else {
            (format!(" WHERE {}", parts.join(" AND ")), values)
        }
    }

    pub(super) fn probe_sources_where_clause(
        &self,
        request: &PageRequest,
        role: PanelRole,
        allowed_nodes: Option<&[String]>,
    ) -> (String, Vec<DbValue>) {
        let mut parts = vec![blocked_probe_source_filter().to_string()];
        let mut values = Vec::new();
        append_node_scope_clause(&mut parts, &mut values, "node_id", allowed_nodes);
        if let Some(from) = request.from {
            values.push(DbValue::Text(from.to_rfc3339()));
            parts.push(format!("last_seen >= {}", self.placeholder(values.len())));
        }
        if let Some(to) = request.to {
            values.push(DbValue::Text(to.to_rfc3339()));
            parts.push(format!("last_seen <= {}", self.placeholder(values.len())));
        }
        let search_columns = match role {
            PanelRole::Public => &[
                "source_ip",
                "block_status",
                "country",
                "asn",
                "organization",
                "categories_json",
                "rule_ids_json",
            ][..],
            PanelRole::Private => &[
                "node_id",
                "source_ip",
                "network_prefix",
                "block_status",
                "country",
                "asn",
                "organization",
                "categories_json",
                "rule_ids_json",
                "latest_reason",
                "block_reason",
            ][..],
        };
        self.push_search_clause(&mut parts, &mut values, search_columns, request);
        (format!(" WHERE {}", parts.join(" AND ")), values)
    }

    fn push_search_clause(
        &self,
        parts: &mut Vec<String>,
        values: &mut Vec<DbValue>,
        columns: &[&str],
        request: &PageRequest,
    ) {
        let Some(query) = request.query.as_deref() else {
            return;
        };
        if columns.is_empty() {
            return;
        }
        let pattern = format!("%{}%", escape_sql_like(query.to_lowercase().as_str()));
        let predicates = columns
            .iter()
            .map(|column| {
                values.push(DbValue::Text(pattern.clone()));
                format!(
                    "LOWER(COALESCE({column}, '')) LIKE {} ESCAPE '\\'",
                    self.placeholder(values.len())
                )
            })
            .collect::<Vec<_>>();
        parts.push(format!("({})", predicates.join(" OR ")));
    }

    pub(super) async fn count(
        &self,
        table: &str,
        where_clause: Option<&str>,
    ) -> Result<i64, PanelApiError> {
        let sql = match where_clause {
            Some(where_clause) => {
                format!("SELECT COUNT(*) AS count FROM {table} WHERE {where_clause}")
            }
            None => format!("SELECT COUNT(*) AS count FROM {table}"),
        };
        self.count_sql(&sql, &[]).await
    }

    pub(super) async fn count_sql(
        &self,
        sql: &str,
        values: &[DbValue],
    ) -> Result<i64, PanelApiError> {
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        let sqlite_values = values.iter().map(sqlite_value).collect::<Vec<_>>();
        let count =
            connection.query_row(sql, rusqlite::params_from_iter(sqlite_values), |row| {
                row.get::<_, i64>(0)
            })?;
        Ok(count)
    }

    pub(super) async fn insert_nonce(
        &self,
        headers: &HeaderMap,
        node_id: &str,
    ) -> Result<(), PanelApiError> {
        let now = Utc::now().timestamp();
        let nonce = header(headers, "x-vps-sentinel-nonce")?;
        let connection = self.connection.lock().map_err(sqlite_lock_error)?;
        connection.execute(
            "DELETE FROM ingest_nonces WHERE expires_at < ?",
            rusqlite::params![now],
        )?;
        let existing = connection
            .query_row(
                "SELECT nonce FROM ingest_nonces WHERE nonce = ?",
                rusqlite::params![&nonce],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        if existing.is_some() {
            return Err(PanelApiError::new(StatusCode::CONFLICT, "nonce_replay"));
        }
        connection.execute(
            "INSERT INTO ingest_nonces (nonce, node_id, expires_at) VALUES (?, ?, ?)",
            rusqlite::params![&nonce, node_id, now + SIGNATURE_WINDOW_SECONDS * 2],
        )?;
        Ok(())
    }

    pub(super) async fn persist_payload(
        &self,
        payload: &PanelEnvelope,
        node_name: &str,
    ) -> Result<(), PanelApiError> {
        let received_at = Utc::now().to_rfc3339();
        let node = &payload.node;
        let node_name = redact_ip_text(node_name);
        self.upsert_node(&node_name, node, payload.sent_at, &received_at)
            .await?;
        self.upsert_heartbeat(&node_name, payload, &received_at)
            .await?;
        for finding in &payload.findings {
            self.upsert_finding(&node_name, finding, &received_at)
                .await?;
        }
        for incident in &payload.incidents {
            self.upsert_incident(&node_name, incident, &received_at)
                .await?;
        }
        for drift in &payload.baseline_drifts {
            self.upsert_drift(&node_name, drift, &received_at).await?;
        }
        for block in &payload.active_blocks {
            self.upsert_block(&node_name, block, &received_at).await?;
        }
        for source in &payload.probe_sources {
            self.upsert_probe_source(&node_name, source, &received_at)
                .await?;
        }
        Ok(())
    }

    pub(super) async fn upsert_node(
        &self,
        node_name: &str,
        node: &PanelNode,
        sent_at: DateTime<Utc>,
        received_at: &str,
    ) -> Result<(), PanelApiError> {
        let sql = self.upsert_sql(
            "nodes",
            &[
                "node_id",
                "node_name",
                "host_id",
                "hostname",
                "agent_version",
                "privacy_mode",
                "enabled_features_json",
                "storage_json",
                "metrics_json",
                "last_seen_at",
                "updated_at",
            ],
            &["node_id"],
            &[
                "node_name",
                "host_id",
                "hostname",
                "agent_version",
                "privacy_mode",
                "enabled_features_json",
                "storage_json",
                "metrics_json",
                "last_seen_at",
                "updated_at",
            ],
        );
        self.execute_write(
            &sql,
            &[
                DbValue::Text(node_name.to_string()),
                DbValue::Text(node_name.to_string()),
                DbValue::Text(String::new()),
                DbValue::Text(safe_panel_hostname(&node.hostname).unwrap_or_default()),
                DbValue::Text(node.agent_version.clone()),
                DbValue::Text(node.privacy_mode.clone()),
                DbValue::Text(json_string(&node.enabled_features)?),
                DbValue::Text(json_string(&node.storage)?),
                DbValue::Text(json_string(
                    node.metrics.clone().unwrap_or_else(|| json!({})),
                )?),
                DbValue::Text(sent_at.to_rfc3339()),
                DbValue::Text(received_at.to_string()),
            ],
        )
        .await?;
        Ok(())
    }

    pub(super) async fn upsert_heartbeat(
        &self,
        node_name: &str,
        payload: &PanelEnvelope,
        received_at: &str,
    ) -> Result<(), PanelApiError> {
        let mut scan = payload.scan.clone();
        redact_panel_value(&mut scan);
        let sql = self.upsert_sql(
            "heartbeats",
            &[
                "message_id",
                "node_id",
                "sent_at",
                "received_at",
                "scan_json",
            ],
            &["message_id"],
            &["sent_at", "received_at", "scan_json"],
        );
        self.execute_write(
            &sql,
            &[
                DbValue::Text(payload.message_id.clone()),
                DbValue::Text(node_name.to_string()),
                DbValue::Text(payload.sent_at.to_rfc3339()),
                DbValue::Text(received_at.to_string()),
                DbValue::Text(json_string(&scan)?),
            ],
        )
        .await?;
        Ok(())
    }

    pub(super) async fn upsert_finding(
        &self,
        node_id: &str,
        finding: &PanelFinding,
        received_at: &str,
    ) -> Result<(), PanelApiError> {
        let mut evidence = json!(finding.evidence);
        redact_panel_value(&mut evidence);
        let impact = redact_text_list(&finding.impact);
        let recommendations = redact_text_list(&finding.recommendations);
        let title = redact_ip_text(&finding.title);
        let subject = redact_ip_text(&finding.subject);
        let dedup_key = redact_ip_text(&finding.dedup_key);
        let review_signature = finding_review_signature(
            node_id,
            &finding.rule_id,
            &finding.category,
            &subject,
            &title,
        );
        let sql = self.upsert_sql(
            "findings",
            &[
                "id",
                "node_id",
                "rule_id",
                "title",
                "severity",
                "confidence",
                "category",
                "subject",
                "review_signature",
                "timestamp",
                "dedup_key",
                "evidence_json",
                "impact_json",
                "recommendations_json",
                "received_at",
            ],
            &["id"],
            &[
                "title",
                "severity",
                "confidence",
                "category",
                "subject",
                "review_signature",
                "timestamp",
                "dedup_key",
                "evidence_json",
                "impact_json",
                "recommendations_json",
                "received_at",
            ],
        );
        self.execute_write(
            &sql,
            &[
                DbValue::Text(finding.id.clone()),
                DbValue::Text(node_id.to_string()),
                DbValue::Text(finding.rule_id.clone()),
                DbValue::Text(title),
                DbValue::Text(finding.severity.clone()),
                DbValue::Text(finding.confidence.clone()),
                DbValue::Text(finding.category.clone()),
                DbValue::Text(subject),
                DbValue::Text(review_signature),
                DbValue::Text(finding.timestamp.to_rfc3339()),
                DbValue::Text(dedup_key),
                DbValue::Text(json_string(&evidence)?),
                DbValue::Text(json_string(&impact)?),
                DbValue::Text(json_string(&recommendations)?),
                DbValue::Text(received_at.to_string()),
            ],
        )
        .await?;
        if let Some(update) = panel_attack_fingerprint_update(node_id, finding) {
            self.upsert_attack_fingerprint(&update).await?;
        }
        Ok(())
    }

    pub(super) async fn upsert_attack_fingerprint(
        &self,
        update: &PanelAttackFingerprintUpdate,
    ) -> Result<(), PanelApiError> {
        let existing = self
            .query_one_with_values(
                &format!(
                    "SELECT first_seen_at, last_seen_at, seen_count, nodes_json, source_ips_json, rule_ids_json, categories_json, score, confidence, verdict, source_count FROM attack_fingerprints WHERE id = {}",
                    self.placeholder(1)
                ),
                &[DbValue::Text(update.id.clone())],
            )
            .await?;
        let nodes = merge_json_set(
            existing.as_ref().and_then(|row| row.get("nodes_json")),
            &update.node_name,
        );
        let source_ips = merge_json_set(
            existing.as_ref().and_then(|row| row.get("source_ips_json")),
            &update.source_ip,
        );
        let rule_ids = merge_json_set(
            existing.as_ref().and_then(|row| row.get("rule_ids_json")),
            &update.rule_id,
        );
        let categories = merge_json_set(
            existing.as_ref().and_then(|row| row.get("categories_json")),
            &update.category,
        );
        let first_seen_at = existing
            .as_ref()
            .map(|row| min_time_string(row.get("first_seen_at"), update.first_seen_at))
            .unwrap_or_else(|| update.first_seen_at.to_rfc3339());
        let last_seen_at = existing
            .as_ref()
            .map(|row| max_time_string(row.get("last_seen_at"), update.last_seen_at))
            .unwrap_or_else(|| update.last_seen_at.to_rfc3339());
        let existing_seen = existing
            .as_ref()
            .and_then(|row| row.get("seen_count"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let seen_count = existing_seen.saturating_add(1).max(update.seen_count);
        let score = existing
            .as_ref()
            .and_then(|row| row.get("score"))
            .and_then(Value::as_i64)
            .unwrap_or(0)
            .max(update.score);
        let confidence = existing
            .as_ref()
            .and_then(|row| row.get("confidence"))
            .and_then(Value::as_i64)
            .unwrap_or(0)
            .max(update.confidence);
        let verdict = strongest_fingerprint_verdict(
            existing
                .as_ref()
                .and_then(|row| row.get("verdict"))
                .and_then(Value::as_str)
                .unwrap_or("unknown"),
            &update.verdict,
        );
        let existing_source_count = existing
            .as_ref()
            .and_then(|row| row.get("source_count"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let source_count = existing_source_count
            .max(update.source_count)
            .max(source_ips.len() as i64);
        let columns = [
            "id",
            "kind",
            "title",
            "first_seen_at",
            "last_seen_at",
            "seen_count",
            "node_count",
            "source_count",
            "nodes_json",
            "source_ips_json",
            "rule_ids_json",
            "categories_json",
            "score",
            "confidence",
            "verdict",
            "summary",
            "updated_at",
        ];
        let sql = self.upsert_sql(
            "attack_fingerprints",
            &columns,
            &["id"],
            &[
                "kind",
                "title",
                "first_seen_at",
                "last_seen_at",
                "seen_count",
                "node_count",
                "source_count",
                "nodes_json",
                "source_ips_json",
                "rule_ids_json",
                "categories_json",
                "score",
                "confidence",
                "verdict",
                "summary",
                "updated_at",
            ],
        );
        self.execute_write(
            &sql,
            &[
                DbValue::Text(update.id.clone()),
                DbValue::Text(update.kind.clone()),
                DbValue::Text(update.title.clone()),
                DbValue::Text(first_seen_at),
                DbValue::Text(last_seen_at),
                DbValue::Integer(seen_count),
                DbValue::Integer(nodes.len() as i64),
                DbValue::Integer(source_count),
                DbValue::Text(json_string(&nodes)?),
                DbValue::Text(json_string(&source_ips)?),
                DbValue::Text(json_string(&rule_ids)?),
                DbValue::Text(json_string(&categories)?),
                DbValue::Integer(score),
                DbValue::Integer(confidence),
                DbValue::Text(verdict),
                DbValue::Text(update.summary.clone()),
                DbValue::Text(Utc::now().to_rfc3339()),
            ],
        )
        .await
    }

    pub(super) async fn upsert_incident(
        &self,
        node_id: &str,
        incident: &PanelIncident,
        received_at: &str,
    ) -> Result<(), PanelApiError> {
        let mut payload = json!(incident);
        redact_panel_value(&mut payload);
        let title = redact_ip_text(&incident.title);
        let summary = redact_ip_text(&incident.summary);
        let review_signature =
            incident_review_signature(node_id, &incident.severity, &title, &summary);
        let sql = self.upsert_sql(
            "incidents",
            &[
                "id",
                "node_id",
                "title",
                "severity",
                "score",
                "first_seen",
                "last_seen",
                "summary",
                "review_signature",
                "payload_json",
                "received_at",
            ],
            &["id"],
            &[
                "title",
                "severity",
                "score",
                "first_seen",
                "last_seen",
                "summary",
                "review_signature",
                "payload_json",
                "received_at",
            ],
        );
        self.execute_write(
            &sql,
            &[
                DbValue::Text(incident.id.clone()),
                DbValue::Text(node_id.to_string()),
                DbValue::Text(redact_ip_text(&incident.title)),
                DbValue::Text(incident.severity.clone()),
                DbValue::Integer(i64::from(incident.score)),
                DbValue::Text(incident.first_seen.to_rfc3339()),
                DbValue::Text(incident.last_seen.to_rfc3339()),
                DbValue::Text(summary),
                DbValue::Text(review_signature),
                DbValue::Text(json_string(&payload)?),
                DbValue::Text(received_at.to_string()),
            ],
        )
        .await?;
        Ok(())
    }

    pub(super) async fn upsert_drift(
        &self,
        node_id: &str,
        drift: &PanelBaselineDrift,
        received_at: &str,
    ) -> Result<(), PanelApiError> {
        let subject = redact_ip_text(&drift.subject);
        let reasons = redact_text_list(&drift.reasons);
        let category = if drift.category.trim().is_empty() {
            baseline_category_from_rule(&drift.rule_id).to_string()
        } else {
            drift.category.trim().to_string()
        };
        let review_signature =
            drift_review_signature(node_id, &drift.rule_id, &category, &subject, &drift.tier);
        let id = format!(
            "{}:{}:{}:{}",
            node_id, drift.finding_id, subject, drift.timestamp
        );
        let sql = self.upsert_sql(
            "baseline_drifts",
            &[
                "id",
                "node_id",
                "finding_id",
                "rule_id",
                "category",
                "severity",
                "subject",
                "review_signature",
                "timestamp",
                "tier",
                "score",
                "review_action",
                "reasons_json",
                "received_at",
            ],
            &["id"],
            &[
                "severity",
                "category",
                "subject",
                "review_signature",
                "timestamp",
                "tier",
                "score",
                "review_action",
                "reasons_json",
                "received_at",
            ],
        );
        self.execute_write(
            &sql,
            &[
                DbValue::Text(id),
                DbValue::Text(node_id.to_string()),
                DbValue::Text(drift.finding_id.clone()),
                DbValue::Text(drift.rule_id.clone()),
                DbValue::Text(category),
                DbValue::Text(drift.severity.clone()),
                DbValue::Text(subject),
                DbValue::Text(review_signature),
                DbValue::Text(drift.timestamp.to_rfc3339()),
                DbValue::Text(drift.tier.clone()),
                optional_i64(drift.score.map(i64::from)),
                DbValue::Text(drift.review_action.clone()),
                DbValue::Text(json_string(&reasons)?),
                DbValue::Text(received_at.to_string()),
            ],
        )
        .await?;
        Ok(())
    }

    pub(super) async fn upsert_block(
        &self,
        node_id: &str,
        block: &PanelActiveBlock,
        received_at: &str,
    ) -> Result<(), PanelApiError> {
        let id = panel_block_storage_id(node_id, block);
        let sql = self.upsert_sql(
            "active_blocks",
            &[
                "id",
                "node_id",
                "ip",
                "rule_id",
                "finding_id",
                "reason",
                "backend",
                "blocked_at",
                "expires_at",
                "expired",
                "firewall_present",
                "received_at",
            ],
            &["id"],
            &[
                "rule_id",
                "finding_id",
                "reason",
                "backend",
                "blocked_at",
                "expires_at",
                "expired",
                "firewall_present",
                "received_at",
            ],
        );
        self.execute_write(
            &sql,
            &[
                DbValue::Text(id),
                DbValue::Text(node_id.to_string()),
                DbValue::Text(block.ip.clone()),
                DbValue::Text(block.rule_id.clone()),
                DbValue::Text(block.finding_id.clone()),
                DbValue::Text(redact_ip_text(&block.reason)),
                DbValue::Text(block.backend.clone()),
                DbValue::Text(block.blocked_at.to_rfc3339()),
                optional_string(block.expires_at.map(|value| value.to_rfc3339())),
                DbValue::Integer(if block.expired { 1 } else { 0 }),
                optional_i64(
                    block
                        .firewall_present
                        .map(|value| if value { 1 } else { 0 }),
                ),
                DbValue::Text(received_at.to_string()),
            ],
        )
        .await?;
        Ok(())
    }

    pub(super) async fn upsert_probe_source(
        &self,
        node_id: &str,
        source: &PanelProbeSource,
        received_at: &str,
    ) -> Result<(), PanelApiError> {
        let id = panel_probe_source_id(node_id, &source.source_ip);
        let merged = self
            .merge_probe_source(&id, source)
            .await?
            .unwrap_or_else(|| MergedProbeSource::from(source));
        let columns = [
            "id",
            "node_id",
            "source_ip",
            "ip_version",
            "network_prefix",
            "country",
            "asn",
            "organization",
            "first_seen",
            "last_seen",
            "seen_count",
            "categories_json",
            "rule_ids_json",
            "latest_reason",
            "block_status",
            "block_reason",
            "updated_at",
        ];
        let sql = self.upsert_sql(
            "probe_sources",
            &columns,
            &["id"],
            &[
                "node_id",
                "source_ip",
                "ip_version",
                "network_prefix",
                "country",
                "asn",
                "organization",
                "first_seen",
                "last_seen",
                "seen_count",
                "categories_json",
                "rule_ids_json",
                "latest_reason",
                "block_status",
                "block_reason",
                "updated_at",
            ],
        );
        self.execute_write(
            &sql,
            &[
                DbValue::Text(id),
                DbValue::Text(node_id.to_string()),
                DbValue::Text(source.source_ip.clone()),
                DbValue::Text(source.ip_version.clone()),
                DbValue::Text(merged.network_prefix),
                DbValue::Text(merged.country),
                DbValue::Text(merged.asn),
                DbValue::Text(merged.organization),
                DbValue::Text(merged.first_seen),
                DbValue::Text(merged.last_seen),
                DbValue::Integer(merged.seen_count),
                DbValue::Text(json_string(&merged.categories)?),
                DbValue::Text(json_string(&merged.rule_ids)?),
                DbValue::Text(redact_ip_text(&source.latest_reason)),
                DbValue::Text(merged.block_status),
                DbValue::Text(redact_ip_text(&source.block_reason)),
                DbValue::Text(received_at.to_string()),
            ],
        )
        .await?;
        Ok(())
    }

    pub(super) async fn merge_probe_source(
        &self,
        id: &str,
        source: &PanelProbeSource,
    ) -> Result<Option<MergedProbeSource>, PanelApiError> {
        let sql = format!(
            "SELECT first_seen, last_seen, seen_count, categories_json, rule_ids_json, network_prefix, country, asn, organization, block_status FROM probe_sources WHERE id = {}",
            self.placeholder(1)
        );
        let Some(existing) = self
            .query_one_with_values(&sql, &[DbValue::Text(id.to_string())])
            .await?
        else {
            return Ok(None);
        };
        let first_seen = min_time_string(existing.get("first_seen"), source.first_seen);
        let last_seen = max_time_string(existing.get("last_seen"), source.last_seen);
        let seen_count = existing
            .get("seen_count")
            .and_then(Value::as_i64)
            .unwrap_or_default()
            .saturating_add(source.seen_count as i64);
        let categories = merge_string_sets(existing.get("categories_json"), &source.categories);
        let rule_ids = merge_string_sets(existing.get("rule_ids_json"), &source.rule_ids);
        let network_prefix =
            prefer_meaningful_text(existing.get("network_prefix"), &source.network_prefix);
        let country = prefer_meaningful_text(existing.get("country"), &source.country);
        let asn = prefer_meaningful_text(existing.get("asn"), &source.asn);
        let organization =
            prefer_meaningful_text(existing.get("organization"), &source.organization);
        let block_status = strongest_probe_source_status(
            existing
                .get("block_status")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            &source.block_status,
        );
        Ok(Some(MergedProbeSource {
            first_seen,
            last_seen,
            seen_count,
            categories,
            rule_ids,
            network_prefix,
            country,
            asn,
            organization,
            block_status,
        }))
    }
}

pub(super) fn append_node_scope_clause(
    parts: &mut Vec<String>,
    values: &mut Vec<DbValue>,
    column: &str,
    allowed_nodes: Option<&[String]>,
) {
    let Some(nodes) = allowed_nodes else {
        return;
    };
    if nodes.is_empty() {
        parts.push("1 = 0".to_string());
        return;
    }
    let placeholders = std::iter::repeat("?")
        .take(nodes.len())
        .collect::<Vec<_>>()
        .join(", ");
    for node in nodes {
        values.push(DbValue::Text(node.clone()));
    }
    parts.push(format!("{column} IN ({placeholders})"));
}

fn node_allowed(node_id: &str, allowed_nodes: Option<&[String]>) -> bool {
    match allowed_nodes {
        None => true,
        Some(allowed) => allowed.iter().any(|item| item == node_id),
    }
}

fn fingerprint_row_matches_nodes(row: &mut Value, allowed: &[String]) -> bool {
    let nodes = row
        .get("nodes_json")
        .and_then(Value::as_str)
        .and_then(|text| serde_json::from_str::<Vec<String>>(text).ok())
        .unwrap_or_default();
    let visible: Vec<String> = nodes
        .into_iter()
        .filter(|n| allowed.iter().any(|a| a == n))
        .collect();
    if visible.is_empty() {
        return false;
    }
    if let Some(obj) = row.as_object_mut() {
        obj.insert("node_count".to_string(), json!(visible.len()));
        obj.remove("nodes_json");
    }
    true
}
