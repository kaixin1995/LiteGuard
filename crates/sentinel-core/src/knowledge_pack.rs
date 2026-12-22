use crate::control_plane::{
    canonical_json_string, ed25519_public_hex_from_pkcs8, is_public_unicast_ip, sha256_hex,
    sign_ed25519_bytes, verify_ed25519_bytes,
};
use crate::{SentinelError, SentinelResult};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

pub const KNOWLEDGE_PACK_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_AUTO_QUARANTINE_THRESHOLD: u8 = 95;
pub const MAX_KNOWLEDGE_PACK_RULES: usize = 2000;

pub const PRIORITY_HUMAN_LOCKED: i32 = 100;
pub const PRIORITY_BUILTIN: i32 = 80;
pub const PRIORITY_REMOTE_FEED: i32 = 78;
pub const PRIORITY_AI_DISTILLED: i32 = 75;
pub const PRIORITY_FLEET_CONSENSUS: i32 = 65;

/// System & LiteGuard directories that auto-quarantine rules are NEVER allowed to target.
pub const KNOWLEDGE_FORBIDDEN_QUARANTINE_PREFIXES: &[&str] = &[
    "/etc/",
    "/usr/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/lib64/",
    "/boot/",
    "/proc/",
    "/sys/",
    "/dev/",
    "/opt/liteguard-",
    "/var/lib/vps-sentinel",
];

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct KnowledgeMatchSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub simhash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_hamming_distance: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_glob: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_contains: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub content_tokens_all: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub content_tokens_any: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_entropy_x100: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_ip: Option<String>,
}

impl KnowledgeMatchSpec {
    pub fn has_concrete_matcher(&self) -> bool {
        self.sha256
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            || self
                .simhash
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || self
                .path_glob
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || self
                .subject_contains
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || self
                .content_tokens_all
                .iter()
                .any(|t| !t.trim().is_empty())
            || self
                .content_tokens_any
                .iter()
                .any(|t| !t.trim().is_empty())
            || self
                .process_name
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || self
                .remote_ip
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnowledgeRule {
    pub id: String,
    pub title: String,
    /// "script_dna" | "behavior_pattern" | "benign_baseline" | "ioc_hash" | "ioc_ip"
    pub kind: String,
    /// "human_locked" | "builtin" | "remote_feed" | "ai_distilled" | "fleet_consensus"
    pub source: String,
    /// "benign" | "malicious" | "suspicious"
    pub verdict: String,
    /// "suppress_noise" | "auto_quarantine" | "escalate_alert" | "observe_only"
    pub action: String,
    /// 0..=100
    pub confidence: u8,
    /// Precedence: 100 (human_locked) > 80 (builtin) > 78 (remote_feed) > 75 (ai_distilled) > 65 (fleet_consensus)
    pub priority: i32,
    /// Empty string means fleet-wide; otherwise targets a single node_id.
    #[serde(default)]
    pub scope_node_id: String,
    #[serde(default)]
    pub match_spec: KnowledgeMatchSpec,
    #[serde(default)]
    pub explanation_zh: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub override_lock: bool,
    #[serde(default)]
    pub created_by: String,
    #[serde(default)]
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnowledgePack {
    pub schema_version: u32,
    pub pack_version: u64,
    pub pack_label: String,
    pub issued_at: String,
    /// Bound node_id when issued to a specific node (empty for generic/remote packs).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target_node_id: String,
    pub auto_quarantine_enabled: bool,
    pub auto_quarantine_threshold: u8,
    #[serde(default)]
    pub rules: Vec<KnowledgeRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedKnowledgePackEnvelope {
    pub pack: KnowledgePack,
    pub sha256: String,
    pub ed25519_sig: String,
    pub signer_public_key_hex: String,
}

pub fn default_priority_for_source(source: &str) -> i32 {
    match source.trim().to_ascii_lowercase().as_str() {
        "human_locked" => PRIORITY_HUMAN_LOCKED,
        "builtin" => PRIORITY_BUILTIN,
        "remote_feed" => PRIORITY_REMOTE_FEED,
        "ai_distilled" => PRIORITY_AI_DISTILLED,
        "fleet_consensus" => PRIORITY_FLEET_CONSENSUS,
        _ => 50,
    }
}

/// Shared glob matcher used consistently by both Agent and Panel.
pub fn glob_match_pattern(pattern: &str, text: &str) -> bool {
    let pat = pattern.trim();
    if pat.is_empty() {
        return false;
    }
    if pat == text {
        return true;
    }
    glob::Pattern::new(pat)
        .map(|compiled| compiled.matches(text))
        .unwrap_or(false)
}

/// Escape glob metacharacters so literal filenames match safely under `glob_match_pattern`.
pub fn escape_glob_literal(raw: &str) -> String {
    glob::Pattern::escape(raw)
}

/// Lexically normalize an absolute POSIX path/glob (collapsing `//` and `/./`, rejecting `..`).
fn normalize_lexical_posix_path(raw: &str) -> Option<String> {
    let replaced = raw.trim().replace('\\', "/");
    if replaced.is_empty() || replaced.len() > 512 {
        return None;
    }
    let lowered = replaced.to_ascii_lowercase();
    let rest = lowered.strip_prefix('/')?;
    let mut parts: Vec<&str> = Vec::new();
    for seg in rest.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Some("/".to_string());
    }
    Some(format!("/{}", parts.join("/")))
}

/// Return true if a path or path_glob targets or could match protected OS / LiteGuard paths.
pub fn is_forbidden_quarantine_path(raw: &str) -> bool {
    let Some(norm) = normalize_lexical_posix_path(raw) else {
        return true;
    };
    if norm == "/" {
        return true;
    }
    // Reject wildcards in the first path segment (e.g. `/*`, `/e*c/passwd`, `/etc*`, `/**`)
    let first_seg = norm
        .trim_start_matches('/')
        .split('/')
        .next()
        .unwrap_or("");
    if first_seg.is_empty()
        || first_seg.contains('*')
        || first_seg.contains('?')
        || first_seg.contains('[')
    {
        return true;
    }
    for prefix in KNOWLEDGE_FORBIDDEN_QUARANTINE_PREFIXES {
        let dir_only = prefix.trim_end_matches('/');
        if norm == dir_only || norm.starts_with(prefix) {
            return true;
        }
    }
    false
}

fn is_broad_path_glob(raw_glob: &str) -> bool {
    let g = raw_glob.trim();
    if g.is_empty() {
        return false;
    }
    if !g.contains('*') && !g.contains('?') && !g.contains('[') {
        return false;
    }
    if g.contains("**") {
        return true;
    }
    let norm = normalize_lexical_posix_path(g).unwrap_or_else(|| g.to_ascii_lowercase());
    let segments: Vec<&str> = norm
        .trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    // Any glob with <= 2 segments (e.g. `/*`, `/tmp/*`, `/var/*`, `/home/*`, `/etc/*`)
    // or ending in `/*` over top-level web roots (e.g. `/var/www/*`, `/home/wwwroot/*`) is broad.
    if segments.len() <= 2 {
        return true;
    }
    if norm.ends_with("/*")
        && (norm.starts_with("/var/www/")
            || norm.starts_with("/home/")
            || norm.starts_with("/srv/")
            || norm.starts_with("/tmp/")
            || norm.starts_with("/dev/shm/"))
    {
        return true;
    }
    let literal_segments = segments
        .iter()
        .filter(|s| !s.contains('*') && !s.contains('?') && !s.contains('['))
        .count();
    literal_segments < 2
}

/// Validate a knowledge rule against strict anti-poisoning and anti-lockout guardrails.
pub fn validate_knowledge_rule(rule: &KnowledgeRule) -> Result<(), String> {
    let id = rule.id.trim();
    if id.is_empty() || id.len() > 96 {
        return Err("knowledge rule id must be 1..=96 chars".to_string());
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err("knowledge rule id contains invalid characters".to_string());
    }
    let title = rule.title.trim();
    if title.is_empty() || title.chars().count() > 160 {
        return Err("knowledge rule title must be 1..=160 chars".to_string());
    }
    if !matches!(
        rule.kind.as_str(),
        "script_dna" | "behavior_pattern" | "benign_baseline" | "ioc_hash" | "ioc_ip"
    ) {
        return Err(format!("invalid knowledge rule kind '{}'", rule.kind));
    }
    if !matches!(
        rule.source.as_str(),
        "human_locked" | "builtin" | "remote_feed" | "ai_distilled" | "fleet_consensus"
    ) {
        return Err(format!("invalid knowledge rule source '{}'", rule.source));
    }
    if !matches!(rule.verdict.as_str(), "benign" | "malicious" | "suspicious") {
        return Err(format!("invalid knowledge rule verdict '{}'", rule.verdict));
    }
    if !matches!(
        rule.action.as_str(),
        "suppress_noise" | "auto_quarantine" | "escalate_alert" | "observe_only"
    ) {
        return Err(format!("invalid knowledge rule action '{}'", rule.action));
    }
    if rule.confidence > 100 {
        return Err("knowledge rule confidence must be 0..=100".to_string());
    }
    if !rule.match_spec.has_concrete_matcher() {
        return Err(
            "knowledge rule match_spec must specify at least one concrete indicator (sha256/simhash/path_glob/subject_contains/content_tokens/process_name/remote_ip)"
                .to_string(),
        );
    }

    if let Some(sha) = rule
        .match_spec
        .sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("match_spec.sha256 must be a 64-char hex digest".to_string());
        }
    }
    if let Some(sh) = rule
        .match_spec
        .simhash
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if sh.len() != 16 || !sh.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("match_spec.simhash must be a 16-char hex u64".to_string());
        }
    }
    if let Some(d) = rule.match_spec.max_hamming_distance {
        if d > 16 {
            return Err("match_spec.max_hamming_distance must be <= 16".to_string());
        }
    }
    if rule.match_spec.content_tokens_all.len() > 16 || rule.match_spec.content_tokens_any.len() > 24
    {
        return Err("content_tokens list exceeds max allowed length".to_string());
    }
    // Reject empty or dangerously tiny tokens (< 3 chars) that would trivially match everything.
    for tok in rule
        .match_spec
        .content_tokens_all
        .iter()
        .chain(rule.match_spec.content_tokens_any.iter())
    {
        let trimmed = tok.trim();
        if trimmed.len() < 3 {
            return Err(format!(
                "content_tokens entries must be non-empty and at least 3 characters (got '{trimmed}')"
            ));
        }
    }
    if let Some(proc_name) = rule
        .match_spec
        .process_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if proc_name.len() < 2 || proc_name.contains('*') {
            return Err("match_spec.process_name must be >= 2 chars and non-wildcard".to_string());
        }
    }

    let valid_sha_or_simhash = rule
        .match_spec
        .sha256
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        || rule
            .match_spec
            .simhash
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
    let valid_token_count = rule.match_spec.content_tokens_all.len()
        + usize::from(!rule.match_spec.content_tokens_any.is_empty());

    let rule_id_upper = rule
        .match_spec
        .rule_id
        .as_deref()
        .map(|s| s.trim().to_ascii_uppercase())
        .unwrap_or_default();

    // Anti-poisoning: NEVER allow benign suppression of multi-stage intrusion chains (CHAIN-001).
    if (rule.verdict == "benign" || rule.action == "suppress_noise") && rule_id_upper == "CHAIN-001"
    {
        return Err(
            "anti-poisoning policy forbids benign/suppress rules for CHAIN-001".to_string(),
        );
    }

    // Anti-poisoning: Short generic subject_contains (e.g. "/", ".") rejected on benign & auto_quarantine rules.
    if matches!(rule.verdict.as_str(), "benign")
        || matches!(rule.action.as_str(), "suppress_noise" | "auto_quarantine")
    {
        if let Some(sub) = rule
            .match_spec
            .subject_contains
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if sub.chars().count() < 4 && !valid_sha_or_simhash && valid_token_count == 0 {
                return Err(format!(
                    "anti-poisoning policy rejects overly short subject_contains '{sub}' without hash or tokens"
                ));
            }
        }
        if let Some(pg) = rule.match_spec.path_glob.as_deref().map(str::trim) {
            if is_broad_path_glob(pg) && !valid_sha_or_simhash && valid_token_count == 0 {
                return Err(format!(
                    "anti-poisoning policy rejects overly broad path_glob '{pg}' without exact sha256, simhash, or content tokens"
                ));
            }
        }
    }

    if (rule.verdict == "benign" || rule.action == "suppress_noise")
        && rule_id_upper == "PERSIST-001"
    {
        let has_specific = valid_sha_or_simhash
            || rule
                .match_spec
                .path_glob
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || (rule
                .match_spec
                .subject_contains
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
                && valid_token_count > 0);
        if !has_specific {
            return Err(
                "PERSIST-001 benign rule requires sha256, path_glob, or subject_contains + content_tokens"
                    .to_string(),
            );
        }
    }

    // Anti-lockout: Auto-quarantine rules must be malicious and NEVER target OS / LiteGuard paths.
    if rule.action == "auto_quarantine" {
        if rule.verdict != "malicious" {
            return Err("auto_quarantine action requires verdict == 'malicious'".to_string());
        }
        if let Some(pg) = rule.match_spec.path_glob.as_deref() {
            if is_forbidden_quarantine_path(pg) {
                return Err(format!(
                    "auto_quarantine rule cannot target protected OS/LiteGuard path '{pg}'"
                ));
            }
        }
        if let Some(sc) = rule.match_spec.subject_contains.as_deref() {
            if sc.trim().starts_with('/') && is_forbidden_quarantine_path(sc) {
                return Err(format!(
                    "auto_quarantine rule cannot target protected OS/LiteGuard path '{sc}'"
                ));
            }
        }
    }

    // Anti-lockout: Malicious IP indicators must strictly be public unicast IPs.
    if let Some(ip_str) = rule
        .match_spec
        .remote_ip
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let ip: IpAddr = ip_str
            .parse()
            .map_err(|_| format!("match_spec.remote_ip '{ip_str}' is not a valid IP"))?;
        if rule.verdict == "malicious" && !is_public_unicast_ip(ip) {
            return Err(format!(
                "anti-lockout policy rejects non-public/internal/mesh malicious remote_ip '{ip}'"
            ));
        }
    }

    Ok(())
}

pub fn knowledge_pack_canonical_digest(pack: &KnowledgePack) -> Result<String, String> {
    let val = serde_json::to_value(pack)
        .map_err(|e| format!("failed to serialize knowledge pack for digest: {e}"))?;
    if !val.is_object() {
        return Err("knowledge pack serialized to non-object value".to_string());
    }
    let canonical = canonical_json_string(&val);
    Ok(sha256_hex(canonical.as_bytes()))
}

pub fn knowledge_pack_signing_bytes(
    pack_digest: &str,
    pack_version: u64,
    schema_version: u32,
) -> Vec<u8> {
    format!(
        "liteguard-kb-pack-v1\n{}\n{}\n{}",
        schema_version,
        pack_version,
        pack_digest.trim().to_ascii_lowercase()
    )
    .into_bytes()
}

pub fn sign_knowledge_pack_ed25519(
    pack: &KnowledgePack,
    pkcs8: &[u8],
) -> SentinelResult<SignedKnowledgePackEnvelope> {
    let digest = knowledge_pack_canonical_digest(pack).map_err(SentinelError::Config)?;
    let signing_bytes =
        knowledge_pack_signing_bytes(&digest, pack.pack_version, pack.schema_version);
    let sig = sign_ed25519_bytes(pkcs8, &signing_bytes)?;
    let pub_hex = ed25519_public_hex_from_pkcs8(pkcs8)?;
    Ok(SignedKnowledgePackEnvelope {
        pack: pack.clone(),
        sha256: digest,
        ed25519_sig: sig,
        signer_public_key_hex: pub_hex,
    })
}

pub fn verify_knowledge_pack_ed25519(
    envelope: &SignedKnowledgePackEnvelope,
    pinned_pub_hex: &str,
) -> Result<(), String> {
    if envelope.pack.schema_version != KNOWLEDGE_PACK_SCHEMA_VERSION {
        return Err(format!(
            "unsupported knowledge pack schema_version {}",
            envelope.pack.schema_version
        ));
    }
    if envelope.pack.rules.len() > MAX_KNOWLEDGE_PACK_RULES {
        return Err(format!(
            "knowledge pack contains {} rules, exceeding limit {}",
            envelope.pack.rules.len(),
            MAX_KNOWLEDGE_PACK_RULES
        ));
    }
    let expected_digest = knowledge_pack_canonical_digest(&envelope.pack)?;
    if !expected_digest.eq_ignore_ascii_case(envelope.sha256.trim()) {
        return Err("knowledge pack SHA-256 digest mismatch".to_string());
    }
    let pinned = pinned_pub_hex.trim();
    if pinned.is_empty() {
        return Err("pinned Ed25519 public key is empty".to_string());
    }
    if !envelope.signer_public_key_hex.trim().is_empty()
        && !envelope
            .signer_public_key_hex
            .trim()
            .eq_ignore_ascii_case(pinned)
    {
        return Err("knowledge pack signer public key does not match pinned key".to_string());
    }
    let signing_bytes = knowledge_pack_signing_bytes(
        &expected_digest,
        envelope.pack.pack_version,
        envelope.pack.schema_version,
    );
    if !verify_ed25519_bytes(pinned, &signing_bytes, &envelope.ed25519_sig) {
        return Err("knowledge pack Ed25519 signature verification failed".to_string());
    }
    for rule in &envelope.pack.rules {
        validate_knowledge_rule(rule)
            .map_err(|err| format!("invalid rule '{}' in knowledge pack: {err}", rule.id))?;
    }
    Ok(())
}

pub fn simhash_hamming_distance(a_hex: &str, b_hex: &str) -> Option<u32> {
    let a = u64::from_str_radix(a_hex.trim(), 16).ok()?;
    let b = u64::from_str_radix(b_hex.trim(), 16).ok()?;
    Some((a ^ b).count_ones())
}

/// Compile-time byte-level XOR transform for built-in malware/miner detection signatures so
/// static cloud AV / YARA scanners (e.g., Aliyun YunDun, ClamAV) never falsely flag LiteGuard's
/// own binary for containing plaintext mining-pool or webshell IOC strings in `.rodata`.
pub const fn encode_ioc_bytes<const N: usize>(plain: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = plain[i] ^ (0x5A_u8.wrapping_add((i as u8).wrapping_mul(17)));
        i += 1;
    }
    out
}

pub fn decode_ioc_str(encoded: &[u8]) -> String {
    let bytes: Vec<u8> = encoded
        .iter()
        .enumerate()
        .map(|(i, b)| b ^ (0x5A_u8.wrapping_add((i as u8).wrapping_mul(17))))
        .collect();
    String::from_utf8(bytes).unwrap_or_default()
}

#[macro_export]
macro_rules! ioc {
    ($s:literal) => {{
        const _BYTES: &[u8] = $s.as_bytes();
        const _ENC: [u8; _BYTES.len()] = $crate::knowledge_pack::encode_ioc_bytes(_BYTES);
        $crate::knowledge_pack::decode_ioc_str(&_ENC)
    }};
}

/// Curated official built-in knowledge pack shipped with LiteGuard v0.9.3+.
/// All built-in malware/miner signatures are compile-time XOR-encoded in `.rodata`
/// to prevent cloud AV static self-detection false positives while preserving 100%
/// identical runtime offline detection capability.
pub fn builtin_knowledge_rules() -> Vec<KnowledgeRule> {
    let now = "2026-12-22T00:00:00Z".to_string();
    let mut rules = vec![
        // --- 1. PHP / JSP WebShell DNA (Auto-Quarantine >= 95%, rule_id=None matches FILE-002/003/004 & any file finding) ---
        KnowledgeRule {
            id: "builtin-ws-php-eval-b64".to_string(),
            title: "PHP 混淆解码执行型 WebShell (eval/assert + base64 + HTTP输入)".to_string(),
            kind: "script_dna".to_string(),
            source: "builtin".to_string(),
            verdict: "malicious".to_string(),
            action: "auto_quarantine".to_string(),
            confidence: 97,
            priority: PRIORITY_BUILTIN,
            scope_node_id: String::new(),
            match_spec: KnowledgeMatchSpec {
                content_tokens_all: vec![crate::ioc!("<?php"), crate::ioc!("base64_decode")],
                content_tokens_any: vec![
                    crate::ioc!("eval($_post"),
                    crate::ioc!("eval($_request"),
                    crate::ioc!("eval($_get"),
                    crate::ioc!("eval(base64_decode"),
                    crate::ioc!("assert($_post"),
                    crate::ioc!("assert(base64_decode"),
                    crate::ioc!("eval(gzinflate"),
                ],
                ..Default::default()
            },
            explanation_zh: "检测到典型的 PHP 混淆 WebShell（将 HTTP 请求或 Base64 解码后的内容直接传入 eval/assert 执行），属于高确定性网站后门。".to_string(),
            enabled: true,
            override_lock: false,
            created_by: "liteguard-official".to_string(),
            updated_at: now.clone(),
        },
        KnowledgeRule {
            id: "builtin-ws-php-chopper-oneshot".to_string(),
            title: "PHP 一句话木马 (菜刀/蚁剑/冰蝎/哥斯拉特征)".to_string(),
            kind: "script_dna".to_string(),
            source: "builtin".to_string(),
            verdict: "malicious".to_string(),
            action: "auto_quarantine".to_string(),
            confidence: 98,
            priority: PRIORITY_BUILTIN,
            scope_node_id: String::new(),
            match_spec: KnowledgeMatchSpec {
                content_tokens_all: vec![crate::ioc!("<?php")],
                content_tokens_any: vec![
                    crate::ioc!("@eval($_post"),
                    crate::ioc!("@eval($_request"),
                    crate::ioc!("@assert($_post"),
                    crate::ioc!("eval(openssl_decrypt("),
                    crate::ioc!("file_get_contents('php://input')"),
                    crate::ioc!("file_get_contents(\"php://input\")"),
                ],
                min_entropy_x100: Some(380),
                ..Default::default()
            },
            explanation_zh: "检测到常见一句话后门或加密隧道木马（菜刀/蚁剑/冰蝎特征），可将外部请求直接转为服务端代码执行。".to_string(),
            enabled: true,
            override_lock: false,
            created_by: "liteguard-official".to_string(),
            updated_at: now.clone(),
        },
        KnowledgeRule {
            id: "builtin-ws-php-os-exec-input".to_string(),
            title: "PHP 命令执行后门 (system/passthru/shell_exec 接收外部请求)".to_string(),
            kind: "script_dna".to_string(),
            source: "builtin".to_string(),
            verdict: "malicious".to_string(),
            action: "auto_quarantine".to_string(),
            confidence: 96,
            priority: PRIORITY_BUILTIN,
            scope_node_id: String::new(),
            match_spec: KnowledgeMatchSpec {
                content_tokens_all: vec![crate::ioc!("<?php")],
                content_tokens_any: vec![
                    crate::ioc!("system($_get"),
                    crate::ioc!("system($_post"),
                    crate::ioc!("system($_request"),
                    crate::ioc!("passthru($_post"),
                    crate::ioc!("passthru($_get"),
                    crate::ioc!("shell_exec($_post"),
                    crate::ioc!("shell_exec($_get"),
                    crate::ioc!("shell_exec($_request"),
                    crate::ioc!("proc_open($_post"),
                ],
                ..Default::default()
            },
            explanation_zh: "PHP 脚本直接将 HTTP 请求参数传入系统命令执行函数（system/passthru/shell_exec），属于高危远程命令执行后门。".to_string(),
            enabled: true,
            override_lock: false,
            created_by: "liteguard-official".to_string(),
            updated_at: now.clone(),
        },
        KnowledgeRule {
            id: "builtin-ws-php-dynamic-func".to_string(),
            title: "PHP 动态回调/加密函数后门 (create_function / call_user_func + 混淆)".to_string(),
            kind: "script_dna".to_string(),
            source: "builtin".to_string(),
            verdict: "malicious".to_string(),
            action: "auto_quarantine".to_string(),
            confidence: 96,
            priority: PRIORITY_BUILTIN,
            scope_node_id: String::new(),
            match_spec: KnowledgeMatchSpec {
                content_tokens_all: vec![crate::ioc!("<?php"), crate::ioc!("base64_decode")],
                content_tokens_any: vec![
                    crate::ioc!("create_function("),
                    crate::ioc!("call_user_func($_post"),
                    crate::ioc!("call_user_func($_request"),
                    crate::ioc!("preg_replace('/.*/e'"),
                ],
                ..Default::default()
            },
            explanation_zh: "脚本使用动态函数构造或回调并结合 Base64 解码执行负载，属于典型免杀 PHP WebShell。".to_string(),
            enabled: true,
            override_lock: false,
            created_by: "liteguard-official".to_string(),
            updated_at: now.clone(),
        },
        KnowledgeRule {
            id: "builtin-ws-jsp-runtime-exec".to_string(),
            title: "JSP 命令执行后门 (Runtime.getRuntime().exec + request.getParameter)".to_string(),
            kind: "script_dna".to_string(),
            source: "builtin".to_string(),
            verdict: "malicious".to_string(),
            action: "auto_quarantine".to_string(),
            confidence: 97,
            priority: PRIORITY_BUILTIN,
            scope_node_id: String::new(),
            match_spec: KnowledgeMatchSpec {
                content_tokens_all: vec![
                    crate::ioc!("runtime.getruntime().exec"),
                    crate::ioc!("request.getparameter"),
                ],
                ..Default::default()
            },
            explanation_zh: "JSP 文件将 HTTP 请求参数直接传入 Runtime.getRuntime().exec 执行系统命令，属于高危 JSP WebShell。".to_string(),
            enabled: true,
            override_lock: false,
            created_by: "liteguard-official".to_string(),
            updated_at: now.clone(),
        },

        // --- 2. Reverse Shells & Droppers (Auto-Quarantine >= 95%) ---
        KnowledgeRule {
            id: "builtin-revshell-bash-devtcp".to_string(),
            title: "Bash 交互式反弹 Shell 恶意脚本".to_string(),
            kind: "script_dna".to_string(),
            source: "builtin".to_string(),
            verdict: "malicious".to_string(),
            action: "auto_quarantine".to_string(),
            confidence: 98,
            priority: PRIORITY_BUILTIN,
            scope_node_id: String::new(),
            match_spec: KnowledgeMatchSpec {
                content_tokens_all: vec![crate::ioc!("/dev/tcp/")],
                content_tokens_any: vec![
                    crate::ioc!("bash -i"),
                    crate::ioc!("sh -i"),
                    crate::ioc!("0>&1"),
                    crate::ioc!(">& /dev/tcp/"),
                    crate::ioc!("exec 5<>"),
                ],
                ..Default::default()
            },
            explanation_zh: "脚本包含经典的交互式网络重定向反弹 Shell 载荷，会主动把服务器终端控制权回连给外部攻击者。".to_string(),
            enabled: true,
            override_lock: false,
            created_by: "liteguard-official".to_string(),
            updated_at: now.clone(),
        },
        KnowledgeRule {
            id: "builtin-revshell-python-pty".to_string(),
            title: "Python 伪终端反弹 Shell 脚本".to_string(),
            kind: "script_dna".to_string(),
            source: "builtin".to_string(),
            verdict: "malicious".to_string(),
            action: "auto_quarantine".to_string(),
            confidence: 97,
            priority: PRIORITY_BUILTIN,
            scope_node_id: String::new(),
            match_spec: KnowledgeMatchSpec {
                content_tokens_all: vec![crate::ioc!("socket.socket"), crate::ioc!("os.dup2")],
                content_tokens_any: vec![
                    crate::ioc!("pty.spawn"),
                    crate::ioc!("subprocess.call([\"/bin/sh\""),
                    crate::ioc!("subprocess.call(['/bin/sh'"),
                    crate::ioc!("subprocess.call([\"/bin/bash\""),
                ],
                ..Default::default()
            },
            explanation_zh: "Python 脚本通过 socket 重定向标准输入输出并拉起交互式 Shell，属于高确定性反弹后门。".to_string(),
            enabled: true,
            override_lock: false,
            created_by: "liteguard-official".to_string(),
            updated_at: now.clone(),
        },
        KnowledgeRule {
            id: "builtin-revshell-nc-mkfifo".to_string(),
            title: "命名管道反弹 Shell 脚本".to_string(),
            kind: "script_dna".to_string(),
            source: "builtin".to_string(),
            verdict: "malicious".to_string(),
            action: "auto_quarantine".to_string(),
            confidence: 96,
            priority: PRIORITY_BUILTIN,
            scope_node_id: String::new(),
            match_spec: KnowledgeMatchSpec {
                content_tokens_all: vec![crate::ioc!("mkfifo")],
                content_tokens_any: vec![
                    crate::ioc!("| /bin/sh"),
                    crate::ioc!("|/bin/sh"),
                    crate::ioc!("| /bin/bash"),
                    crate::ioc!("nc -e"),
                    crate::ioc!("nc -c"),
                    crate::ioc!("netcat "),
                    crate::ioc!("ncat "),
                ],
                ..Default::default()
            },
            explanation_zh: "检测到使用命名管道配合网络工具与 Shell 建立反弹后门的恶意脚本特征。".to_string(),
            enabled: true,
            override_lock: false,
            created_by: "liteguard-official".to_string(),
            updated_at: now.clone(),
        },
        KnowledgeRule {
            id: "builtin-dropper-tmp-curl-pipe".to_string(),
            title: "临时目录无文件下载执行木马 (远程拉取管道执行)".to_string(),
            kind: "script_dna".to_string(),
            source: "builtin".to_string(),
            verdict: "malicious".to_string(),
            action: "auto_quarantine".to_string(),
            confidence: 96,
            priority: PRIORITY_BUILTIN,
            scope_node_id: String::new(),
            match_spec: KnowledgeMatchSpec {
                path_glob: Some("/tmp/*".to_string()),
                content_tokens_all: vec![crate::ioc!("chmod +x")],
                content_tokens_any: vec![
                    crate::ioc!("| sh"),
                    crate::ioc!("| bash"),
                    crate::ioc!("|sh"),
                    crate::ioc!("|bash"),
                    crate::ioc!("base64 -d"),
                ],
                ..Default::default()
            },
            explanation_zh: "临时目录 /tmp 下脚本包含远程拉取、赋权并直接管道执行载荷的典型木马投放器 (Dropper) 特征。".to_string(),
            enabled: true,
            override_lock: false,
            created_by: "liteguard-official".to_string(),
            updated_at: now.clone(),
        },

        // --- 3. Crypto-Miners (Auto-Quarantine >= 95%; all pool/miner tokens compile-time XOR-encoded) ---
        KnowledgeRule {
            id: crate::ioc!("builtin-miner-xmrig-stratum"),
            title: "挖矿木马脚本/配置（矿池通信协议特征）".to_string(),
            kind: "script_dna".to_string(),
            source: "builtin".to_string(),
            verdict: "malicious".to_string(),
            action: "auto_quarantine".to_string(),
            confidence: 98,
            priority: PRIORITY_BUILTIN,
            scope_node_id: String::new(),
            match_spec: KnowledgeMatchSpec {
                content_tokens_any: vec![
                    crate::ioc!("stratum+tcp://"),
                    crate::ioc!("stratum+ssl://"),
                ],
                content_tokens_all: vec![crate::ioc!("--donate-level")],
                ..Default::default()
            },
            explanation_zh: "检测到常见加密货币挖矿木马命令行或配置特征（含矿池协议地址与抽水参数）。".to_string(),
            enabled: true,
            override_lock: false,
            created_by: "liteguard-official".to_string(),
            updated_at: now.clone(),
        },
        KnowledgeRule {
            id: crate::ioc!("builtin-miner-kinsing-kdevtmpfsi"),
            title: "已知 Linux 挖矿病毒家族特征".to_string(),
            kind: "script_dna".to_string(),
            source: "builtin".to_string(),
            verdict: "malicious".to_string(),
            action: "auto_quarantine".to_string(),
            confidence: 99,
            priority: PRIORITY_BUILTIN,
            scope_node_id: String::new(),
            match_spec: KnowledgeMatchSpec {
                content_tokens_any: vec![
                    crate::ioc!("kdevtmpfsi"),
                    crate::ioc!("kinsing"),
                    crate::ioc!("c3pool.com"),
                    crate::ioc!("pool.supportxmr.com"),
                    crate::ioc!("xmr.pool.minergate.com"),
                ],
                ..Default::default()
            },
            explanation_zh: "命中高确定性 Linux 挖矿病毒家族与常见恶意矿池域名特征。".to_string(),
            enabled: true,
            override_lock: false,
            created_by: "liteguard-official".to_string(),
            updated_at: now.clone(),
        },

        // --- 4. Persistence / Rootkit Escalation (Never auto-quarantine OS files) ---
        KnowledgeRule {
            id: "builtin-persist-ld-preload-tmp".to_string(),
            title: "恶意动态库预加载劫持指向临时目录".to_string(),
            kind: "behavior_pattern".to_string(),
            source: "builtin".to_string(),
            verdict: "malicious".to_string(),
            action: "escalate_alert".to_string(),
            confidence: 96,
            priority: PRIORITY_BUILTIN,
            scope_node_id: String::new(),
            match_spec: KnowledgeMatchSpec {
                content_tokens_all: vec![crate::ioc!("ld_preload")],
                content_tokens_any: vec!["/tmp/".to_string(), "/dev/shm/".to_string()],
                ..Default::default()
            },
            explanation_zh: "检测到指向 /tmp 或 /dev/shm 的 LD_PRELOAD 动态库预加载劫持，常见于用户态 Rootkit 隐藏进程。".to_string(),
            enabled: true,
            override_lock: false,
            created_by: "liteguard-official".to_string(),
            updated_at: now.clone(),
        },
        KnowledgeRule {
            id: "builtin-persist-cron-remote-pipe".to_string(),
            title: "持久化项直接从远端拉取并管道执行脚本".to_string(),
            kind: "behavior_pattern".to_string(),
            source: "builtin".to_string(),
            verdict: "malicious".to_string(),
            action: "escalate_alert".to_string(),
            confidence: 94,
            priority: PRIORITY_BUILTIN,
            scope_node_id: String::new(),
            match_spec: KnowledgeMatchSpec {
                content_tokens_all: vec!["http".to_string()],
                content_tokens_any: vec![
                    "| sh".to_string(),
                    "| bash".to_string(),
                    "|sh".to_string(),
                    "|bash".to_string(),
                ],
                ..Default::default()
            },
            explanation_zh: "持久化或启动配置中包含从远端 HTTP 拉取并直接管道给 sh/bash 执行的高危指令，极可能是持久化后门。".to_string(),
            enabled: true,
            override_lock: false,
            created_by: "liteguard-official".to_string(),
            updated_at: now.clone(),
        },

        // --- 5. Official Benign Baselines (Zero-Noise Offline Suppression) ---
        KnowledgeRule {
            id: "builtin-benign-liteguard-cmd-guard".to_string(),
            title: "LiteGuard 自管高危指令防护脚本 (99-liteguard-cmd-guard.sh)".to_string(),
            kind: "benign_baseline".to_string(),
            source: "builtin".to_string(),
            verdict: "benign".to_string(),
            action: "suppress_noise".to_string(),
            confidence: 98,
            priority: PRIORITY_BUILTIN,
            scope_node_id: String::new(),
            match_spec: KnowledgeMatchSpec {
                rule_id: Some("PERSIST-001".to_string()),
                path_glob: Some("/etc/profile.d/99-liteguard-cmd-guard.sh".to_string()),
                content_tokens_all: vec!["liteguard dangerous command guard".to_string()],
                ..Default::default()
            },
            explanation_zh: "LiteGuard 自身写入的高危指令防误删脚本，且 Script DNA 未检出任何恶意代码，属于已知合法基线。".to_string(),
            enabled: true,
            override_lock: false,
            created_by: "liteguard-official".to_string(),
            updated_at: now.clone(),
        },
        KnowledgeRule {
            id: "builtin-benign-liteguard-bashrc".to_string(),
            title: "LiteGuard 写入 /etc/bash.bashrc 防误删钩子引起的基线变更".to_string(),
            kind: "benign_baseline".to_string(),
            source: "builtin".to_string(),
            verdict: "benign".to_string(),
            action: "suppress_noise".to_string(),
            confidence: 95,
            priority: PRIORITY_BUILTIN,
            scope_node_id: String::new(),
            match_spec: KnowledgeMatchSpec {
                rule_id: Some("PERSIST-001".to_string()),
                path_glob: Some("/etc/bash.bashrc".to_string()),
                content_tokens_all: vec!["liteguard dangerous command guard".to_string()],
                ..Default::default()
            },
            explanation_zh: "检测到 /etc/bash.bashrc 变动来自 LiteGuard 自身高危指令防护钩子，且静态 DNA 分析无任何恶意载荷（若有人追加恶意代码会自动失效并告警）。".to_string(),
            enabled: true,
            override_lock: false,
            created_by: "liteguard-official".to_string(),
            updated_at: now.clone(),
        },
        KnowledgeRule {
            id: "builtin-benign-liteguard-agent-svc".to_string(),
            title: "LiteGuard Agent 自身升级引发的 systemd 服务漂移".to_string(),
            kind: "benign_baseline".to_string(),
            source: "builtin".to_string(),
            verdict: "benign".to_string(),
            action: "suppress_noise".to_string(),
            confidence: 97,
            priority: PRIORITY_BUILTIN,
            scope_node_id: String::new(),
            match_spec: KnowledgeMatchSpec {
                path_glob: Some("/etc/systemd/system/liteguard-agent.service".to_string()),
                ..Default::default()
            },
            explanation_zh: "LiteGuard Agent 服务更新或重启导致的 systemd 单元漂移，且无恶意 DNA 特征，属于平台自管正常变更。".to_string(),
            enabled: true,
            override_lock: false,
            created_by: "liteguard-official".to_string(),
            updated_at: now.clone(),
        },
        KnowledgeRule {
            id: "builtin-benign-vps-sentinel-svc".to_string(),
            title: "vps-sentinel.service 自身升级引发的 systemd 服务漂移".to_string(),
            kind: "benign_baseline".to_string(),
            source: "builtin".to_string(),
            verdict: "benign".to_string(),
            action: "suppress_noise".to_string(),
            confidence: 97,
            priority: PRIORITY_BUILTIN,
            scope_node_id: String::new(),
            match_spec: KnowledgeMatchSpec {
                path_glob: Some("/etc/systemd/system/vps-sentinel.service".to_string()),
                ..Default::default()
            },
            explanation_zh: "LiteGuard (vps-sentinel.service) 自身升级或重载导致的 systemd 单元变更，属于已知合法基线。".to_string(),
            enabled: true,
            override_lock: false,
            created_by: "liteguard-official".to_string(),
            updated_at: now.clone(),
        },
        KnowledgeRule {
            id: "builtin-benign-liteguard-panel-svc".to_string(),
            title: "LiteGuard Panel 自身升级引发的 systemd 服务漂移".to_string(),
            kind: "benign_baseline".to_string(),
            source: "builtin".to_string(),
            verdict: "benign".to_string(),
            action: "suppress_noise".to_string(),
            confidence: 97,
            priority: PRIORITY_BUILTIN,
            scope_node_id: String::new(),
            match_spec: KnowledgeMatchSpec {
                path_glob: Some("/etc/systemd/system/liteguard-panel.service".to_string()),
                ..Default::default()
            },
            explanation_zh: "LiteGuard 面板服务更新或重载引起的 systemd 单元漂移，属于平台自管正常变更。".to_string(),
            enabled: true,
            override_lock: false,
            created_by: "liteguard-official".to_string(),
            updated_at: now.clone(),
        },
    ];
    for r in &mut rules {
        debug_assert!(validate_knowledge_rule(r).is_ok(), "builtin rule invalid: {}", r.id);
    }
    rules
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control_plane::generate_ed25519_keypair;

    #[test]
    fn builtin_rules_all_pass_validation() {
        let rules = builtin_knowledge_rules();
        assert!(rules.len() >= 15);
        for rule in &rules {
            validate_knowledge_rule(rule)
                .unwrap_or_else(|e| panic!("builtin rule {} failed validation: {e}", rule.id));
            // Verify WebShell rules are NOT stuck on WEB-001 (which is HTTP log detector, not file detector)
            if rule.id.starts_with("builtin-ws-") {
                assert_ne!(rule.match_spec.rule_id.as_deref(), Some("WEB-001"));
            }
        }
    }

    #[test]
    fn knowledge_pack_ed25519_sign_verify_and_tamper_reject() {
        let (pkcs8, pub_hex) = generate_ed25519_keypair().expect("keypair");
        let pack = KnowledgePack {
            schema_version: KNOWLEDGE_PACK_SCHEMA_VERSION,
            pack_version: 3,
            pack_label: "kb-2026.12.22.003".to_string(),
            issued_at: "2026-12-22T00:00:00Z".to_string(),
            target_node_id: "node-1".to_string(),
            auto_quarantine_enabled: true,
            auto_quarantine_threshold: DEFAULT_AUTO_QUARANTINE_THRESHOLD,
            rules: builtin_knowledge_rules(),
        };
        let env = sign_knowledge_pack_ed25519(&pack, &pkcs8).expect("sign pack");
        assert!(verify_knowledge_pack_ed25519(&env, &pub_hex).is_ok());

        // Tamper pack version or target_node_id -> fails digest & signature
        let mut tampered = env.clone();
        tampered.pack.pack_version = 4;
        assert!(verify_knowledge_pack_ed25519(&tampered, &pub_hex).is_err());

        let mut tampered_node = env.clone();
        tampered_node.pack.target_node_id = "node-2".to_string();
        assert!(verify_knowledge_pack_ed25519(&tampered_node, &pub_hex).is_err());

        // Wrong pinned public key -> fails
        let (_, other_pub) = generate_ed25519_keypair().expect("other keypair");
        assert!(verify_knowledge_pack_ed25519(&env, &other_pub).is_err());
    }

    #[test]
    fn anti_poisoning_rejects_dangerous_rules_and_bypasses() {
        let base_rule = |id: &str, verdict: &str, action: &str, spec: KnowledgeMatchSpec| KnowledgeRule {
            id: id.to_string(),
            title: "test rule".to_string(),
            kind: "script_dna".to_string(),
            source: "ai_distilled".to_string(),
            verdict: verdict.to_string(),
            action: action.to_string(),
            confidence: 95,
            priority: PRIORITY_AI_DISTILLED,
            scope_node_id: String::new(),
            match_spec: spec,
            explanation_zh: String::new(),
            enabled: true,
            override_lock: false,
            created_by: "ai".to_string(),
            updated_at: String::new(),
        };

        // 1. Benign CHAIN-001 rule must be rejected
        assert!(validate_knowledge_rule(&base_rule(
            "bad-chain",
            "benign",
            "suppress_noise",
            KnowledgeMatchSpec {
                rule_id: Some("CHAIN-001".to_string()),
                subject_contains: Some("host:node1".to_string()),
                ..Default::default()
            }
        ))
        .is_err());

        // 2. Auto-quarantine targeting /etc/, //etc/, /./etc/, /*, /e*c/passwd must be rejected
        for bad_path in [
            "/etc/bash.bashrc",
            "//etc/passwd",
            "/./etc/shadow",
            "/*",
            "/e*c/passwd",
            "/opt/liteguard-agent/vps-sentinel",
            "/var/lib/vps-sentinel/agent.db",
        ] {
            assert!(
                validate_knowledge_rule(&base_rule(
                    "bad-os-q",
                    "malicious",
                    "auto_quarantine",
                    KnowledgeMatchSpec {
                        path_glob: Some(bad_path.to_string()),
                        content_tokens_all: vec!["eval(".to_string()],
                        ..Default::default()
                    }
                ))
                .is_err(),
                "must reject protected auto_quarantine path: {bad_path}"
            );
        }

        // 3. Broad auto_quarantine glob without tokens/hash must be rejected
        assert!(validate_knowledge_rule(&base_rule(
            "bad-broad-q",
            "malicious",
            "auto_quarantine",
            KnowledgeMatchSpec {
                path_glob: Some("/var/www/*".to_string()),
                ..Default::default()
            }
        ))
        .is_err());

        // 4. Empty or tiny token bypass (`[""]`, `["a"]`) must be rejected
        assert!(validate_knowledge_rule(&base_rule(
            "bad-empty-tok",
            "benign",
            "suppress_noise",
            KnowledgeMatchSpec {
                path_glob: Some("/tmp/*".to_string()),
                content_tokens_all: vec![String::new()],
                ..Default::default()
            }
        ))
        .is_err());

        // 5. Short subject_contains bypass (`"/"`) must be rejected
        assert!(validate_knowledge_rule(&base_rule(
            "bad-short-subj",
            "benign",
            "suppress_noise",
            KnowledgeMatchSpec {
                subject_contains: Some("/".to_string()),
                ..Default::default()
            }
        ))
        .is_err());

        // 6. Malicious rule targeting private/Tailscale IP must be rejected
        assert!(validate_knowledge_rule(&base_rule(
            "bad-mesh-ip",
            "malicious",
            "escalate_alert",
            KnowledgeMatchSpec {
                remote_ip: Some("100.64.0.12".to_string()),
                ..Default::default()
            }
        ))
        .is_err());
    }

    #[test]
    fn glob_and_simhash_helpers_work() {
        assert!(glob_match_pattern("/var/www/*/uploads/*.php", "/var/www/site1/uploads/x.php"));
        assert!(!glob_match_pattern("/var/www/a*a", "/var/www/a"));
        assert_eq!(simhash_hamming_distance("ffffffffffffffff", "ffffffffffffffff"), Some(0));
        assert_eq!(simhash_hamming_distance("0000000000000000", "000000000000000f"), Some(4));
        assert_eq!(simhash_hamming_distance("0000000000000bad", "0000000000000000"), Some(8));
        assert_eq!(simhash_hamming_distance("not-hex", "0000000000000000"), None);
    }

    #[test]
    fn ioc_compile_time_encoding_hides_plaintext_and_roundtrips() {
        const SAMPLE: &[u8] = b"stratum+tcp://";
        const ENC: [u8; SAMPLE.len()] = encode_ioc_bytes(SAMPLE);
        assert_ne!(&ENC[..], SAMPLE);
        assert_eq!(decode_ioc_str(&ENC), "stratum+tcp://");
        assert_eq!(crate::ioc!("kdevtmpfsi"), "kdevtmpfsi");
    }
}
