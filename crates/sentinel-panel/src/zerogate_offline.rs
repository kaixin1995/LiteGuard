use super::auth_handlers::{
    json_with_request_id, request_id_from_headers, require_session, serialize_auth_user, V2ApiError,
};
use super::auth_repo::AuditLogEntry;
use super::auth_v2::{
    build_session_cookie, effective_client_ip, require_https_or_dev, sanitize_user_agent,
    AuthUser, MasterKey,
};
use super::zerogate_v2::{
    activate_vault_and_open_db, default_zerogate_config_path, request_public_origin,
    write_private_file_atomic, ZeroGateConfig,
};
use super::AppState;
use axum::extract::{ConnectInfo, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use axum::Json;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use chrono::Utc;
use ring::aead::{Aad, LessSafeKey, Nonce as RingNonce, UnboundKey, AES_256_GCM};
use ring::agreement::{agree_ephemeral, EphemeralPrivateKey, UnparsedPublicKey as AgreementPubKey, ECDH_P256};
use ring::hkdf::{KeyType, Salt, HKDF_SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{
    RsaPublicKeyComponents, UnparsedPublicKey as VerifyPubKey, ECDSA_P256_SHA256_FIXED,
    RSA_PKCS1_2048_8192_SHA256,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Mutex;
use subtle::ConstantTimeEq;
use tracing::{info, warn};

pub(crate) const OFFLINE_KMS_SLOT_SALT: &str = "zerogate-offline-kms-salt-v1";
pub(crate) const OFFLINE_KMS_RESP_SALT: &str = "zerogate-offline-kms-resp-v1";
pub(crate) const OFFLINE_ENVELOPE_PREFIX: &str = "zgphone1:";
pub(crate) const OFFLINE_CHALLENGE_TTL_SECONDS: i64 = 120;
pub(crate) const OFFLINE_SESSION_TTL_SECONDS: i64 = 30 * 60;
const MAX_PENDING_OFFLINE_AUDITS: usize = 100;

struct HkdfLen32;
impl KeyType for HkdfLen32 {
    fn len(&self) -> usize {
        32
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct OfflineJwkKey {
    #[serde(default)]
    pub kid: String,
    #[serde(default)]
    pub kty: String,
    #[serde(default)]
    pub n: String,
    #[serde(default)]
    pub e: String,
}

#[derive(Debug, Clone, Deserialize)]
struct OfflineJwksDoc {
    #[serde(default)]
    keys: Vec<OfflineJwkKey>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OfflineTrustedDevice {
    #[serde(default)]
    pub device_id: String,
    #[serde(default)]
    pub device_name: String,
    #[serde(default)]
    pub user_id: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub hardware_biometric: bool,
    #[serde(default)]
    pub offline_sign_public_key_b64: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub offline_kms_public_key_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct OfflineTrustClaims {
    #[serde(default)]
    pub iss: String,
    #[serde(default)]
    pub aud: String,
    #[serde(default)]
    pub typ: String,
    #[serde(default)]
    pub app_slug: String,
    #[serde(default)]
    pub app_name: String,
    #[serde(default)]
    pub iat: i64,
    #[serde(default)]
    pub exp: i64,
    #[serde(default)]
    pub ttl_days: i32,
    #[serde(default)]
    pub devices: Vec<OfflineTrustedDevice>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PhoneKmsSlot {
    pub wrapped_dek: String,
    pub dek_fingerprint_sha256: String,
    pub kms_pub_b64: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PendingOfflineAudit {
    pub at: String,
    pub action: String,
    pub actor: String,
    pub device_id: String,
    pub device_name: String,
    pub source_ip: String,
    pub host: String,
    pub challenge_id: String,
    pub detail: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct OfflineTrustCacheFile {
    #[serde(default)]
    pub trust_jwt: String,
    #[serde(default)]
    pub jwks: Vec<OfflineJwkKey>,
    #[serde(default)]
    pub issuer: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub app_name: String,
    #[serde(default)]
    pub ttl_days: i32,
    #[serde(default)]
    pub expires_at: i64,
    #[serde(default)]
    pub fetched_at: String,
    #[serde(default)]
    pub phone_kms_slots: BTreeMap<String, PhoneKmsSlot>,
    #[serde(default)]
    pub pending_audits: Vec<PendingOfflineAudit>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct OfflineEmergencySummary {
    pub ready: bool,
    pub has_phone_kms: bool,
    pub device_count: usize,
    pub phone_kms_device_count: usize,
    pub expires_at: Option<String>,
    pub fetched_at: Option<String>,
    pub pending_audits: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct OfflineChallengePayload {
    pub v: u32,
    pub cid: String,
    pub app: String,
    pub name: String,
    pub host: String,
    pub act: String,
    pub title: String,
    pub exp: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cb: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub did: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wd: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wds: Option<BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rp: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct OfflineProofPayload {
    pub v: u32,
    pub cid: String,
    pub did: String,
    pub act: String,
    pub exp: i64,
    pub sig: String,
    #[serde(default)]
    pub rd: String,
}

struct PendingOfflineChallenge {
    cid: String,
    poll_token: String,
    client_id: String,
    host: String,
    action: String,
    exp_unix: i64,
    ephem_priv: Option<EphemeralPrivateKey>,
    session_id: Option<String>,
    user_id: Option<String>,
    approved: bool,
    consumed: bool,
    approved_device_id: String,
    approved_device_name: String,
    approved_username: String,
    source_ip: String,
}

pub(crate) struct OfflineEmergencyRuntime {
    cache_path: Option<PathBuf>,
    cache: Mutex<OfflineTrustCacheFile>,
    challenges: Mutex<BTreeMap<String, PendingOfflineChallenge>>,
}

impl OfflineEmergencyRuntime {
    pub(crate) fn load(db_url: &str) -> Self {
        let cache_path = default_zerogate_config_path(db_url).map(|p| {
            let mut s = p.into_os_string();
            s.push(".offline-trust.json");
            PathBuf::from(s)
        });
        let cache = cache_path
            .as_deref()
            .and_then(|p| fs::read_to_string(p).ok())
            .and_then(|raw| serde_json::from_str::<OfflineTrustCacheFile>(&raw).ok())
            .unwrap_or_default();
        Self {
            cache_path,
            cache: Mutex::new(cache),
            challenges: Mutex::new(BTreeMap::new()),
        }
    }

    fn persist_cache(&self, snapshot: &OfflineTrustCacheFile) {
        if let Some(path) = self.cache_path.as_deref() {
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                let _ = fs::create_dir_all(parent);
            }
            if let Ok(raw) = serde_json::to_string_pretty(snapshot) {
                let _ = write_private_file_atomic(path, raw.as_bytes());
            }
        }
    }

    pub(crate) fn summary(&self, cfg: &ZeroGateConfig) -> OfflineEmergencySummary {
        let Ok(guard) = self.cache.lock() else {
            return OfflineEmergencySummary {
                ready: false,
                has_phone_kms: false,
                device_count: 0,
                phone_kms_device_count: 0,
                expires_at: None,
                fetched_at: None,
                pending_audits: 0,
            };
        };
        let verified = verify_cached_trust_bundle(&guard, cfg).ok();
        let (ready, device_count, phone_kms_count, exp_opt) = match verified {
            Some(claims) => {
                let dev_cnt = claims.devices.len();
                let kms_cnt = claims
                    .devices
                    .iter()
                    .filter(|d| {
                        !d.offline_kms_public_key_b64.is_empty()
                            && guard.phone_kms_slots.contains_key(&d.device_id)
                    })
                    .count();
                let exp_str = chrono::DateTime::from_timestamp(claims.exp, 0)
                    .map(|dt| dt.to_rfc3339());
                (dev_cnt > 0, dev_cnt, kms_cnt, exp_str)
            }
            None => (false, 0, 0, None),
        };
        OfflineEmergencySummary {
            ready,
            has_phone_kms: ready && cfg.kms_enabled && phone_kms_count > 0,
            device_count,
            phone_kms_device_count: phone_kms_count,
            expires_at: exp_opt,
            fetched_at: if guard.fetched_at.is_empty() {
                None
            } else {
                Some(guard.fetched_at.clone())
            },
            pending_audits: guard.pending_audits.len(),
        }
    }

    pub(crate) fn queue_audit(&self, event: PendingOfflineAudit) {
        let snapshot = {
            let Ok(mut guard) = self.cache.lock() else {
                return;
            };
            guard.pending_audits.push(event);
            if guard.pending_audits.len() > MAX_PENDING_OFFLINE_AUDITS {
                let drain = guard.pending_audits.len() - MAX_PENDING_OFFLINE_AUDITS;
                guard.pending_audits.drain(0..drain);
            }
            guard.clone()
        };
        self.persist_cache(&snapshot);
    }

    /// Ensure every trusted device with a valid P-256 KMS public key has an up-to-date `zgphone1:`
    /// encrypted slot for the current in-memory 32-byte MasterKey DEK.
    pub(crate) fn refresh_phone_kms_slots(&self, cfg: &ZeroGateConfig, dek: &[u8; 32]) {
        let dek_fp = hex_lower(&Sha256::digest(dek));
        let client_id = cfg.client_id.trim();
        if client_id.is_empty() {
            return;
        }
        let updated_snapshot = {
            let Ok(mut guard) = self.cache.lock() else {
                return;
            };
            let Ok(claims) = verify_cached_trust_bundle(&guard, cfg) else {
                return;
            };
            let mut changed = false;
            let mut valid_ids = std::collections::BTreeSet::new();
            for dev in &claims.devices {
                if dev.offline_kms_public_key_b64.trim().is_empty() {
                    continue;
                }
                valid_ids.insert(dev.device_id.clone());
                let needs_seal = match guard.phone_kms_slots.get(&dev.device_id) {
                    Some(slot) => {
                        slot.dek_fingerprint_sha256 != dek_fp
                            || slot.kms_pub_b64 != dev.offline_kms_public_key_b64
                            || !slot.wrapped_dek.starts_with(OFFLINE_ENVELOPE_PREFIX)
                    }
                    None => true,
                };
                if needs_seal {
                    let info_aad =
                        format!("zerogate:offline-kms:v1:{}:{}", client_id, dev.device_id);
                    match seal_phone_kms_envelope(
                        &dev.offline_kms_public_key_b64,
                        dek,
                        OFFLINE_KMS_SLOT_SALT,
                        &info_aad,
                    ) {
                        Ok(wrapped) => {
                            guard.phone_kms_slots.insert(
                                dev.device_id.clone(),
                                PhoneKmsSlot {
                                    wrapped_dek: wrapped,
                                    dek_fingerprint_sha256: dek_fp.clone(),
                                    kms_pub_b64: dev.offline_kms_public_key_b64.clone(),
                                    updated_at: Utc::now().to_rfc3339(),
                                },
                            );
                            changed = true;
                        }
                        Err(err) => {
                            warn!(device_id = %dev.device_id, error = %err, "failed sealing phone KMS backup slot");
                        }
                    }
                }
            }
            let before_len = guard.phone_kms_slots.len();
            guard.phone_kms_slots.retain(|id, _| valid_ids.contains(id));
            if guard.phone_kms_slots.len() != before_len {
                changed = true;
            }
            if changed {
                Some(guard.clone())
            } else {
                None
            }
        };
        if let Some(snap) = updated_snapshot {
            self.persist_cache(&snap);
        }
    }
}

/// Background sync loop: pulls 30-day RS256-signed Offline Trust Bundle every 15 min,
/// seals Phone KMS backup slots when unsealed, and flushes buffered offline audits back to ZeroGate.
pub(crate) fn spawn_offline_sync(state: AppState) {
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(15 * 60));
        loop {
            ticker.tick().await;
            sync_offline_trust_and_audit_once(&state).await;
        }
    });
}

pub(crate) async fn sync_offline_trust_and_audit_once(state: &AppState) {
    let cfg = state.zerogate.config();
    if !cfg.has_credentials() {
        return;
    }

    let issuer = cfg.normalized_issuer();
    let client_id = cfg.client_id.trim();
    let client_secret = cfg.client_secret.trim();

    // 1. Pull latest 30-day Offline Trust Bundle
    let trust_url = format!("{issuer}/api/v1/offline-trust");
    if let Ok(resp) = state
        .zerogate
        .http
        .get(&trust_url)
        .header("X-ZeroGate-Client-Id", client_id)
        .bearer_auth(client_secret)
        .send()
        .await
    {
        if resp.status().is_success() {
            if let Ok(body) = resp.json::<Value>().await {
                let enabled = body["enabled"].as_bool().unwrap_or(false);
                let trust_jwt = body["trustJwt"].as_str().unwrap_or("").trim().to_string();
                let jwks: Vec<OfflineJwkKey> = serde_json::from_value::<OfflineJwksDoc>(body["jwks"].clone())
                    .map(|d| d.keys)
                    .unwrap_or_default();

                if !enabled || trust_jwt.is_empty() {
                    let snap = {
                        let Ok(mut guard) = state.zerogate.offline.cache.lock() else {
                            return;
                        };
                        guard.trust_jwt.clear();
                        guard.jwks = jwks;
                        guard.ttl_days = 0;
                        guard.expires_at = 0;
                        guard.fetched_at = Utc::now().to_rfc3339();
                        guard.phone_kms_slots.clear();
                        guard.clone()
                    };
                    state.zerogate.offline.persist_cache(&snap);
                } else {
                    match verify_offline_trust_jwt(&trust_jwt, &jwks, &issuer, client_id) {
                        Ok(claims) => {
                            let snap = {
                                let Ok(mut guard) = state.zerogate.offline.cache.lock() else {
                                    return;
                                };
                                guard.trust_jwt = trust_jwt;
                                guard.jwks = jwks;
                                guard.issuer = issuer.clone();
                                guard.client_id = client_id.to_string();
                                guard.app_name = claims.app_name.clone();
                                guard.ttl_days = claims.ttl_days;
                                guard.expires_at = claims.exp;
                                guard.fetched_at = Utc::now().to_rfc3339();
                                guard.clone()
                            };
                            state.zerogate.offline.persist_cache(&snap);
                            info!(
                                devices = claims.devices.len(),
                                ttl_days = claims.ttl_days,
                                "ZeroGate 30-day offline trust bundle synced and verified"
                            );
                        }
                        Err(err) => {
                            warn!(error = %err, "ZeroGate offline trust JWT verification failed");
                        }
                    }
                }
            }
        }
    }

    // 2. Refresh Phone KMS backup slots whenever vault is unsealed & KMS enabled
    if cfg.kms_enabled {
        if let Ok(dek) = state.master_key.export_bytes() {
            state.zerogate.offline.refresh_phone_kms_slots(&cfg, &dek);
        }
    }

    // 3. Flush pending offline audits back to ZeroGate
    let pending: Vec<PendingOfflineAudit> = {
        let Ok(guard) = state.zerogate.offline.cache.lock() else {
            return;
        };
        guard.pending_audits.clone()
    };
    if !pending.is_empty() {
        let audit_url = format!("{issuer}/api/v1/offline-audit");
        if let Ok(resp) = state
            .zerogate
            .http
            .post(&audit_url)
            .header("X-ZeroGate-Client-Id", client_id)
            .bearer_auth(client_secret)
            .json(&json!({ "events": pending }))
            .send()
            .await
        {
            if resp.status().is_success() {
                let flushed_count = pending.len();
                let snap = {
                    let Ok(mut guard) = state.zerogate.offline.cache.lock() else {
                        return;
                    };
                    let drain_n = flushed_count.min(guard.pending_audits.len());
                    guard.pending_audits.drain(0..drain_n);
                    guard.clone()
                };
                state.zerogate.offline.persist_cache(&snap);
                info!(count = flushed_count, "flushed buffered offline emergency audits to ZeroGate");
            }
        }
    }
}

async fn probe_zerogate_online(state: &AppState, cfg: &ZeroGateConfig) -> bool {
    if !cfg.has_credentials() {
        return false;
    }
    let url = format!("{}/readyz", cfg.normalized_issuer());
    match state
        .zerogate
        .http
        .get(&url)
        .timeout(std::time::Duration::from_millis(2500))
        .send()
        .await
    {
        Ok(resp) => resp.status() == StatusCode::OK,
        Err(_) => false,
    }
}

// ============================================================================
// Crypto Primitives (pure ring 0.17: RS256, ECDSA-P256-FIXED, ECDH-P256, HKDF-SHA256, AES-256-GCM)
// ============================================================================

pub(crate) fn decode_base64_flex(raw: &str) -> anyhow::Result<Vec<u8>> {
    let s = raw.trim();
    if let Ok(v) = BASE64_STANDARD.decode(s) {
        return Ok(v);
    }
    if let Ok(v) = URL_SAFE_NO_PAD.decode(s) {
        return Ok(v);
    }
    let mut padded = s.replace('-', "+").replace('_', "/");
    while padded.len() % 4 != 0 {
        padded.push('=');
    }
    BASE64_STANDARD
        .decode(&padded)
        .map_err(|_| anyhow::anyhow!("Base64 解码失败"))
}

pub(crate) fn validate_p256_public_key(b64: &str) -> anyhow::Result<Vec<u8>> {
    let raw = decode_base64_flex(b64)?;
    if raw.len() != 65 || raw[0] != 0x04 {
        anyhow::bail!("无效的非压缩 NIST P-256 公钥（需 65 字节 0x04 前缀）");
    }
    Ok(raw)
}

pub(crate) fn offline_canonical_sign_payload(
    client_id: &str,
    host: &str,
    action: &str,
    challenge_id: &str,
    device_id: &str,
    exp_unix: i64,
    rd: &str,
) -> String {
    let rd_trimmed = rd.trim();
    let rd_hash = if rd_trimmed.is_empty() {
        String::new()
    } else {
        hex_lower(&Sha256::digest(rd_trimmed.as_bytes()))
    };
    format!(
        "zerogate:offline:v1:{}:{}:{}:{}:{}:{}:{}",
        client_id.trim(),
        host.trim().to_ascii_lowercase(),
        action.trim(),
        challenge_id.trim(),
        device_id.trim(),
        exp_unix,
        rd_hash,
    )
}

pub(crate) fn verify_offline_p256_signature(
    pub_b64: &str,
    message: &[u8],
    sig_b64: &str,
) -> bool {
    let Ok(pub_raw) = validate_p256_public_key(pub_b64) else {
        return false;
    };
    let Ok(sig_raw) = decode_base64_flex(sig_b64) else {
        return false;
    };
    if sig_raw.len() != 64 {
        return false;
    }
    VerifyPubKey::new(&ECDSA_P256_SHA256_FIXED, &pub_raw)
        .verify(message, &sig_raw)
        .is_ok()
}

pub(crate) fn seal_phone_kms_envelope(
    recipient_pub_b64: &str,
    plaintext: &[u8],
    salt: &str,
    info_aad: &str,
) -> anyhow::Result<String> {
    let recip_raw = validate_p256_public_key(recipient_pub_b64)?;
    let rng = SystemRandom::new();
    let ephem_priv = EphemeralPrivateKey::generate(&ECDH_P256, &rng)
        .map_err(|_| anyhow::anyhow!("生成临时 P-256 密钥对失败"))?;
    let ephem_pub = ephem_priv
        .compute_public_key()
        .map_err(|_| anyhow::anyhow!("导出临时 P-256 公钥失败"))?;
    let ephem_pub_bytes = ephem_pub.as_ref().to_vec();

    let mut aes_key = [0u8; 32];
    agree_ephemeral(
        ephem_priv,
        &AgreementPubKey::new(&ECDH_P256, &recip_raw),
        |shared| {
            let prk = Salt::new(HKDF_SHA256, salt.as_bytes()).extract(shared);
            let info_slice = [info_aad.as_bytes()];
            let okm = prk.expand(&info_slice, HkdfLen32).map_err(|_| ())?;
            okm.fill(&mut aes_key).map_err(|_| ())
        },
    )
    .map_err(|_| anyhow::anyhow!("ECDH-P256 密钥协商失败"))?
    .map_err(|_| anyhow::anyhow!("HKDF-SHA256 派生加密密钥失败"))?;

    let unbound = UnboundKey::new(&AES_256_GCM, &aes_key)
        .map_err(|_| anyhow::anyhow!("初始化 AES-256-GCM 失败"))?;
    zeroize_slice(&mut aes_key);
    let key = LessSafeKey::new(unbound);

    let mut nonce_bytes = [0u8; 12];
    rng.fill(&mut nonce_bytes)
        .map_err(|_| anyhow::anyhow!("生成 AES-GCM 随机数失败"))?;

    let mut in_out = plaintext.to_vec();
    key.seal_in_place_append_tag(
        RingNonce::assume_unique_for_key(nonce_bytes),
        Aad::from(info_aad.as_bytes()),
        &mut in_out,
    )
    .map_err(|_| anyhow::anyhow!("AES-256-GCM 封装 DEK 失败"))?;

    Ok(format!(
        "{}{}:{}:{}",
        OFFLINE_ENVELOPE_PREFIX,
        URL_SAFE_NO_PAD.encode(ephem_pub_bytes),
        URL_SAFE_NO_PAD.encode(nonce_bytes),
        URL_SAFE_NO_PAD.encode(in_out),
    ))
}

pub(crate) fn open_phone_kms_envelope(
    ephem_priv: EphemeralPrivateKey,
    envelope: &str,
    salt: &str,
    info_aad: &str,
) -> anyhow::Result<Vec<u8>> {
    let body = envelope
        .trim()
        .strip_prefix(OFFLINE_ENVELOPE_PREFIX)
        .ok_or_else(|| anyhow::anyhow!("离线 KMS 信封前缀无效"))?;
    let parts: Vec<&str> = body.split(':').collect();
    if parts.len() != 3 {
        anyhow::bail!("离线 KMS 信封分段损坏");
    }
    let peer_pub_raw = decode_base64_flex(parts[0])?;
    if peer_pub_raw.len() != 65 || peer_pub_raw[0] != 0x04 {
        anyhow::bail!("离线 KMS 信封临时公钥无效");
    }
    let nonce_raw = decode_base64_flex(parts[1])?;
    let nonce_arr: [u8; 12] = nonce_raw
        .try_into()
        .map_err(|_| anyhow::anyhow!("离线 KMS 信封 Nonce 长度无效"))?;
    let mut ct_and_tag = decode_base64_flex(parts[2])?;

    let mut aes_key = [0u8; 32];
    agree_ephemeral(
        ephem_priv,
        &AgreementPubKey::new(&ECDH_P256, &peer_pub_raw),
        |shared| {
            let prk = Salt::new(HKDF_SHA256, salt.as_bytes()).extract(shared);
            let info_slice = [info_aad.as_bytes()];
            let okm = prk.expand(&info_slice, HkdfLen32).map_err(|_| ())?;
            okm.fill(&mut aes_key).map_err(|_| ())
        },
    )
    .map_err(|_| anyhow::anyhow!("ECDH-P256 响应解封协商失败"))?
    .map_err(|_| anyhow::anyhow!("HKDF-SHA256 派生解封密钥失败"))?;

    let unbound = UnboundKey::new(&AES_256_GCM, &aes_key)
        .map_err(|_| anyhow::anyhow!("初始化 AES-256-GCM 失败"))?;
    zeroize_slice(&mut aes_key);
    let key = LessSafeKey::new(unbound);

    let plain = key
        .open_in_place(
            RingNonce::assume_unique_for_key(nonce_arr),
            Aad::from(info_aad.as_bytes()),
            &mut ct_and_tag,
        )
        .map_err(|_| anyhow::anyhow!("离线 KMS 信封解密校验失败（手机凭证与当前挑战不匹配）"))?;
    Ok(plain.to_vec())
}

pub(crate) fn verify_offline_trust_jwt(
    token: &str,
    jwks: &[OfflineJwkKey],
    expected_issuer: &str,
    expected_client_id: &str,
) -> anyhow::Result<OfflineTrustClaims> {
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() != 3 {
        anyhow::bail!("离线信任包 JWT 格式非法");
    }
    let header_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|_| anyhow::anyhow!("JWT Header 解码失败"))?;
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|_| anyhow::anyhow!("JWT Payload 解码失败"))?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|_| anyhow::anyhow!("JWT Signature 解码失败"))?;

    let header_json: Value = serde_json::from_slice(&header_bytes)
        .map_err(|_| anyhow::anyhow!("JWT Header JSON 解析失败"))?;
    if header_json["alg"].as_str() != Some("RS256") {
        anyhow::bail!("离线信任包签名算法必须为 RS256");
    }
    let kid = header_json["kid"].as_str().unwrap_or("");
    let jwk = jwks
        .iter()
        .find(|k| k.kty == "RSA" && !kid.is_empty() && k.kid == kid)
        .or_else(|| jwks.iter().find(|k| k.kty == "RSA" && !k.n.is_empty() && !k.e.is_empty()))
        .ok_or_else(|| anyhow::anyhow!("缓存 JWKS 中缺少匹配的 RSA 公钥"))?;

    let n_bytes = URL_SAFE_NO_PAD
        .decode(&jwk.n)
        .map_err(|_| anyhow::anyhow!("JWKS n 解码失败"))?;
    let e_bytes = URL_SAFE_NO_PAD
        .decode(&jwk.e)
        .map_err(|_| anyhow::anyhow!("JWKS e 解码失败"))?;
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    RsaPublicKeyComponents {
        n: n_bytes.as_slice(),
        e: e_bytes.as_slice(),
    }
    .verify(&RSA_PKCS1_2048_8192_SHA256, signing_input.as_bytes(), &sig_bytes)
    .map_err(|_| anyhow::anyhow!("离线信任包 RS256 验签失败"))?;

    let claims: OfflineTrustClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|e| anyhow::anyhow!("离线信任包 Claims 解析失败: {e}"))?;
    if claims.typ != "zerogate.offline_trust" {
        anyhow::bail!("离线信任包 typ 不匹配");
    }
    let now = Utc::now().timestamp();
    if claims.exp <= now {
        anyhow::bail!("本地缓存的 30 天离线信任包已过期");
    }
    if claims.iat > now + 300 {
        anyhow::bail!("离线信任包签发时间异常");
    }
    let norm_iss = claims.iss.trim().trim_end_matches('/');
    let norm_exp_iss = expected_issuer.trim().trim_end_matches('/');
    if !norm_exp_iss.is_empty() && !norm_iss.is_empty() && norm_iss != norm_exp_iss {
        anyhow::bail!("离线信任包 iss 与当前 ZeroGate 配置不匹配");
    }
    if !expected_client_id.trim().is_empty() && claims.aud.trim() != expected_client_id.trim() {
        anyhow::bail!("离线信任包 aud 与当前 Client ID 不匹配");
    }
    Ok(claims)
}

fn verify_cached_trust_bundle(
    cache: &OfflineTrustCacheFile,
    cfg: &ZeroGateConfig,
) -> anyhow::Result<OfflineTrustClaims> {
    if cache.trust_jwt.trim().is_empty() {
        anyhow::bail!("尚未同步 30 天离线信任包，请在 ZeroGate 在线且手机激活离线密钥后等待自动同步");
    }
    verify_offline_trust_jwt(
        &cache.trust_jwt,
        &cache.jwks,
        &cfg.normalized_issuer(),
        cfg.client_id.trim(),
    )
}

pub(crate) fn decode_offline_proof_token(raw: &str) -> anyhow::Result<OfflineProofPayload> {
    let trimmed = raw.trim();
    if let Some(b64) = trimmed.strip_prefix("zgoff1.") {
        let bytes = decode_base64_flex(b64)
            .map_err(|_| anyhow::anyhow!("离线回填码 Base64URL 解码失败"))?;
        let proof: OfflineProofPayload = serde_json::from_slice(&bytes)
            .map_err(|_| anyhow::anyhow!("离线回填码 JSON 格式无效"))?;
        return Ok(proof);
    }
    serde_json::from_str::<OfflineProofPayload>(trimmed)
        .map_err(|_| anyhow::anyhow!("离线凭证格式无效（应为 zgoff1. 开头或合法 JSON）"))
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn zeroize_slice(buf: &mut [u8]) {
    for slot in buf {
        unsafe {
            std::ptr::write_volatile(slot, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn random_token_b64url(len: usize) -> String {
    let rng = SystemRandom::new();
    let mut buf = vec![0u8; len];
    let _ = rng.fill(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

fn extract_host_from_origin(origin: &str) -> String {
    origin
        .trim()
        .strip_prefix("https://")
        .or_else(|| origin.trim().strip_prefix("http://"))
        .unwrap_or(origin.trim())
        .split('/')
        .next()
        .unwrap_or("localhost")
        .to_ascii_lowercase()
}

// ============================================================================
// HTTP Handlers: /api/v2/auth/offline/{challenge,submit,status,verify}
// ============================================================================

#[derive(Debug, Deserialize)]
pub(super) struct CreateOfflineChallengeRequest {
    pub action: Option<String>,
    pub title: Option<String>,
}

pub(super) async fn auth_offline_challenge(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<CreateOfflineChallengeRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let cfg = state.zerogate.config();
    if !cfg.has_credentials() {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "zerogate_not_configured",
            "尚未配置 ZeroGate 连接信息",
            &request_id,
        ));
    }

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let now_ts = Utc::now().timestamp();
    if let Err(retry) = state
        .rate_limiter
        .check(&client_ip, "__offline_challenge__", now_ts)
    {
        return Err(V2ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            format!("请求过于频繁，请 {retry} 秒后再试"),
            &request_id,
        ));
    }

    // Anti-downgrade guard: only allow offline emergency when ZeroGate is unreachable or sealed
    if probe_zerogate_online(&state, &cfg).await {
        return Err(V2ApiError::new(
            StatusCode::CONFLICT,
            "zerogate_online",
            "ZeroGate 服务当前正常在线，请直接使用常规 ZeroGate 登录或审批",
            &request_id,
        ));
    }

    let is_sealed = state.master_key.is_sealed();
    let requested_act = body
        .action
        .as_deref()
        .map(str::trim)
        .unwrap_or("login")
        .to_ascii_lowercase();
    let (action, bound_session_id, bound_user_id) = match requested_act.as_str() {
        "kms_unseal" => {
            if !is_sealed {
                return Err(V2ApiError::new(
                    StatusCode::CONFLICT,
                    "already_unsealed",
                    "面板主密钥当前未处于密封状态，无需执行 KMS 应急解封",
                    &request_id,
                ));
            }
            ("kms_unseal".to_string(), None, None)
        }
        "reauth" | "approve" => {
            if is_sealed {
                return Err(V2ApiError::new(
                    StatusCode::LOCKED,
                    "kms_sealed",
                    "面板主密钥处于密封状态，请先完成手机离线 KMS 解封",
                    &request_id,
                ));
            }
            let (user, session) = require_session(&state, &headers, &request_id).await?;
            ("approve".to_string(), Some(session.id), Some(user.id))
        }
        _ => {
            if is_sealed {
                ("kms_unseal".to_string(), None, None)
            } else {
                ("login".to_string(), None, None)
            }
        }
    };

    let (claims, slots) = {
        let guard = state.zerogate.offline.cache.lock().map_err(|_| {
            V2ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "lock_error",
                "离线信任缓存锁异常",
                &request_id,
            )
        })?;
        let claims = verify_cached_trust_bundle(&guard, &cfg).map_err(|e| {
            V2ApiError::new(
                StatusCode::CONFLICT,
                "offline_trust_unavailable",
                e.to_string(),
                &request_id,
            )
        })?;
        (claims, guard.phone_kms_slots.clone())
    };
    if claims.devices.is_empty() {
        return Err(V2ApiError::new(
            StatusCode::CONFLICT,
            "no_offline_devices",
            "离线信任包中没有已注册 P-256 离线密钥的硬件绑定手机，请先在 ZeroGate Android 端点击激活",
            &request_id,
        ));
    }

    let secure = require_https_or_dev(
        remote_addr.ip(),
        &headers,
        &state.trusted_proxies,
        state.allow_insecure_http,
    )
    .unwrap_or(true);
    let origin = request_public_origin(remote_addr.ip(), &state.trusted_proxies, &headers, secure);
    let host = extract_host_from_origin(&origin);
    let callback_url = format!("{origin}/api/v2/auth/offline/submit");

    let cid = random_token_b64url(16);
    let poll_token = random_token_b64url(24);
    let exp_unix = now_ts + OFFLINE_CHALLENGE_TTL_SECONDS;
    let app_name = if !claims.app_name.trim().is_empty() {
        claims.app_name.clone()
    } else {
        "LiteGuard".to_string()
    };

    let default_title = match action.as_str() {
        "kms_unseal" => "失联应急解封 LiteGuard 主密钥",
        "approve" => "失联应急高危操作二次确认",
        _ => "失联应急登录 LiteGuard 面板",
    };
    let title = body
        .title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_title)
        .chars()
        .take(64)
        .collect::<String>();

    let mut ephem_priv_opt: Option<EphemeralPrivateKey> = None;
    let mut rp_opt: Option<String> = None;
    let mut wd_opt: Option<String> = None;
    let mut did_opt: Option<String> = None;
    let mut wds_opt: Option<BTreeMap<String, String>> = None;

    if action == "kms_unseal" {
        let mut wds = BTreeMap::new();
        for dev in &claims.devices {
            if let Some(slot) = slots.get(&dev.device_id) {
                if slot.wrapped_dek.starts_with(OFFLINE_ENVELOPE_PREFIX) {
                    wds.insert(dev.device_id.clone(), slot.wrapped_dek.clone());
                }
            }
        }
        if wds.is_empty() {
            return Err(V2ApiError::new(
                StatusCode::CONFLICT,
                "no_phone_kms_slots",
                "本地尚未为任何信任手机封装离线 KMS 备份槽，请使用 LGRK 离线恢复密钥解封",
                &request_id,
            ));
        }
        let rng = SystemRandom::new();
        let ephem_priv = EphemeralPrivateKey::generate(&ECDH_P256, &rng).map_err(|_| {
            V2ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "crypto_error",
                "生成一次性 P-256 响应密钥失败",
                &request_id,
            )
        })?;
        let ephem_pub = ephem_priv.compute_public_key().map_err(|_| {
            V2ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "crypto_error",
                "导出一次性 P-256 公钥失败",
                &request_id,
            )
        })?;
        if wds.len() == 1 {
            if let Some((first_did, first_wd)) = wds.iter().next() {
                did_opt = Some(first_did.clone());
                wd_opt = Some(first_wd.clone());
            }
        } else {
            wds_opt = Some(wds);
        }
        rp_opt = Some(URL_SAFE_NO_PAD.encode(ephem_pub.as_ref()));
        ephem_priv_opt = Some(ephem_priv);
    }

    let payload = OfflineChallengePayload {
        v: 1,
        cid: cid.clone(),
        app: cfg.client_id.trim().to_string(),
        name: app_name.clone(),
        host: host.clone(),
        act: action.clone(),
        title,
        exp: exp_unix,
        cb: Some(callback_url),
        did: did_opt,
        wd: wd_opt,
        wds: wds_opt,
        rp: rp_opt,
    };
    let payload_bytes = serde_json::to_vec(&payload).map_err(|_| {
        V2ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "encode_error",
            "序列化离线挑战失败",
            &request_id,
        )
    })?;
    let qr_uri = format!("zg-offline://auth?d={}", URL_SAFE_NO_PAD.encode(payload_bytes));

    {
        let mut map = state.zerogate.offline.challenges.lock().map_err(|_| {
            V2ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "lock_error",
                "挑战缓存锁异常",
                &request_id,
            )
        })?;
        map.retain(|_, c| c.exp_unix + 60 > now_ts && !c.consumed);
        if map.len() >= 128 {
            if let Some(oldest_key) = map.keys().next().cloned() {
                map.remove(&oldest_key);
            }
        }
        map.insert(
            cid.clone(),
            PendingOfflineChallenge {
                cid: cid.clone(),
                poll_token: poll_token.clone(),
                client_id: cfg.client_id.trim().to_string(),
                host: host.clone(),
                action: action.clone(),
                exp_unix,
                ephem_priv: ephem_priv_opt,
                session_id: bound_session_id,
                user_id: bound_user_id,
                approved: false,
                consumed: false,
                approved_device_id: String::new(),
                approved_device_name: String::new(),
                approved_username: String::new(),
                source_ip: client_ip,
            },
        );
    }

    Ok(json_with_request_id(
        &request_id,
        json!({
            "challenge_id": cid,
            "poll_token": poll_token,
            "action": action,
            "expires_at": chrono::DateTime::from_timestamp(exp_unix, 0).map(|d| d.to_rfc3339()),
            "expires_in": OFFLINE_CHALLENGE_TTL_SECONDS,
            "qr_uri": qr_uri,
            "host": host,
            "app_name": app_name,
            "kms_included": action == "kms_unseal",
            "trusted_device_count": claims.devices.len(),
        }),
    ))
}

#[derive(Debug, Deserialize)]
pub(super) struct SubmitOfflineProofBody {
    pub token: Option<String>,
    pub v: Option<u32>,
    pub cid: Option<String>,
    pub did: Option<String>,
    pub act: Option<String>,
    pub exp: Option<i64>,
    pub sig: Option<String>,
    pub rd: Option<String>,
}

fn parse_submit_body(body: SubmitOfflineProofBody) -> Result<OfflineProofPayload, String> {
    if let Some(tok) = body.token.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        return decode_offline_proof_token(tok).map_err(|e| e.to_string());
    }
    let cid = body.cid.unwrap_or_default().trim().to_string();
    let did = body.did.unwrap_or_default().trim().to_string();
    let act = body.act.unwrap_or_default().trim().to_string();
    let sig = body.sig.unwrap_or_default().trim().to_string();
    let exp = body.exp.unwrap_or(0);
    let v = body.v.unwrap_or(0);
    if v != 1 || cid.is_empty() || did.is_empty() || sig.is_empty() {
        return Err("离线授权凭证字段不完整".to_string());
    }
    Ok(OfflineProofPayload {
        v,
        cid,
        did,
        act,
        exp,
        sig,
        rd: body.rd.unwrap_or_default(),
    })
}

async fn verify_and_apply_proof(
    state: &AppState,
    proof: OfflineProofPayload,
    source_ip: &str,
    request_id: &str,
    require_poll_token: Option<&str>,
) -> Result<(String, String, String, String, Option<String>, Option<String>), V2ApiError> {
    let cfg = state.zerogate.config();
    let now_ts = Utc::now().timestamp();
    if proof.v != 1 {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_proof_version",
            "不支持的离线授权协议版本",
            request_id,
        ));
    }

    let claims = {
        let guard = state.zerogate.offline.cache.lock().map_err(|_| {
            V2ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "lock_error", "缓存锁异常", request_id)
        })?;
        verify_cached_trust_bundle(&guard, &cfg).map_err(|e| {
            V2ApiError::new(StatusCode::UNAUTHORIZED, "offline_trust_invalid", e.to_string(), request_id)
        })?
    };

    let device = claims
        .devices
        .iter()
        .find(|d| d.device_id == proof.did && d.hardware_biometric)
        .cloned()
        .ok_or_else(|| {
            V2ApiError::new(
                StatusCode::UNAUTHORIZED,
                "untrusted_device",
                "签名设备不在当前 30 天可信设备清单内",
                request_id,
            )
        })?;

    // Extract challenge atomically for cryptographic verification (re-insert only if needed for browser poll)
    let (
        client_id,
        host,
        action,
        exp_unix,
        ephem_priv,
        bound_session_id,
        bound_user_id,
    ) = {
        let mut map = state.zerogate.offline.challenges.lock().map_err(|_| {
            V2ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "lock_error", "挑战锁异常", request_id)
        })?;
        let Some(ch) = map.get_mut(&proof.cid) else {
            return Err(V2ApiError::new(
                StatusCode::NOT_FOUND,
                "challenge_not_found",
                "离线应急挑战不存在或已过期，请重新生成二维码",
                request_id,
            ));
        };
        if let Some(expected_pt) = require_poll_token {
            if !bool::from(ch.poll_token.as_bytes().ct_eq(expected_pt.as_bytes())) {
                return Err(V2ApiError::new(
                    StatusCode::FORBIDDEN,
                    "poll_token_mismatch",
                    "浏览器挑战令牌不匹配，请刷新二维码后重试",
                    request_id,
                ));
            }
        }
        if ch.consumed || ch.approved {
            return Err(V2ApiError::new(
                StatusCode::CONFLICT,
                "challenge_already_used",
                "该离线挑战已被消费，请勿重复提交",
                request_id,
            ));
        }
        if now_ts > ch.exp_unix + 15 {
            map.remove(&proof.cid);
            return Err(V2ApiError::new(
                StatusCode::GONE,
                "challenge_expired",
                "离线应急二维码已过期，请重新生成",
                request_id,
            ));
        }
        if proof.act != ch.action || proof.exp != ch.exp_unix {
            return Err(V2ApiError::new(
                StatusCode::UNAUTHORIZED,
                "proof_mismatch",
                "离线凭证的动作类型或过期时间与当前挑战不一致",
                request_id,
            ));
        }

        let canonical = offline_canonical_sign_payload(
            &ch.client_id,
            &ch.host,
            &ch.action,
            &ch.cid,
            &proof.did,
            ch.exp_unix,
            &proof.rd,
        );
        if !verify_offline_p256_signature(
            &device.offline_sign_public_key_b64,
            canonical.as_bytes(),
            &proof.sig,
        ) {
            return Err(V2ApiError::new(
                StatusCode::UNAUTHORIZED,
                "invalid_p256_signature",
                "手机硬件 P-256 离线签名校验失败",
                request_id,
            ));
        }

        let ephem_priv = ch.ephem_priv.take();
        if require_poll_token.is_some() {
            ch.consumed = true;
        }
        ch.approved = true;
        ch.approved_device_id = device.device_id.clone();
        ch.approved_device_name = device.device_name.clone();
        ch.approved_username = if !device.username.trim().is_empty() {
            device.username.clone()
        } else {
            "admin".to_string()
        };
        ch.source_ip = source_ip.to_string();

        (
            ch.client_id.clone(),
            ch.host.clone(),
            ch.action.clone(),
            ch.exp_unix,
            ephem_priv,
            ch.session_id.clone(),
            ch.user_id.clone(),
        )
    };

    let _ = exp_unix;

    // If KMS unseal was requested, unwrap `rd` and immediately unlock the SQLCipher DB & vault!
    if action == "kms_unseal" {
        if proof.rd.trim().is_empty() {
            return Err(V2ApiError::new(
                StatusCode::BAD_REQUEST,
                "missing_rd_envelope",
                "离线 KMS 解封凭证缺少重封装密文 rd",
                request_id,
            ));
        }
        let ephem = ephem_priv.ok_or_else(|| {
            V2ApiError::new(
                StatusCode::CONFLICT,
                "ephemeral_key_consumed",
                "一次性响应解密私钥已被消费，请重新生成二维码",
                request_id,
            )
        })?;
        let resp_aad = format!(
            "zerogate:offline-kms-resp:v1:{}:{}:{}",
            client_id, proof.cid, device.device_id
        );
        let mut plain_dek = open_phone_kms_envelope(ephem, &proof.rd, OFFLINE_KMS_RESP_SALT, &resp_aad)
            .map_err(|e| {
                V2ApiError::new(
                    StatusCode::UNAUTHORIZED,
                    "kms_rd_decrypt_failed",
                    e.to_string(),
                    request_id,
                )
            })?;
        let dek_arr: [u8; 32] = plain_dek.as_slice().try_into().map_err(|_| {
            zeroize_slice(&mut plain_dek);
            V2ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_dek_length",
                "手机解封出的主密钥长度非法",
                request_id,
            )
        })?;
        zeroize_slice(&mut plain_dek);

        if state.master_key.is_sealed() {
            activate_vault_and_open_db(state, MasterKey::from_bytes(dek_arr), cfg.kms_enabled, None, 45)
                .await
                .map_err(|e| {
                    V2ApiError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "db_unlock_failed",
                        format!("手机离线解封密钥正确，但解锁加密数据库失败: {e}"),
                        request_id,
                    )
                })?;
        }
    }

    // Queue post-recovery offline audit event for ZeroGate
    let actor_name = if !device.username.trim().is_empty() {
        device.username.clone()
    } else {
        "admin".to_string()
    };
    state.zerogate.offline.queue_audit(PendingOfflineAudit {
        at: Utc::now().to_rfc3339(),
        action: action.clone(),
        actor: actor_name.clone(),
        device_id: device.device_id.clone(),
        device_name: device.device_name.clone(),
        source_ip: source_ip.to_string(),
        host: host.clone(),
        challenge_id: proof.cid.clone(),
        detail: format!("LiteGuard 手机硬件指纹离线应急授权 ({action})"),
    });

    if !state.master_key.is_sealed() {
        let _ = state
            .repo
            .append_audit_log(AuditLogEntry {
                actor_user_id: bound_user_id.as_deref(),
                actor: &actor_name,
                action: match action.as_str() {
                    "kms_unseal" => "zerogate_offline_kms_unseal",
                    "approve" => "zerogate_offline_reauth",
                    _ => "zerogate_offline_login",
                },
                target_type: "zerogate_offline",
                target_id: &proof.cid,
                result: "success",
                detail: json!({
                    "device_id": device.device_id,
                    "device_name": device.device_name,
                    "host": host,
                }),
                source_ip,
                request_id,
            })
            .await;
    }

    Ok((
        action,
        device.device_id,
        device.device_name,
        actor_name,
        bound_session_id,
        bound_user_id,
    ))
}

/// Callback endpoint directly invoked by the ZeroGate Android app over HTTP/HTTPS after scanning QR.
/// Intentionally exempt from session cookie & CSRF checks; protected by strict P-256 hardware signature
/// over single-use 120s challenge ID + host + clientId.
pub(super) async fn auth_offline_submit(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<SubmitOfflineProofBody>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let now_ts = Utc::now().timestamp();
    if let Err(retry) = state
        .rate_limiter
        .check(&client_ip, "__offline_submit__", now_ts)
    {
        return Err(V2ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            format!("提交过于频繁，请 {retry} 秒后再试"),
            &request_id,
        ));
    }

    let proof = parse_submit_body(body).map_err(|msg| {
        V2ApiError::new(StatusCode::BAD_REQUEST, "invalid_proof", msg, &request_id)
    })?;
    let (action, _dev_id, dev_name, _actor, _sid, _uid) =
        verify_and_apply_proof(&state, proof, &client_ip, &request_id, None).await?;

    Ok(json_with_request_id(
        &request_id,
        json!({
            "ok": true,
            "action": action,
            "device_name": dev_name,
        }),
    ))
}

async fn resolve_emergency_admin_user(
    state: &AppState,
    preferred_username: &str,
    request_id: &str,
) -> Result<AuthUser, V2ApiError> {
    let norm = preferred_username.trim().to_ascii_lowercase();
    if !norm.is_empty() {
        if let Ok(Some((user, _))) = state.repo.find_user_login_by_username(&norm).await {
            if user.disabled_at.is_none() {
                return Ok(user);
            }
        }
    }
    if let Some(admin) = state
        .repo
        .find_primary_admin_user()
        .await
        .map_err(|e| V2ApiError::from_panel_error(e, request_id))?
    {
        return Ok(admin);
    }
    Err(V2ApiError::new(
        StatusCode::FORBIDDEN,
        "no_active_admin",
        "当前面板尚未找到可用的管理员账户",
        request_id,
    ))
}

async fn issue_emergency_session_response(
    state: &AppState,
    remote_ip: std::net::IpAddr,
    headers: &HeaderMap,
    request_id: &str,
    preferred_username: &str,
    device_name: &str,
) -> Result<Response, V2ApiError> {
    let secure = require_https_or_dev(
        remote_ip,
        headers,
        &state.trusted_proxies,
        state.allow_insecure_http,
    )
    .map_err(|err| V2ApiError::from_panel_error(err, request_id))?;
    let user = resolve_emergency_admin_user(state, preferred_username, request_id).await?;
    let client_ip = effective_client_ip(remote_ip, headers, &state.trusted_proxies).to_string();
    let ua = sanitize_user_agent(headers);

    let (raw_session, session) = state
        .repo
        .create_session_with_ttl_seconds(&user.id, OFFLINE_SESSION_TTL_SECONDS, &ua, &client_ip)
        .await
        .map_err(|e| V2ApiError::from_panel_error(e, request_id))?;

    let cookie = build_session_cookie(&raw_session, secure, OFFLINE_SESSION_TTL_SECONDS);
    let mut response = json_with_request_id(
        request_id,
        json!({
            "status": "authenticated",
            "offline_emergency": true,
            "device_name": device_name,
            "user": serialize_auth_user(&user),
            "csrf_token": session.csrf_token,
            "session_id": session.id,
            "created_at": session.created_at.to_rfc3339(),
            "last_seen_at": session.last_seen_at.to_rfc3339(),
            "expires_at": session.expires_at.to_rfc3339(),
        }),
    );
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        response.headers_mut().append(header::SET_COOKIE, val);
    }
    Ok(response)
}

#[derive(Debug, Deserialize)]
pub(super) struct OfflineStatusQuery {
    pub cid: String,
    pub poll_token: String,
}

pub(super) async fn auth_offline_status(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<OfflineStatusQuery>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let now_ts = Utc::now().timestamp();

    let ready_info = {
        let mut map = state.zerogate.offline.challenges.lock().map_err(|_| {
            V2ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "lock_error", "挑战锁异常", &request_id)
        })?;
        let Some(ch) = map.get_mut(query.cid.trim()) else {
            return Ok(json_with_request_id(
                &request_id,
                json!({ "status": "expired" }),
            ));
        };
        if !bool::from(ch.poll_token.as_bytes().ct_eq(query.poll_token.trim().as_bytes())) {
            return Err(V2ApiError::new(
                StatusCode::FORBIDDEN,
                "poll_token_mismatch",
                "挑战轮询令牌不匹配",
                &request_id,
            ));
        }
        if !ch.approved {
            if now_ts > ch.exp_unix + 15 {
                map.remove(query.cid.trim());
                return Ok(json_with_request_id(
                    &request_id,
                    json!({ "status": "expired" }),
                ));
            }
            return Ok(json_with_request_id(
                &request_id,
                json!({ "status": "pending" }),
            ));
        }
        if ch.consumed {
            return Ok(json_with_request_id(
                &request_id,
                json!({ "status": "consumed" }),
            ));
        }
        ch.consumed = true;
        let info = (
            ch.action.clone(),
            ch.approved_device_name.clone(),
            ch.approved_username.clone(),
            ch.session_id.clone(),
            ch.user_id.clone(),
        );
        map.remove(query.cid.trim());
        info
    };

    let (action, device_name, actor, bound_sid, bound_uid) = ready_info;
    match action.as_str() {
        "kms_unseal" => Ok(json_with_request_id(
            &request_id,
            json!({
                "status": "unsealed",
                "device_name": device_name,
            }),
        )),
        "approve" => {
            if let (Some(sid), Some(uid)) = (bound_sid, bound_uid) {
                state
                    .repo
                    .touch_session_reauth(&sid, &uid)
                    .await
                    .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
            }
            Ok(json_with_request_id(
                &request_id,
                json!({
                    "status": "reauth_elevated",
                    "device_name": device_name,
                }),
            ))
        }
        _ => {
            issue_emergency_session_response(
                &state,
                remote_addr.ip(),
                &headers,
                &request_id,
                &actor,
                &device_name,
            )
            .await
        }
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct VerifyOfflineTokenRequest {
    pub cid: String,
    pub poll_token: String,
    pub token: String,
}

/// Air-gapped manual paste fallback: browser submits `zgoff1.<base64url>` directly and receives
/// the 30-minute emergency session / KMS unseal / L2 reauth elevation immediately.
pub(super) async fn auth_offline_verify(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<VerifyOfflineTokenRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let now_ts = Utc::now().timestamp();
    if let Err(retry) = state
        .rate_limiter
        .check(&client_ip, "__offline_verify__", now_ts)
    {
        return Err(V2ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            format!("验证过于频繁，请 {retry} 秒后再试"),
            &request_id,
        ));
    }

    let proof = decode_offline_proof_token(&body.token).map_err(|e| {
        V2ApiError::new(StatusCode::BAD_REQUEST, "invalid_proof", e.to_string(), &request_id)
    })?;
    if proof.cid.trim() != body.cid.trim() {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "challenge_id_mismatch",
            "粘贴的离线回填码与当前页面二维码不匹配，请重新扫码",
            &request_id,
        ));
    }

    let (action, _dev_id, device_name, actor, bound_sid, bound_uid) = verify_and_apply_proof(
        &state,
        proof,
        &client_ip,
        &request_id,
        Some(body.poll_token.trim()),
    )
    .await?;

    if let Ok(mut map) = state.zerogate.offline.challenges.lock() {
        map.remove(body.cid.trim());
    }

    match action.as_str() {
        "kms_unseal" => Ok(json_with_request_id(
            &request_id,
            json!({
                "status": "unsealed",
                "device_name": device_name,
            }),
        )),
        "approve" => {
            if let (Some(sid), Some(uid)) = (bound_sid, bound_uid) {
                state
                    .repo
                    .touch_session_reauth(&sid, &uid)
                    .await
                    .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
            }
            Ok(json_with_request_id(
                &request_id,
                json!({
                    "status": "reauth_elevated",
                    "device_name": device_name,
                }),
            ))
        }
        _ => {
            issue_emergency_session_response(
                &state,
                remote_addr.ip(),
                &headers,
                &request_id,
                &actor,
                &device_name,
            )
            .await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};

    #[test]
    fn phone_kms_envelope_seal_and_open_roundtrip() {
        let rng = SystemRandom::new();
        let recip_priv = EphemeralPrivateKey::generate(&ECDH_P256, &rng).expect("ephem");
        let recip_pub_b64 = BASE64_STANDARD.encode(recip_priv.compute_public_key().unwrap().as_ref());

        let dek = [0x42u8; 32];
        let aad = "zerogate:offline-kms-resp:v1:cli_1:cid_1:dev_1";
        let env = seal_phone_kms_envelope(&recip_pub_b64, &dek, OFFLINE_KMS_RESP_SALT, aad)
            .expect("seal");
        assert!(env.starts_with(OFFLINE_ENVELOPE_PREFIX));

        let opened = open_phone_kms_envelope(recip_priv, &env, OFFLINE_KMS_RESP_SALT, aad)
            .expect("open");
        assert_eq!(opened.as_slice(), &dek);
    }

    #[test]
    fn offline_p256_canonical_sign_and_verify() {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .expect("pkcs8");
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .expect("kp");
        let pub_b64 = BASE64_STANDARD.encode(kp.public_key().as_ref());

        let msg = offline_canonical_sign_payload(
            "cli_liteguard",
            "guard.example.com",
            "kms_unseal",
            "cid_abc",
            "dev_1",
            1893456000,
            "zgphone1:a:b:c",
        );
        let sig = kp.sign(&rng, msg.as_bytes()).expect("sign");
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());

        assert!(verify_offline_p256_signature(&pub_b64, msg.as_bytes(), &sig_b64));
        assert!(!verify_offline_p256_signature(&pub_b64, b"tampered", &sig_b64));
    }

    #[test]
    fn decode_zgoff1_token_roundtrip() {
        let proof = OfflineProofPayload {
            v: 1,
            cid: "c1".into(),
            did: "d1".into(),
            act: "login".into(),
            exp: 1893456000,
            sig: "abc".into(),
            rd: String::new(),
        };
        let tok = format!(
            "zgoff1.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&proof).unwrap())
        );
        let parsed = decode_offline_proof_token(&tok).expect("decode");
        assert_eq!(parsed.cid, "c1");
        assert_eq!(parsed.did, "d1");
        assert_eq!(parsed.act, "login");
    }
}
