use super::auth_handlers::{
    json_with_request_id, request_id_from_headers, require_session, require_session_write,
    V2ApiError,
};
use super::auth_repo::{AuditLogEntry, NewUserParams};
use super::auth_v2::{
    build_session_cookie, default_master_key_path, effective_client_ip, is_trusted_proxy,
    require_https_or_dev, sanitize_user_agent, CidrRule, MasterKey, MasterKeyVault, UserRole,
    DEFAULT_SESSION_ABSOLUTE_HOURS,
};
use super::{AppState, PanelRole, PanelStreamEvent};
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Json;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use chrono::{DateTime, Duration, Utc};
use rand::rngs::OsRng;
use rand::RngCore;
use ring::signature::{RsaPublicKeyComponents, RSA_PKCS1_2048_8192_SHA256};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path as FsPath, PathBuf};
use std::sync::{Mutex, RwLock};
use tracing::{info, warn};
use uuid::Uuid;

const ZEROGATE_RECOVERY_AAD: &str = "liteguard-zerogate-recovery-v1";
const OIDC_STATE_TTL_SECONDS: i64 = 600;
const JWKS_CACHE_TTL_SECONDS: i64 = 300;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ZeroGateConfig {
    #[serde(default)]
    pub issuer_url: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub client_secret: String,
    #[serde(default)]
    pub oidc_enabled: bool,
    #[serde(default)]
    pub oidc_only: bool,
    #[serde(default = "default_admin_groups")]
    pub admin_groups: Vec<String>,
    #[serde(default = "default_operator_groups")]
    pub operator_groups: Vec<String>,
    #[serde(default)]
    pub approval_enabled: bool,
    #[serde(default = "default_approval_channel")]
    pub approval_channel: String,
    #[serde(default)]
    pub approval_required_for_l2: bool,
    #[serde(default)]
    pub kms_enabled: bool,
    #[serde(default = "default_true")]
    pub kms_require_approval: bool,
    #[serde(default)]
    pub kms_host_name: String,
    #[serde(default)]
    pub kms_key_id: String,
    #[serde(default)]
    pub kms_wrapped_dek: String,
    #[serde(default)]
    pub kms_recovery_wrapped_dek: String,
}

fn default_admin_groups() -> Vec<String> {
    vec!["admin".to_string()]
}

fn default_operator_groups() -> Vec<String> {
    vec!["ops".to_string(), "operator".to_string()]
}

fn default_approval_channel() -> String {
    "auto".to_string()
}

fn default_true() -> bool {
    true
}

impl Default for ZeroGateConfig {
    fn default() -> Self {
        Self {
            issuer_url: String::new(),
            client_id: String::new(),
            client_secret: String::new(),
            oidc_enabled: false,
            oidc_only: false,
            admin_groups: default_admin_groups(),
            operator_groups: default_operator_groups(),
            approval_enabled: false,
            approval_channel: default_approval_channel(),
            approval_required_for_l2: false,
            kms_enabled: false,
            kms_require_approval: true,
            kms_host_name: String::new(),
            kms_key_id: String::new(),
            kms_wrapped_dek: String::new(),
            kms_recovery_wrapped_dek: String::new(),
        }
    }
}

impl ZeroGateConfig {
    pub(crate) fn normalized_issuer(&self) -> String {
        self.issuer_url.trim().trim_end_matches('/').to_string()
    }

    pub(crate) fn has_credentials(&self) -> bool {
        !self.normalized_issuer().is_empty()
            && !self.client_id.trim().is_empty()
            && !self.client_secret.trim().is_empty()
    }

    pub(crate) fn effective_host_name(&self) -> String {
        let trimmed = self.kms_host_name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
        std::env::var("HOSTNAME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "liteguard-panel".to_string())
    }
}

#[derive(Debug, Clone)]
pub(crate) struct OidcPendingAuth {
    pub nonce: String,
    pub code_verifier: String,
    pub redirect_uri: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct PendingUnsealChallenge {
    pub ticket_id: String,
    pub challenge_code: String,
    pub approve_page_url: String,
    pub requested_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct CachedJwks {
    keys: Vec<JwkRsaKey>,
    fetched_at: DateTime<Utc>,
    issuer: String,
}

#[derive(Debug, Clone, Deserialize)]
struct JwkRsaKey {
    #[serde(default)]
    kid: String,
    #[serde(default)]
    kty: String,
    #[serde(default)]
    n: String,
    #[serde(default)]
    e: String,
}

#[derive(Debug, Clone, Deserialize)]
struct JwksDocument {
    #[serde(default)]
    keys: Vec<JwkRsaKey>,
}

pub(crate) struct ZeroGateRuntime {
    config_path: Option<PathBuf>,
    config: RwLock<ZeroGateConfig>,
    oidc_states: Mutex<BTreeMap<String, OidcPendingAuth>>,
    jwks_cache: Mutex<Option<CachedJwks>>,
    pending_unseal: Mutex<Option<PendingUnsealChallenge>>,
    pub(crate) http: reqwest::Client,
    pub(crate) offline: super::zerogate_offline::OfflineEmergencyRuntime,
}

impl ZeroGateRuntime {
    pub(crate) fn load(db_url: &str) -> Self {
        let config_path = default_zerogate_config_path(db_url);
        let mut cfg = config_path
            .as_deref()
            .and_then(|p| fs::read_to_string(p).ok())
            .and_then(|raw| serde_json::from_str::<ZeroGateConfig>(&raw).ok())
            .unwrap_or_default();

        // Environment variable overrides (non-empty values take precedence)
        if let Ok(v) = std::env::var("ZEROGATE_ISSUER_URL") {
            if !v.trim().is_empty() {
                cfg.issuer_url = v.trim().trim_end_matches('/').to_string();
            }
        }
        if let Ok(v) = std::env::var("ZEROGATE_CLIENT_ID") {
            if !v.trim().is_empty() {
                cfg.client_id = v.trim().to_string();
            }
        }
        if let Ok(v) = std::env::var("ZEROGATE_CLIENT_SECRET") {
            if !v.trim().is_empty() {
                cfg.client_secret = v.trim().to_string();
            }
        }
        if let Ok(v) = std::env::var("ZEROGATE_OIDC_ENABLED") {
            if let Some(b) = parse_env_bool(&v) {
                cfg.oidc_enabled = b;
            }
        }
        if let Ok(v) = std::env::var("ZEROGATE_OIDC_ONLY") {
            if let Some(b) = parse_env_bool(&v) {
                cfg.oidc_only = b;
            }
        }
        if let Ok(v) = std::env::var("ZEROGATE_APPROVAL_ENABLED") {
            if let Some(b) = parse_env_bool(&v) {
                cfg.approval_enabled = b;
            }
        }
        if let Ok(v) = std::env::var("ZEROGATE_APPROVAL_REQUIRED_FOR_L2") {
            if let Some(b) = parse_env_bool(&v) {
                cfg.approval_required_for_l2 = b;
            }
        }
        if let Ok(v) = std::env::var("ZEROGATE_APPROVAL_CHANNEL") {
            if !v.trim().is_empty() {
                cfg.approval_channel = v.trim().to_string();
            }
        }
        if let Ok(v) = std::env::var("ZEROGATE_KMS_ENABLED") {
            if let Some(b) = parse_env_bool(&v) {
                cfg.kms_enabled = b;
            }
        }
        if let Ok(v) = std::env::var("ZEROGATE_KMS_REQUIRE_APPROVAL") {
            if let Some(b) = parse_env_bool(&v) {
                cfg.kms_require_approval = b;
            }
        }
        if let Ok(v) = std::env::var("ZEROGATE_ADMIN_GROUPS") {
            let list = parse_csv_groups(&v);
            if !list.is_empty() {
                cfg.admin_groups = list;
            }
        }
        if let Ok(v) = std::env::var("ZEROGATE_OPERATOR_GROUPS") {
            let list = parse_csv_groups(&v);
            if !list.is_empty() {
                cfg.operator_groups = list;
            }
        }

        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(35))
            .connect_timeout(std::time::Duration::from_secs(8))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        Self {
            config_path,
            config: RwLock::new(cfg),
            oidc_states: Mutex::new(BTreeMap::new()),
            jwks_cache: Mutex::new(None),
            pending_unseal: Mutex::new(None),
            http,
            offline: super::zerogate_offline::OfflineEmergencyRuntime::load(db_url),
        }
    }

    pub(crate) fn config(&self) -> ZeroGateConfig {
        self.config
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub(crate) fn save_config(&self, next: ZeroGateConfig) -> anyhow::Result<()> {
        if let Some(path) = self.config_path.as_deref() {
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                fs::create_dir_all(parent)?;
            }
            let raw = serde_json::to_string_pretty(&next)?;
            write_private_file_atomic(path, raw.as_bytes())?;
        }
        if let Ok(mut guard) = self.config.write() {
            *guard = next;
        }
        if let Ok(mut cache) = self.jwks_cache.lock() {
            *cache = None;
        }
        Ok(())
    }

    pub(crate) fn pending_unseal(&self) -> Option<PendingUnsealChallenge> {
        self.pending_unseal
            .lock()
            .ok()
            .and_then(|g| g.clone())
    }

    pub(crate) fn set_pending_unseal(&self, challenge: Option<PendingUnsealChallenge>) {
        if let Ok(mut guard) = self.pending_unseal.lock() {
            *guard = challenge;
        }
    }

    /// Bootstrap MasterKeyVault at panel startup:
    /// - If KMS is disabled (or not wrapped yet), loads/creates local MasterKey as usual.
    /// - If KMS is enabled & wrapped, attempts remote unseal via ZeroGate; if approval is required
    ///   (202) or ZeroGate is temporarily unreachable, boots cleanly into Sealed Mode (423 Locked).
    pub(crate) async fn bootstrap_master_key_vault(
        &self,
        inline_secret: Option<&str>,
        key_file: Option<&FsPath>,
        db_url: &str,
    ) -> anyhow::Result<MasterKeyVault> {
        let cfg = self.config();
        if !cfg.kms_enabled || cfg.kms_wrapped_dek.trim().is_empty() {
            let key = MasterKey::load_or_create(inline_secret, key_file, db_url)?;
            return Ok(MasterKeyVault::from_key(key));
        }

        if !cfg.has_credentials() {
            warn!("ZeroGate KMS is enabled, but issuer_url/client_id/client_secret is incomplete; booting in sealed mode");
            return Ok(MasterKeyVault::sealed(
                "ZeroGate KMS 凭据未配置完整，请补全配置或使用离线恢复密钥解封",
            ));
        }

        match self.request_remote_unseal(&cfg, "面板启动自动请求解封主密钥").await {
            Ok(UnsealOutcome::Unsealed {
                key,
                lease_id,
                heartbeat_seconds,
            }) => {
                info!("ZeroGate KMS remote unseal succeeded on boot");
                let vault = MasterKeyVault::from_key(key);
                vault.mark_kms_managed(lease_id, heartbeat_seconds);
                Ok(vault)
            }
            Ok(UnsealOutcome::PendingApproval(challenge)) => {
                warn!(
                    ticket_id = %challenge.ticket_id,
                    challenge_code = %challenge.challenge_code,
                    "ZeroGate KMS boot unseal requires mobile approval; panel starting in sealed mode (423)"
                );
                self.set_pending_unseal(Some(challenge));
                Ok(MasterKeyVault::sealed(
                    "等待管理员在 ZeroGate 手机端批准解封请求（或输入离线恢复密钥破窗解封）",
                ))
            }
            Err(err) => {
                warn!(error = %err, "ZeroGate KMS boot unseal failed; panel starting in sealed mode (423)");
                Ok(MasterKeyVault::sealed(format!(
                    "启动时无法从 ZeroGate 解封主密钥：{err}"
                )))
            }
        }
    }

    async fn request_remote_unseal(
        &self,
        cfg: &ZeroGateConfig,
        reason: &str,
    ) -> anyhow::Result<UnsealOutcome> {
        let url = format!("{}/api/v1/kms/unseal", cfg.normalized_issuer());
        let resp = self
            .http
            .post(&url)
            .header("X-ZeroGate-Client-Id", cfg.client_id.trim())
            .bearer_auth(cfg.client_secret.trim())
            .json(&json!({
                "wrappedDek": cfg.kms_wrapped_dek.trim(),
                "hostName": cfg.effective_host_name(),
                "reason": reason,
            }))
            .send()
            .await
            .map_err(|e| anyhow::anyhow!("请求 ZeroGate KMS 失败: {e}"))?;

        let status = resp.status();
        let body: Value = resp.json().await.unwrap_or_else(|_| json!({}));
        parse_unseal_response(status, &body)
    }

    async fn complete_remote_unseal(
        &self,
        cfg: &ZeroGateConfig,
        ticket_id: &str,
    ) -> anyhow::Result<UnsealOutcome> {
        let url = format!("{}/api/v1/kms/unseal/complete", cfg.normalized_issuer());
        let resp = self
            .http
            .post(&url)
            .header("X-ZeroGate-Client-Id", cfg.client_id.trim())
            .bearer_auth(cfg.client_secret.trim())
            .json(&json!({
                "ticketId": ticket_id,
                "wrappedDek": cfg.kms_wrapped_dek.trim(),
                "hostName": cfg.effective_host_name(),
            }))
            .send()
            .await
            .map_err(|e| anyhow::anyhow!("轮询 ZeroGate 解封结果失败: {e}"))?;

        let status = resp.status();
        let body: Value = resp.json().await.unwrap_or_else(|_| json!({}));
        parse_unseal_response(status, &body)
    }

    async fn fetch_jwks(&self, issuer: &str, force_refresh: bool) -> anyhow::Result<Vec<JwkRsaKey>> {
        if !force_refresh {
            if let Ok(guard) = self.jwks_cache.lock() {
                if let Some(cached) = guard.as_ref() {
                    if cached.issuer == issuer
                        && Utc::now()
                            .signed_duration_since(cached.fetched_at)
                            .num_seconds()
                            < JWKS_CACHE_TTL_SECONDS
                    {
                        return Ok(cached.keys.clone());
                    }
                }
            }
        }
        let url = format!("{}/.well-known/jwks.json", issuer.trim_end_matches('/'));
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| anyhow::anyhow!("拉取 ZeroGate JWKS 公钥失败: {e}"))?;
        if !resp.status().is_success() {
            anyhow::bail!("拉取 ZeroGate JWKS 公钥失败: HTTP {}", resp.status());
        }
        let doc: JwksDocument = resp
            .json()
            .await
            .map_err(|e| anyhow::anyhow!("解析 ZeroGate JWKS 失败: {e}"))?;
        if let Ok(mut guard) = self.jwks_cache.lock() {
            *guard = Some(CachedJwks {
                keys: doc.keys.clone(),
                fetched_at: Utc::now(),
                issuer: issuer.to_string(),
            });
        }
        Ok(doc.keys)
    }

    pub(crate) async fn verify_rs256_jwt(
        &self,
        issuer: &str,
        token: &str,
        expected_aud: Option<&str>,
    ) -> anyhow::Result<Value> {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            anyhow::bail!("JWT 格式非法");
        }
        let header_bytes = URL_SAFE_NO_PAD
            .decode(parts[0])
            .map_err(|_| anyhow::anyhow!("JWT Header Base64 解码失败"))?;
        let payload_bytes = URL_SAFE_NO_PAD
            .decode(parts[1])
            .map_err(|_| anyhow::anyhow!("JWT Payload Base64 解码失败"))?;
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(parts[2])
            .map_err(|_| anyhow::anyhow!("JWT Signature Base64 解码失败"))?;

        let header_json: Value = serde_json::from_slice(&header_bytes)
            .map_err(|_| anyhow::anyhow!("JWT Header JSON 解析失败"))?;
        let alg = header_json["alg"].as_str().unwrap_or("");
        if alg != "RS256" {
            anyhow::bail!("不支持的 JWT 签名算法: {alg}（仅接受 RS256）");
        }
        let kid = header_json["kid"].as_str().unwrap_or("");

        // Fetch JWKS; if kid not found in cache, refresh once for seamless key rotation
        let mut keys = self.fetch_jwks(issuer, false).await?;
        let mut matched = select_jwk(&keys, kid);
        if matched.is_none() {
            keys = self.fetch_jwks(issuer, true).await?;
            matched = select_jwk(&keys, kid);
        }
        let jwk = matched.ok_or_else(|| anyhow::anyhow!("JWKS 中未找到匹配的 RSA 公钥 (kid={kid})"))?;

        let n_bytes = URL_SAFE_NO_PAD
            .decode(&jwk.n)
            .map_err(|_| anyhow::anyhow!("JWKS n 参数解码失败"))?;
        let e_bytes = URL_SAFE_NO_PAD
            .decode(&jwk.e)
            .map_err(|_| anyhow::anyhow!("JWKS e 参数解码失败"))?;

        let signing_input = format!("{}.{}", parts[0], parts[1]);
        RsaPublicKeyComponents {
            n: n_bytes.as_slice(),
            e: e_bytes.as_slice(),
        }
        .verify(&RSA_PKCS1_2048_8192_SHA256, signing_input.as_bytes(), &sig_bytes)
        .map_err(|_| anyhow::anyhow!("JWT RS256 签名校验失败"))?;

        let claims: Value = serde_json::from_slice(&payload_bytes)
            .map_err(|_| anyhow::anyhow!("JWT Claims JSON 解析失败"))?;

        // Validate exp (allow 60s clock skew)
        let now = Utc::now().timestamp();
        if let Some(exp) = claims["exp"].as_i64() {
            if now > exp + 60 {
                anyhow::bail!("JWT 已过期");
            }
        }
        if let Some(nbf) = claims["nbf"].as_i64() {
            if now + 60 < nbf {
                anyhow::bail!("JWT 尚未生效");
            }
        }
        // Validate iss if present
        if let Some(iss) = claims["iss"].as_str() {
            let norm_iss = iss.trim_end_matches('/');
            let norm_expected = issuer.trim_end_matches('/');
            if !norm_expected.is_empty() && norm_iss != norm_expected {
                anyhow::bail!("JWT iss 不匹配: got={norm_iss} expected={norm_expected}");
            }
        }
        // Validate aud if required
        if let Some(aud_expected) = expected_aud {
            let aud_ok = match &claims["aud"] {
                Value::String(s) => s == aud_expected,
                Value::Array(arr) => arr.iter().any(|v| v.as_str() == Some(aud_expected)),
                _ => false,
            };
            if !aud_ok {
                anyhow::bail!("JWT aud 不匹配");
            }
        }

        Ok(claims)
    }
}

enum UnsealOutcome {
    Unsealed {
        key: MasterKey,
        lease_id: Option<String>,
        heartbeat_seconds: u64,
    },
    PendingApproval(PendingUnsealChallenge),
}

fn parse_unseal_response(status: StatusCode, body: &Value) -> anyhow::Result<UnsealOutcome> {
    if status == StatusCode::ACCEPTED {
        let ticket_id = body["ticketId"]
            .as_str()
            .or_else(|| body["ticket_id"].as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if ticket_id.is_empty() {
            anyhow::bail!("ZeroGate 返回 202 但缺少 ticketId");
        }
        return Ok(UnsealOutcome::PendingApproval(PendingUnsealChallenge {
            ticket_id,
            challenge_code: body["challengeCode"]
                .as_str()
                .or_else(|| body["challenge_code"].as_str())
                .unwrap_or("")
                .to_string(),
            approve_page_url: body["approvePageUrl"]
                .as_str()
                .or_else(|| body["approve_page_url"].as_str())
                .unwrap_or("")
                .to_string(),
            requested_at: Utc::now(),
        }));
    }
    if status == StatusCode::OK {
        let dek_b64 = body["dekB64"]
            .as_str()
            .or_else(|| body["dek_b64"].as_str())
            .ok_or_else(|| anyhow::anyhow!("ZeroGate 解封响应缺少 dekB64"))?;
        let key = MasterKey::parse(dek_b64.trim())?;
        let lease_id = body["leaseId"]
            .as_str()
            .or_else(|| body["lease_id"].as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let heartbeat_seconds = body["heartbeatSeconds"]
            .as_u64()
            .or_else(|| body["heartbeat_seconds"].as_u64())
            .unwrap_or(45);
        return Ok(UnsealOutcome::Unsealed {
            key,
            lease_id,
            heartbeat_seconds,
        });
    }
    let msg = body["error"]
        .as_str()
        .or_else(|| body["message"].as_str())
        .unwrap_or("请求被拒绝");
    if status == StatusCode::LOCKED {
        anyhow::bail!("ZeroGate 保险库当前处于密封态 (423 Locked): {msg}");
    }
    if status == StatusCode::FORBIDDEN {
        anyhow::bail!("ZeroGate 拒绝解封（已拒绝、超时或 KMS 已冻结，403）: {msg}");
    }
    if status == StatusCode::CONFLICT {
        anyhow::bail!("该解封审批票据已被消费 (409 Conflict)，请重新发起解封");
    }
    anyhow::bail!("ZeroGate 返回 HTTP {status}: {msg}")
}

fn select_jwk<'a>(keys: &'a [JwkRsaKey], kid: &str) -> Option<&'a JwkRsaKey> {
    if !kid.is_empty() {
        if let Some(k) = keys.iter().find(|k| k.kty == "RSA" && k.kid == kid) {
            return Some(k);
        }
    }
    keys.iter().find(|k| k.kty == "RSA" && !k.n.is_empty() && !k.e.is_empty())
}

fn parse_env_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn parse_csv_groups(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

pub(crate) fn default_zerogate_config_path(db_url: &str) -> Option<PathBuf> {
    let path = super::sqlite_path_from_url(db_url);
    if path == ":memory:" || path.starts_with("file::memory:") {
        return None;
    }
    Some(PathBuf::from(format!("{path}.zerogate.json")))
}

pub(crate) fn write_private_file_atomic(path: &FsPath, data: &[u8]) -> anyhow::Result<()> {
    let tmp = path.with_extension("json.tmp");
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let _ = fs::remove_file(&tmp);
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        fs::write(&tmp, data)?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

fn secure_wipe_and_remove_file(path: &FsPath) {
    if let Ok(meta) = fs::metadata(path) {
        let len = meta.len().min(64 * 1024) as usize;
        if len > 0 {
            let zeros = vec![0u8; len];
            let _ = fs::write(path, &zeros);
        }
        let _ = fs::remove_file(path);
    }
}

pub(crate) fn candidate_plaintext_master_key_paths(
    database_url: &str,
    master_key_file: Option<&FsPath>,
) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = Vec::new();
    if let Some(configured_key_file) = master_key_file {
        paths.push(configured_key_file.to_path_buf());
    }
    if let Some(default_key_path) = default_master_key_path(database_url) {
        if !paths.iter().any(|p| p == &default_key_path) {
            paths.push(default_key_path);
        }
    }
    // Also check sibling `.master.key` next to panel.db (legacy deployment convention)
    let db_path = super::sqlite_path_from_url(database_url);
    if db_path != ":memory:" && !db_path.starts_with("file::memory:") {
        if let Some(parent) = FsPath::new(&db_path).parent().filter(|p| !p.as_os_str().is_empty()) {
            let dot_master = parent.join(".master.key");
            if !paths.iter().any(|p| p == &dot_master) {
                paths.push(dot_master);
            }
        }
    }
    paths
}

pub(crate) fn has_lingering_plaintext_master_key(
    database_url: &str,
    master_key_file: Option<&FsPath>,
) -> bool {
    candidate_plaintext_master_key_paths(database_url, master_key_file)
        .into_iter()
        .any(|p| p.exists())
}

pub(crate) fn wipe_local_plaintext_master_keys(
    database_url: &str,
    master_key_file: Option<&FsPath>,
) -> bool {
    let mut wiped = false;
    for key_path in candidate_plaintext_master_key_paths(database_url, master_key_file) {
        if key_path.exists() {
            secure_wipe_and_remove_file(&key_path);
            if !key_path.exists() {
                wiped = true;
                warn!(path = %key_path.display(), "securely wiped lingering local plaintext master key file");
            }
        }
    }
    wiped
}

/// Atomically re-encrypt every AEAD-protected column across all 6 secret tables from `old_key` to
/// `new_key`, and (when compiled with SQLCipher on a file DB) execute `PRAGMA rekey` to re-encrypt
/// the entire SQLite file under the derived key of `new_key`.
pub(crate) fn reencrypt_all_db_secrets(
    conn: &Connection,
    database_url: &str,
    old_key: &MasterKey,
    new_key: &MasterKey,
) -> anyhow::Result<(BTreeMap<String, usize>, bool)> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    conn.execute_batch("BEGIN IMMEDIATE;")?;
    let tx_res = (|| -> anyhow::Result<()> {
        // 1. user_totp (aad = "totp:{user_id}")
        {
            let mut stmt = conn.prepare(
                "SELECT user_id, secret_ciphertext FROM user_totp WHERE secret_ciphertext IS NOT NULL AND secret_ciphertext != ''",
            )?;
            let rows: Vec<(String, String)> = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            let mut n = 0usize;
            for (user_id, cipher) in rows {
                let aad = format!("totp:{user_id}");
                let pt = old_key.decrypt_with_aad(&aad, &cipher)?;
                let re_enc = new_key.encrypt_with_aad(&aad, &pt)?;
                conn.execute(
                    "UPDATE user_totp SET secret_ciphertext = ?1 WHERE user_id = ?2",
                    params![re_enc, user_id],
                )?;
                n += 1;
            }
            counts.insert("user_totp".to_string(), n);
        }

        // 2. control_signing_keys (aad = "control-ed25519:default")
        {
            let mut stmt = conn.prepare(
                "SELECT id, pkcs8_ciphertext FROM control_signing_keys WHERE pkcs8_ciphertext IS NOT NULL AND pkcs8_ciphertext != ''",
            )?;
            let rows: Vec<(String, String)> = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            let mut n = 0usize;
            for (id, cipher) in rows {
                let pt = old_key.decrypt_with_aad("control-ed25519:default", &cipher)?;
                let re_enc = new_key.encrypt_with_aad("control-ed25519:default", &pt)?;
                conn.execute(
                    "UPDATE control_signing_keys SET pkcs8_ciphertext = ?1 WHERE id = ?2",
                    params![re_enc, id],
                )?;
                n += 1;
            }
            counts.insert("control_signing_keys".to_string(), n);
        }

        // 3. node_credentials (aad = "node-cred:{node_id}:{key_id}")
        {
            let mut stmt = conn.prepare(
                "SELECT id, node_id, key_id, secret_ciphertext FROM node_credentials WHERE secret_ciphertext IS NOT NULL AND secret_ciphertext != ''",
            )?;
            let rows: Vec<(String, String, String, String)> = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            let mut n = 0usize;
            for (id, node_id, key_id, cipher) in rows {
                let aad = format!("node-cred:{node_id}:{key_id}");
                let pt = old_key.decrypt_with_aad(&aad, &cipher)?;
                let re_enc = new_key.encrypt_with_aad(&aad, &pt)?;
                conn.execute(
                    "UPDATE node_credentials SET secret_ciphertext = ?1 WHERE id = ?2",
                    params![re_enc, id],
                )?;
                n += 1;
            }
            counts.insert("node_credentials".to_string(), n);
        }

        // 4. ai_providers (aad = "ai-provider:{id}")
        {
            let mut stmt = conn.prepare(
                "SELECT id, api_key_cipher FROM ai_providers WHERE api_key_cipher IS NOT NULL AND api_key_cipher != ''",
            )?;
            let rows: Vec<(String, String)> = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            let mut n = 0usize;
            for (id, cipher) in rows {
                let aad = format!("ai-provider:{id}");
                let pt = old_key.decrypt_with_aad(&aad, &cipher)?;
                let re_enc = new_key.encrypt_with_aad(&aad, &pt)?;
                conn.execute(
                    "UPDATE ai_providers SET api_key_cipher = ?1 WHERE id = ?2",
                    params![re_enc, id],
                )?;
                n += 1;
            }
            counts.insert("ai_providers".to_string(), n);
        }

        // 5. notification_channels (aad = "notify:{id}")
        {
            let mut stmt = conn.prepare(
                "SELECT id, config_ciphertext FROM notification_channels WHERE config_ciphertext IS NOT NULL AND config_ciphertext != ''",
            )?;
            let rows: Vec<(String, String)> = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            let mut n = 0usize;
            for (id, cipher) in rows {
                let aad = format!("notify:{id}");
                let pt = old_key.decrypt_with_aad(&aad, &cipher)?;
                let re_enc = new_key.encrypt_with_aad(&aad, &pt)?;
                conn.execute(
                    "UPDATE notification_channels SET config_ciphertext = ?1 WHERE id = ?2",
                    params![re_enc, id],
                )?;
                n += 1;
            }
            counts.insert("notification_channels".to_string(), n);
        }

        // 6. threat_intel_feeds (aad = "intel-feed:{id}")
        {
            let mut stmt = conn.prepare(
                "SELECT id, api_key_cipher FROM threat_intel_feeds WHERE api_key_cipher IS NOT NULL AND api_key_cipher != ''",
            )?;
            let rows: Vec<(String, String)> = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            let mut n = 0usize;
            for (id, cipher) in rows {
                let aad = format!("intel-feed:{id}");
                let pt = old_key.decrypt_with_aad(&aad, &cipher)?;
                let re_enc = new_key.encrypt_with_aad(&aad, &pt)?;
                conn.execute(
                    "UPDATE threat_intel_feeds SET api_key_cipher = ?1 WHERE id = ?2",
                    params![re_enc, id],
                )?;
                n += 1;
            }
            counts.insert("threat_intel_feeds".to_string(), n);
        }

        Ok(())
    })();

    if let Err(err) = tx_res {
        let _ = conn.execute_batch("ROLLBACK;");
        return Err(err);
    }
    conn.execute_batch("COMMIT;")?;

    let mut sqlcipher_rekeyed = false;
    if super::repository::sqlcipher_compiled()
        && super::repository::is_sqlite_file_backed(database_url)
    {
        let new_hex_key = new_key.derive_sqlcipher_hex_key();
        super::repository::rekey_sqlcipher_connection(conn, &new_hex_key)?;
        sqlcipher_rekeyed = true;
    }

    Ok((counts, sqlcipher_rekeyed))
}

/// Activate an unsealed `MasterKey`: opens (or migrates!) the SQLCipher-encrypted file DB,
/// swaps it into `state.repo`, ensures schema/liveness defaults, wipes any lingering plaintext
/// key file when KMS is enabled, and finally transitions `MasterKeyVault` to unsealed.
pub(crate) async fn activate_vault_and_open_db(
    state: &AppState,
    key: MasterKey,
    kms_managed: bool,
    lease_id: Option<String>,
    heartbeat_seconds: u64,
) -> anyhow::Result<bool> {
    if super::repository::is_sqlite_file_backed(&state.database_url) {
        let conn = super::Repository::open_connection_with_key(&state.database_url, Some(&key))?;
        state.repo.swap_connection(conn)?;
        state.repo.init_schema().await?;
        let policy = {
            let guard = state
                .repo
                .connection
                .lock()
                .map_err(|_| anyhow::anyhow!("sqlite connection lock poisoned during unseal"))?;
            let _ = super::liveness_v2::ensure_liveness_table(&guard);
            let _ = super::intel_v2::ensure_default_upstream_feeds_seeded(&guard);
            super::liveness_v2::load_liveness_policy(&guard)
        };
        if let Ok(mut guard) = state.liveness_policy.write() {
            *guard = policy;
        }
    }

    let plaintext_wiped = if kms_managed {
        wipe_local_plaintext_master_keys(&state.database_url, state.master_key_file.as_deref())
    } else {
        false
    };

    state
        .master_key
        .unseal(key, kms_managed, lease_id, heartbeat_seconds);
    state.zerogate.set_pending_unseal(None);
    super::invalidate_summary_cache(state);
    Ok(plaintext_wiped)
}

/// Seal the panel vault immediately: revoke active sessions & log audit entry, zeroize in-memory
/// DEK, and close the file-backed SQLCipher handle so zero decrypted pages or keys stay in RAM.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn seal_vault_and_close_db(
    state: &AppState,
    reason: String,
    actor_user_id: Option<&str>,
    actor: &str,
    action: &str,
    target_id: &str,
    detail: Value,
    source_ip: &str,
    request_id: &str,
) {
    // 1. Immediately mark vault sealed so no concurrent API request can decrypt secrets or auth.
    state.master_key.seal_and_zeroize(reason);
    // 2. Revoke active sessions and persist audit record before closing the SQLCipher handle.
    revoke_all_sessions_immediately(state);
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id,
            actor,
            action,
            target_type: "system",
            target_id,
            result: "success",
            detail,
            source_ip,
            request_id,
        })
        .await;
    // 3. Close the real SQLCipher file connection & purge in-memory page cache / cipher state.
    state.repo.seal_and_close_file_db(&state.database_url);
    super::invalidate_summary_cache(state);
}

/// Encrypt 32-byte DEK with a generated offline break-glass recovery key (`LGRK-...`).
pub(crate) fn create_offline_recovery_wrap(dek: &[u8; 32]) -> anyhow::Result<(String, String)> {
    let mut raw_rec = [0u8; 24];
    OsRng.fill_bytes(&mut raw_rec);
    let recovery_key = format!("LGRK-{}", hex_encode_upper(&raw_rec));
    let kek = derive_recovery_kek(&recovery_key);
    let cipher = ChaCha20Poly1305::new_from_slice(&kek)
        .map_err(|_| anyhow::anyhow!("invalid recovery kek"))?;
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: dek.as_slice(),
                aad: ZEROGATE_RECOVERY_AAD.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("encrypt offline recovery blob failed"))?;
    let mut combined = Vec::with_capacity(12 + ct.len());
    combined.extend_from_slice(&nonce_bytes);
    combined.extend_from_slice(&ct);
    Ok((
        recovery_key,
        format!("lgrec1:{}", BASE64_STANDARD.encode(combined)),
    ))
}

pub(crate) fn unwrap_offline_recovery_dek(
    recovery_key: &str,
    wrapped: &str,
) -> anyhow::Result<MasterKey> {
    let raw = wrapped
        .trim()
        .strip_prefix("lgrec1:")
        .ok_or_else(|| anyhow::anyhow!("离线恢复密文格式不正确"))?;
    let combined = BASE64_STANDARD
        .decode(raw)
        .map_err(|_| anyhow::anyhow!("离线恢复密文 Base64 解码失败"))?;
    if combined.len() <= 12 {
        anyhow::bail!("离线恢复密文已损坏");
    }
    let (nonce_bytes, ct) = combined.split_at(12);
    let kek = derive_recovery_kek(recovery_key);
    let cipher = ChaCha20Poly1305::new_from_slice(&kek)
        .map_err(|_| anyhow::anyhow!("invalid recovery kek"))?;
    let plain = cipher
        .decrypt(
            Nonce::from_slice(nonce_bytes),
            Payload {
                msg: ct,
                aad: ZEROGATE_RECOVERY_AAD.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("离线恢复密钥错误，无法解封主密钥"))?;
    let arr: [u8; 32] = plain
        .try_into()
        .map_err(|_| anyhow::anyhow!("解封后的主密钥长度非法"))?;
    Ok(MasterKey::from_bytes(arr))
}

fn derive_recovery_kek(recovery_key: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"liteguard-offline-recovery-kek-v1:");
    hasher.update(recovery_key.trim().to_ascii_uppercase().as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn hex_encode_upper(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02X}");
    }
    out
}

fn random_url_safe(bytes_len: usize) -> String {
    let mut buf = vec![0u8; bytes_len];
    OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

fn url_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => {
                use std::fmt::Write;
                let _ = write!(&mut out, "%{byte:02X}");
            }
        }
    }
    out
}

pub(crate) fn request_public_origin(
    remote_ip: std::net::IpAddr,
    trusted_proxies: &[CidrRule],
    headers: &HeaderMap,
    fallback_https: bool,
) -> String {
    let trusted = is_trusted_proxy(remote_ip, trusted_proxies);
    let host = if trusted {
        headers
            .get("x-forwarded-host")
            .or_else(|| headers.get(header::HOST))
    } else {
        headers.get(header::HOST)
    }
    .and_then(|v| v.to_str().ok())
    .and_then(|s| s.split(',').next())
    .map(str::trim)
    .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic()))
    .unwrap_or("localhost");

    let proto = if trusted {
        headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.rsplit(',').next())
            .map(str::trim)
            .filter(|s| s.eq_ignore_ascii_case("https") || s.eq_ignore_ascii_case("http"))
            .map(|s| s.to_ascii_lowercase())
    } else {
        None
    }
    .unwrap_or_else(|| if fallback_https { "https".to_string() } else { "http".to_string() });

    format!("{proto}://{host}")
}

fn ensure_consumed_tickets_table(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS zerogate_consumed_tickets (
            ticket_id TEXT PRIMARY KEY,
            actor TEXT NOT NULL,
            action_title TEXT NOT NULL,
            consumed_at TEXT NOT NULL
        );",
    )
}

fn consume_approval_ticket_once(
    conn: &Connection,
    ticket_id: &str,
    actor: &str,
    action_title: &str,
) -> Result<(), &'static str> {
    ensure_consumed_tickets_table(conn).map_err(|_| "db_error")?;
    let now = Utc::now().to_rfc3339();
    let inserted = conn
        .execute(
            "INSERT OR IGNORE INTO zerogate_consumed_tickets (ticket_id, actor, action_title, consumed_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![ticket_id, actor, action_title, now],
        )
        .map_err(|_| "db_error")?;
    if inserted == 0 {
        return Err("ticket_already_consumed");
    }
    // Prune consumed tickets older than 7 days
    let cutoff = (Utc::now() - Duration::days(7)).to_rfc3339();
    let _ = conn.execute(
        "DELETE FROM zerogate_consumed_tickets WHERE consumed_at < ?1",
        params![cutoff],
    );
    Ok(())
}

/// Revoke all active web sessions and WS stream tickets immediately (used on KMS freeze / manual seal).
pub(crate) fn revoke_all_sessions_immediately(state: &AppState) {
    if let Ok(conn) = state.repo.connection.lock() {
        let _ = conn.execute("DELETE FROM sessions", []);
    }
    if let Ok(mut tickets) = state.stream_tickets.lock() {
        tickets.clear();
    }
    let _ = state.events.send(PanelStreamEvent::refresh(PanelRole::Private));
}

/// Spawn background KMS heartbeat & remote freeze circuit breaker.
/// Strictly adheres to ZeroGate fault-tolerance rules:
/// - ONLY HTTP 200 with `revoked == true` triggers local memory zeroization & lockdown.
/// - Timeouts, network errors, 5xx, or 423 Locked NEVER trigger self-lock!
pub(crate) fn spawn_zerogate_kms_heartbeat(state: AppState) {
    tokio::spawn(async move {
        loop {
            let vault_status = state.master_key.status();
            let sleep_secs = vault_status.heartbeat_seconds.clamp(10, 300);
            tokio::time::sleep(std::time::Duration::from_secs(sleep_secs)).await;

            let cfg = state.zerogate.config();
            let current = state.master_key.status();
            if !cfg.kms_enabled || current.sealed || !cfg.has_credentials() {
                continue;
            }
            let Some(lease_id) = current.lease_id.as_deref().filter(|s| !s.is_empty()) else {
                continue;
            };

            let url = format!(
                "{}/api/v1/kms/leases/{}/heartbeat",
                cfg.normalized_issuer(),
                url_encode_component(lease_id)
            );
            match state
                .zerogate
                .http
                .post(&url)
                .header("X-ZeroGate-Client-Id", cfg.client_id.trim())
                .bearer_auth(cfg.client_secret.trim())
                .send()
                .await
            {
                Ok(resp) if resp.status() == StatusCode::OK => {
                    let body: Value = resp.json().await.unwrap_or_else(|_| json!({}));
                    let revoked = body["revoked"].as_bool().unwrap_or(false);
                    let active = body["active"].as_bool().unwrap_or(true);
                    if revoked || !active {
                        let reason = body["reason"]
                            .as_str()
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or("管理员已在 ZeroGate 远程冻结/吊销 KMS 租约");
                        warn!(lease_id = %lease_id, reason = %reason, "ZeroGate KMS freeze received! Zeroizing master key, closing DB, and revoking all sessions");
                        seal_vault_and_close_db(
                            &state,
                            reason.to_string(),
                            None,
                            "zerogate-kms",
                            "zerogate_kms_frozen",
                            lease_id,
                            json!({ "reason": reason }),
                            "zerogate",
                            "kms-heartbeat",
                        )
                        .await;
                    } else {
                        state.master_key.record_heartbeat_ok();
                    }
                }
                Ok(resp) => {
                    // 423 Locked / 5xx / 429: NEVER self-lock, silently retry next interval
                    let status = resp.status();
                    warn!(status = %status, "ZeroGate KMS heartbeat transient non-200 (keeping panel unsealed)");
                    state
                        .master_key
                        .record_heartbeat_error(format!("HTTP {status}（临时不可达，保持运行）"));
                }
                Err(err) => {
                    warn!(error = %err, "ZeroGate KMS heartbeat network error (keeping panel unsealed)");
                    state
                        .master_key
                        .record_heartbeat_error(format!("网络超时或不可达（保持运行）: {err}"));
                }
            }
        }
    });
}

// ============================================================================
// HTTP Handlers: OIDC 1.0 SSO
// ============================================================================

#[derive(Debug, Deserialize)]
pub(super) struct OidcCallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
}

pub(super) async fn auth_oidc_login(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    if state.master_key.is_sealed() {
        return Err(V2ApiError::new(
            StatusCode::LOCKED,
            "kms_sealed",
            "面板主密钥当前处于密封锁定状态，请先完成 KMS 解封",
            &request_id,
        ));
    }
    let cfg = state.zerogate.config();
    if !cfg.oidc_enabled || !cfg.has_credentials() {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "oidc_disabled",
            "尚未启用 ZeroGate OIDC 单点登录",
            &request_id,
        ));
    }
    let secure = require_https_or_dev(
        remote_addr.ip(),
        &headers,
        &state.trusted_proxies,
        state.allow_insecure_http,
    )
    .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;

    let origin = request_public_origin(remote_addr.ip(), &state.trusted_proxies, &headers, secure);
    let redirect_uri = format!("{origin}/api/v2/auth/oidc/callback");

    let state_token = random_url_safe(24);
    let nonce = random_url_safe(24);
    let code_verifier = random_url_safe(32);
    let challenge_hash = Sha256::digest(code_verifier.as_bytes());
    let code_challenge = URL_SAFE_NO_PAD.encode(challenge_hash);

    {
        let mut states = state
            .zerogate
            .oidc_states
            .lock()
            .map_err(|_| V2ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "lock_error", "状态锁异常", &request_id))?;
        let now = Utc::now();
        states.retain(|_, v| now.signed_duration_since(v.created_at).num_seconds() < OIDC_STATE_TTL_SECONDS);
        states.insert(
            state_token.clone(),
            OidcPendingAuth {
                nonce: nonce.clone(),
                code_verifier,
                redirect_uri: redirect_uri.clone(),
                created_at: now,
            },
        );
    }

    let authorize_url = format!(
        "{}/oauth2/authorize?response_type=code&client_id={}&redirect_uri={}&scope=openid%20profile%20email&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
        cfg.normalized_issuer(),
        url_encode_component(cfg.client_id.trim()),
        url_encode_component(&redirect_uri),
        url_encode_component(&state_token),
        url_encode_component(&nonce),
        url_encode_component(&code_challenge),
    );
    Ok(Redirect::temporary(&authorize_url).into_response())
}

pub(super) async fn auth_oidc_callback(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<OidcCallbackQuery>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    if state.master_key.is_sealed() {
        return Ok(Redirect::temporary("/").into_response());
    }
    if let Some(err_code) = query.error.as_deref().filter(|s| !s.is_empty()) {
        let desc = query.error_description.as_deref().unwrap_or(err_code);
        return Ok(Redirect::temporary(&format!(
            "/?oidc_error={}",
            url_encode_component(desc)
        ))
        .into_response());
    }

    let cfg = state.zerogate.config();
    if !cfg.oidc_enabled || !cfg.has_credentials() {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "oidc_disabled",
            "尚未启用 ZeroGate OIDC 单点登录",
            &request_id,
        ));
    }

    let code = query.code.as_deref().unwrap_or("").trim();
    let state_param = query.state.as_deref().unwrap_or("").trim();
    if code.is_empty() || state_param.is_empty() {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "oidc_invalid_callback",
            "缺少 OIDC 授权码或 state 参数",
            &request_id,
        ));
    }

    let pending = {
        let mut states = state
            .zerogate
            .oidc_states
            .lock()
            .map_err(|_| V2ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "lock_error", "状态锁异常", &request_id))?;
        states.remove(state_param)
    };
    let Some(pending) = pending else {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "oidc_state_invalid",
            "OIDC 登录状态已过期或无效，请重新发起登录",
            &request_id,
        ));
    };
    if Utc::now()
        .signed_duration_since(pending.created_at)
        .num_seconds()
        > OIDC_STATE_TTL_SECONDS
    {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "oidc_state_expired",
            "OIDC 登录超时，请重新发起登录",
            &request_id,
        ));
    }

    let secure = require_https_or_dev(
        remote_addr.ip(),
        &headers,
        &state.trusted_proxies,
        state.allow_insecure_http,
    )
    .map_err(|err| V2ApiError::from_panel_error(err, &request_id))?;

    // Exchange authorization code for id_token + access_token
    let token_url = format!("{}/oauth2/token", cfg.normalized_issuer());
    let mut form = HashMap::new();
    form.insert("grant_type", "authorization_code");
    form.insert("code", code);
    form.insert("redirect_uri", pending.redirect_uri.as_str());
    form.insert("client_id", cfg.client_id.trim());
    form.insert("client_secret", cfg.client_secret.trim());
    form.insert("code_verifier", pending.code_verifier.as_str());

    let token_resp = state
        .zerogate
        .http
        .post(&token_url)
        .form(&form)
        .send()
        .await
        .map_err(|e| {
            V2ApiError::new(
                StatusCode::BAD_GATEWAY,
                "oidc_token_exchange_failed",
                format!("向 ZeroGate 换取令牌失败: {e}"),
                &request_id,
            )
        })?;
    if !token_resp.status().is_success() {
        let txt = token_resp.text().await.unwrap_or_default();
        return Err(V2ApiError::new(
            StatusCode::BAD_GATEWAY,
            "oidc_token_rejected",
            format!("ZeroGate 令牌接口返回异常: {txt}"),
            &request_id,
        ));
    }
    let token_json: Value = token_resp.json().await.map_err(|e| {
        V2ApiError::new(
            StatusCode::BAD_GATEWAY,
            "oidc_token_parse_failed",
            format!("解析 ZeroGate 令牌响应失败: {e}"),
            &request_id,
        )
    })?;
    let id_token = token_json["id_token"].as_str().unwrap_or("").trim();
    if id_token.is_empty() {
        return Err(V2ApiError::new(
            StatusCode::BAD_GATEWAY,
            "oidc_missing_id_token",
            "ZeroGate 响应中缺少 id_token",
            &request_id,
        ));
    }

    // Verify RS256 signature + iss + aud + exp + nonce
    let claims = state
        .zerogate
        .verify_rs256_jwt(&cfg.normalized_issuer(), id_token, Some(cfg.client_id.trim()))
        .await
        .map_err(|e| {
            V2ApiError::new(
                StatusCode::UNAUTHORIZED,
                "oidc_id_token_invalid",
                format!("ZeroGate ID Token 验签失败: {e}"),
                &request_id,
            )
        })?;

    if let Some(claim_nonce) = claims["nonce"].as_str() {
        if claim_nonce != pending.nonce {
            return Err(V2ApiError::new(
                StatusCode::UNAUTHORIZED,
                "oidc_nonce_mismatch",
                "OIDC nonce 校验失败（疑似重放攻击）",
                &request_id,
            ));
        }
    }

    // Fallback to /oauth2/userinfo if id_token lacks preferred_username or groups
    let mut userinfo: Value = json!({});
    let access_token = token_json["access_token"].as_str().unwrap_or("").trim();
    if !access_token.is_empty()
        && (claims["preferred_username"].as_str().is_none() || claims.get("groups").is_none())
    {
        let userinfo_url = format!("{}/oauth2/userinfo", cfg.normalized_issuer());
        if let Ok(resp) = state
            .zerogate
            .http
            .get(&userinfo_url)
            .bearer_auth(access_token)
            .send()
            .await
        {
            if resp.status().is_success() {
                userinfo = resp.json().await.unwrap_or_else(|_| json!({}));
            }
        }
    }

    let raw_username = claims["preferred_username"]
        .as_str()
        .or_else(|| userinfo["preferred_username"].as_str())
        .or_else(|| claims["name"].as_str())
        .or_else(|| userinfo["name"].as_str())
        .or_else(|| claims["email"].as_str())
        .or_else(|| userinfo["email"].as_str())
        .or_else(|| claims["sub"].as_str())
        .unwrap_or("zerogate-user");
    let username = sanitize_oidc_username(raw_username);
    let username_norm = username.to_ascii_lowercase();

    let mut groups = extract_claims_groups(&claims);
    if groups.is_empty() {
        groups = extract_claims_groups(&userinfo);
    }
    let mapped_role = map_groups_to_role(&groups, &cfg.admin_groups, &cfg.operator_groups);

    // Find or auto-provision user in local SQLite
    let user = match state
        .repo
        .find_user_login_by_username(&username_norm)
        .await
        .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?
    {
        Some((existing, _)) => {
            if existing.disabled_at.is_some() {
                return Err(V2ApiError::new(
                    StatusCode::FORBIDDEN,
                    "account_disabled",
                    "该账号在 LiteGuard 中已被禁用",
                    &request_id,
                ));
            }
            existing
        }
        None => {
            let random_pw = random_url_safe(32);
            let pw_hash = state
                .password_hasher
                .hash_password(random_pw)
                .await
                .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
            state
                .repo
                .create_user(NewUserParams {
                    username: &username,
                    username_norm: &username_norm,
                    password_hash: &pw_hash,
                    role: mapped_role,
                    all_nodes: true,
                    can_export: mapped_role >= UserRole::Operator,
                    can_block: mapped_role >= UserRole::Operator,
                    node_ids: &[],
                })
                .await
                .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?
        }
    };

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let ua = sanitize_user_agent(&headers);
    let abs_hours = DEFAULT_SESSION_ABSOLUTE_HOURS;
    let (raw_session, session) = state
        .repo
        .create_session(&user.id, abs_hours, &ua, &client_ip)
        .await
        .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;

    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&user.id),
            actor: &user.username,
            action: "oidc_login",
            target_type: "session",
            target_id: &session.id,
            result: "success",
            detail: json!({
                "provider": "zerogate",
                "sub": claims["sub"],
                "groups": groups,
                "role": user.role.as_str(),
            }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    let cookie = build_session_cookie(&raw_session, secure, abs_hours * 3600);
    let mut resp = Redirect::temporary("/overview").into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    Ok(resp)
}

fn sanitize_oidc_username(raw: &str) -> String {
    let base = raw.split('@').next().unwrap_or(raw).trim();
    let cleaned: String = base
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(32)
        .collect();
    if cleaned.len() >= 3 {
        cleaned
    } else {
        format!("zg_{}", &Uuid::new_v4().simple().to_string()[..8])
    }
}

fn extract_claims_groups(claims: &Value) -> Vec<String> {
    match &claims["groups"] {
        Value::Array(arr) => arr
            .iter()
            .filter_map(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect(),
        Value::String(s) => parse_csv_groups(s),
        _ => Vec::new(),
    }
}

fn map_groups_to_role(
    groups: &[String],
    admin_groups: &[String],
    operator_groups: &[String],
) -> UserRole {
    if groups
        .iter()
        .any(|g| admin_groups.iter().any(|a| a.eq_ignore_ascii_case(g)))
    {
        return UserRole::Admin;
    }
    if groups
        .iter()
        .any(|g| operator_groups.iter().any(|o| o.eq_ignore_ascii_case(g)))
    {
        return UserRole::Operator;
    }
    // If ZeroGate user has no groups claim configured, default to Admin for single-owner panels
    // only when admin_groups is empty; otherwise safe least-privilege Viewer.
    if admin_groups.is_empty() {
        UserRole::Admin
    } else {
        UserRole::Viewer
    }
}

// ============================================================================
// HTTP Handlers: Config, Test, KMS Vault, and High-Risk Approvals
// ============================================================================

#[derive(Debug, Deserialize)]
pub(super) struct UpdateZeroGateConfigRequest {
    pub issuer_url: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub oidc_enabled: Option<bool>,
    pub oidc_only: Option<bool>,
    pub admin_groups: Option<Vec<String>>,
    pub operator_groups: Option<Vec<String>>,
    pub approval_enabled: Option<bool>,
    pub approval_channel: Option<String>,
    pub approval_required_for_l2: Option<bool>,
    pub kms_require_approval: Option<bool>,
    pub kms_host_name: Option<String>,
}

pub(super) async fn zerogate_config_get(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _session) = require_session(&state, &headers, &request_id).await?;
    if !user.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可查看 ZeroGate 零信任集成配置",
            &request_id,
        ));
    }
    let cfg = state.zerogate.config();
    let vault = state.master_key.status();
    let secure = require_https_or_dev(
        remote_addr.ip(),
        &headers,
        &state.trusted_proxies,
        state.allow_insecure_http,
    )
    .unwrap_or(true);
    let origin = request_public_origin(remote_addr.ip(), &state.trusted_proxies, &headers, secure);
    let db_encryption = {
        let guard = state.repo.connection.lock().ok();
        let conn_ref = if vault.sealed { None } else { guard.as_deref() };
        super::repository::db_encryption_status_json(&state.database_url, conn_ref)
    };
    let plaintext_key_present = has_lingering_plaintext_master_key(
        &state.database_url,
        state.master_key_file.as_deref(),
    );
    let offline_trust = state.zerogate.offline.summary(&cfg);
    Ok(json_with_request_id(
        &request_id,
        json!({
            "issuer_url": cfg.issuer_url,
            "client_id": cfg.client_id,
            "has_client_secret": !cfg.client_secret.trim().is_empty(),
            "oidc_enabled": cfg.oidc_enabled,
            "oidc_only": cfg.oidc_only,
            "oidc_callback_url": format!("{origin}/api/v2/auth/oidc/callback"),
            "admin_groups": cfg.admin_groups,
            "operator_groups": cfg.operator_groups,
            "approval_enabled": cfg.approval_enabled,
            "approval_channel": cfg.approval_channel,
            "approval_required_for_l2": cfg.approval_required_for_l2,
            "kms_enabled": cfg.kms_enabled,
            "kms_require_approval": cfg.kms_require_approval,
            "kms_host_name": cfg.effective_host_name(),
            "kms_key_id": cfg.kms_key_id,
            "has_recovery_wrap": !cfg.kms_recovery_wrapped_dek.is_empty(),
            "plaintext_key_present": plaintext_key_present,
            "db_encryption": db_encryption,
            "offline_trust": offline_trust,
            "vault": {
                "sealed": vault.sealed,
                "kms_managed": vault.kms_managed,
                "sealed_reason": vault.sealed_reason,
                "lease_id": vault.lease_id,
                "heartbeat_seconds": vault.heartbeat_seconds,
                "last_heartbeat_at": vault.last_heartbeat_at.map(|t| t.to_rfc3339()),
                "last_heartbeat_error": vault.last_heartbeat_error,
            }
        }),
    ))
}

pub(super) async fn zerogate_config_update(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<UpdateZeroGateConfigRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _session) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !user.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可修改 ZeroGate 集成配置",
            &request_id,
        ));
    }

    let mut cfg = state.zerogate.config();
    if let Some(v) = body.issuer_url {
        let trimmed = v.trim().trim_end_matches('/').to_string();
        if !trimmed.is_empty() && !trimmed.starts_with("https://") && !trimmed.starts_with("http://") {
            return Err(V2ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_issuer_url",
                "ZeroGate Issuer URL 必须以 https:// 或 http:// 开头",
                &request_id,
            ));
        }
        cfg.issuer_url = trimmed;
    }
    if let Some(v) = body.client_id {
        cfg.client_id = v.trim().to_string();
    }
    if let Some(v) = body.client_secret {
        if !v.trim().is_empty() {
            cfg.client_secret = v.trim().to_string();
        }
    }
    if let Some(v) = body.oidc_enabled {
        cfg.oidc_enabled = v;
    }
    if let Some(v) = body.oidc_only {
        if v && (!cfg.oidc_enabled || !cfg.has_credentials()) {
            return Err(V2ApiError::new(
                StatusCode::BAD_REQUEST,
                "oidc_incomplete",
                "开启「仅允许 OIDC 登录」前，必须先配置完整的 ZeroGate 连接信息并启用 OIDC",
                &request_id,
            ));
        }
        cfg.oidc_only = v;
    }
    if let Some(v) = body.admin_groups {
        cfg.admin_groups = v
            .into_iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
    }
    if let Some(v) = body.operator_groups {
        cfg.operator_groups = v
            .into_iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
    }
    if let Some(v) = body.approval_enabled {
        cfg.approval_enabled = v;
    }
    if let Some(v) = body.approval_channel {
        let ch = v.trim().to_ascii_lowercase();
        if matches!(ch.as_str(), "auto" | "feishu" | "telegram" | "gotify" | "pwa") {
            cfg.approval_channel = ch;
        }
    }
    if let Some(v) = body.approval_required_for_l2 {
        cfg.approval_required_for_l2 = v;
    }
    if let Some(v) = body.kms_require_approval {
        cfg.kms_require_approval = v;
    }
    if let Some(v) = body.kms_host_name {
        cfg.kms_host_name = v.trim().to_string();
    }

    state.zerogate.save_config(cfg.clone()).map_err(|e| {
        V2ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "save_failed",
            format!("保存 ZeroGate 配置失败: {e}"),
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
            action: "zerogate_config_update",
            target_type: "system",
            target_id: "zerogate",
            result: "success",
            detail: json!({
                "issuer_url": cfg.issuer_url,
                "oidc_enabled": cfg.oidc_enabled,
                "oidc_only": cfg.oidc_only,
                "approval_enabled": cfg.approval_enabled,
                "approval_required_for_l2": cfg.approval_required_for_l2,
                "kms_enabled": cfg.kms_enabled,
            }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    if cfg.has_credentials() {
        let st = state.clone();
        tokio::spawn(async move {
            super::zerogate_offline::sync_offline_trust_and_audit_once(&st).await;
        });
    }

    Ok(json_with_request_id(&request_id, json!({ "ok": true })))
}

pub(super) async fn zerogate_test_connection(
    State(state): State<AppState>,
    ConnectInfo(_remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _session) = require_session(&state, &headers, &request_id).await?;
    if !user.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可测试 ZeroGate 连通性",
            &request_id,
        ));
    }
    let cfg = state.zerogate.config();
    let issuer = cfg.normalized_issuer();
    if issuer.is_empty() {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "issuer_missing",
            "请先填写 ZeroGate Issuer URL",
            &request_id,
        ));
    }

    let disc_ok = state
        .zerogate
        .http
        .get(format!("{issuer}/.well-known/openid-configuration"))
        .send()
        .await
        .map(|r| r.status().is_success())
        .unwrap_or(false);

    let jwks_keys = state
        .zerogate
        .fetch_jwks(&issuer, true)
        .await
        .map(|k| k.len())
        .unwrap_or(0);

    let (kms_status_code, kms_body) = if cfg.has_credentials() {
        match state
            .zerogate
            .http
            .get(format!("{issuer}/api/v1/kms/status"))
            .header("X-ZeroGate-Client-Id", cfg.client_id.trim())
            .bearer_auth(cfg.client_secret.trim())
            .send()
            .await
        {
            Ok(resp) => {
                let st = resp.status().as_u16();
                let b: Value = resp.json().await.unwrap_or_else(|_| json!({}));
                (st, b)
            }
            Err(e) => (0, json!({ "error": e.to_string() })),
        }
    } else {
        (0, json!({ "error": "未配置 Client ID / Secret" }))
    };

    Ok(json_with_request_id(
        &request_id,
        json!({
            "ok": disc_ok && jwks_keys > 0 && (kms_status_code == 200 || kms_status_code == 423),
            "oidc_discovery_ok": disc_ok,
            "jwks_key_count": jwks_keys,
            "kms_http_status": kms_status_code,
            "kms_status": kms_body,
        }),
    ))
}

#[derive(Debug, Deserialize)]
pub(super) struct EnableKmsRequest {
    pub require_approval: Option<bool>,
    pub host_name: Option<String>,
}

/// Wrap current MasterKey with ZeroGate KMS, generate one-time offline recovery key,
/// and securely wipe & delete local plaintext `panel.db.master.key`.
pub(super) async fn zerogate_kms_enable(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<EnableKmsRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _session) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !user.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可启用 ZeroGate KMS 托管",
            &request_id,
        ));
    }

    let mut cfg = state.zerogate.config();
    if !cfg.has_credentials() {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "zerogate_not_configured",
            "请先保存 ZeroGate Issuer URL、Client ID 与 Client Secret",
            &request_id,
        ));
    }
    let require_approval = body.require_approval.unwrap_or(cfg.kms_require_approval);
    if let Some(h) = body.host_name.filter(|s| !s.trim().is_empty()) {
        cfg.kms_host_name = h.trim().to_string();
    }
    let dek_bytes = state.master_key.export_bytes().map_err(|e| {
        V2ApiError::new(StatusCode::LOCKED, "kms_sealed", e.to_string(), &request_id)
    })?;
    let dek_b64 = BASE64_STANDARD.encode(dek_bytes);

    let url = format!("{}/api/v1/kms/wrap", cfg.normalized_issuer());
    let resp = state
        .zerogate
        .http
        .post(&url)
        .header("X-ZeroGate-Client-Id", cfg.client_id.trim())
        .bearer_auth(cfg.client_secret.trim())
        .json(&json!({
            "dekB64": dek_b64,
            "hostName": cfg.effective_host_name(),
            "requireApproval": require_approval,
        }))
        .send()
        .await
        .map_err(|e| {
            V2ApiError::new(
                StatusCode::BAD_GATEWAY,
                "kms_wrap_failed",
                format!("调用 ZeroGate KMS 封装失败: {e}"),
                &request_id,
            )
        })?;
    let status = resp.status();
    let resp_json: Value = resp.json().await.unwrap_or_else(|_| json!({}));
    if !status.is_success() {
        let msg = resp_json["error"]
            .as_str()
            .or_else(|| resp_json["message"].as_str())
            .unwrap_or("KMS 封装被拒绝");
        return Err(V2ApiError::new(
            StatusCode::BAD_GATEWAY,
            "kms_wrap_rejected",
            format!("ZeroGate KMS 返回 HTTP {status}: {msg}"),
            &request_id,
        ));
    }

    let wrapped_dek = resp_json["wrappedDek"]
        .as_str()
        .or_else(|| resp_json["wrapped_dek"].as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if wrapped_dek.is_empty() {
        return Err(V2ApiError::new(
            StatusCode::BAD_GATEWAY,
            "kms_wrap_invalid",
            "ZeroGate KMS 响应缺少 wrappedDek",
            &request_id,
        ));
    }
    let key_id = resp_json["keyId"]
        .as_str()
        .or_else(|| resp_json["key_id"].as_str())
        .unwrap_or("")
        .to_string();
    let lease_id = resp_json["leaseId"]
        .as_str()
        .or_else(|| resp_json["lease_id"].as_str())
        .map(str::to_string);
    let heartbeat_seconds = resp_json["heartbeatSeconds"]
        .as_u64()
        .or_else(|| resp_json["heartbeat_seconds"].as_u64())
        .unwrap_or(45);

    // Create break-glass offline recovery key
    let (recovery_key, recovery_wrapped) = create_offline_recovery_wrap(&dek_bytes).map_err(|e| {
        V2ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "recovery_wrap_failed",
            e.to_string(),
            &request_id,
        )
    })?;

    cfg.kms_enabled = true;
    cfg.kms_require_approval = require_approval;
    cfg.kms_key_id = key_id.clone();
    cfg.kms_wrapped_dek = wrapped_dek;
    cfg.kms_recovery_wrapped_dek = recovery_wrapped;
    state.zerogate.save_config(cfg).map_err(|e| {
        V2ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "save_failed",
            format!("保存 KMS 配置失败: {e}"),
            &request_id,
        )
    })?;

    // Wipe & remove ALL local plaintext master key files (configured PANEL_MASTER_KEY_FILE, default path, sibling .master.key)
    let plaintext_wiped = wipe_local_plaintext_master_keys(
        &state.database_url,
        state.master_key_file.as_deref(),
    );

    state
        .master_key
        .mark_kms_managed(lease_id.clone(), heartbeat_seconds);

    {
        let st = state.clone();
        tokio::spawn(async move {
            super::zerogate_offline::sync_offline_trust_and_audit_once(&st).await;
        });
    }

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&user.id),
            actor: &user.username,
            action: "zerogate_kms_enable",
            target_type: "system",
            target_id: &key_id,
            result: "success",
            detail: json!({
                "require_approval": require_approval,
                "plaintext_key_wiped": plaintext_wiped,
                "heartbeat_seconds": heartbeat_seconds,
            }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    Ok(json_with_request_id(
        &request_id,
        json!({
            "ok": true,
            "key_id": key_id,
            "lease_id": lease_id,
            "heartbeat_seconds": heartbeat_seconds,
            "plaintext_key_wiped": plaintext_wiped,
            "offline_recovery_key": recovery_key,
            "warning": "请立即离线妥善保存此恢复密钥（仅显示一次）。若 ZeroGate 维护或断网，可用它破窗解封本面板。",
        }),
    ))
}

/// Rotate the 32-byte MasterKey (DEK) online:
/// 1. Wraps a fresh random 32-byte DEK with ZeroGate KMS first (pre-flight).
/// 2. Atomically re-encrypts all AEAD secret columns + SQLCipher `PRAGMA rekey`.
/// 3. Saves updated `panel.db.zerogate.json` with fresh offline recovery key (`LGRK-...`).
/// 4. Wipes any lingering plaintext master key file on disk.
pub(super) async fn zerogate_kms_rotate_dek(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, session) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !user.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可轮换面板主密钥 (DEK)",
            &request_id,
        ));
    }
    let now = Utc::now();
    if !session.recently_reauthenticated(now) {
        let zg = state.zerogate.config();
        let msg = if zg.approval_enabled && zg.approval_required_for_l2 && zg.has_credentials() {
            "轮换面板主密钥属于极高危操作，请先通过 ZeroGate 手机审批确认"
        } else {
            "轮换面板主密钥需要最近 5 分钟内完成二次身份确认"
        };
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "reauth_required",
            msg,
            &request_id,
        ));
    }

    let mut cfg = state.zerogate.config();
    if !cfg.kms_enabled || !cfg.has_credentials() {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "kms_not_enabled",
            "需先启用 ZeroGate KMS 托管后才可执行在线 DEK 轮换",
            &request_id,
        ));
    }

    let old_key = state.master_key.export_master_key().map_err(|e| {
        V2ApiError::new(StatusCode::LOCKED, "kms_sealed", e.to_string(), &request_id)
    })?;
    let mut new_key = MasterKey::random();
    let new_dek_b64 = BASE64_STANDARD.encode(new_key.as_bytes());

    // Step 1: Pre-flight wrap with ZeroGate BEFORE touching database or local config
    let url = format!("{}/api/v1/kms/wrap", cfg.normalized_issuer());
    let resp = state
        .zerogate
        .http
        .post(&url)
        .header("X-ZeroGate-Client-Id", cfg.client_id.trim())
        .bearer_auth(cfg.client_secret.trim())
        .json(&json!({
            "dekB64": new_dek_b64,
            "hostName": cfg.effective_host_name(),
            "requireApproval": cfg.kms_require_approval,
        }))
        .send()
        .await
        .map_err(|e| {
            new_key.zeroize();
            V2ApiError::new(
                StatusCode::BAD_GATEWAY,
                "kms_wrap_failed",
                format!("调用 ZeroGate KMS 封装新主密钥失败（原密钥未受影响）: {e}"),
                &request_id,
            )
        })?;
    let status = resp.status();
    let resp_json: Value = resp.json().await.unwrap_or_else(|_| json!({}));
    if !status.is_success() {
        new_key.zeroize();
        let msg = resp_json["error"]
            .as_str()
            .or_else(|| resp_json["message"].as_str())
            .unwrap_or("KMS 封装被拒绝");
        return Err(V2ApiError::new(
            StatusCode::BAD_GATEWAY,
            "kms_wrap_rejected",
            format!("ZeroGate KMS 拒绝封装新主密钥 (HTTP {status}): {msg}"),
            &request_id,
        ));
    }
    let wrapped_dek = resp_json["wrappedDek"]
        .as_str()
        .or_else(|| resp_json["wrapped_dek"].as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if wrapped_dek.is_empty() {
        new_key.zeroize();
        return Err(V2ApiError::new(
            StatusCode::BAD_GATEWAY,
            "kms_wrap_invalid",
            "ZeroGate KMS 响应缺少 wrappedDek",
            &request_id,
        ));
    }
    let key_id = resp_json["keyId"]
        .as_str()
        .or_else(|| resp_json["key_id"].as_str())
        .unwrap_or("")
        .to_string();
    let lease_id = resp_json["leaseId"]
        .as_str()
        .or_else(|| resp_json["lease_id"].as_str())
        .map(str::to_string);
    let heartbeat_seconds = resp_json["heartbeatSeconds"]
        .as_u64()
        .or_else(|| resp_json["heartbeat_seconds"].as_u64())
        .unwrap_or(45);

    let (recovery_key, recovery_wrapped) =
        create_offline_recovery_wrap(new_key.as_bytes()).map_err(|e| {
            new_key.zeroize();
            V2ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "recovery_wrap_failed",
                e.to_string(),
                &request_id,
            )
        })?;

    // Step 2: Atomically re-encrypt all 6 secret tables + SQLCipher PRAGMA rekey
    let (reencrypted_counts, sqlcipher_rekeyed) = {
        let conn = state.repo.connection.lock().map_err(|_| {
            new_key.zeroize();
            V2ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_lock",
                "数据库锁异常",
                &request_id,
            )
        })?;
        reencrypt_all_db_secrets(&conn, &state.database_url, &old_key, &new_key).map_err(|e| {
            new_key.zeroize();
            V2ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "dek_rotation_db_failed",
                format!("重加密数据库密钥失败（事务已回滚，原密钥有效）: {e}"),
                &request_id,
            )
        })?
    };

    // Step 3: Persist new wrapped DEK & offline recovery wrap, swap vault, wipe stale plaintext keys
    cfg.kms_key_id = key_id.clone();
    cfg.kms_wrapped_dek = wrapped_dek;
    cfg.kms_recovery_wrapped_dek = recovery_wrapped;
    state.zerogate.save_config(cfg).map_err(|e| {
        V2ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "save_failed",
            format!("保存新 KMS 封装配置失败: {e}"),
            &request_id,
        )
    })?;
    state
        .master_key
        .unseal(new_key, true, lease_id.clone(), heartbeat_seconds);
    let plaintext_wiped = wipe_local_plaintext_master_keys(
        &state.database_url,
        state.master_key_file.as_deref(),
    );
    {
        let st = state.clone();
        tokio::spawn(async move {
            super::zerogate_offline::sync_offline_trust_and_audit_once(&st).await;
        });
    }

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: Some(&user.id),
            actor: &user.username,
            action: "zerogate_kms_rotate_dek",
            target_type: "system",
            target_id: &key_id,
            result: "success",
            detail: json!({
                "reencrypted_counts": reencrypted_counts,
                "sqlcipher_rekeyed": sqlcipher_rekeyed,
                "plaintext_key_wiped": plaintext_wiped,
            }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;

    Ok(json_with_request_id(
        &request_id,
        json!({
            "ok": true,
            "key_id": key_id,
            "lease_id": lease_id,
            "heartbeat_seconds": heartbeat_seconds,
            "reencrypted_counts": reencrypted_counts,
            "sqlcipher_rekeyed": sqlcipher_rekeyed,
            "plaintext_key_wiped": plaintext_wiped,
            "offline_recovery_key": recovery_key,
            "warning": "主密钥 DEK 已完成轮换且历史旧密钥已彻底失效！请立即离线保存上方全新恢复密钥（旧恢复密钥已作废）。",
        }),
    ))
}

/// Offline CLI helper for rotating DEK + migrating plaintext `panel.db` to SQLCipher + shredding
/// any lingering local plaintext master key while the Panel service is briefly stopped.
pub(crate) async fn rotate_dek_offline_for_cli(
    database_url: &str,
    inline_master_key: Option<&str>,
    master_key_file: Option<&FsPath>,
    recovery_key_arg: Option<&str>,
) -> anyhow::Result<()> {
    let rt = ZeroGateRuntime::load(database_url);
    let mut cfg = rt.config();
    if !cfg.kms_enabled || !cfg.has_credentials() {
        anyhow::bail!("ZeroGate KMS 未启用或凭据不完整，无法执行 zerogate-rotate-dek");
    }

    // Resolve old DEK from: (1) --recovery-key, (2) inline PANEL_MASTER_KEY, (3) local .master.key / default key file
    let old_key = if let Some(rk) = recovery_key_arg.map(str::trim).filter(|s| !s.is_empty()) {
        if cfg.kms_recovery_wrapped_dek.trim().is_empty() {
            anyhow::bail!("panel.db.zerogate.json 中不存在离线恢复密文");
        }
        unwrap_offline_recovery_dek(rk, &cfg.kms_recovery_wrapped_dek)?
    } else if let Some(raw) = inline_master_key.map(str::trim).filter(|s| !s.is_empty()) {
        MasterKey::parse(raw)?
    } else {
        let mut found = None;
        for p in candidate_plaintext_master_key_paths(database_url, master_key_file) {
            if p.exists() {
                let raw = fs::read_to_string(&p)?;
                found = Some(MasterKey::parse(raw.trim())?);
                break;
            }
        }
        found.ok_or_else(|| {
            anyhow::anyhow!(
                "未找到旧主密钥：请传入 --recovery-key <LGRK-...> 以离线解封当前主密钥后轮换"
            )
        })?
    };

    // Open (and if compiled with sqlcipher + still plaintext, migrate!) DB with old_key first
    let conn = super::Repository::open_connection_with_key(database_url, Some(&old_key))?;
    let mut new_key = MasterKey::random();
    let new_dek_b64 = BASE64_STANDARD.encode(new_key.as_bytes());

    // Pre-flight wrap new DEK with ZeroGate KMS
    let url = format!("{}/api/v1/kms/wrap", cfg.normalized_issuer());
    let resp = rt
        .http
        .post(&url)
        .header("X-ZeroGate-Client-Id", cfg.client_id.trim())
        .bearer_auth(cfg.client_secret.trim())
        .json(&json!({
            "dekB64": new_dek_b64,
            "hostName": cfg.effective_host_name(),
            "requireApproval": cfg.kms_require_approval,
        }))
        .send()
        .await
        .map_err(|e| {
            new_key.zeroize();
            anyhow::anyhow!("调用 ZeroGate KMS 封装新主密钥失败: {e}")
        })?;
    let status = resp.status();
    let resp_json: Value = resp.json().await.unwrap_or_else(|_| json!({}));
    if !status.is_success() {
        new_key.zeroize();
        let msg = resp_json["error"]
            .as_str()
            .or_else(|| resp_json["message"].as_str())
            .unwrap_or("KMS 封装被拒绝");
        anyhow::bail!("ZeroGate KMS 返回 HTTP {status}: {msg}");
    }
    let wrapped_dek = resp_json["wrappedDek"]
        .as_str()
        .or_else(|| resp_json["wrapped_dek"].as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if wrapped_dek.is_empty() {
        new_key.zeroize();
        anyhow::bail!("ZeroGate KMS 响应缺少 wrappedDek");
    }
    let key_id = resp_json["keyId"]
        .as_str()
        .or_else(|| resp_json["key_id"].as_str())
        .unwrap_or("")
        .to_string();
    let (recovery_key, recovery_wrapped) = create_offline_recovery_wrap(new_key.as_bytes())?;

    let (reencrypted_counts, sqlcipher_rekeyed) =
        reencrypt_all_db_secrets(&conn, database_url, &old_key, &new_key)?;
    drop(conn);

    cfg.kms_key_id = key_id.clone();
    cfg.kms_wrapped_dek = wrapped_dek;
    cfg.kms_recovery_wrapped_dek = recovery_wrapped;
    rt.save_config(cfg)?;
    let plaintext_wiped = wipe_local_plaintext_master_keys(database_url, master_key_file);
    new_key.zeroize();

    println!("DEK_ROTATED=true");
    println!("KMS_KEY_ID={key_id}");
    println!("SQLCIPHER_REKEYED={sqlcipher_rekeyed}");
    println!("PLAINTEXT_KEY_WIPED={plaintext_wiped}");
    println!(
        "REENCRYPTED_COUNTS={}",
        serde_json::to_string(&reencrypted_counts).unwrap_or_default()
    );
    println!("NEW_OFFLINE_RECOVERY_KEY={recovery_key}");
    Ok(())
}

/// Public-safe KMS vault status endpoint (works even when sealed / unauthenticated so the Sealed UI can render).
pub(super) async fn zerogate_kms_status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let vault = state.master_key.status();
    let cfg = state.zerogate.config();
    let pending = state.zerogate.pending_unseal();
    let db_encryption = {
        let guard = state.repo.connection.lock().ok();
        let conn_ref = if vault.sealed { None } else { guard.as_deref() };
        super::repository::db_encryption_status_json(&state.database_url, conn_ref)
    };
    Ok(json_with_request_id(
        &request_id,
        json!({
            "sealed": vault.sealed,
            "kms_enabled": cfg.kms_enabled,
            "kms_managed": vault.kms_managed,
            "sealed_reason": vault.sealed_reason,
            "has_recovery_wrap": !cfg.kms_recovery_wrapped_dek.is_empty(),
            "heartbeat_seconds": vault.heartbeat_seconds,
            "last_heartbeat_at": vault.last_heartbeat_at.map(|t| t.to_rfc3339()),
            "last_heartbeat_error": vault.last_heartbeat_error,
            "pending_unseal": pending,
            "db_encryption": db_encryption,
            "plaintext_key_present": has_lingering_plaintext_master_key(
                &state.database_url,
                state.master_key_file.as_deref(),
            ),
        }),
    ))
}

#[derive(Debug, Deserialize)]
pub(super) struct UnsealRequest {
    pub ticket_id: Option<String>,
    pub reason: Option<String>,
}

/// Trigger or poll ZeroGate remote KMS unseal (accessible when sealed).
pub(super) async fn zerogate_kms_unseal(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<UnsealRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    if !state.master_key.is_sealed() {
        return Err(V2ApiError::new(
            StatusCode::CONFLICT,
            "already_unsealed",
            "面板主密钥当前已处于解封运行状态，无需重复解封",
            &request_id,
        ));
    }
    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let now_ts = Utc::now().timestamp();
    if let Err(retry) = state.rate_limiter.check(&client_ip, "__kms_unseal__", now_ts) {
        return Err(V2ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            format!("解封请求过于频繁，请 {retry} 秒后再试"),
            &request_id,
        ));
    }

    let cfg = state.zerogate.config();
    if !cfg.kms_enabled || cfg.kms_wrapped_dek.trim().is_empty() || !cfg.has_credentials() {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "kms_not_configured",
            "尚未配置 ZeroGate KMS 封装密钥",
            &request_id,
        ));
    }

    let outcome = if let Some(tid) = body.ticket_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        state.zerogate.complete_remote_unseal(&cfg, tid).await
    } else {
        let reason = body
            .reason
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("管理员通过控制台申请远程解封主密钥");
        state.zerogate.request_remote_unseal(&cfg, reason).await
    };

    match outcome {
        Ok(UnsealOutcome::Unsealed {
            key,
            lease_id,
            heartbeat_seconds,
        }) => {
            let plaintext_wiped = activate_vault_and_open_db(
                &state,
                key,
                true,
                lease_id.clone(),
                heartbeat_seconds,
            )
            .await
            .map_err(|e| {
                V2ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_unlock_failed",
                    format!("主密钥已解封，但解锁加密数据库失败: {e}"),
                    &request_id,
                )
            })?;
            state.rate_limiter.record_success(&client_ip, "__kms_unseal__");
            let _ = state
                .repo
                .append_audit_log(AuditLogEntry {
                    actor_user_id: None,
                    actor: "zerogate-kms",
                    action: "zerogate_kms_unsealed",
                    target_type: "system",
                    target_id: lease_id.as_deref().unwrap_or("kms"),
                    result: "success",
                    detail: json!({
                        "method": "remote_kms",
                        "plaintext_key_wiped": plaintext_wiped,
                    }),
                    source_ip: &client_ip,
                    request_id: &request_id,
                })
                .await;
            Ok(json_with_request_id(
                &request_id,
                json!({
                    "status": "unsealed",
                    "lease_id": lease_id,
                    "heartbeat_seconds": heartbeat_seconds,
                    "plaintext_key_wiped": plaintext_wiped,
                }),
            ))
        }
        Ok(UnsealOutcome::PendingApproval(mut challenge)) => {
            if let Some(prev) = state.zerogate.pending_unseal() {
                if prev.ticket_id == challenge.ticket_id {
                    if challenge.challenge_code.trim().is_empty() {
                        challenge.challenge_code = prev.challenge_code;
                    }
                    if challenge.approve_page_url.trim().is_empty() {
                        challenge.approve_page_url = prev.approve_page_url;
                    }
                }
            }
            state.zerogate.set_pending_unseal(Some(challenge.clone()));
            Ok(json_with_request_id(
                &request_id,
                json!({
                    "status": "pending",
                    "ticket_id": challenge.ticket_id,
                    "challenge_code": challenge.challenge_code,
                    "approve_page_url": challenge.approve_page_url,
                }),
            ))
        }
        Err(err) => {
            state
                .rate_limiter
                .record_failure(&client_ip, "__kms_unseal__", now_ts);
            Err(V2ApiError::new(
                StatusCode::FORBIDDEN,
                "kms_unseal_failed",
                err.to_string(),
                &request_id,
            ))
        }
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct RecoverKmsRequest {
    pub recovery_key: String,
}

/// Offline break-glass recovery unseal (accessible when sealed, rate-limited).
pub(super) async fn zerogate_kms_recover(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<RecoverKmsRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    if !state.master_key.is_sealed() {
        return Err(V2ApiError::new(
            StatusCode::CONFLICT,
            "already_unsealed",
            "面板主密钥当前已处于解封运行状态",
            &request_id,
        ));
    }
    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let now_ts = Utc::now().timestamp();
    if let Err(retry) = state.rate_limiter.check(&client_ip, "__kms_recover__", now_ts) {
        return Err(V2ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            format!("离线恢复尝试过多，请 {retry} 秒后再试"),
            &request_id,
        ));
    }

    let cfg = state.zerogate.config();
    if cfg.kms_recovery_wrapped_dek.trim().is_empty() {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "no_recovery_wrap",
            "当前未配置离线恢复封装密钥",
            &request_id,
        ));
    }

    match unwrap_offline_recovery_dek(&body.recovery_key, &cfg.kms_recovery_wrapped_dek) {
        Ok(key) => {
            let plaintext_wiped = activate_vault_and_open_db(
                &state,
                key,
                cfg.kms_enabled,
                None,
                45,
            )
            .await
            .map_err(|e| {
                V2ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_unlock_failed",
                    format!("离线恢复密钥正确，但解锁加密数据库失败: {e}"),
                    &request_id,
                )
            })?;
            state.rate_limiter.record_success(&client_ip, "__kms_recover__");
            let _ = state
                .repo
                .append_audit_log(AuditLogEntry {
                    actor_user_id: None,
                    actor: "offline-recovery",
                    action: "zerogate_kms_offline_recover",
                    target_type: "system",
                    target_id: "master-key",
                    result: "success",
                    detail: json!({
                        "method": "break_glass_recovery_key",
                        "plaintext_key_wiped": plaintext_wiped,
                    }),
                    source_ip: &client_ip,
                    request_id: &request_id,
                })
                .await;
            Ok(json_with_request_id(
                &request_id,
                json!({
                    "status": "unsealed",
                    "method": "offline_recovery",
                    "plaintext_key_wiped": plaintext_wiped,
                }),
            ))
        }
        Err(err) => {
            state
                .rate_limiter
                .record_failure(&client_ip, "__kms_recover__", now_ts);
            Err(V2ApiError::new(
                StatusCode::UNAUTHORIZED,
                "invalid_recovery_key",
                err.to_string(),
                &request_id,
            ))
        }
    }
}

/// Manual emergency seal & zeroize by Admin.
pub(super) async fn zerogate_kms_seal(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _session) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;
    if !user.role.can_manage_users() {
        return Err(V2ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "仅管理员可执行手动密封自锁",
            &request_id,
        ));
    }
    let cfg = state.zerogate.config();
    if !cfg.kms_enabled {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "kms_not_enabled",
            "需先启用 ZeroGate KMS 托管，才可使用一键密封自锁",
            &request_id,
        ));
    }
    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    seal_vault_and_close_db(
        &state,
        format!("管理员 {} 手动触发紧急密封自锁", user.username),
        Some(&user.id),
        &user.username,
        "zerogate_kms_manual_seal",
        "master-key",
        json!({}),
        &client_ip,
        &request_id,
    )
    .await;
    Ok(json_with_request_id(&request_id, json!({ "sealed": true })))
}

// ============================================================================
// HTTP Handlers: Phase 2 Unified High-Risk Approval Center
// ============================================================================

#[derive(Debug, Deserialize)]
pub(super) struct CreateApprovalRequest {
    pub action_title: String,
    #[serde(default)]
    pub action_detail: String,
    #[serde(default = "default_risk_high")]
    pub risk_level: String,
    #[serde(default)]
    pub target_resource: String,
    pub ttl_seconds: Option<u64>,
    pub channel: Option<String>,
}

fn default_risk_high() -> String {
    "high".to_string()
}

pub(super) async fn zerogate_approval_request(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<CreateApprovalRequest>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, _session) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;

    let cfg = state.zerogate.config();
    if !cfg.approval_enabled || !cfg.has_credentials() {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "approval_disabled",
            "尚未启用 ZeroGate 高危审批中心",
            &request_id,
        ));
    }

    let client_ip =
        effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
    let risk_level = match body.risk_level.trim().to_ascii_lowercase().as_str() {
        "normal" | "high" | "critical" => body.risk_level.trim().to_ascii_lowercase(),
        _ => "high".to_string(),
    };
    let channel = body
        .channel
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(cfg.approval_channel.as_str());
    let ttl_seconds = body.ttl_seconds.unwrap_or(180).clamp(30, 600);

    let url = format!("{}/api/v1/approvals", cfg.normalized_issuer());
    let resp = state
        .zerogate
        .http
        .post(&url)
        .header("X-ZeroGate-Client-Id", cfg.client_id.trim())
        .bearer_auth(cfg.client_secret.trim())
        .json(&json!({
            "actionTitle": body.action_title.trim(),
            "actionDetail": body.action_detail.trim(),
            "riskLevel": risk_level,
            "sourceIp": client_ip,
            "actor": user.username,
            "targetResource": body.target_resource.trim(),
            "ttlSeconds": ttl_seconds,
            "channel": channel,
        }))
        .send()
        .await
        .map_err(|e| {
            V2ApiError::new(
                StatusCode::BAD_GATEWAY,
                "approval_request_failed",
                format!("向 ZeroGate 发起高危审批失败: {e}"),
                &request_id,
            )
        })?;
    let status = resp.status();
    let data: Value = resp.json().await.unwrap_or_else(|_| json!({}));
    if !status.is_success() {
        let msg = data["error"]
            .as_str()
            .or_else(|| data["message"].as_str())
            .unwrap_or("审批创建失败");
        return Err(V2ApiError::new(
            StatusCode::BAD_GATEWAY,
            "approval_rejected",
            format!("ZeroGate 审批接口返回 HTTP {status}: {msg}"),
            &request_id,
        ));
    }

    Ok(json_with_request_id(
        &request_id,
        json!({
            "ticket_id": data["ticketId"].as_str().or_else(|| data["ticket_id"].as_str()).unwrap_or(""),
            "status": data["status"].as_str().unwrap_or("pending"),
            "challenge_code": data["challengeCode"].as_str().or_else(|| data["challenge_code"].as_str()).unwrap_or(""),
            "approve_page_url": data["approvePageUrl"].as_str().or_else(|| data["approve_page_url"].as_str()).unwrap_or(""),
            "channels_sent": data["channelsSent"].clone(),
            "expires_in": data["expiresIn"].as_i64().unwrap_or(ttl_seconds as i64),
        }),
    ))
}

#[derive(Debug, Deserialize)]
pub(super) struct WaitApprovalQuery {
    pub timeout: Option<u64>,
    pub action_title: Option<String>,
}

/// Long-poll ZeroGate approval ticket; upon `approved`, verifies `approvalJwt` via JWKS RS256,
/// consumes the ticket once (anti-replay), and elevates the current session's `reauth_at` window!
pub(super) async fn zerogate_approval_wait(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(ticket_id): Path<String>,
    Query(query): Query<WaitApprovalQuery>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (user, session) = require_session(&state, &headers, &request_id).await?;
    let cfg = state.zerogate.config();
    if !cfg.approval_enabled || !cfg.has_credentials() {
        return Err(V2ApiError::new(
            StatusCode::BAD_REQUEST,
            "approval_disabled",
            "尚未启用 ZeroGate 高危审批中心",
            &request_id,
        ));
    }

    let timeout = query.timeout.unwrap_or(20).clamp(1, 25);
    let url = format!(
        "{}/api/v1/approvals/{}/wait?timeout={timeout}",
        cfg.normalized_issuer(),
        url_encode_component(ticket_id.trim())
    );
    let resp = state
        .zerogate
        .http
        .get(&url)
        .header("X-ZeroGate-Client-Id", cfg.client_id.trim())
        .bearer_auth(cfg.client_secret.trim())
        .send()
        .await
        .map_err(|e| {
            V2ApiError::new(
                StatusCode::BAD_GATEWAY,
                "approval_wait_failed",
                format!("轮询 ZeroGate 审批结果失败: {e}"),
                &request_id,
            )
        })?;
    let status = resp.status();
    let data: Value = resp.json().await.unwrap_or_else(|_| json!({}));
    if !status.is_success() {
        let msg = data["error"]
            .as_str()
            .or_else(|| data["message"].as_str())
            .unwrap_or("查询审批状态失败");
        return Err(V2ApiError::new(
            StatusCode::BAD_GATEWAY,
            "approval_query_failed",
            format!("ZeroGate 返回 HTTP {status}: {msg}"),
            &request_id,
        ));
    }

    let approval_status = data["status"].as_str().unwrap_or("pending");
    let mut reauth_elevated = false;

    if approval_status == "approved" {
        let jwt = data["approvalJwt"]
            .as_str()
            .or_else(|| data["approval_jwt"].as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                V2ApiError::new(
                    StatusCode::UNAUTHORIZED,
                    "approval_jwt_missing",
                    "ZeroGate 审批响应缺少 RS256 签名的 approvalJwt，已拒绝放行",
                    &request_id,
                )
            })?;
        let claims = state
            .zerogate
            .verify_rs256_jwt(&cfg.normalized_issuer(), jwt, None)
            .await
            .map_err(|e| {
                V2ApiError::new(
                    StatusCode::UNAUTHORIZED,
                    "approval_jwt_invalid",
                    format!("ZeroGate 审批令牌 RS256 验签失败: {e}"),
                    &request_id,
                )
            })?;
        if let Some(typ) = claims["typ"].as_str() {
            if typ != "zerogate.approval" {
                return Err(V2ApiError::new(
                    StatusCode::UNAUTHORIZED,
                    "approval_jwt_type_mismatch",
                    format!("ZeroGate 审批令牌类型不匹配: {typ}"),
                    &request_id,
                ));
            }
        }
        if claims["decision"].as_str() != Some("approved") {
            return Err(V2ApiError::new(
                StatusCode::UNAUTHORIZED,
                "approval_jwt_not_approved",
                "ZeroGate 审批令牌 decision 非 approved，已拒绝放行",
                &request_id,
            ));
        }
        if claims["ticket_id"].as_str() != Some(ticket_id.trim()) {
            return Err(V2ApiError::new(
                StatusCode::UNAUTHORIZED,
                "approval_jwt_ticket_mismatch",
                "ZeroGate 审批令牌 ticket_id 与当前审批单不一致，已拒绝放行",
                &request_id,
            ));
        }

        // One-time consumption anti-replay check
        {
            let conn = state
                .repo
                .connection
                .lock()
                .map_err(|_| V2ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "数据库锁异常", &request_id))?;
            if let Err(code) = consume_approval_ticket_once(
                &conn,
                ticket_id.trim(),
                &user.username,
                query.action_title.as_deref().unwrap_or("high-risk-action"),
            ) {
                if code == "ticket_already_consumed" {
                    return Err(V2ApiError::new(
                        StatusCode::CONFLICT,
                        "approval_ticket_consumed",
                        "该审批票据已被使用（防重放保护），请重新发起审批",
                        &request_id,
                    ));
                }
            }
        }

        state
            .repo
            .touch_session_reauth(&session.id, &user.id)
            .await
            .map_err(|e| V2ApiError::from_panel_error(e, &request_id))?;
        reauth_elevated = true;

        let client_ip =
            effective_client_ip(remote_addr.ip(), &headers, &state.trusted_proxies).to_string();
        let _ = state
            .repo
            .append_audit_log(AuditLogEntry {
                actor_user_id: Some(&user.id),
                actor: &user.username,
                action: "zerogate_approval_granted",
                target_type: "approval",
                target_id: ticket_id.trim(),
                result: "success",
                detail: json!({
                    "action_title": query.action_title,
                    "reauth_elevated": true,
                }),
                source_ip: &client_ip,
                request_id: &request_id,
            })
            .await;
    }

    Ok(json_with_request_id(
        &request_id,
        json!({
            "ticket_id": ticket_id,
            "status": approval_status,
            "reauth_elevated": reauth_elevated,
        }),
    ))
}

pub(super) async fn zerogate_approval_cancel(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(ticket_id): Path<String>,
) -> Result<Response, V2ApiError> {
    let request_id = request_id_from_headers(&headers);
    let (_user, _session) =
        require_session_write(&state, remote_addr.ip(), &headers, &request_id, true).await?;

    let cfg = state.zerogate.config();
    if cfg.has_credentials() {
        let url = format!(
            "{}/api/v1/approvals/{}/cancel",
            cfg.normalized_issuer(),
            url_encode_component(ticket_id.trim())
        );
        let _ = state
            .zerogate
            .http
            .post(&url)
            .header("X-ZeroGate-Client-Id", cfg.client_id.trim())
            .bearer_auth(cfg.client_secret.trim())
            .send()
            .await;
    }
    Ok(json_with_request_id(&request_id, json!({ "canceled": true })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_recovery_wrap_and_unwrap_roundtrip() {
        let key = MasterKey::random();
        let (rec_key, wrapped) = create_offline_recovery_wrap(key.as_bytes()).expect("wrap");
        assert!(rec_key.starts_with("LGRK-"));
        assert!(wrapped.starts_with("lgrec1:"));

        let restored = unwrap_offline_recovery_dek(&rec_key, &wrapped).expect("unwrap");
        assert_eq!(restored.as_bytes(), key.as_bytes());

        // Case-insensitive recovery key accepted; wrong key rejected
        let restored_lower =
            unwrap_offline_recovery_dek(&rec_key.to_ascii_lowercase(), &wrapped).expect("lower");
        assert_eq!(restored_lower.as_bytes(), key.as_bytes());
        assert!(unwrap_offline_recovery_dek("LGRK-WRONG", &wrapped).is_err());
    }

    #[test]
    fn vault_seal_zeroizes_and_blocks_crypto_until_unsealed() {
        let key = MasterKey::random();
        let vault = MasterKeyVault::from_key(key.clone());
        let enc = vault.encrypt_with_aad("test", b"secret-data").expect("enc");
        assert_eq!(
            vault.decrypt_with_aad("test", &enc).expect("dec"),
            b"secret-data"
        );

        vault.seal_and_zeroize("frozen by admin");
        assert!(vault.is_sealed());
        assert!(vault.decrypt_with_aad("test", &enc).is_err());
        assert!(vault.encrypt_with_aad("test", b"x").is_err());

        vault.unseal(key, true, Some("lease-1".to_string()), 45);
        assert!(!vault.is_sealed());
        assert_eq!(
            vault.decrypt_with_aad("test", &enc).expect("dec after unseal"),
            b"secret-data"
        );
    }

    #[test]
    fn role_mapping_respects_admin_and_operator_groups() {
        let admins = vec!["admin".to_string()];
        let ops = vec!["ops".to_string()];
        assert_eq!(
            map_groups_to_role(&["admin".to_string()], &admins, &ops),
            UserRole::Admin
        );
        assert_eq!(
            map_groups_to_role(&["ops".to_string()], &admins, &ops),
            UserRole::Operator
        );
        assert_eq!(
            map_groups_to_role(&["guest".to_string()], &admins, &ops),
            UserRole::Viewer
        );
    }
}
