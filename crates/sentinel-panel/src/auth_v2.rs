use argon2::password_hash::rand_core::RngCore;
use argon2::password_hash::{PasswordHash, PasswordHasher as _, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use axum::http::{header, HeaderMap, StatusCode};
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use chrono::{DateTime, Duration, Utc};
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

pub(crate) const SESSION_COOKIE_NAME: &str = "lg_session";
pub(crate) const INIT_TOKEN_TTL_SECONDS: i64 = 15 * 60;
pub(crate) const MFA_CHALLENGE_TTL_SECONDS: i64 = 5 * 60;
pub(crate) const DEFAULT_SESSION_IDLE_MINUTES: i64 = 30;
pub(crate) const DEFAULT_SESSION_ABSOLUTE_HOURS: i64 = 12;
pub(crate) const REAUTH_WINDOW_SECONDS: i64 = 5 * 60;
pub(crate) const MIN_PASSWORD_CHARS: usize = 12;
pub(crate) const MAX_PASSWORD_BYTES: usize = 256;
pub(crate) const RECOVERY_CODE_COUNT: usize = 8;

const KDF_MAX_CONCURRENCY: usize = 2;
const RATE_LIMIT_WINDOW_SECONDS: i64 = 300;
const RATE_LIMIT_MAX_PER_IP: u32 = 20;
const RATE_LIMIT_MAX_PER_IP_USER: u32 = 5;
const RATE_LIMIT_MAX_ENTRIES: usize = 10_000;
const TOTP_STEP_SECONDS: i64 = 30;
const TOTP_ALLOWED_SKEW_STEPS: i64 = 1;

type HmacSha1 = Hmac<Sha1>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum UserRole {
    Viewer = 0,
    Operator = 1,
    Admin = 2,
}

impl UserRole {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Admin => "admin",
        }
    }

    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "viewer" => Some(Self::Viewer),
            "operator" => Some(Self::Operator),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }

    pub(crate) fn can_review(self) -> bool {
        self >= Self::Operator
    }

    pub(crate) fn can_manage_users(self) -> bool {
        self == Self::Admin
    }

    pub(crate) fn can_read_audit(self) -> bool {
        self == Self::Admin
    }
}

#[derive(Debug, Clone)]
pub(crate) struct AuthUser {
    pub id: String,
    pub username: String,
    pub username_norm: String,
    pub role: UserRole,
    pub all_nodes: bool,
    pub can_export: bool,
    pub can_block: bool,
    pub node_ids: BTreeSet<String>,
    pub totp_enabled: bool,
    pub disabled_at: Option<String>,
}

impl AuthUser {
    pub(crate) fn allows_node(&self, node_id: &str) -> bool {
        self.role == UserRole::Admin || self.all_nodes || self.node_ids.contains(node_id)
    }

    pub(crate) fn allowed_node_list(&self) -> Option<Vec<String>> {
        if self.role == UserRole::Admin || self.all_nodes {
            None
        } else {
            Some(self.node_ids.iter().cloned().collect())
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct AuthSession {
    pub id: String,
    pub user_id: String,
    pub csrf_token: String,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub reauth_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl AuthSession {
    pub(crate) fn recently_reauthenticated(&self, now: DateTime<Utc>) -> bool {
        now.signed_duration_since(self.reauth_at).num_seconds() <= REAUTH_WINDOW_SECONDS
    }
}

#[derive(Debug, Clone)]
pub(crate) enum AuthContext {
    Session {
        user: Box<AuthUser>,
        session: Box<AuthSession>,
    },
    LegacyToken,
    Public,
}

impl AuthContext {
    pub(crate) fn panel_role(&self) -> super::PanelRole {
        match self {
            Self::Session { .. } | Self::LegacyToken => super::PanelRole::Private,
            Self::Public => super::PanelRole::Public,
        }
    }

    pub(crate) fn allows_node(&self, node_id: &str) -> bool {
        match self {
            Self::Session { user, .. } => user.allows_node(node_id),
            Self::LegacyToken | Self::Public => true,
        }
    }

    pub(crate) fn allowed_node_list(&self) -> Option<Vec<String>> {
        match self {
            Self::Session { user, .. } => user.allowed_node_list(),
            Self::LegacyToken | Self::Public => None,
        }
    }

    pub(crate) fn can_review(&self) -> bool {
        match self {
            Self::Session { user, .. } => user.role.can_review(),
            Self::LegacyToken => true,
            Self::Public => false,
        }
    }

    pub(crate) fn can_read_audit(&self) -> bool {
        match self {
            Self::Session { user, .. } => user.role.can_read_audit(),
            Self::LegacyToken => true,
            Self::Public => false,
        }
    }

    pub(crate) fn actor_label(&self) -> String {
        match self {
            Self::Session { user, .. } => user.username.clone(),
            Self::LegacyToken => "legacy-panel-token".to_string(),
            Self::Public => "public".to_string(),
        }
    }

    pub(crate) fn actor_user_id(&self) -> Option<&str> {
        match self {
            Self::Session { user, .. } => Some(user.id.as_str()),
            Self::LegacyToken | Self::Public => None,
        }
    }

    pub(crate) fn scope_cache_key(&self) -> String {
        match self {
            Self::Session { user, .. } => {
                if user.role == UserRole::Admin || user.all_nodes {
                    "all".to_string()
                } else {
                    let nodes = user.node_ids.iter().cloned().collect::<Vec<_>>().join(",");
                    format!("user:{}:{}", user.id, sha256_hex(nodes.as_bytes()))
                }
            }
            Self::LegacyToken => "legacy".to_string(),
            Self::Public => "public".to_string(),
        }
    }
}

#[derive(Clone)]
pub(crate) struct MasterKey {
    bytes: [u8; 32],
}

impl MasterKey {
    pub(crate) fn random() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self { bytes }
    }

    pub(crate) fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// Derive a domain-separated 256-bit raw SQLCipher database key (`x'<64-hex>'`)
    /// from the 32-byte MasterKey so SQLCipher encrypts the entire `panel.db` with
    /// AES-256-CBC + HMAC-SHA512 using a key cryptographically independent from
    /// ChaCha20-Poly1305 field-level encryption.
    pub(crate) fn derive_sqlcipher_hex_key(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"liteguard-panel-sqlcipher-v1:");
        hasher.update(self.bytes);
        let digest = hasher.finalize();
        format!("x'{}'", hex_encode(&digest))
    }

    pub(crate) fn zeroize(&mut self) {
        for slot in &mut self.bytes {
            // SAFETY: slot is a valid mutable reference to an initialized u8.
            unsafe {
                std::ptr::write_volatile(slot, 0);
            }
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }

    pub(crate) fn load_or_create(
        inline_secret: Option<&str>,
        key_file: Option<&Path>,
        db_url: &str,
    ) -> anyhow::Result<Self> {
        if let Some(raw) = inline_secret.map(str::trim).filter(|s| !s.is_empty()) {
            return Self::parse(raw);
        }
        let target_path = if let Some(path) = key_file {
            Some(path.to_path_buf())
        } else {
            default_master_key_path(db_url)
        };
        let Some(path) = target_path else {
            return Ok(Self::random());
        };
        if path.exists() {
            let content = fs::read_to_string(&path)
                .map_err(|err| anyhow::anyhow!("read master key file {}: {err}", path.display()))?;
            return Self::parse(content.trim());
        }
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|err| {
                anyhow::anyhow!("create master key directory {}: {err}", parent.display())
            })?;
        }
        let generated = Self::random();
        let encoded = hex_encode(&generated.bytes);
        write_private_key_file(&path, &encoded)?;
        Ok(generated)
    }

    pub(crate) fn parse(raw: &str) -> anyhow::Result<Self> {
        if raw.len() == 64 && raw.chars().all(|ch| ch.is_ascii_hexdigit()) {
            let decoded = hex_decode(raw)?;
            let array: [u8; 32] = decoded
                .try_into()
                .map_err(|_| anyhow::anyhow!("master key hex must decode to 32 bytes"))?;
            return Ok(Self { bytes: array });
        }
        let decoded = BASE64_STANDARD.decode(raw).map_err(|_| {
            anyhow::anyhow!("PANEL_MASTER_KEY must be 64-char hex or base64 32-byte key")
        })?;
        let array: [u8; 32] = decoded
            .try_into()
            .map_err(|_| anyhow::anyhow!("PANEL_MASTER_KEY must decode to exactly 32 bytes"))?;
        Ok(Self { bytes: array })
    }

    pub(crate) fn encrypt_with_aad(&self, aad: &str, plaintext: &[u8]) -> anyhow::Result<String> {
        let cipher = ChaCha20Poly1305::new_from_slice(&self.bytes)
            .map_err(|_| anyhow::anyhow!("invalid master key length"))?;
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| anyhow::anyhow!("failed to encrypt secret"))?;
        let mut combined = Vec::with_capacity(12 + ciphertext.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&ciphertext);
        Ok(format!("v1:{}", BASE64_STANDARD.encode(combined)))
    }

    pub(crate) fn decrypt_with_aad(&self, aad: &str, encoded: &str) -> anyhow::Result<Vec<u8>> {
        let raw = encoded
            .strip_prefix("v1:")
            .ok_or_else(|| anyhow::anyhow!("unsupported encrypted secret version"))?;
        let combined = BASE64_STANDARD
            .decode(raw)
            .map_err(|_| anyhow::anyhow!("invalid encrypted secret encoding"))?;
        if combined.len() <= 12 {
            anyhow::bail!("truncated encrypted secret");
        }
        let (nonce_bytes, ciphertext) = combined.split_at(12);
        let cipher = ChaCha20Poly1305::new_from_slice(&self.bytes)
            .map_err(|_| anyhow::anyhow!("invalid master key length"))?;
        let nonce = Nonce::from_slice(nonce_bytes);
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| anyhow::anyhow!("failed to decrypt secret"))
    }

    #[cfg(test)]
    pub(crate) fn encrypt_for_user(
        &self,
        user_id: &str,
        plaintext: &[u8],
    ) -> anyhow::Result<String> {
        self.encrypt_with_aad(&format!("totp:{user_id}"), plaintext)
    }

    #[cfg(test)]
    pub(crate) fn decrypt_for_user(&self, user_id: &str, encoded: &str) -> anyhow::Result<Vec<u8>> {
        self.decrypt_with_aad(&format!("totp:{user_id}"), encoded)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct VaultStatusSnapshot {
    pub sealed: bool,
    pub kms_managed: bool,
    pub sealed_reason: Option<String>,
    pub lease_id: Option<String>,
    pub heartbeat_seconds: u64,
    pub last_heartbeat_at: Option<DateTime<Utc>>,
    pub last_heartbeat_error: Option<String>,
    pub last_unsealed_at: Option<DateTime<Utc>>,
}

struct MasterKeyVaultInner {
    key: Option<MasterKey>,
    kms_managed: bool,
    sealed_reason: Option<String>,
    lease_id: Option<String>,
    heartbeat_seconds: u64,
    last_heartbeat_at: Option<DateTime<Utc>>,
    last_heartbeat_error: Option<String>,
    last_unsealed_at: Option<DateTime<Utc>>,
}

/// Thread-safe, zeroizable master key vault supporting ZeroGate remote KMS unseal & freeze.
pub(crate) struct MasterKeyVault {
    inner: std::sync::RwLock<MasterKeyVaultInner>,
}

impl MasterKeyVault {
    pub(crate) fn from_key(key: MasterKey) -> Self {
        Self {
            inner: std::sync::RwLock::new(MasterKeyVaultInner {
                key: Some(key),
                kms_managed: false,
                sealed_reason: None,
                lease_id: None,
                heartbeat_seconds: 45,
                last_heartbeat_at: None,
                last_heartbeat_error: None,
                last_unsealed_at: Some(Utc::now()),
            }),
        }
    }

    pub(crate) fn sealed(reason: impl Into<String>) -> Self {
        Self {
            inner: std::sync::RwLock::new(MasterKeyVaultInner {
                key: None,
                kms_managed: true,
                sealed_reason: Some(reason.into()),
                lease_id: None,
                heartbeat_seconds: 45,
                last_heartbeat_at: None,
                last_heartbeat_error: None,
                last_unsealed_at: None,
            }),
        }
    }

    pub(crate) fn is_sealed(&self) -> bool {
        self.inner
            .read()
            .map(|guard| guard.key.is_none())
            .unwrap_or(true)
    }

    pub(crate) fn status(&self) -> VaultStatusSnapshot {
        match self.inner.read() {
            Ok(guard) => VaultStatusSnapshot {
                sealed: guard.key.is_none(),
                kms_managed: guard.kms_managed,
                sealed_reason: guard.sealed_reason.clone(),
                lease_id: guard.lease_id.clone(),
                heartbeat_seconds: guard.heartbeat_seconds,
                last_heartbeat_at: guard.last_heartbeat_at,
                last_heartbeat_error: guard.last_heartbeat_error.clone(),
                last_unsealed_at: guard.last_unsealed_at,
            },
            Err(_) => VaultStatusSnapshot {
                sealed: true,
                kms_managed: true,
                sealed_reason: Some("vault lock poisoned".to_string()),
                lease_id: None,
                heartbeat_seconds: 45,
                last_heartbeat_at: None,
                last_heartbeat_error: None,
                last_unsealed_at: None,
            },
        }
    }

    pub(crate) fn export_bytes(&self) -> anyhow::Result<[u8; 32]> {
        let guard = self
            .inner
            .read()
            .map_err(|_| anyhow::anyhow!("master key vault lock poisoned"))?;
        let key = guard
            .key
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("面板主密钥当前处于密封锁定状态 (423 Locked)"))?;
        Ok(*key.as_bytes())
    }

    pub(crate) fn export_master_key(&self) -> anyhow::Result<MasterKey> {
        Ok(MasterKey::from_bytes(self.export_bytes()?))
    }

    pub(crate) fn mark_kms_managed(&self, lease_id: Option<String>, heartbeat_seconds: u64) {
        if let Ok(mut guard) = self.inner.write() {
            guard.kms_managed = true;
            guard.lease_id = lease_id;
            guard.heartbeat_seconds = heartbeat_seconds.clamp(10, 300);
            guard.sealed_reason = None;
            guard.last_heartbeat_at = Some(Utc::now());
            guard.last_heartbeat_error = None;
        }
    }

    pub(crate) fn unseal(
        &self,
        key: MasterKey,
        kms_managed: bool,
        lease_id: Option<String>,
        heartbeat_seconds: u64,
    ) {
        if let Ok(mut guard) = self.inner.write() {
            if let Some(mut old) = guard.key.take() {
                old.zeroize();
            }
            guard.key = Some(key);
            guard.kms_managed = kms_managed;
            guard.sealed_reason = None;
            guard.lease_id = lease_id;
            guard.heartbeat_seconds = heartbeat_seconds.clamp(10, 300);
            guard.last_heartbeat_at = Some(Utc::now());
            guard.last_heartbeat_error = None;
            guard.last_unsealed_at = Some(Utc::now());
        }
    }

    pub(crate) fn seal_and_zeroize(&self, reason: impl Into<String>) {
        if let Ok(mut guard) = self.inner.write() {
            if let Some(mut old) = guard.key.take() {
                old.zeroize();
            }
            guard.sealed_reason = Some(reason.into());
            guard.lease_id = None;
            guard.last_unsealed_at = None;
        }
    }

    pub(crate) fn record_heartbeat_ok(&self) {
        if let Ok(mut guard) = self.inner.write() {
            guard.last_heartbeat_at = Some(Utc::now());
            guard.last_heartbeat_error = None;
        }
    }

    pub(crate) fn record_heartbeat_error(&self, err: impl Into<String>) {
        if let Ok(mut guard) = self.inner.write() {
            guard.last_heartbeat_error = Some(err.into());
        }
    }

    pub(crate) fn encrypt_with_aad(&self, aad: &str, plaintext: &[u8]) -> anyhow::Result<String> {
        let guard = self
            .inner
            .read()
            .map_err(|_| anyhow::anyhow!("master key vault lock poisoned"))?;
        let key = guard
            .key
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("面板主密钥当前处于密封锁定状态 (423 Locked)"))?;
        key.encrypt_with_aad(aad, plaintext)
    }

    pub(crate) fn decrypt_with_aad(&self, aad: &str, encoded: &str) -> anyhow::Result<Vec<u8>> {
        let guard = self
            .inner
            .read()
            .map_err(|_| anyhow::anyhow!("master key vault lock poisoned"))?;
        let key = guard
            .key
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("面板主密钥当前处于密封锁定状态 (423 Locked)"))?;
        key.decrypt_with_aad(aad, encoded)
    }

    pub(crate) fn encrypt_for_user(
        &self,
        user_id: &str,
        plaintext: &[u8],
    ) -> anyhow::Result<String> {
        self.encrypt_with_aad(&format!("totp:{user_id}"), plaintext)
    }

    pub(crate) fn decrypt_for_user(&self, user_id: &str, encoded: &str) -> anyhow::Result<Vec<u8>> {
        self.decrypt_with_aad(&format!("totp:{user_id}"), encoded)
    }
}

pub(crate) fn default_master_key_path(db_url: &str) -> Option<PathBuf> {
    let path = super::sqlite_path_from_url(db_url);
    if path == ":memory:" || path.starts_with("file::memory:") {
        return None;
    }
    Some(PathBuf::from(format!("{path}.master.key")))
}

fn write_private_key_file(path: &Path, content: &str) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|err| anyhow::anyhow!("create master key file {}: {err}", path.display()))?;
        file.write_all(content.as_bytes())?;
        return Ok(());
    }
    #[cfg(not(unix))]
    {
        fs::write(path, content)
            .map_err(|err| anyhow::anyhow!("write master key file {}: {err}", path.display()))?;
        Ok(())
    }
}

#[derive(Clone)]
pub(crate) struct PasswordHasher {
    semaphore: Arc<Semaphore>,
}

impl PasswordHasher {
    pub(crate) fn new() -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(KDF_MAX_CONCURRENCY)),
        }
    }

    pub(crate) async fn hash_password(
        &self,
        password: String,
    ) -> Result<String, super::PanelApiError> {
        let _permit = self.semaphore.acquire().await.map_err(|_| {
            super::PanelApiError::new(StatusCode::SERVICE_UNAVAILABLE, "kdf_unavailable")
        })?;
        tokio::task::spawn_blocking(move || hash_password_sync(&password))
            .await
            .map_err(|err| {
                super::PanelApiError::detail(StatusCode::INTERNAL_SERVER_ERROR, "kdf_failed", err)
            })?
    }

    pub(crate) async fn verify_password(
        &self,
        password: String,
        stored_hash: String,
    ) -> Result<bool, super::PanelApiError> {
        let _permit = self.semaphore.acquire().await.map_err(|_| {
            super::PanelApiError::new(StatusCode::SERVICE_UNAVAILABLE, "kdf_unavailable")
        })?;
        tokio::task::spawn_blocking(move || verify_password_sync(&password, &stored_hash))
            .await
            .map_err(|err| {
                super::PanelApiError::detail(StatusCode::INTERNAL_SERVER_ERROR, "kdf_failed", err)
            })
    }
}

fn argon2_instance() -> Argon2<'static> {
    // OWASP Password Storage Cheat Sheet baseline: 19 MiB memory, 2 iterations, 1 lane.
    let params = Params::new(19_456, 2, 1, None).expect("valid Argon2id params");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

pub(crate) fn hash_password_sync(password: &str) -> Result<String, super::PanelApiError> {
    let salt = SaltString::generate(&mut OsRng);
    let result = argon2_instance()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|err| {
            super::PanelApiError::detail(StatusCode::INTERNAL_SERVER_ERROR, "kdf_failed", err)
        });
    sentinel_core::mem_tune::trim_heap_to_os();
    result
}

pub(crate) fn verify_password_sync(password: &str, stored_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(stored_hash) else {
        return false;
    };
    let ok = argon2_instance()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok();
    sentinel_core::mem_tune::trim_heap_to_os();
    ok
}

pub(crate) fn validate_username(raw: &str) -> Result<(String, String), super::PanelApiError> {
    let trimmed = raw.trim();
    if trimmed.len() < 3
        || trimmed.len() > 32
        || !trimmed
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
    {
        return Err(super::PanelApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_username",
        ));
    }
    Ok((trimmed.to_string(), trimmed.to_ascii_lowercase()))
}

pub(crate) fn validate_password(password: &str) -> Result<(), super::PanelApiError> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(super::PanelApiError::new(
            StatusCode::BAD_REQUEST,
            "password_too_short",
        ));
    }
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(super::PanelApiError::new(
            StatusCode::BAD_REQUEST,
            "password_too_long",
        ));
    }
    if password.chars().any(|ch| ch.is_control()) {
        return Err(super::PanelApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_password_characters",
        ));
    }
    Ok(())
}

pub(crate) fn generate_random_token(byte_len: usize) -> String {
    let mut bytes = vec![0u8; byte_len];
    OsRng.fill_bytes(&mut bytes);
    hex_encode(&bytes)
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_encode(&hasher.finalize())
}

pub(crate) fn generate_totp_secret() -> Vec<u8> {
    let mut secret = vec![0u8; 20];
    OsRng.fill_bytes(&mut secret);
    secret
}

pub(crate) fn encode_totp_base32(secret: &[u8]) -> String {
    BASE32_NOPAD.encode(secret)
}

pub(crate) fn build_otpauth_uri(username: &str, secret: &[u8]) -> String {
    let encoded_secret = encode_totp_base32(secret);
    let label = percent_encode_component(&format!("LiteGuard:{username}"));
    format!(
        "otpauth://totp/{label}?secret={encoded_secret}&issuer=LiteGuard&algorithm=SHA1&digits=6&period=30"
    )
}

pub(crate) fn totp_code_at_step(secret: &[u8], step: i64) -> Option<String> {
    if step < 0 {
        return None;
    }
    let counter = (step as u64).to_be_bytes();
    let mut mac = <HmacSha1 as Mac>::new_from_slice(secret).ok()?;
    mac.update(&counter);
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0f) as usize;
    let bin_code = ((u32::from(digest[offset]) & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    let otp = bin_code % 1_000_000;
    Some(format!("{otp:06}"))
}

pub(crate) fn verify_totp_code(
    secret: &[u8],
    code: &str,
    now_unix: i64,
    last_used_step: i64,
) -> Option<i64> {
    let normalized: String = code
        .chars()
        .filter(|ch| !ch.is_ascii_whitespace() && *ch != '-')
        .collect();
    if normalized.len() != 6 || !normalized.chars().all(|ch| ch.is_ascii_digit()) {
        return None;
    }
    let current_step = now_unix.div_euclid(TOTP_STEP_SECONDS);
    let mut matched_step = None;
    for offset in -TOTP_ALLOWED_SKEW_STEPS..=TOTP_ALLOWED_SKEW_STEPS {
        let candidate_step = current_step + offset;
        if candidate_step <= last_used_step {
            continue;
        }
        if let Some(expected) = totp_code_at_step(secret, candidate_step) {
            if bool::from(expected.as_bytes().ct_eq(normalized.as_bytes())) {
                matched_step = Some(candidate_step);
            }
        }
    }
    matched_step
}

pub(crate) fn generate_recovery_codes() -> Vec<(String, String)> {
    const ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    let mut out = Vec::with_capacity(RECOVERY_CODE_COUNT);
    for _ in 0..RECOVERY_CODE_COUNT {
        let mut raw_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut raw_bytes);
        let chars = raw_bytes
            .iter()
            .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
            .collect::<Vec<_>>();
        let formatted = format!(
            "{}-{}-{}",
            chars[0..4].iter().collect::<String>(),
            chars[4..8].iter().collect::<String>(),
            chars[8..12].iter().collect::<String>()
        );
        let hash = hash_recovery_code(&formatted);
        out.push((formatted, hash));
    }
    out
}

pub(crate) fn normalize_recovery_code(raw: &str) -> String {
    raw.chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .map(|ch| ch.to_ascii_uppercase())
        .collect()
}

pub(crate) fn hash_recovery_code(raw: &str) -> String {
    let normalized = normalize_recovery_code(raw);
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let salt_hex = hex_encode(&salt);
    let digest = salted_recovery_digest(&salt_hex, &normalized);
    format!("{salt_hex}${digest}")
}

pub(crate) fn verify_recovery_code_hash(raw: &str, stored: &str) -> bool {
    let Some((salt_hex, expected_hex)) = stored.split_once('$') else {
        return false;
    };
    let normalized = normalize_recovery_code(raw);
    if normalized.len() != 12 {
        return false;
    }
    let actual_hex = salted_recovery_digest(salt_hex, &normalized);
    bool::from(actual_hex.as_bytes().ct_eq(expected_hex.as_bytes()))
}

fn salted_recovery_digest(salt_hex: &str, normalized_code: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(salt_hex.as_bytes());
    hasher.update(b":");
    hasher.update(normalized_code.as_bytes());
    hex_encode(&hasher.finalize())
}

#[derive(Debug, Clone)]
struct RateBucket {
    count: u32,
    window_start: i64,
}

#[derive(Debug, Default)]
struct RateLimiterInner {
    by_ip: HashMap<String, RateBucket>,
    by_ip_user: HashMap<String, RateBucket>,
}

#[derive(Clone, Default)]
pub(crate) struct DualRateLimiter {
    inner: Arc<Mutex<RateLimiterInner>>,
}

impl DualRateLimiter {
    pub(crate) fn check(&self, ip: &str, username_norm: &str, now: i64) -> Result<(), u64> {
        let mut guard = self.inner.lock().expect("rate limiter lock");
        let ip_key = ip.to_string();
        let pair_key = format!("{ip}|{username_norm}");
        if let Some(bucket) = guard.by_ip.get(&ip_key) {
            if now - bucket.window_start < RATE_LIMIT_WINDOW_SECONDS
                && bucket.count >= RATE_LIMIT_MAX_PER_IP
            {
                let retry = (RATE_LIMIT_WINDOW_SECONDS - (now - bucket.window_start)).max(1) as u64;
                return Err(retry);
            }
        }
        if let Some(bucket) = guard.by_ip_user.get(&pair_key) {
            if now - bucket.window_start < RATE_LIMIT_WINDOW_SECONDS
                && bucket.count >= RATE_LIMIT_MAX_PER_IP_USER
            {
                let retry = (RATE_LIMIT_WINDOW_SECONDS - (now - bucket.window_start)).max(1) as u64;
                return Err(retry);
            }
        }
        prune_expired_buckets(&mut guard.by_ip, now);
        prune_expired_buckets(&mut guard.by_ip_user, now);
        Ok(())
    }

    pub(crate) fn record_failure(&self, ip: &str, username_norm: &str, now: i64) {
        let mut guard = self.inner.lock().expect("rate limiter lock");
        increment_bucket(&mut guard.by_ip, ip.to_string(), now);
        increment_bucket(&mut guard.by_ip_user, format!("{ip}|{username_norm}"), now);
    }

    pub(crate) fn record_success(&self, ip: &str, username_norm: &str) {
        let mut guard = self.inner.lock().expect("rate limiter lock");
        guard.by_ip_user.remove(&format!("{ip}|{username_norm}"));
    }
}

fn increment_bucket(map: &mut HashMap<String, RateBucket>, key: String, now: i64) {
    if map.len() >= RATE_LIMIT_MAX_ENTRIES && !map.contains_key(&key) {
        prune_expired_buckets(map, now);
        if map.len() >= RATE_LIMIT_MAX_ENTRIES {
            if let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, bucket)| bucket.window_start)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }
    }
    let entry = map.entry(key).or_insert(RateBucket {
        count: 0,
        window_start: now,
    });
    if now - entry.window_start >= RATE_LIMIT_WINDOW_SECONDS {
        entry.window_start = now;
        entry.count = 1;
    } else {
        entry.count = entry.count.saturating_add(1);
    }
}

fn prune_expired_buckets(map: &mut HashMap<String, RateBucket>, now: i64) {
    map.retain(|_, bucket| now - bucket.window_start < RATE_LIMIT_WINDOW_SECONDS);
}

#[derive(Debug, Clone)]
pub(crate) struct CidrRule {
    network: IpAddr,
    prefix: u8,
}

impl CidrRule {
    pub(crate) fn parse(raw: &str) -> anyhow::Result<Self> {
        let trimmed = raw.trim();
        if let Some((ip_str, prefix_str)) = trimmed.split_once('/') {
            let ip: IpAddr = ip_str
                .trim()
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid trusted proxy IP: {trimmed}"))?;
            let prefix: u8 = prefix_str
                .trim()
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid trusted proxy prefix: {trimmed}"))?;
            let max_prefix = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            if prefix > max_prefix {
                anyhow::bail!("trusted proxy prefix out of range: {trimmed}");
            }
            Ok(Self {
                network: ip,
                prefix,
            })
        } else {
            let ip: IpAddr = trimmed
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid trusted proxy IP: {trimmed}"))?;
            let prefix = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            Ok(Self {
                network: ip,
                prefix,
            })
        }
    }

    pub(crate) fn matches(&self, addr: IpAddr) -> bool {
        match (self.network, addr) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                if self.prefix == 0 {
                    return true;
                }
                let mask = !0u32 << (32 - u32::from(self.prefix));
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                if self.prefix == 0 {
                    return true;
                }
                let mask = !0u128 << (128 - u32::from(self.prefix));
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

pub(crate) fn parse_trusted_proxies(raw: Option<&str>) -> anyhow::Result<Vec<CidrRule>> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    raw.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(CidrRule::parse)
        .collect()
}

pub(crate) fn is_trusted_proxy(remote_ip: IpAddr, trusted: &[CidrRule]) -> bool {
    trusted.iter().any(|rule| rule.matches(remote_ip))
}

pub(crate) fn effective_client_ip(
    remote_ip: IpAddr,
    headers: &HeaderMap,
    trusted: &[CidrRule],
) -> IpAddr {
    if !is_trusted_proxy(remote_ip, trusted) {
        return remote_ip;
    }
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        let mut parsed = xff
            .split(',')
            .filter_map(|part| part.trim().parse::<IpAddr>().ok())
            .collect::<Vec<_>>();
        while let Some(last) = parsed.last().copied() {
            if is_trusted_proxy(last, trusted) && parsed.len() > 1 {
                parsed.pop();
            } else {
                return last;
            }
        }
    }
    if let Some(real_ip) = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<IpAddr>().ok())
    {
        return real_ip;
    }
    remote_ip
}

pub(crate) fn is_https_request(
    remote_ip: IpAddr,
    headers: &HeaderMap,
    trusted: &[CidrRule],
) -> bool {
    if is_trusted_proxy(remote_ip, trusted) {
        if let Some(proto) = headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
        {
            return proto
                .rsplit(',')
                .next()
                .map(str::trim)
                .is_some_and(|item| item.eq_ignore_ascii_case("https"));
        }
    }
    false
}

pub(crate) fn require_https_or_dev(
    remote_ip: IpAddr,
    headers: &HeaderMap,
    trusted: &[CidrRule],
    allow_insecure_http: bool,
) -> Result<bool, super::PanelApiError> {
    let https = is_https_request(remote_ip, headers, trusted);
    if https || allow_insecure_http {
        return Ok(https);
    }
    Err(super::PanelApiError::new(
        StatusCode::FORBIDDEN,
        "https_required",
    ))
}

pub(crate) fn build_session_cookie(token: &str, secure: bool, max_age_seconds: i64) -> String {
    let mut parts = vec![
        format!("{SESSION_COOKIE_NAME}={token}"),
        "HttpOnly".to_string(),
        "Path=/".to_string(),
        "SameSite=Lax".to_string(),
        format!("Max-Age={}", max_age_seconds.max(0)),
    ];
    if secure {
        parts.push("Secure".to_string());
    }
    parts.join("; ")
}

pub(crate) fn clear_session_cookie(secure: bool) -> String {
    let mut parts = vec![
        format!("{SESSION_COOKIE_NAME}="),
        "HttpOnly".to_string(),
        "Path=/".to_string(),
        "SameSite=Lax".to_string(),
        "Max-Age=0".to_string(),
    ];
    if secure {
        parts.push("Secure".to_string());
    }
    parts.join("; ")
}

pub(crate) fn session_token_from_headers(headers: &HeaderMap) -> Option<String> {
    let cookie_header = headers.get(header::COOKIE)?.to_str().ok()?;
    for pair in cookie_header.split(';') {
        let Some((name, value)) = pair.trim().split_once('=') else {
            continue;
        };
        if name.trim() == SESSION_COOKIE_NAME {
            let token = value.trim();
            if !token.is_empty() && token.len() <= 256 {
                return Some(token.to_string());
            }
        }
    }
    None
}

pub(crate) fn verify_origin_header(
    remote_ip: IpAddr,
    headers: &HeaderMap,
    trusted: &[CidrRule],
    is_https: bool,
) -> Result<(), super::PanelApiError> {
    let expected_host = if is_trusted_proxy(remote_ip, trusted) {
        headers
            .get("x-forwarded-host")
            .or_else(|| headers.get(header::HOST))
            .and_then(|v| v.to_str().ok())
    } else {
        headers.get(header::HOST).and_then(|v| v.to_str().ok())
    }
    .map(str::trim)
    .filter(|h| !h.is_empty());

    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        return check_origin_matches_host(origin.trim(), expected_host, is_https);
    }
    if let Some(referer) = headers.get(header::REFERER).and_then(|v| v.to_str().ok()) {
        return check_origin_matches_host(referer.trim(), expected_host, is_https);
    }
    Ok(())
}

fn check_origin_matches_host(
    url_like: &str,
    expected_host: Option<&str>,
    is_https: bool,
) -> Result<(), super::PanelApiError> {
    let Some(expected_host) = expected_host else {
        return Err(super::PanelApiError::new(
            StatusCode::FORBIDDEN,
            "csrf_origin_mismatch",
        ));
    };
    let Some((scheme, rest)) = url_like.split_once("://") else {
        return Err(super::PanelApiError::new(
            StatusCode::FORBIDDEN,
            "csrf_origin_mismatch",
        ));
    };
    let origin_host = rest.split(['/', '?', '#']).next().unwrap_or("").trim();
    if origin_host.is_empty() || !origin_host.eq_ignore_ascii_case(expected_host) {
        return Err(super::PanelApiError::new(
            StatusCode::FORBIDDEN,
            "csrf_origin_mismatch",
        ));
    }
    if is_https && !scheme.eq_ignore_ascii_case("https") {
        return Err(super::PanelApiError::new(
            StatusCode::FORBIDDEN,
            "csrf_origin_mismatch",
        ));
    }
    Ok(())
}

pub(crate) fn verify_csrf_token(
    headers: &HeaderMap,
    session: &AuthSession,
) -> Result<(), super::PanelApiError> {
    let actual = headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    if actual.is_empty() || !bool::from(actual.as_bytes().ct_eq(session.csrf_token.as_bytes())) {
        return Err(super::PanelApiError::new(
            StatusCode::FORBIDDEN,
            "csrf_token_invalid",
        ));
    }
    Ok(())
}

pub(crate) fn session_idle_deadline(now: DateTime<Utc>, idle_minutes: i64) -> DateTime<Utc> {
    now - Duration::minutes(idle_minutes.clamp(5, 24 * 60))
}

pub(crate) fn session_absolute_expiry(now: DateTime<Utc>, abs_hours: i64) -> DateTime<Utc> {
    now + Duration::hours(abs_hours.clamp(1, 24 * 7))
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn hex_decode(raw: &str) -> anyhow::Result<Vec<u8>> {
    if raw.len() % 2 != 0 {
        anyhow::bail!("hex string must have even length");
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> anyhow::Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => anyhow::bail!("invalid hex byte"),
    }
}

fn percent_encode_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'_' | b'.' | b'~') {
            out.push(*byte as char);
        } else {
            out.push('%');
            out.push_str(&hex_encode(&[*byte]).to_ascii_uppercase());
        }
    }
    out
}

pub(crate) fn sanitize_user_agent(headers: &HeaderMap) -> String {
    headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|ua| {
            ua.chars()
                .filter(|ch| !ch.is_control())
                .take(128)
                .collect::<String>()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn password_policy_requires_12_chars_and_verifies_argon2id() {
        assert!(validate_password("short123").is_err());
        assert!(validate_password("correct-horse-battery-staple").is_ok());

        let hash = hash_password_sync("correct-horse-battery-staple").expect("hash");
        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_password_sync("correct-horse-battery-staple", &hash));
        assert!(!verify_password_sync("wrong-password-1234", &hash));
    }

    #[test]
    fn master_key_encrypts_and_binds_totp_secret_to_user_id() {
        let key = MasterKey::random();
        let secret = b"12345678901234567890";
        let ciphertext = key.encrypt_for_user("user-1", secret).expect("encrypt");
        let decrypted = key
            .decrypt_for_user("user-1", &ciphertext)
            .expect("decrypt");
        assert_eq!(decrypted, secret);
        assert!(key.decrypt_for_user("user-2", &ciphertext).is_err());
    }

    #[test]
    fn totp_follows_rfc6238_and_blocks_replay_in_same_step() {
        let rfc_secret = b"12345678901234567890";
        let step = 59i64 / 30;
        assert_eq!(
            totp_code_at_step(rfc_secret, step).as_deref(),
            Some("287082")
        );
        let matched = verify_totp_code(rfc_secret, "287082", 59, -1).expect("valid totp");
        assert_eq!(matched, 1);
        assert!(verify_totp_code(rfc_secret, "287082", 59, matched).is_none());
    }

    #[test]
    fn recovery_codes_are_salted_and_single_format() {
        let codes = generate_recovery_codes();
        assert_eq!(codes.len(), RECOVERY_CODE_COUNT);
        let (plain, hash) = &codes[0];
        assert!(verify_recovery_code_hash(plain, hash));
        assert!(verify_recovery_code_hash(&plain.replace('-', " "), hash));
        assert!(!verify_recovery_code_hash("AAAA-BBBB-CCCC", hash));
    }

    #[test]
    fn dual_rate_limiter_isolates_ip_user_buckets() {
        let limiter = DualRateLimiter::default();
        for _ in 0..5 {
            assert!(limiter.check("203.0.113.10", "admin", 100).is_ok());
            limiter.record_failure("203.0.113.10", "admin", 100);
        }
        assert!(limiter.check("203.0.113.10", "admin", 101).is_err());
        // Legitimate admin from a different IP is NOT locked out!
        assert!(limiter.check("198.51.100.2", "admin", 101).is_ok());
    }

    #[test]
    fn trusted_proxy_controls_forwarded_proto_and_client_ip() {
        let trusted = parse_trusted_proxies(Some("127.0.0.1/32,10.0.0.0/8")).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.9, 10.0.0.5"),
        );

        let untrusted_peer: IpAddr = "198.51.100.1".parse().unwrap();
        assert!(!is_https_request(untrusted_peer, &headers, &trusted));
        assert_eq!(
            effective_client_ip(untrusted_peer, &headers, &trusted),
            untrusted_peer
        );

        let trusted_peer: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(is_https_request(trusted_peer, &headers, &trusted));
        assert_eq!(
            effective_client_ip(trusted_peer, &headers, &trusted),
            "203.0.113.9".parse::<IpAddr>().unwrap()
        );
    }
}
