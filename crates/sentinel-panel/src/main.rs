use anyhow::{anyhow, Context, Result};
use axum::body::Body;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use clap::{Parser, Subcommand, ValueEnum};
use rusqlite::{Connection, OptionalExtension};
use sentinel_core::panel_auth::{
    constant_time_eq, panel_body_sha256_hex, panel_signature_hex, PANEL_INGEST_METHOD,
    PANEL_INGEST_PATH,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::broadcast;
use tower_http::services::{ServeDir, ServeFile};
use tracing::{info, warn};

mod ai_bot;
mod ai_pi;
mod auth;
mod auth_handlers;
mod auth_repo;
mod auth_v2;
mod backup;
mod cve_v2;
mod fleet_v2;
mod http_security;
mod ingest;
mod intel_v2;
mod knowledge_v2;
mod liveness_v2;
mod notify_v2;
mod panel_contract;
mod policy_v2;
mod releases_v2;
mod report_v2;
mod repository;
mod stream;
mod timezone;
mod v2_api;
mod v2_repo;
mod zerogate_offline;
mod zerogate_v2;

use auth::*;
use auth_handlers::{
    audit_log_export, audit_log_list, auth_change_password, auth_init, auth_login, auth_logout,
    auth_me, auth_reauth, auth_recovery_codes_regenerate, auth_session_revoke, auth_sessions_list,
    auth_sessions_revoke_others, auth_status, auth_totp_disable, auth_totp_enable, auth_totp_setup,
    auth_totp_verify, request_id_from_headers, users_create, users_list, users_reset_totp,
    users_update,
};
use auth_repo::AuditLogEntry;
use auth_v2::{
    parse_trusted_proxies, CidrRule, DualRateLimiter, MasterKey, MasterKeyVault, PasswordHasher,
};
use http_security::{panel_csp_header, security_headers};
use ingest::ingest;
use panel_contract::*;
use stream::{stream, stream_ticket};
mod geoip;
use geoip::PanelGeoIpResolver;
const DEFAULT_MAX_BODY_BYTES: usize = 1024 * 1024;
const DEFAULT_PANEL_WRITE_BODY_BYTES: usize = 64 * 1024;
const DEFAULT_WEB_DIR: &str = "panel/web";
const STREAM_TICKET_TTL_SECONDS: i64 = 60;
const STREAM_HEARTBEAT_SECONDS: u64 = 30;
const STREAM_RETRY_SECONDS: u64 = 5;
const SUMMARY_CACHE_TTL_SECONDS: i64 = 5;
const MAX_SEARCH_QUERY_CHARS: usize = 96;

#[derive(Debug, Parser)]
#[command(name = "vps-sentinel-panel", version)]
struct Args {
    #[command(subcommand)]
    command: Option<PanelCommand>,

    #[arg(long, env = "PANEL_BIND", default_value = "127.0.0.1:8858")]
    bind: SocketAddr,

    #[arg(long, env = "PANEL_DATABASE_URL", default_value = "sqlite://panel.db")]
    database_url: String,

    #[arg(long, env = "PANEL_DB_BACKEND", value_enum, default_value = "sqlite")]
    database_backend: DatabaseBackend,

    #[arg(long, env = "PANEL_SHARED_SECRET")]
    shared_secret: Option<String>,

    #[arg(long, env = "PANEL_NODE_SECRETS")]
    node_secrets_json: Option<String>,

    #[arg(long, env = "PANEL_TOKEN")]
    panel_token: Option<String>,

    #[arg(long, env = "PANEL_LEGACY_TOKEN_ENABLED", default_value_t = false)]
    legacy_token_enabled: bool,

    #[arg(long, env = "PANEL_PUBLIC_ENABLED", default_value_t = false)]
    public_enabled: bool,

    #[arg(long, env = "PANEL_PUBLIC_PAGES", default_value = DEFAULT_PUBLIC_PAGES)]
    public_pages: String,

    #[arg(long, env = "PANEL_ADMIN_PATH")]
    admin_path: Option<String>,

    #[arg(long, env = "PANEL_WEB_DIR")]
    web_dir: Option<PathBuf>,

    #[arg(long, env = "PANEL_THEME", default_value = "default")]
    theme: String,

    #[arg(long, env = "PANEL_THEMES", default_value = DEFAULT_THEMES)]
    themes: String,

    #[arg(long, env = "PANEL_MAX_BODY_BYTES", default_value_t = DEFAULT_MAX_BODY_BYTES)]
    max_body_bytes: usize,

    #[arg(
        long,
        env = "PANEL_WRITE_MAX_BODY_BYTES",
        default_value_t = DEFAULT_PANEL_WRITE_BODY_BYTES
    )]
    panel_write_max_body_bytes: usize,

    #[arg(long, env = "PANEL_GEOIP_CITY_DB")]
    geoip_city_db: Option<PathBuf>,

    #[arg(long, env = "PANEL_GEOIP_ASN_DB")]
    geoip_asn_db: Option<PathBuf>,

    #[arg(long, env = "PANEL_AGENT_RELEASES_DIR")]
    agent_releases_dir: Option<PathBuf>,

    #[arg(long, env = "PANEL_MASTER_KEY")]
    master_key: Option<String>,

    #[arg(long, env = "PANEL_MASTER_KEY_FILE")]
    master_key_file: Option<PathBuf>,

    #[arg(long, env = "PANEL_TRUSTED_PROXIES")]
    trusted_proxies: Option<String>,

    #[arg(long, env = "PANEL_ALLOW_INSECURE_HTTP", default_value_t = false)]
    allow_insecure_http: bool,

    #[arg(long, env = "PANEL_TIMEZONE", default_value = timezone::DEFAULT_DISPLAY_TIMEZONE)]
    timezone: String,
}

#[derive(Debug, Subcommand)]
enum PanelCommand {
    /// Generate a single-use 15-minute initialization token for first-boot admin setup.
    InitToken,
    /// Emergency local recovery: disable TOTP and clear recovery codes for a user.
    ResetTotp {
        #[arg(long)]
        username: String,
    },
    /// Emergency local recovery: reset password (>= 12 chars) and revoke all active sessions for a user.
    ResetPassword {
        #[arg(long)]
        username: String,
        #[arg(long)]
        password: String,
    },
    /// Create a consistent online SQLite snapshot (with optional ChaCha20 encryption).
    Backup {
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value_t = false)]
        encrypted: bool,
    },
    /// Verify checksum/AEAD/integrity_check and restore SQLite from backup, staging previous DB.
    Restore {
        #[arg(long)]
        input: PathBuf,
    },
    /// Prune expired sessions, nonces, old heartbeats, and low-severity telemetry safely.
    Prune {
        #[arg(long, default_value_t = 30)]
        retention_days: i64,
    },
    /// Publish an agent ELF binary into the panel-hosted release repository for node upgrades.
    PublishAgent {
        #[arg(long)]
        binary: PathBuf,
        #[arg(long, default_value = env!("CARGO_PKG_VERSION"))]
        version: String,
        #[arg(long, default_value = "")]
        notes: String,
    },
    /// Issue a single-use 15-minute enrollment token from the local admin CLI (audited).
    IssueEnrollment {
        #[arg(long, default_value = "")]
        label: String,
        #[arg(long)]
        group_id: Option<String>,
    },
    /// Emergency local recovery: disable ZeroGate OIDC-only lock so local password login works again.
    ZerogateReset,
    /// Rotate the 32-byte MasterKey (DEK), re-encrypt all secret columns + SQLCipher DB, wrap with ZeroGate KMS, and wipe any local plaintext key.
    ZerogateRotateDek {
        #[arg(long)]
        recovery_key: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum DatabaseBackend {
    Sqlite,
}

#[derive(Clone)]
struct AppState {
    repo: Arc<Repository>,
    secrets: Arc<SecretResolver>,
    panel_token: Option<String>,
    legacy_token_enabled: bool,
    public_enabled: bool,
    public_pages: BTreeSet<String>,
    admin_path: String,
    theme: String,
    themes: Vec<PanelThemeOption>,
    max_body_bytes: usize,
    geoip: Arc<std::sync::RwLock<PanelGeoIpResolver>>,
    geoip_dir: PathBuf,
    database_url: String,
    master_key_file: Option<PathBuf>,
    geoip_city_db: Option<PathBuf>,
    geoip_asn_db: Option<PathBuf>,
    agent_releases_dir: PathBuf,
    events: broadcast::Sender<PanelStreamEvent>,
    stream_tickets: Arc<Mutex<BTreeMap<String, StreamTicket>>>,
    summary_cache: Arc<Mutex<BTreeMap<String, CachedSummary>>>,
    csp_header: HeaderValue,
    started_at: DateTime<Utc>,
    liveness_policy: Arc<std::sync::RwLock<liveness_v2::NodeLivenessPolicy>>,
    master_key: Arc<MasterKeyVault>,
    zerogate: Arc<zerogate_v2::ZeroGateRuntime>,
    password_hasher: PasswordHasher,
    rate_limiter: DualRateLimiter,
    trusted_proxies: Arc<Vec<CidrRule>>,
    allow_insecure_http: bool,
    default_timezone: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
enum PanelRole {
    Public = 0,
    Private = 1,
}

#[derive(Debug, Clone)]
struct StreamTicket {
    role: PanelRole,
    user_id: Option<String>,
    session_id: Option<String>,
    can_read_audit: bool,
    expires_at: i64,
}

#[derive(Debug, Clone)]
struct CachedSummary {
    value: Value,
    expires_at: i64,
}

#[derive(Debug, Clone, Serialize)]
struct PanelStreamEvent {
    #[serde(rename = "type")]
    kind: &'static str,
    role: PanelRole,
    datasets: Vec<&'static str>,
    server_time: DateTime<Utc>,
    retry_after_seconds: u64,
}

#[derive(Debug, Clone, Serialize)]
struct PanelThemeOption {
    id: String,
    label: String,
}

impl PanelStreamEvent {
    fn refresh(role: PanelRole) -> Self {
        Self::refresh_datasets(role, stream_refresh_datasets())
    }

    fn refresh_datasets(role: PanelRole, datasets: Vec<&'static str>) -> Self {
        Self {
            kind: "refresh",
            role,
            datasets,
            server_time: Utc::now(),
            retry_after_seconds: STREAM_RETRY_SECONDS,
        }
    }

    fn hello(role: PanelRole) -> Self {
        Self {
            kind: "hello",
            role,
            datasets: Vec::new(),
            server_time: Utc::now(),
            retry_after_seconds: STREAM_RETRY_SECONDS,
        }
    }
}

#[derive(Clone)]
struct Repository {
    connection: Arc<Mutex<Connection>>,
}

enum DbValue {
    Text(String),
    Integer(i64),
    NullText,
    NullInteger,
}

#[derive(Debug, Clone, Copy)]
struct PanelDataset {
    table: &'static str,
    order_column: &'static str,
    active_filter: Option<&'static str>,
    search_columns: &'static [&'static str],
    columns: &'static [&'static str],
}

#[derive(Debug, Deserialize)]
struct SettingsQuery {
    path: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PageQuery {
    from: Option<String>,
    to: Option<String>,
    q: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct DetailQuery {
    id: String,
}

#[derive(Debug, Deserialize)]
struct FindingReviewRequest {
    finding_id: String,
    verdict: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    reviewer: String,
}

#[derive(Debug, Deserialize)]
struct PanelReviewRequest {
    target_type: String,
    target_id: String,
    verdict: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    reviewer: String,
}

#[derive(Debug)]
struct PageRequest {
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
    query: Option<String>,
    limit: usize,
    offset: usize,
}

#[derive(Debug, Clone)]
struct SecretResolver {
    shared_secret: Option<String>,
    node_secrets: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct PanelEnvelope {
    schema_version: u16,
    message_id: String,
    sent_at: DateTime<Utc>,
    node: PanelNode,
    scan: Value,
    #[serde(default)]
    findings: Vec<PanelFinding>,
    #[serde(default)]
    incidents: Vec<PanelIncident>,
    #[serde(default)]
    baseline_drifts: Vec<PanelBaselineDrift>,
    #[serde(default)]
    active_blocks: Vec<PanelActiveBlock>,
    #[serde(default)]
    probe_sources: Vec<PanelProbeSource>,
}

#[derive(Debug, Deserialize)]
struct PanelTransportBody {
    encoding: String,
    payload: String,
}

#[derive(Debug, Deserialize)]
struct PanelNode {
    #[serde(default)]
    node_id: String,
    node_name: String,
    #[serde(default)]
    hostname: String,
    agent_version: String,
    privacy_mode: String,
    #[serde(default)]
    enabled_features: Vec<String>,
    #[serde(default)]
    storage: Option<Value>,
    #[serde(default)]
    metrics: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct PanelFinding {
    id: String,
    rule_id: String,
    title: String,
    severity: String,
    confidence: String,
    category: String,
    subject: String,
    timestamp: DateTime<Utc>,
    dedup_key: String,
    #[serde(default)]
    evidence: Vec<Value>,
    #[serde(default)]
    impact: Vec<String>,
    #[serde(default)]
    recommendations: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
struct PanelIncident {
    id: String,
    title: String,
    severity: String,
    score: u16,
    first_seen: DateTime<Utc>,
    last_seen: DateTime<Utc>,
    summary: String,
    #[serde(default)]
    correlation_key: String,
    #[serde(default)]
    subjects: Vec<String>,
    #[serde(default)]
    categories: Vec<String>,
    #[serde(default)]
    rules: Vec<String>,
    #[serde(default)]
    finding_ids: Vec<String>,
    #[serde(default)]
    timeline: Vec<Value>,
    #[serde(default)]
    attack_chain: Vec<Value>,
    #[serde(default)]
    correlation: Value,
}

#[derive(Debug, Deserialize)]
struct PanelBaselineDrift {
    finding_id: String,
    rule_id: String,
    #[serde(default)]
    category: String,
    severity: String,
    subject: String,
    timestamp: DateTime<Utc>,
    tier: String,
    score: Option<u16>,
    review_action: String,
    #[serde(default)]
    reasons: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct PanelActiveBlock {
    #[serde(default)]
    ip: String,
    rule_id: String,
    finding_id: String,
    reason: String,
    backend: String,
    blocked_at: DateTime<Utc>,
    expires_at: Option<DateTime<Utc>>,
    expired: bool,
    firewall_present: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct PanelProbeSource {
    source_ip: String,
    ip_version: String,
    network_prefix: String,
    country: String,
    asn: String,
    organization: String,
    first_seen: DateTime<Utc>,
    last_seen: DateTime<Utc>,
    seen_count: usize,
    #[serde(default)]
    categories: Vec<String>,
    #[serde(default)]
    rule_ids: Vec<String>,
    latest_reason: String,
    block_status: String,
    block_reason: String,
}

#[derive(Debug, Clone)]
struct PanelAttackFingerprintUpdate {
    id: String,
    kind: String,
    title: String,
    first_seen_at: DateTime<Utc>,
    last_seen_at: DateTime<Utc>,
    seen_count: i64,
    node_name: String,
    source_ip: String,
    source_count: i64,
    rule_id: String,
    category: String,
    score: i64,
    confidence: i64,
    verdict: String,
    summary: String,
}

#[derive(Debug, Clone)]
struct FindingReview {
    finding_id: String,
    verdict: String,
    note: String,
    reviewer: String,
    reviewed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReviewTargetType {
    Finding,
    Incident,
    BaselineDrift,
}

#[derive(Debug, Clone)]
struct PanelReview {
    target_type: ReviewTargetType,
    target_id: String,
    review_signature: String,
    verdict: String,
    note: String,
    reviewer: String,
    reviewed_at: DateTime<Utc>,
}

impl PanelReview {
    fn response_review(&self) -> Value {
        json!({
            "target_type": self.target_type.as_str(),
            "target_id": &self.target_id,
            "review_signature": &self.review_signature,
            "verdict": &self.verdict,
            "note": &self.note,
            "reviewer": &self.reviewer,
            "reviewed_at": self.reviewed_at.to_rfc3339(),
        })
    }
}

#[derive(Debug, Serialize)]
struct ApiError {
    error: String,
    detail: String,
}

impl TryFrom<FindingReviewRequest> for FindingReview {
    type Error = PanelApiError;

    fn try_from(value: FindingReviewRequest) -> Result<Self, Self::Error> {
        let finding_id = value.finding_id.trim();
        if finding_id.is_empty() || finding_id.len() > 191 {
            return Err(PanelApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_finding_id",
            ));
        }
        let verdict = normalize_review_verdict(&value.verdict)?;
        Ok(Self {
            finding_id: finding_id.to_string(),
            verdict,
            note: value.note.trim().chars().take(1000).collect(),
            reviewer: value.reviewer.trim().chars().take(128).collect::<String>(),
            reviewed_at: Utc::now(),
        })
    }
}

impl TryFrom<PanelReviewRequest> for PanelReview {
    type Error = PanelApiError;

    fn try_from(value: PanelReviewRequest) -> Result<Self, Self::Error> {
        let target_type = ReviewTargetType::try_from(value.target_type.as_str())?;
        let target_id = value.target_id.trim();
        if target_id.is_empty() || target_id.len() > 191 {
            return Err(PanelApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_review_target_id",
            ));
        }
        let verdict = normalize_review_verdict(&value.verdict)?;
        Ok(Self {
            target_type,
            target_id: target_id.to_string(),
            review_signature: String::new(),
            verdict,
            note: value.note.trim().chars().take(1000).collect(),
            reviewer: value.reviewer.trim().chars().take(128).collect::<String>(),
            reviewed_at: Utc::now(),
        })
    }
}

impl std::str::FromStr for ReviewTargetType {
    type Err = PanelApiError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "finding" | "findings" => Ok(Self::Finding),
            "incident" | "incidents" => Ok(Self::Incident),
            "baseline_drift" | "baseline_drifts" | "baseline" | "drift" => Ok(Self::BaselineDrift),
            _ => Err(PanelApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_review_target_type",
            )),
        }
    }
}

impl TryFrom<&str> for ReviewTargetType {
    type Error = PanelApiError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl ReviewTargetType {
    fn as_str(self) -> &'static str {
        match self {
            Self::Finding => "finding",
            Self::Incident => "incident",
            Self::BaselineDrift => "baseline_drift",
        }
    }

    fn table(self) -> &'static str {
        match self {
            Self::Finding => "findings",
            Self::Incident => "incidents",
            Self::BaselineDrift => "baseline_drifts",
        }
    }

    fn id_column(self) -> &'static str {
        "id"
    }

    fn not_found_error(self) -> &'static str {
        match self {
            Self::Finding => "finding_not_found",
            Self::Incident => "incident_not_found",
            Self::BaselineDrift => "baseline_drift_not_found",
        }
    }
}

fn normalize_review_verdict(value: &str) -> Result<String, PanelApiError> {
    let verdict = value.trim();
    if !matches!(verdict, "false_positive" | "confirmed" | "needs_review") {
        return Err(PanelApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_review_verdict",
        ));
    }
    Ok(verdict.to_string())
}

fn panel_write_body_limit(max_body_bytes: usize, configured_write_bytes: usize) -> usize {
    let write_bytes = if configured_write_bytes == 0 {
        DEFAULT_PANEL_WRITE_BODY_BYTES
    } else {
        configured_write_bytes
    };
    write_bytes.min(max_body_bytes.max(1))
}

fn panel_worker_threads() -> usize {
    std::env::var("PANEL_WORKER_THREADS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|n| n.clamp(1, 8))
        .unwrap_or(2)
}

fn main() -> Result<()> {
    // Tune Linux glibc allocator BEFORE spawning Tokio worker threads so per-thread
    // arenas and mmap thresholds stay bounded for small steady-state RSS.
    sentinel_core::mem_tune::configure_low_memory_allocator();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(panel_worker_threads())
        .max_blocking_threads(4)
        .thread_keep_alive(Duration::from_secs(15))
        .enable_all()
        .build()
        .context("build panel tokio runtime")?;
    runtime.block_on(async_main())
}

async fn async_main() -> Result<()> {
    let args = Args::parse();
    tracing_subscriber::fmt().with_target(false).init();

    // Handle CLI commands that do not open the database before anything else
    if let Some(PanelCommand::ZerogateReset) = args.command.as_ref() {
        let rt = zerogate_v2::ZeroGateRuntime::load(&args.database_url);
        let mut cfg = rt.config();
        cfg.oidc_only = false;
        cfg.oidc_enabled = false;
        rt.save_config(cfg)?;
        println!("ZeroGate OIDC-only lock disabled; local password login is now restored.");
        return Ok(());
    }
    if let Some(PanelCommand::ZerogateRotateDek { recovery_key }) = args.command.as_ref() {
        zerogate_v2::rotate_dek_offline_for_cli(
            &args.database_url,
            args.master_key.as_deref(),
            args.master_key_file.as_deref(),
            recovery_key.as_deref(),
        )
        .await?;
        return Ok(());
    }

    let zerogate = Arc::new(zerogate_v2::ZeroGateRuntime::load(&args.database_url));

    if let Some(command) = args.command {
        // Resolve optional MasterKey for SQLCipher-encrypted CLI operations (backup/restore/admin)
        let cli_master_key: Option<MasterKey> = if zerogate.config().kms_enabled {
            args.master_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .and_then(|s| MasterKey::parse(s).ok())
                .or_else(|| {
                    args.master_key_file
                        .as_deref()
                        .and_then(|p| fs::read_to_string(p).ok())
                        .and_then(|raw| MasterKey::parse(raw.trim()).ok())
                })
        } else {
            MasterKey::load_or_create(
                args.master_key.as_deref(),
                args.master_key_file.as_deref(),
                &args.database_url,
            )
            .ok()
        };

        if let PanelCommand::Restore { input } = command {
            let preserved =
                backup::restore_sqlite(&args.database_url, cli_master_key.as_ref(), &input)?;
            println!("restored_from={}", input.display());
            println!("previous_db_staged={}", preserved.display());
            return Ok(());
        }

        let repo = Repository::connect_with_key(
            args.database_backend,
            &args.database_url,
            cli_master_key.as_ref(),
        )
        .await?;
        repo.init_schema().await?;

        match command {
            PanelCommand::InitToken => {
                let (token, expires_at) = repo
                    .create_init_token()
                    .await
                    .map_err(|err| anyhow!("failed to create init token: {}", err.detail))?;
                println!("LiteGuard 一次性初始化凭据（15 分钟内有效，仅可使用一次）：");
                println!("INIT_TOKEN={token}");
                println!("EXPIRES_AT={}", expires_at.to_rfc3339());
                return Ok(());
            }
            PanelCommand::ResetTotp { username } => {
                let norm = username.trim().to_ascii_lowercase();
                if norm.is_empty() {
                    return Err(anyhow!("--username cannot be empty"));
                }
                let user_id = repo
                    .emergency_reset_totp_by_username(&norm)
                    .await
                    .map_err(|err| anyhow!("failed to reset TOTP: {}", err.detail))?;
                println!("已重置用户 {norm} (id={user_id}) 的 TOTP 与恢复码，并注销全部活跃会话。现在可直接用密码登录并重新绑定验证器。");
                return Ok(());
            }
            PanelCommand::ResetPassword { username, password } => {
                let norm = username.trim().to_ascii_lowercase();
                if norm.is_empty() {
                    return Err(anyhow!("--username cannot be empty"));
                }
                auth_v2::validate_password(&password)
                    .map_err(|err| anyhow!("password policy rejected: {}", err.detail))?;
                let hash = PasswordHasher::new()
                    .hash_password(password)
                    .await
                    .map_err(|err| anyhow!("failed to hash password: {}", err.detail))?;
                let user_id = repo
                    .emergency_reset_password_by_username(&norm, &hash)
                    .await
                    .map_err(|err| anyhow!("failed to reset password: {}", err.detail))?;
                println!("已重置用户 {norm} (id={user_id}) 的登录密码，并注销全部活跃会话。");
                return Ok(());
            }
            PanelCommand::Backup { output, encrypted } => {
                let key = if encrypted {
                    cli_master_key.or_else(|| {
                        MasterKey::load_or_create(
                            args.master_key.as_deref(),
                            args.master_key_file.as_deref(),
                            &args.database_url,
                        )
                        .ok()
                    })
                } else {
                    None
                };
                let report =
                    backup::backup_sqlite(&repo, &args.database_url, key.as_ref(), &output).await?;
                println!("backup_output={}", report.output_path.display());
                println!("backup_bytes={}", report.bytes);
                println!("backup_encrypted={}", report.encrypted);
                println!("backup_sha256={}", report.sha256);
                return Ok(());
            }
            PanelCommand::Restore { .. }
            | PanelCommand::ZerogateReset
            | PanelCommand::ZerogateRotateDek { .. } => unreachable!(),
            PanelCommand::Prune { retention_days } => {
                let conn = repo
                    .connection
                    .lock()
                    .map_err(|err| anyhow!("sqlite lock poisoned: {err}"))?;
                let report = backup::prune_panel_retention(&conn, retention_days)?;
                println!("sessions_deleted={}", report.sessions_deleted);
                println!("nonces_deleted={}", report.nonces_deleted);
                println!("jobs_deleted={}", report.jobs_deleted);
                println!("heartbeats_deleted={}", report.heartbeats_deleted);
                println!("findings_deleted={}", report.findings_deleted);
                return Ok(());
            }
            PanelCommand::PublishAgent {
                binary,
                version,
                notes,
            } => {
                let releases_dir = args
                    .agent_releases_dir
                    .clone()
                    .unwrap_or_else(|| releases_v2::default_agent_releases_dir(&args.database_url));
                let bytes = fs::read(&binary)
                    .with_context(|| format!("read agent binary: {}", binary.display()))?;
                let rec = releases_v2::publish_agent_release_bytes(
                    &repo,
                    &releases_dir,
                    &bytes,
                    &version,
                    "auto",
                    &notes,
                    "cli",
                )
                .map_err(|(_, _, msg)| anyhow!("publish agent failed: {msg}"))?;
                println!("release_id={}", rec.id);
                println!("os={}", rec.os);
                println!("arch={}", rec.arch);
                println!("version={}", rec.version);
                println!("sha256={}", rec.sha256);
                println!("size_bytes={}", rec.size_bytes);
                println!("file={}", releases_dir.join(&rec.filename).display());
                return Ok(());
            }
            PanelCommand::IssueEnrollment { label, group_id } => {
                let issued = fleet_v2::issue_enrollment_for_cli(
                    &repo,
                    &label,
                    group_id.as_deref(),
                )
                .await
                .map_err(|msg| anyhow!("issue enrollment failed: {msg}"))?;
                println!("enrollment_id={}", issued.id);
                println!("enrollment_token={}", issued.raw_token);
                println!("label={}", issued.label);
                println!("expires_at={}", issued.expires_at);
                return Ok(());
            }
        }
    }

    let web_dir = args
        .web_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_WEB_DIR));
    let secrets = SecretResolver::new(args.shared_secret, args.node_secrets_json)?;
    let panel_token = args
        .panel_token
        .as_deref()
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .map(str::to_string);
    let public_pages = parse_public_pages(&args.public_pages);
    let master_key = zerogate
        .bootstrap_master_key_vault(
            args.master_key.as_deref(),
            args.master_key_file.as_deref(),
            &args.database_url,
        )
        .await?;

    // True sealed boot: when KMS is sealed, DO NOT open or decrypt panel.db on disk until unseal!
    let (repo, liveness_policy) = if master_key.is_sealed() {
        let placeholder = Repository::sealed_placeholder()?;
        (placeholder, liveness_v2::NodeLivenessPolicy::default())
    } else {
        let boot_key = master_key.export_master_key().ok();
        let repo = Repository::connect_with_key(
            args.database_backend,
            &args.database_url,
            boot_key.as_ref(),
        )
        .await?;
        repo.init_schema().await?;
        if zerogate.config().kms_enabled {
            let _ = zerogate_v2::wipe_local_plaintext_master_keys(
                &args.database_url,
                args.master_key_file.as_deref(),
            );
        }
        let policy = {
            let conn = repo
                .connection
                .lock()
                .map_err(|_| anyhow!("failed locking sqlite connection during boot"))?;
            let _ = liveness_v2::ensure_liveness_table(&conn);
            let _ = intel_v2::ensure_default_upstream_feeds_seeded(&conn);
            liveness_v2::load_liveness_policy(&conn)
        };
        (repo, policy)
    };

    let trusted_proxies = parse_trusted_proxies(args.trusted_proxies.as_deref())?;
    if !args.allow_insecure_http && trusted_proxies.is_empty() {
        warn!("HTTPS enforcement is enabled for browser auth (PANEL_TRUSTED_PROXIES is empty and PANEL_ALLOW_INSECURE_HTTP=false); configure TLS reverse proxy + PANEL_TRUSTED_PROXIES for login");
    }
    let (events, _) = broadcast::channel(128);
    let csp_header = panel_csp_header(&web_dir);
    let agent_releases_dir = args
        .agent_releases_dir
        .clone()
        .unwrap_or_else(|| releases_v2::default_agent_releases_dir(&args.database_url));
    let _ = fs::create_dir_all(&agent_releases_dir);
    let geoip_dir = geoip::default_geoip_dir(&args.database_url);
    let geoip = PanelGeoIpResolver::open_with_autodiscover(
        &args.database_url,
        args.geoip_city_db.as_deref(),
        args.geoip_asn_db.as_deref(),
    )
    .context("failed to initialize panel GeoIP resolver")?;
    let admin_path = match args
        .admin_path
        .as_deref()
        .filter(|value| !value.trim().is_empty())
    {
        Some(path) => normalize_panel_path(path),
        None => {
            let generated = random_panel_admin_path();
            warn!(
                "PANEL_ADMIN_PATH is not set; generated a temporary management path: {}",
                generated
            );
            generated
        }
    };
    let themes = parse_panel_themes(&args.themes);
    let default_timezone = timezone::normalize_timezone(&args.timezone)
        .map_err(|msg| anyhow!("invalid PANEL_TIMEZONE / --timezone: {msg}"))?;
    let state = AppState {
        repo: Arc::new(repo),
        secrets: Arc::new(secrets),
        panel_token,
        legacy_token_enabled: args.legacy_token_enabled,
        public_enabled: args.public_enabled,
        public_pages,
        admin_path,
        theme: args.theme,
        themes,
        max_body_bytes: args.max_body_bytes,
        geoip: Arc::new(std::sync::RwLock::new(geoip)),
        geoip_dir,
        database_url: args.database_url.clone(),
        master_key_file: args.master_key_file.clone(),
        geoip_city_db: args.geoip_city_db.clone(),
        geoip_asn_db: args.geoip_asn_db.clone(),
        agent_releases_dir,
        events,
        stream_tickets: Arc::new(Mutex::new(BTreeMap::new())),
        summary_cache: Arc::new(Mutex::new(BTreeMap::new())),
        csp_header,
        started_at: Utc::now(),
        liveness_policy: Arc::new(std::sync::RwLock::new(liveness_policy)),
        master_key: Arc::new(master_key),
        zerogate,
        password_hasher: PasswordHasher::new(),
        rate_limiter: DualRateLimiter::default(),
        trusted_proxies: Arc::new(trusted_proxies),
        allow_insecure_http: args.allow_insecure_http,
        default_timezone,
    };
    let write_body_limit =
        panel_write_body_limit(args.max_body_bytes, args.panel_write_max_body_bytes);
    notify_v2::spawn_notification_worker(state.clone());
    ai_bot::spawn_butler_patrol_scheduler(state.clone());
    spawn_memory_and_retention_housekeeper(state.clone());
    zerogate_v2::spawn_zerogate_kms_heartbeat(state.clone());
    zerogate_offline::spawn_offline_sync(state.clone());
    liveness_v2::spawn_node_liveness_monitor(state.clone());
    cve_v2::spawn_upstream_intel_and_cve_scheduler(state.clone());
    let app = build_router(state, &web_dir, write_body_limit, args.max_body_bytes);
    info!(bind = %args.bind, "LiteGuard panel started");
    let listener = tokio::net::TcpListener::bind(args.bind).await?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}

/// Periodic low-impact memory & telemetry housekeeper:
/// - Every 5 minutes: shrinks SQLite's page cache and trims freed Linux heap arenas back to the OS.
/// - Every 6 hours (plus once 5 min after boot): if auto-retention is enabled, runs configurable
///   rolling cleanup of expired heartbeats, resolved/low historical alerts, completed commands,
///   historical AI reports, and expired audit logs (while preserving all open high/critical alerts,
///   pending proposals, security memories, suppression rules, and user accounts).
fn spawn_memory_and_retention_housekeeper(state: AppState) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(300));
        ticker.tick().await; // skip immediate boot tick
        let mut tick_count: u64 = 0;
        loop {
            ticker.tick().await;
            if state.master_key.is_sealed() {
                continue;
            }
            tick_count = tick_count.wrapping_add(1);
            let run_retention = tick_count == 1 || tick_count % 72 == 0; // boot+5m, then every 6h
            let mut deleted_any = false;
            if let Ok(conn) = state.repo.connection.lock() {
                if run_retention {
                    let policy = backup::load_retention_policy(&conn);
                    if policy.auto_enabled {
                        match backup::run_panel_retention_cleanup(&conn, &policy, "auto", false) {
                            Ok(report) => {
                                if report.total_deleted > 0 || report.vacuumed {
                                    deleted_any = report.total_deleted > 0;
                                    info!(
                                        total_deleted = report.total_deleted,
                                        heartbeats = report.heartbeats_deleted,
                                        findings = report.findings_deleted,
                                        commands = report.commands_deleted,
                                        ai_records = report.ai_records_deleted,
                                        audit_logs = report.audit_logs_deleted,
                                        vacuumed = report.vacuumed,
                                        "panel retention housekeeper completed"
                                    );
                                }
                            }
                            Err(err) => {
                                warn!(error = %err, "panel retention housekeeper failed");
                            }
                        }
                    }
                }
                let _ = conn.execute_batch("PRAGMA shrink_memory;");
            }
            if deleted_any {
                invalidate_summary_cache(&state);
            }
            sentinel_core::mem_tune::trim_heap_to_os();
        }
    });
}

fn build_router(
    state: AppState,
    web_dir: &Path,
    write_body_limit: usize,
    max_body_bytes: usize,
) -> Router {
    let index_file = web_dir.join("index.html");
    Router::new()
        .route("/api/v2/auth/status", get(auth_status))
        .route(
            "/api/v2/auth/offline/challenge",
            post(zerogate_offline::auth_offline_challenge)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/auth/offline/submit",
            post(zerogate_offline::auth_offline_submit)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/auth/offline/status",
            get(zerogate_offline::auth_offline_status),
        )
        .route(
            "/api/v2/auth/offline/verify",
            post(zerogate_offline::auth_offline_verify)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route("/api/v2/auth/oidc/login", get(zerogate_v2::auth_oidc_login))
        .route(
            "/api/v2/auth/oidc/callback",
            get(zerogate_v2::auth_oidc_callback),
        )
        .route(
            "/api/v2/zerogate/config",
            get(zerogate_v2::zerogate_config_get)
                .put(zerogate_v2::zerogate_config_update)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/zerogate/test",
            post(zerogate_v2::zerogate_test_connection)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route("/api/v2/zerogate/kms/status", get(zerogate_v2::zerogate_kms_status))
        .route(
            "/api/v2/zerogate/kms/enable",
            post(zerogate_v2::zerogate_kms_enable)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/zerogate/kms/unseal",
            post(zerogate_v2::zerogate_kms_unseal)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/zerogate/kms/recover",
            post(zerogate_v2::zerogate_kms_recover)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/zerogate/kms/seal",
            post(zerogate_v2::zerogate_kms_seal)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/zerogate/kms/rotate-dek",
            post(zerogate_v2::zerogate_kms_rotate_dek)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/zerogate/approvals/request",
            post(zerogate_v2::zerogate_approval_request)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/zerogate/approvals/:id/wait",
            get(zerogate_v2::zerogate_approval_wait),
        )
        .route(
            "/api/v2/zerogate/approvals/:id/cancel",
            post(zerogate_v2::zerogate_approval_cancel)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/auth/init",
            post(auth_init).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/auth/login",
            post(auth_login).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/auth/totp/verify",
            post(auth_totp_verify).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/auth/logout",
            post(auth_logout).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/auth/reauth",
            post(auth_reauth).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route("/api/v2/auth/me", get(auth_me))
        .route(
            "/api/v2/auth/password",
            post(auth_change_password).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/auth/totp/setup",
            post(auth_totp_setup).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/auth/totp/enable",
            post(auth_totp_enable).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/auth/totp/disable",
            post(auth_totp_disable).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/auth/totp/recovery-codes",
            post(auth_recovery_codes_regenerate).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route("/api/v2/auth/sessions", get(auth_sessions_list))
        .route(
            "/api/v2/auth/sessions/revoke-others",
            post(auth_sessions_revoke_others).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route("/api/v2/auth/sessions/:id", delete(auth_session_revoke))
        .route(
            "/api/v2/users",
            get(users_list)
                .post(users_create)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/users/:id",
            patch(users_update).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/users/:id/reset-totp",
            post(users_reset_totp).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route("/api/v2/audit", get(audit_log_list))
        .route("/api/v2/audit/export", get(audit_log_export))
        .route("/api/v2/healthz", get(v2_api::healthz))
        .route("/api/v2/overview", get(v2_api::overview_v2))
        .route("/api/v2/nodes", get(v2_api::nodes_v2_list))
        .route(
            "/api/v2/nodes/:id",
            get(v2_api::node_v2_detail)
                .patch(v2_api::node_v2_update)
                .delete(v2_api::node_v2_delete)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/nodes/:id/decommission",
            post(v2_api::node_v2_decommission).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route("/api/v2/nodes/:id/processes", get(report_v2::node_processes_v2))
        .route(
            "/api/v2/nodes/:id/processes/refresh",
            post(report_v2::node_processes_refresh_v2).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/nodes/:id/processes/kill",
            post(report_v2::node_process_kill_v2).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/nodes/:id/ssh-rescue/add-key",
            post(policy_v2::node_ssh_rescue_add_key).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/nodes/:id/ssh-rescue/temp-password",
            post(policy_v2::node_ssh_rescue_temp_password)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/nodes/:id/ssh-rescue/revoke",
            post(policy_v2::node_ssh_rescue_revoke).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/groups",
            get(v2_api::groups_v2_list)
                .post(v2_api::groups_v2_create)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route("/api/v2/events", get(v2_api::events_v2_list))
        .route("/api/v2/events/groups", get(v2_api::events_v2_groups))
        .route(
            "/api/v2/events/triage-group",
            post(v2_api::events_v2_triage_group).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/events/triage-bulk",
            post(v2_api::events_v2_triage_bulk).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/events/suppressions",
            get(v2_api::events_v2_suppressions_list),
        )
        .route(
            "/api/v2/events/suppressions/:id",
            delete(v2_api::events_v2_suppression_delete)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route("/api/v2/events/export", get(v2_api::events_v2_export))
        .route("/api/v2/events/:id", get(v2_api::event_v2_detail))
        .route(
            "/api/v2/events/:id/review",
            post(v2_api::event_v2_review).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route("/api/v2/bans", get(v2_api::bans_v2_list))
        .route(
            "/api/v2/whitelist",
            get(v2_api::whitelist_v2_list)
                .post(v2_api::whitelist_v2_create)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/whitelist/:id",
            delete(v2_api::whitelist_v2_delete).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route("/api/v2/host/summary", get(v2_api::host_v2_summary))
        .route("/api/v2/checks", get(v2_api::checks_v2_list))
        .route(
            "/api/v2/network/inventory",
            get(report_v2::network_inventory_v2),
        )
        .route(
            "/api/v2/network/geoip/status",
            get(report_v2::network_geoip_status_v2),
        )
        .route(
            "/api/v2/network/geoip/enrich",
            post(report_v2::network_geoip_enrich_v2).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/network/geoip/sync-mmdb",
            post(report_v2::network_geoip_sync_mmdb_v2)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route("/api/v2/report/summary", get(report_v2::report_summary_v2))
        .route("/api/v2/report/export", get(report_v2::report_export_v2))
        .route("/api/v2/system/health", get(v2_api::system_health_v2))
        .route(
            "/api/v2/system/settings",
            get(v2_api::system_settings_get)
                .put(v2_api::system_settings_update)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/system/retention",
            get(v2_api::system_retention_get)
                .put(v2_api::system_retention_update)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/system/retention/run",
            post(v2_api::system_retention_run).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/system/liveness",
            get(liveness_v2::system_liveness_get)
                .put(liveness_v2::system_liveness_update)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/enrollments",
            get(fleet_v2::enrollments_list)
                .post(fleet_v2::enrollments_create)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/enrollments/:id",
            delete(fleet_v2::enrollments_delete).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/agent/enroll",
            post(fleet_v2::agent_enroll).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/agent/heartbeat",
            post(fleet_v2::agent_heartbeat).layer(DefaultBodyLimit::max(512 * 1024)),
        )
        .route(
            "/api/v2/agent/events",
            post(fleet_v2::agent_events).layer(DefaultBodyLimit::max(512 * 1024)),
        )
        .route(
            "/api/v2/nodes/:id/rotate-key",
            post(fleet_v2::node_rotate_key).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/nodes/:id/revoke",
            post(fleet_v2::node_revoke).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/notification-channels",
            get(notify_v2::channels_list)
                .post(notify_v2::channels_create)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/notification-channels/:id",
            patch(notify_v2::channels_update)
                .delete(notify_v2::channels_delete)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/notification-channels/:id/test",
            post(notify_v2::channels_test).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/notification-jobs",
            get(notify_v2::notification_jobs_list),
        )
        .route(
            "/api/v2/policies",
            get(policy_v2::policies_list)
                .post(policy_v2::policies_create)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/policies/:id/publish",
            post(policy_v2::policies_publish).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/policies/:id/diff",
            get(policy_v2::policy_version_diff),
        )
        .route("/api/v2/agent/policy", get(policy_v2::agent_policy_get))
        .route(
            "/api/v2/agent/policy/result",
            post(policy_v2::agent_policy_result).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/agent/knowledge-pack",
            get(knowledge_v2::agent_knowledge_pack_sync)
                .post(knowledge_v2::agent_knowledge_pack_sync)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/agent/threat-intel",
            post(intel_v2::agent_threat_intel_sync)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/knowledge/overview",
            get(knowledge_v2::knowledge_overview_get),
        )
        .route(
            "/api/v2/knowledge/settings",
            axum::routing::put(knowledge_v2::knowledge_settings_update)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/knowledge/rules",
            post(knowledge_v2::knowledge_rule_create).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/knowledge/rules/:id",
            patch(knowledge_v2::knowledge_rule_patch)
                .delete(knowledge_v2::knowledge_rule_delete)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/knowledge/correct",
            post(knowledge_v2::knowledge_human_correct)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/knowledge/quarantine/restore",
            post(knowledge_v2::knowledge_quarantine_restore)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/knowledge/offline-sweep",
            post(knowledge_v2::knowledge_offline_sweep_trigger)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/knowledge/feeds",
            post(knowledge_v2::knowledge_feed_create).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/knowledge/feeds/:id",
            delete(knowledge_v2::knowledge_feed_delete)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/knowledge/feeds/:id/sync",
            post(knowledge_v2::knowledge_feed_sync).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/commands",
            get(policy_v2::commands_list)
                .post(policy_v2::commands_create)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route("/api/v2/commands/:id", get(policy_v2::command_detail))
        .route(
            "/api/v2/commands/:id/cancel",
            post(policy_v2::command_cancel).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/agent/commands/poll",
            post(policy_v2::agent_commands_poll).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/agent/commands/:id/result",
            post(policy_v2::agent_command_result).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/releases/agents",
            get(releases_v2::releases_list)
                .post(releases_v2::releases_upload)
                .layer(DefaultBodyLimit::max(releases_v2::MAX_AGENT_RELEASE_BYTES)),
        )
        .route(
            "/api/v2/releases/agents/:id",
            delete(releases_v2::releases_delete).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/agent/releases/:os/:arch/manifest",
            get(releases_v2::agent_release_manifest),
        )
        .route(
            "/api/v2/agent/releases/:os/:arch/download",
            get(releases_v2::agent_release_download),
        )
        .route(
            "/api/v2/agent/bootstrap.sh",
            get(releases_v2::agent_bootstrap_script),
        )
        .route(
            "/api/v2/agent/uninstall.sh",
            get(releases_v2::agent_uninstall_script),
        )
        .route("/api/v2/intel/summary", get(intel_v2::intel_summary))
        .route(
            "/api/v2/intel/feeds",
            get(intel_v2::intel_feeds_list)
                .post(intel_v2::intel_feeds_create)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/intel/feeds/:id",
            delete(intel_v2::intel_feeds_delete).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/intel/feeds/:id/sync",
            post(intel_v2::intel_feeds_sync).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/intel/sync-all",
            post(intel_v2::intel_feeds_sync_all).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route("/api/v2/intel/lookup", get(intel_v2::intel_lookup))
        .route("/api/v2/cve/summary", get(cve_v2::cve_summary))
        .route("/api/v2/cve/list", get(cve_v2::cve_list))
        .route(
            "/api/v2/cve/sync",
            post(cve_v2::cve_sync_trigger).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/cve/patch",
            post(cve_v2::cve_patch_packages).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/cve/auto-patch-l1",
            post(cve_v2::cve_auto_patch_l1_trigger).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/intel/ai-refresh",
            post(ai_bot::intel_ai_refresh).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route("/api/v2/mesh/summary", get(ai_pi::mesh_summary))
        .route(
            "/api/v2/mesh/ai-audit",
            post(ai_bot::mesh_ai_audit).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/ai/providers",
            get(ai_pi::ai_providers_list)
                .post(ai_pi::ai_providers_create)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/ai/providers/models",
            post(ai_pi::ai_providers_probe_models).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/ai/providers/:id",
            axum::routing::put(ai_pi::ai_providers_update)
                .patch(ai_pi::ai_providers_update)
                .delete(ai_pi::ai_providers_delete)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/ai/providers/:id/default",
            post(ai_pi::ai_providers_set_default).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/ai/providers/:id/test",
            post(ai_pi::ai_providers_test).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/ai/providers/:id/reset-health",
            post(ai_pi::ai_providers_reset_health).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/ai/analyze-event",
            post(ai_pi::ai_analyze_event).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/ai/analyze-fleet",
            post(ai_pi::ai_analyze_fleet).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/ai/recommend-policy",
            post(ai_pi::ai_recommend_policy).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/ai/execute-action",
            post(ai_pi::ai_execute_action).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/ai/ask",
            post(ai_pi::ai_copilot_ask).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/ai/batch-review",
            post(ai_pi::ai_batch_review_events).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route("/api/v2/ai/analyses", get(ai_pi::ai_analyses_list))
        .route(
            "/api/v2/ai/bot/sessions",
            get(ai_bot::bot_sessions_list)
                .post(ai_bot::bot_sessions_create)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/ai/bot/sessions/:id",
            delete(ai_bot::bot_sessions_delete).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/ai/bot/sessions/:id/messages",
            get(ai_bot::bot_session_messages),
        )
        .route(
            "/api/v2/ai/bot/sessions/:id/chat",
            post(ai_bot::bot_session_chat).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route("/api/v2/ai/bot/proposals", get(ai_bot::bot_proposals_list))
        .route(
            "/api/v2/ai/bot/proposals/batch-approve",
            post(ai_bot::bot_proposals_batch_approve)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/ai/bot/proposals/:id/approve",
            post(ai_bot::bot_proposal_approve).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/ai/bot/proposals/:id/reject",
            post(ai_bot::bot_proposal_reject).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/ai/bot/memories",
            get(ai_bot::bot_memories_list)
                .post(ai_bot::bot_memories_create)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/ai/bot/memories/:id",
            delete(ai_bot::bot_memories_delete).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/ai/bot/patrol/settings",
            get(ai_bot::bot_patrol_settings_get)
                .put(ai_bot::bot_patrol_settings_update)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/ai/bot/patrol/run",
            post(ai_bot::bot_patrol_run).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v2/system/maintenance",
            get(ai_bot::maintenance_mode_get)
                .put(ai_bot::maintenance_mode_update)
                .layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route("/api/v1/settings", get(settings))
        .route("/api/v1/dictionaries", get(dictionaries))
        .route("/api/v1/stream-ticket", get(stream_ticket))
        .route("/api/v1/stream", get(stream))
        .route("/api/v1/summary", get(summary))
        .route("/api/v1/trends", get(trends))
        .route("/api/v1/nodes", get(nodes))
        .route("/api/v1/findings", get(findings))
        .route("/api/v1/finding", get(finding_detail))
        .route(
            "/api/v1/finding-review",
            post(finding_review).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route(
            "/api/v1/review",
            post(panel_review).layer(DefaultBodyLimit::max(write_body_limit)),
        )
        .route("/api/v1/incidents", get(incidents))
        .route("/api/v1/incident", get(incident_detail))
        .route("/api/v1/baseline-drifts", get(baseline_drifts))
        .route("/api/v1/active-blocks", get(active_blocks))
        .route("/api/v1/attack-fingerprints", get(attack_fingerprints))
        .route("/api/v1/probe-sources", get(probe_sources))
        .route("/api/v1/audit-logs", get(audit_logs))
        .route("/api/v1/ingest", post(ingest))
        .fallback_service(ServeDir::new(web_dir).fallback(ServeFile::new(index_file)))
        .layer(DefaultBodyLimit::max(max_body_bytes))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_headers,
        ))
        .with_state(state)
}

async fn settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<SettingsQuery>,
) -> Json<Value> {
    let zg = state.zerogate.config();
    let vault = state.master_key.status();
    let pending_unseal = state.zerogate.pending_unseal();
    let public_pages = state.public_pages.iter().cloned().collect::<Vec<_>>();
    let management_route = request_path_matches_admin(&state.admin_path, query.path.as_deref());
    let auth_required = management_route || !panel_public_access_enabled(&state);

    let (auth, initialized, display_timezone) = if vault.sealed {
        (None, true, state.default_timezone.clone())
    } else {
        let auth = resolve_auth_context(&state, &headers).await.ok();
        let initialized = state.repo.count_users().await.unwrap_or(0) > 0;
        let display_timezone = state
            .repo
            .get_display_timezone(&state.default_timezone)
            .await
            .unwrap_or_else(|_| state.default_timezone.clone());
        (auth, initialized, display_timezone)
    };

    let role = auth.as_ref().map(auth_v2::AuthContext::panel_role);
    let is_authenticated = matches!(
        auth,
        Some(auth_v2::AuthContext::Session { .. } | auth_v2::AuthContext::LegacyToken)
    );
    let can_see_admin_path = matches!(
        &auth,
        Some(auth_v2::AuthContext::Session { user, .. }) if user.role.can_manage_users()
    ) || matches!(auth, Some(auth_v2::AuthContext::LegacyToken));
    let admin_path = if can_see_admin_path {
        Value::String(state.admin_path.clone())
    } else {
        Value::Null
    };
    let (user_payload, csrf_token) = match &auth {
        Some(auth_v2::AuthContext::Session { user, session }) => (
            auth_handlers::serialize_auth_user(user),
            Value::String(session.csrf_token.clone()),
        ),
        _ => (Value::Null, Value::Null),
    };
    let dictionaries_value = if !vault.sealed && (is_authenticated || panel_public_access_enabled(&state)) {
        panel_dictionaries()
    } else {
        json!({})
    };
    let db_encryption = {
        let guard = state.repo.connection.lock().ok();
        let conn_ref = if vault.sealed { None } else { guard.as_deref() };
        repository::db_encryption_status_json(&state.database_url, conn_ref)
    };
    let liveness = state
        .liveness_policy
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();
    let offline = state.zerogate.offline.summary(&zg);
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "admin_path": admin_path,
        "management_route": management_route,
        "theme": state.theme,
        "themes": state.themes,
        "auth_required": auth_required,
        "auth_configured": initialized || (state.legacy_token_enabled && state.panel_token.is_some()),
        "initialized": initialized,
        "https_required": !state.allow_insecure_http,
        "legacy_token_enabled": state.legacy_token_enabled,
        "stream_supported": true,
        "public_enabled": panel_public_access_enabled(&state),
        "public_pages": public_pages,
        "role": role,
        "user": user_payload,
        "csrf_token": csrf_token,
        "display_timezone": display_timezone,
        "default_timezone": state.default_timezone,
        "freshness_threshold_minutes": (liveness.suspect_after_seconds / 60).max(1),
        "offline_threshold_minutes": (liveness.offline_after_seconds / 60).max(2),
        "suspect_after_seconds": liveness.suspect_after_seconds,
        "offline_after_seconds": liveness.offline_after_seconds,
        "node_retired_threshold_minutes": DEFAULT_NODE_RETIRED_THRESHOLD_MINUTES,
        "dictionaries": dictionaries_value,
        "server_time": Utc::now().to_rfc3339(),
        "zerogate": {
            "oidc_enabled": zg.oidc_enabled && zg.has_credentials(),
            "oidc_only": zg.oidc_enabled && zg.oidc_only && zg.has_credentials(),
            "approval_enabled": zg.approval_enabled && zg.has_credentials(),
            "approval_required_for_l2": zg.approval_enabled && zg.approval_required_for_l2 && zg.has_credentials(),
            "kms_enabled": zg.kms_enabled,
            "kms_sealed": vault.sealed,
            "sealed_reason": vault.sealed_reason,
            "has_recovery_wrap": !zg.kms_recovery_wrapped_dek.is_empty(),
            "pending_unseal": pending_unseal,
            "db_encryption": db_encryption,
            "plaintext_key_present": zerogate_v2::has_lingering_plaintext_master_key(
                &state.database_url,
                state.master_key_file.as_deref(),
            ),
            "offline_emergency_ready": offline.ready,
            "offline_emergency_has_kms": offline.has_phone_kms,
            "offline_emergency_expires_at": offline.expires_at,
            "offline_emergency_device_count": offline.device_count,
        }
    }))
}

async fn dictionaries(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, PanelApiError> {
    verify_panel_role_async(&state, &headers, PanelRole::Public).await?;
    Ok(Json(panel_dictionaries()))
}

async fn summary(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, PanelApiError> {
    let auth = verify_panel_role_async(&state, &headers, PanelRole::Public).await?;
    let cache_key = auth.scope_cache_key();
    if let Some(value) = cached_summary(&state, &cache_key)? {
        return Ok(Json(value));
    }
    let value = build_summary(&state, &auth).await?;
    store_summary_cache(&state, &cache_key, &value)?;
    Ok(Json(value))
}

async fn build_summary(
    state: &AppState,
    auth: &auth_v2::AuthContext,
) -> Result<Value, PanelApiError> {
    let allowed_nodes = auth.allowed_node_list();
    let allowed_slice = allowed_nodes.as_deref();

    let active_findings_filter =
        review_not_false_positive_filter("findings", ReviewTargetType::Finding);
    let active_incidents_filter =
        review_not_false_positive_filter("incidents", ReviewTargetType::Incident);
    let active_drifts_filter =
        review_not_false_positive_filter("baseline_drifts", ReviewTargetType::BaselineDrift);

    let mut sev_parts = vec![active_findings_filter.clone()];
    let mut sev_values = Vec::new();
    repository::append_node_scope_clause(&mut sev_parts, &mut sev_values, "node_id", allowed_slice);
    let sev_where = sev_parts.join(" AND ");
    let by_severity = state
        .repo
        .query_all_with_values(
            &format!("SELECT severity, COUNT(*) AS count FROM findings WHERE {sev_where} GROUP BY severity"),
            &sev_values,
        )
        .await?;
    let by_category = state
        .repo
        .query_all_with_values(
            &format!("SELECT category, COUNT(*) AS count FROM findings WHERE {sev_where} GROUP BY category"),
            &sev_values,
        )
        .await?;

    let mut block_parts = vec![blocked_probe_source_filter().to_string()];
    let mut block_values = Vec::new();
    repository::append_node_scope_clause(
        &mut block_parts,
        &mut block_values,
        "node_id",
        allowed_slice,
    );
    let by_block_status = state
        .repo
        .query_all_with_values(
            &format!(
                "SELECT block_status, COUNT(DISTINCT source_ip) AS count FROM probe_sources WHERE {} GROUP BY block_status",
                block_parts.join(" AND ")
            ),
            &block_values,
        )
        .await?;

    let nodes = state
        .repo
        .latest_node_rows(
            &["node_name", "last_seen_at", "agent_version"],
            None,
            PanelRole::Public,
            allowed_slice,
        )
        .await?;
    let node_count = nodes.len();
    let nodes_value = Value::Array(nodes.clone());
    let data_health = build_data_health(state, &nodes_value, allowed_slice).await?;
    let review_feedback = if allowed_slice.is_none() {
        state.repo.review_feedback_summary().await?
    } else {
        json!([])
    };
    Ok(json!({
        "nodes": node_count,
        "findings": state.repo.count_scoped("findings", Some(&active_findings_filter), allowed_slice).await?,
        "incidents": state.repo.count_scoped("incidents", Some(&active_incidents_filter), allowed_slice).await?,
        "baseline_drifts": state.repo.count_scoped("baseline_drifts", Some(&active_drifts_filter), allowed_slice).await?,
        "active_blocks": state.repo.count_scoped("active_blocks", Some("expired = 0"), allowed_slice).await?,
        "probe_sources": state.repo.count_distinct_scoped("probe_sources", "source_ip", Some(blocked_probe_source_filter()), allowed_slice).await?,
        "attack_fingerprints": state.repo.count_attack_fingerprints_scoped(allowed_slice).await?,
        "review_feedback": review_feedback,
        "data_health": data_health,
        "by_severity": by_severity,
        "by_category": by_category,
        "by_block_status": by_block_status,
        "node_status": node_status_counts(&Value::Array(nodes))
    }))
}

async fn build_data_health(
    state: &AppState,
    nodes: &Value,
    allowed_nodes: Option<&[String]>,
) -> Result<Value, PanelApiError> {
    let mut parts = Vec::new();
    let mut values = Vec::new();
    repository::append_node_scope_clause(&mut parts, &mut values, "node_id", allowed_nodes);
    let where_sql = if parts.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", parts.join(" AND "))
    };
    let heartbeats = state
        .repo
        .query_all_with_values(
            &format!("SELECT node_id, received_at, scan_json FROM heartbeats{where_sql} ORDER BY received_at DESC LIMIT 100"),
            &values,
        )
        .await?;
    let mut latest_received_at = String::new();
    let mut collector_errors = 0i64;
    let mut slowest_stage_ms = 0i64;
    let mut slowest_stage = String::new();
    if let Value::Array(items) = &heartbeats {
        for item in items {
            if latest_received_at.is_empty() {
                latest_received_at = item
                    .get("received_at")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
            }
            let Some(scan) = item
                .get("scan_json")
                .and_then(Value::as_str)
                .and_then(|text| serde_json::from_str::<Value>(text).ok())
            else {
                continue;
            };
            collector_errors += scan
                .get("collector_errors")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            if let Some(stages) = scan.get("stage_durations_ms").and_then(Value::as_object) {
                for (name, value) in stages {
                    let duration = value.as_i64().unwrap_or(0);
                    if duration > slowest_stage_ms {
                        slowest_stage_ms = duration;
                        slowest_stage = name.clone();
                    }
                }
            }
        }
    }
    let status_counts = node_status_counts(nodes);
    let stale_nodes = status_counts
        .get("stale")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let offline_nodes = status_counts
        .get("offline")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let retired_nodes = status_counts
        .get("retired")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let status = if collector_errors > 0 || offline_nodes > 0 || retired_nodes > 0 {
        "degraded"
    } else if stale_nodes > 0 {
        "attention"
    } else {
        "healthy"
    };
    Ok(json!({
        "status": status,
        "latest_heartbeat_at": latest_received_at,
        "heartbeat_samples": heartbeats.as_array().map(Vec::len).unwrap_or(0),
        "collector_errors": collector_errors,
        "stale_nodes": stale_nodes,
        "offline_nodes": offline_nodes,
        "retired_nodes": retired_nodes,
        "slowest_stage": slowest_stage,
        "slowest_stage_ms": slowest_stage_ms
    }))
}

fn cached_summary(state: &AppState, key: &str) -> Result<Option<Value>, PanelApiError> {
    let now = Utc::now().timestamp();
    let mut cache = state
        .summary_cache
        .lock()
        .map_err(summary_cache_lock_error)?;
    cache.retain(|_, item| item.expires_at > now);
    Ok(cache.get(key).map(|item| item.value.clone()))
}

fn store_summary_cache(state: &AppState, key: &str, value: &Value) -> Result<(), PanelApiError> {
    let mut cache = state
        .summary_cache
        .lock()
        .map_err(summary_cache_lock_error)?;
    if cache.len() >= 128 {
        cache.clear();
    }
    cache.insert(
        key.to_string(),
        CachedSummary {
            value: value.clone(),
            expires_at: Utc::now().timestamp() + SUMMARY_CACHE_TTL_SECONDS,
        },
    );
    Ok(())
}

pub(crate) fn invalidate_summary_cache(state: &AppState) {
    match state.summary_cache.lock() {
        Ok(mut cache) => cache.clear(),
        Err(err) => warn!(error = %err, "failed to invalidate panel summary cache"),
    }
}

async fn trends(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<PageQuery>,
) -> Result<Json<Value>, PanelApiError> {
    let auth = verify_panel_role_async(&state, &headers, PanelRole::Public).await?;
    let request = PageRequest::try_from(query)?;
    let allowed = auth.allowed_node_list();
    let display_timezone = state
        .repo
        .get_display_timezone(&state.default_timezone)
        .await?;
    let rows = state
        .repo
        .trend_points(
            &request,
            allowed.as_deref(),
            &display_timezone,
            &state.default_timezone,
        )
        .await?;
    Ok(Json(json!({ "items": rows })))
}

fn node_status_counts(nodes: &Value) -> Value {
    let mut counts = BTreeMap::from([
        ("fresh".to_string(), 0i64),
        ("stale".to_string(), 0i64),
        ("offline".to_string(), 0i64),
        ("retired".to_string(), 0i64),
    ]);
    let Value::Array(items) = nodes else {
        return json!(counts);
    };
    let now = Utc::now();
    for item in items {
        let name = item
            .get("node_name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let version = item
            .get("agent_version")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let status = panel_node_status(name, version, item.get("last_seen_at"), now);
        *counts.entry(status.to_string()).or_default() += 1;
    }
    json!(counts)
}

pub(crate) fn panel_node_status(
    node_name: &str,
    agent_version: &str,
    last_seen_at: Option<&Value>,
    now: DateTime<Utc>,
) -> &'static str {
    if is_panel_placeholder_node(node_name, agent_version) {
        return "retired";
    }
    let Some(last_seen_at) = last_seen_at.and_then(Value::as_str) else {
        return "retired";
    };
    let Ok(last_seen_at) = DateTime::parse_from_rfc3339(last_seen_at) else {
        return "retired";
    };
    let age_minutes = now
        .signed_duration_since(last_seen_at.with_timezone(&Utc))
        .num_minutes();
    if age_minutes < 0 || age_minutes > DEFAULT_NODE_RETIRED_THRESHOLD_MINUTES as i64 {
        "retired"
    } else if age_minutes > DEFAULT_OFFLINE_THRESHOLD_MINUTES as i64 {
        "offline"
    } else if age_minutes > DEFAULT_FRESHNESS_THRESHOLD_MINUTES as i64 {
        "stale"
    } else {
        "fresh"
    }
}

fn is_panel_placeholder_node(node_name: &str, agent_version: &str) -> bool {
    node_name.trim().is_empty()
        || node_name.eq_ignore_ascii_case("local-host")
        || agent_version.to_ascii_lowercase().contains("smoke")
}

fn panel_row_is_newer(candidate: &Value, existing: &Value, time_key: &str) -> bool {
    panel_row_time(candidate, time_key) > panel_row_time(existing, time_key)
}

fn panel_row_time(row: &Value, key: &str) -> Option<DateTime<Utc>> {
    row.get(key)
        .and_then(Value::as_str)
        .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
        .map(|value| value.with_timezone(&Utc))
}

fn panel_row_name(row: &Value) -> &str {
    row.get("node_name")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn panel_node_sort_key(row: &Value) -> String {
    panel_row_name(row).trim().to_ascii_lowercase()
}

async fn nodes(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<PageQuery>,
) -> Result<Json<Value>, PanelApiError> {
    let auth = verify_panel_role_async(&state, &headers, PanelRole::Public).await?;
    let role = auth.panel_role();
    let columns = node_columns(role);
    let request = PageRequest::try_from(query)?;
    let allowed = auth.allowed_node_list();
    let (mut items, total) = state
        .repo
        .latest_nodes_page(columns, &request, role, allowed.as_deref())
        .await?;
    scope_panel_value(&mut items, role);
    Ok(Json(json!({
        "items": items,
        "total": total,
        "limit": request.limit,
        "offset": request.offset
    })))
}

async fn findings(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<PageQuery>,
) -> Result<Json<Value>, PanelApiError> {
    let auth =
        verify_panel_page_role_async(&state, &headers, "findings", PanelRole::Private).await?;
    paginated_dataset(&state, query, &auth, findings_dataset()).await
}

async fn finding_detail(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<DetailQuery>,
) -> Result<Json<Value>, PanelApiError> {
    let auth = verify_panel_role_async(&state, &headers, PanelRole::Private).await?;
    let allowed = auth.allowed_node_list();
    let detail = state
        .repo
        .finding_detail(&query.id, auth.panel_role(), allowed.as_deref())
        .await?;
    Ok(Json(detail))
}

async fn finding_review(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<FindingReviewRequest>,
) -> Result<Json<Value>, PanelApiError> {
    let auth = verify_review_write_auth(&state, remote_addr.ip(), &headers).await?;
    let request_id = request_id_from_headers(&headers);
    let client_ip = client_ip_string(remote_addr.ip(), &headers, &state);
    let mut review = FindingReview::try_from(request)?;
    if let auth_v2::AuthContext::Session { user, .. } = &auth {
        review.reviewer = user.username.clone();
    }
    if let Some(node_id) = state
        .repo
        .target_node_id(ReviewTargetType::Finding, &review.finding_id)
        .await?
    {
        if !auth.allows_node(&node_id) {
            return Err(PanelApiError::new(
                StatusCode::FORBIDDEN,
                "forbidden_node_scope",
            ));
        }
    }
    let panel_review = state.repo.upsert_finding_review(&review).await?;
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: auth.actor_user_id(),
            actor: &auth.actor_label(),
            action: "finding_review",
            target_type: "finding",
            target_id: &review.finding_id,
            result: "success",
            detail: json!({ "verdict": &review.verdict }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;
    invalidate_summary_cache(&state);
    let _ = state.events.send(PanelStreamEvent::refresh_datasets(
        PanelRole::Public,
        vec!["summary", "trends", "findings", "audit_logs"],
    ));
    Ok(Json(json!({
        "ok": true,
        "finding_id": &review.finding_id,
        "review": panel_review.response_review(),
    })))
}

async fn panel_review(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<PanelReviewRequest>,
) -> Result<Json<Value>, PanelApiError> {
    let auth = verify_review_write_auth(&state, remote_addr.ip(), &headers).await?;
    let request_id = request_id_from_headers(&headers);
    let client_ip = client_ip_string(remote_addr.ip(), &headers, &state);
    let mut review = PanelReview::try_from(request)?;
    if let auth_v2::AuthContext::Session { user, .. } = &auth {
        review.reviewer = user.username.clone();
    }
    if let Some(node_id) = state
        .repo
        .target_node_id(review.target_type, &review.target_id)
        .await?
    {
        if !auth.allows_node(&node_id) {
            return Err(PanelApiError::new(
                StatusCode::FORBIDDEN,
                "forbidden_node_scope",
            ));
        }
    }
    let review = state.repo.upsert_panel_review(&review).await?;
    let _ = state
        .repo
        .append_audit_log(AuditLogEntry {
            actor_user_id: auth.actor_user_id(),
            actor: &auth.actor_label(),
            action: "panel_review",
            target_type: review.target_type.as_str(),
            target_id: &review.target_id,
            result: "success",
            detail: json!({ "verdict": &review.verdict }),
            source_ip: &client_ip,
            request_id: &request_id,
        })
        .await;
    invalidate_summary_cache(&state);
    let datasets = match review.target_type {
        ReviewTargetType::Finding => vec!["summary", "trends", "findings", "audit_logs"],
        ReviewTargetType::Incident => vec!["summary", "trends", "incidents", "audit_logs"],
        ReviewTargetType::BaselineDrift => {
            vec!["summary", "trends", "baseline_drifts", "audit_logs"]
        }
    };
    let _ = state.events.send(PanelStreamEvent::refresh_datasets(
        PanelRole::Public,
        datasets,
    ));
    Ok(Json(json!({
        "ok": true,
        "target_type": review.target_type.as_str(),
        "target_id": &review.target_id,
        "review": review.response_review(),
    })))
}

async fn incidents(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<PageQuery>,
) -> Result<Json<Value>, PanelApiError> {
    let auth =
        verify_panel_page_role_async(&state, &headers, "incidents", PanelRole::Private).await?;
    paginated_dataset(&state, query, &auth, incidents_dataset()).await
}

async fn incident_detail(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<DetailQuery>,
) -> Result<Json<Value>, PanelApiError> {
    let auth = verify_panel_role_async(&state, &headers, PanelRole::Private).await?;
    let allowed = auth.allowed_node_list();
    let detail = state
        .repo
        .incident_detail(&query.id, auth.panel_role(), allowed.as_deref())
        .await?;
    Ok(Json(detail))
}

async fn baseline_drifts(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<PageQuery>,
) -> Result<Json<Value>, PanelApiError> {
    let auth =
        verify_panel_page_role_async(&state, &headers, "baseline_drifts", PanelRole::Private)
            .await?;
    paginated_dataset(&state, query, &auth, baseline_drifts_dataset()).await
}

async fn active_blocks(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<PageQuery>,
) -> Result<Json<Value>, PanelApiError> {
    let auth =
        verify_panel_page_role_async(&state, &headers, "active_blocks", PanelRole::Private).await?;
    let role = auth.panel_role();
    paginated_dataset(&state, query, &auth, active_blocks_dataset(role)).await
}

async fn attack_fingerprints(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<PageQuery>,
) -> Result<Json<Value>, PanelApiError> {
    let auth =
        verify_panel_page_role_async(&state, &headers, "attack_fingerprints", PanelRole::Private)
            .await?;
    paginated_dataset(&state, query, &auth, attack_fingerprints_dataset()).await
}

async fn probe_sources(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<PageQuery>,
) -> Result<Json<Value>, PanelApiError> {
    let auth =
        verify_panel_page_role_async(&state, &headers, "probe_sources", PanelRole::Private).await?;
    let role = auth.panel_role();
    let request = PageRequest::try_from(query)?;
    let allowed = auth.allowed_node_list();
    let (mut items, total) = state
        .repo
        .probe_sources_page(&request, role, allowed.as_deref())
        .await?;
    scope_panel_value(&mut items, role);
    scope_probe_source_rows(&mut items, role);
    Ok(Json(json!({
        "items": items,
        "total": total,
        "limit": request.limit,
        "offset": request.offset
    })))
}

async fn audit_logs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<PageQuery>,
) -> Result<Json<Value>, PanelApiError> {
    let auth =
        verify_panel_page_role_async(&state, &headers, "audit_logs", PanelRole::Private).await?;
    if !auth.can_read_audit() {
        return Err(PanelApiError::new(
            StatusCode::FORBIDDEN,
            "insufficient_permissions",
        ));
    }
    paginated_dataset(&state, query, &auth, audit_logs_dataset()).await
}

async fn paginated_dataset(
    state: &AppState,
    query: PageQuery,
    auth: &auth_v2::AuthContext,
    dataset: PanelDataset,
) -> Result<Json<Value>, PanelApiError> {
    let role = auth.panel_role();
    let request = PageRequest::try_from(query)?;
    let allowed = auth.allowed_node_list();
    let (mut items, total) = state
        .repo
        .query_page(dataset, &request, role, allowed.as_deref())
        .await?;
    if let Some(target_type) = review_target_for_table(dataset.table) {
        state
            .repo
            .attach_panel_reviews(target_type, &mut items, role)
            .await?;
    }
    scope_panel_value(&mut items, role);
    Ok(Json(json!({
        "items": items,
        "total": total,
        "limit": request.limit,
        "offset": request.offset
    })))
}

fn review_target_for_table(table: &str) -> Option<ReviewTargetType> {
    match table {
        "findings" => Some(ReviewTargetType::Finding),
        "incidents" => Some(ReviewTargetType::Incident),
        "baseline_drifts" => Some(ReviewTargetType::BaselineDrift),
        _ => None,
    }
}

fn review_not_false_positive_filter(table: &str, target_type: ReviewTargetType) -> String {
    format!(
        "NOT EXISTS (
            SELECT 1 FROM panel_reviews review
            WHERE review.target_type = '{}'
              AND (
                review.target_id = {table}.id
                OR (
                    review.review_signature <> ''
                    AND review.review_signature = {table}.review_signature
                )
              )
              AND review.verdict = 'false_positive'
        )",
        target_type.as_str()
    )
}

impl TryFrom<PageQuery> for PageRequest {
    type Error = PanelApiError;

    fn try_from(value: PageQuery) -> Result<Self, Self::Error> {
        let from = value.from.as_deref().map(parse_panel_time).transpose()?;
        let to = value.to.as_deref().map(parse_panel_time).transpose()?;
        if let (Some(from), Some(to)) = (from, to) {
            if from > to {
                return Err(PanelApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_time_range",
                ));
            }
        }
        Ok(Self {
            from,
            to,
            query: normalize_search_query(value.q),
            limit: value
                .limit
                .unwrap_or(DEFAULT_PAGE_LIMIT)
                .clamp(1, MAX_PAGE_LIMIT),
            offset: value.offset.unwrap_or(0),
        })
    }
}

fn normalize_search_query(value: Option<String>) -> Option<String> {
    value
        .map(|value| {
            value
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .chars()
                .take(MAX_SEARCH_QUERY_CHARS)
                .collect::<String>()
        })
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn escape_sql_like(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '\\' | '%' | '_' => {
                escaped.push('\\');
                escaped.push(character);
            }
            _ => escaped.push(character),
        }
    }
    escaped
}

fn parse_panel_time(value: &str) -> Result<DateTime<Utc>, PanelApiError> {
    DateTime::parse_from_rfc3339(value)
        .map(|timestamp| timestamp.with_timezone(&Utc))
        .or_else(|_| {
            NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M")
                .or_else(|_| NaiveDateTime::parse_from_str(value, "%Y-%m-%d %H:%M"))
                .map(|timestamp| timestamp.and_utc())
        })
        .or_else(|_| {
            NaiveDate::parse_from_str(value, "%Y-%m-%d").map(|date| {
                date.and_hms_opt(0, 0, 0)
                    .expect("midnight is valid")
                    .and_utc()
            })
        })
        .map_err(|_| PanelApiError::new(StatusCode::BAD_REQUEST, "invalid_time"))
}

fn baseline_category_from_rule(rule_id: &str) -> &'static str {
    match rule_id
        .split('-')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase()
        .as_str()
    {
        "AUTH" | "SSH" => "ssh",
        "USER" => "user",
        "PRIV" => "privilege",
        "PERSIST" => "persistence",
        "PROC" => "process",
        "NET" | "SERVICE" => "network",
        "FILE" => "file_integrity",
        "WEB" => "web",
        "DOCKER" => "docker",
        "ROOTKIT" => "rootkit",
        "CONFIG" => "config_risk",
        "SYS" | "SYSTEM" => "system",
        _ => "system",
    }
}

fn finding_review_signature(
    node_id: &str,
    rule_id: &str,
    category: &str,
    subject: &str,
    title: &str,
) -> String {
    review_signature(&[
        ReviewSignaturePart::stable("finding"),
        ReviewSignaturePart::stable(node_id),
        ReviewSignaturePart::stable(rule_id),
        ReviewSignaturePart::stable(category),
        ReviewSignaturePart::dynamic(subject),
        ReviewSignaturePart::dynamic(title),
    ])
}

fn incident_review_signature(node_id: &str, severity: &str, title: &str, summary: &str) -> String {
    review_signature(&[
        ReviewSignaturePart::stable("incident"),
        ReviewSignaturePart::stable(node_id),
        ReviewSignaturePart::stable(severity),
        ReviewSignaturePart::dynamic(title),
        ReviewSignaturePart::dynamic(summary),
    ])
}

fn drift_review_signature(
    node_id: &str,
    rule_id: &str,
    category: &str,
    subject: &str,
    tier: &str,
) -> String {
    review_signature(&[
        ReviewSignaturePart::stable("baseline_drift"),
        ReviewSignaturePart::stable(node_id),
        ReviewSignaturePart::stable(rule_id),
        ReviewSignaturePart::stable(category),
        ReviewSignaturePart::dynamic(subject),
        ReviewSignaturePart::stable(tier),
    ])
}

struct ReviewSignaturePart<'a> {
    value: &'a str,
    dynamic: bool,
}

impl<'a> ReviewSignaturePart<'a> {
    fn stable(value: &'a str) -> Self {
        Self {
            value,
            dynamic: false,
        }
    }

    fn dynamic(value: &'a str) -> Self {
        Self {
            value,
            dynamic: true,
        }
    }
}

fn review_signature(parts: &[ReviewSignaturePart<'_>]) -> String {
    let mut source = String::new();
    for part in parts {
        source.push('|');
        source.push_str(&normalize_review_signature_part(part.value, part.dynamic));
    }
    let mut hasher = Sha256::new();
    hasher.update(source.as_bytes());
    format!("v1:{:x}", hasher.finalize())
}

fn normalize_review_signature_part(value: &str, dynamic: bool) -> String {
    let redacted = redact_ip_text(value);
    let mut out = String::new();
    let mut previous_space = false;
    let mut number_open = false;
    for ch in redacted.trim().to_ascii_lowercase().chars() {
        if dynamic && ch.is_ascii_digit() {
            if !number_open {
                out.push('#');
                number_open = true;
            }
            previous_space = false;
            continue;
        }
        number_open = false;
        if ch.is_whitespace() {
            if !previous_space {
                out.push(' ');
                previous_space = true;
            }
            continue;
        }
        previous_space = false;
        if dynamic && matches!(ch, '"' | '\'' | '`') {
            continue;
        }
        out.push(ch);
    }
    out.trim().chars().take(256).collect()
}

fn review_signature_from_row(target_type: ReviewTargetType, row: &Value) -> String {
    let text = |key: &str| row.get(key).and_then(Value::as_str).unwrap_or_default();
    match target_type {
        ReviewTargetType::Finding => finding_review_signature(
            text("node_id"),
            text("rule_id"),
            text("category"),
            text("subject"),
            text("title"),
        ),
        ReviewTargetType::Incident => incident_review_signature(
            text("node_id"),
            text("severity"),
            text("title"),
            text("summary"),
        ),
        ReviewTargetType::BaselineDrift => drift_review_signature(
            text("node_id"),
            text("rule_id"),
            text("category"),
            text("subject"),
            text("tier"),
        ),
    }
}

struct MergedProbeSource {
    first_seen: String,
    last_seen: String,
    seen_count: i64,
    categories: Vec<String>,
    rule_ids: Vec<String>,
    network_prefix: String,
    country: String,
    asn: String,
    organization: String,
    block_status: String,
}

impl From<&PanelProbeSource> for MergedProbeSource {
    fn from(value: &PanelProbeSource) -> Self {
        Self {
            first_seen: value.first_seen.to_rfc3339(),
            last_seen: value.last_seen.to_rfc3339(),
            seen_count: value.seen_count as i64,
            categories: sorted_unique(&value.categories),
            rule_ids: sorted_unique(&value.rule_ids),
            network_prefix: value.network_prefix.clone(),
            country: value.country.clone(),
            asn: value.asn.clone(),
            organization: value.organization.clone(),
            block_status: value.block_status.clone(),
        }
    }
}

impl SecretResolver {
    fn new(shared_secret: Option<String>, node_secrets_json: Option<String>) -> Result<Self> {
        let node_secrets = match node_secrets_json {
            Some(value) if !value.trim().is_empty() => serde_json::from_str(&value)?,
            _ => BTreeMap::new(),
        };
        Ok(Self {
            shared_secret,
            node_secrets,
        })
    }

    fn secret_for(&self, node_id: &str) -> Option<&str> {
        self.node_secrets
            .get(node_id)
            .map(String::as_str)
            .or(self.shared_secret.as_deref())
    }
}

fn panel_block_storage_id(node_id: &str, block: &PanelActiveBlock) -> String {
    let source = if block.finding_id.trim().is_empty() {
        format!(
            "{}:{}:{}",
            block.rule_id,
            block.blocked_at.timestamp_millis(),
            block.backend
        )
    } else {
        block.finding_id.clone()
    };
    format!("{node_id}:{source}")
}

fn panel_probe_source_id(node_id: &str, source_ip: &str) -> String {
    format!("{node_id}:{}", source_ip.trim())
}

fn panel_attack_fingerprint_update(
    node_name: &str,
    finding: &PanelFinding,
) -> Option<PanelAttackFingerprintUpdate> {
    let id = panel_evidence_value(&finding.evidence, "attack_fingerprint_id")?;
    let id = id.trim();
    if id.is_empty() || id.eq_ignore_ascii_case("unknown") {
        return None;
    }
    let source_ip = panel_first_evidence_value(
        &finding.evidence,
        &[
            "source_ip",
            "ip",
            "remote_ip",
            "remote_addr",
            "active_response_ip",
        ],
    )
    .unwrap_or_default();
    Some(PanelAttackFingerprintUpdate {
        id: id.chars().take(191).collect(),
        kind: panel_evidence_value(&finding.evidence, "attack_fingerprint_kind")
            .unwrap_or_else(|| "unknown".to_string())
            .chars()
            .take(64)
            .collect(),
        title: finding.title.chars().take(191).collect(),
        first_seen_at: finding.timestamp,
        last_seen_at: finding.timestamp,
        seen_count: panel_evidence_i64(&finding.evidence, "attack_fingerprint_seen_count")
            .unwrap_or(1)
            .max(1),
        node_name: node_name.to_string(),
        source_ip: redact_ip_text(&source_ip),
        source_count: panel_evidence_i64(&finding.evidence, "attack_fingerprint_source_ip_count")
            .unwrap_or_else(|| if source_ip.trim().is_empty() { 0 } else { 1 })
            .max(0),
        rule_id: finding.rule_id.clone(),
        category: finding.category.clone(),
        score: panel_evidence_i64(&finding.evidence, "attack_fingerprint_score").unwrap_or(0),
        confidence: panel_evidence_i64(&finding.evidence, "attack_fingerprint_confidence")
            .unwrap_or(0),
        verdict: panel_evidence_value(&finding.evidence, "attack_fingerprint_verdict")
            .unwrap_or_else(|| "unknown".to_string())
            .chars()
            .take(32)
            .collect(),
        summary: finding.title.chars().take(512).collect(),
    })
}

fn panel_evidence_value(evidence: &[Value], key: &str) -> Option<String> {
    evidence.iter().find_map(|item| {
        let object = item.as_object()?;
        let item_key = object.get("key")?.as_str()?;
        if item_key != key {
            return None;
        }
        object
            .get("value")
            .and_then(Value::as_str)
            .map(str::to_string)
    })
}

fn evidence_value_from_json(value: Option<&Value>, key: &str) -> Option<String> {
    let evidence = value
        .and_then(Value::as_str)
        .and_then(|text| serde_json::from_str::<Value>(text).ok())?;
    let items = evidence.as_array()?;
    panel_evidence_value(items, key)
}

fn fingerprint_verdict_from_review(verdict: &str) -> Option<&'static str> {
    match verdict.trim().to_ascii_lowercase().as_str() {
        "confirmed" => Some("malicious"),
        "false_positive" => Some("benign"),
        _ => None,
    }
}

fn panel_first_evidence_value(evidence: &[Value], keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|key| panel_evidence_value(evidence, key))
        .filter(|value| !value.trim().is_empty())
}

fn panel_evidence_i64(evidence: &[Value], key: &str) -> Option<i64> {
    panel_evidence_value(evidence, key).and_then(|value| value.trim().parse::<i64>().ok())
}

fn blocked_probe_source_filter() -> &'static str {
    "(LOWER(COALESCE(block_status, '')) LIKE '%block%' OR LOWER(COALESCE(block_status, '')) IN ('temporary', 'permanent', 'blocked'))"
}

fn prefer_meaningful_text(existing: Option<&Value>, candidate: &str) -> String {
    let candidate = candidate.trim();
    if meaningful_probe_text(candidate) {
        return candidate.to_string();
    }
    let existing = existing.and_then(Value::as_str).unwrap_or_default().trim();
    if meaningful_probe_text(existing) {
        existing.to_string()
    } else if candidate.is_empty() {
        "unknown".to_string()
    } else {
        candidate.to_string()
    }
}

fn meaningful_probe_text(value: &str) -> bool {
    let normalized = value.trim();
    !normalized.is_empty() && !normalized.eq_ignore_ascii_case("unknown")
}

fn strongest_probe_source_status(existing: &str, candidate: &str) -> String {
    match (
        probe_source_status_rank(existing),
        probe_source_status_rank(candidate),
    ) {
        (left, right) if right >= left => candidate.trim().to_string(),
        _ => existing.trim().to_string(),
    }
}

fn probe_source_status_rank(value: &str) -> u8 {
    let normalized = value.trim().to_ascii_lowercase();
    if normalized.contains("permanent") {
        3
    } else if normalized.contains("block") || matches!(normalized.as_str(), "temporary" | "blocked")
    {
        2
    } else if normalized == "observed" {
        1
    } else {
        0
    }
}

fn min_time_string(existing: Option<&Value>, candidate: DateTime<Utc>) -> String {
    let candidate_text = candidate.to_rfc3339();
    let Some(existing_text) = existing.and_then(Value::as_str) else {
        return candidate_text;
    };
    let Ok(existing_time) = DateTime::parse_from_rfc3339(existing_text) else {
        return candidate_text;
    };
    if existing_time.with_timezone(&Utc) <= candidate {
        existing_text.to_string()
    } else {
        candidate_text
    }
}

fn max_time_string(existing: Option<&Value>, candidate: DateTime<Utc>) -> String {
    let candidate_text = candidate.to_rfc3339();
    let Some(existing_text) = existing.and_then(Value::as_str) else {
        return candidate_text;
    };
    let Ok(existing_time) = DateTime::parse_from_rfc3339(existing_text) else {
        return candidate_text;
    };
    if existing_time.with_timezone(&Utc) >= candidate {
        existing_text.to_string()
    } else {
        candidate_text
    }
}

fn merge_string_sets(existing_json: Option<&Value>, incoming: &[String]) -> Vec<String> {
    let mut values = existing_json
        .and_then(Value::as_str)
        .and_then(|text| serde_json::from_str::<Vec<String>>(text).ok())
        .unwrap_or_default()
        .into_iter()
        .chain(incoming.iter().cloned())
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .collect::<Vec<_>>();
    values.sort();
    values.dedup();
    values
}

fn merge_json_set(existing_json: Option<&Value>, incoming: &str) -> Vec<String> {
    let mut values = existing_json
        .and_then(Value::as_str)
        .and_then(|text| serde_json::from_str::<Vec<String>>(text).ok())
        .unwrap_or_default();
    let incoming = incoming.trim();
    if !incoming.is_empty() && !incoming.eq_ignore_ascii_case("unknown") {
        values.push(incoming.to_string());
    }
    values.sort();
    values.dedup();
    values
}

fn sorted_unique(values: &[String]) -> Vec<String> {
    let mut values = values
        .iter()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .collect::<Vec<_>>();
    values.sort();
    values.dedup();
    values
}

fn strongest_fingerprint_verdict(existing: &str, candidate: &str) -> String {
    let existing_rank = fingerprint_verdict_rank(existing);
    let candidate_rank = fingerprint_verdict_rank(candidate);
    if candidate_rank >= existing_rank {
        candidate.trim().to_ascii_lowercase()
    } else {
        existing.trim().to_ascii_lowercase()
    }
}

fn fingerprint_verdict_rank(value: &str) -> u8 {
    match value.trim().to_ascii_lowercase().as_str() {
        "malicious" => 3,
        "benign" => 2,
        "unknown" | "" => 1,
        _ => 0,
    }
}

fn panel_redacted_ip_value() -> String {
    "redacted".to_string()
}

fn redact_text_list(items: &[String]) -> Vec<String> {
    items.iter().map(|item| redact_ip_text(item)).collect()
}

pub(crate) fn redact_panel_value(value: &mut Value) {
    match value {
        Value::String(text) => *text = redact_ip_text(text),
        Value::Array(items) => {
            for item in items {
                redact_panel_value(item);
            }
        }
        Value::Object(map) => {
            for (key, value) in map.iter_mut() {
                let normalized_key = key.to_ascii_lowercase();
                if normalized_key == "ip"
                    || normalized_key.contains("_ip")
                    || normalized_key.contains("addr")
                {
                    *value = Value::String(panel_redacted_ip_value());
                } else if normalized_key == "node_name" {
                    if let Some(text) = value.as_str() {
                        *value = Value::String(public_node_name(text));
                    } else {
                        redact_panel_value(value);
                    }
                } else {
                    redact_panel_value(value);
                }
            }
        }
        _ => {}
    }
}

fn scope_panel_value(value: &mut Value, role: PanelRole) {
    match value {
        Value::Array(items) => {
            for item in items {
                scope_panel_value(item, role);
            }
        }
        Value::Object(map) => {
            let hidden = hidden_panel_keys(role);
            map.retain(|key, _| {
                let normalized = key.to_ascii_lowercase();
                !(hidden.iter().any(|candidate| *candidate == normalized)
                    || role != PanelRole::Private && normalized.ends_with("_backend"))
            });
            if role != PanelRole::Private {
                if let Some(reason) = map.get_mut("reason") {
                    *reason =
                        Value::String(panel_block_reason_summary(reason.as_str().unwrap_or("")));
                }
            }
            for value in map.values_mut() {
                scope_panel_value(value, role);
            }
        }
        _ => {}
    }
}

fn scope_probe_source_rows(value: &mut Value, role: PanelRole) {
    if role != PanelRole::Public {
        return;
    }
    let Value::Array(rows) = value else {
        return;
    };
    for row in rows {
        let Some(object) = row.as_object_mut() else {
            continue;
        };
        for key in PUBLIC_PROBE_SOURCE_HIDDEN_KEYS {
            object.remove(*key);
        }
    }
}

fn hidden_panel_keys(role: PanelRole) -> &'static [&'static str] {
    match role {
        PanelRole::Public => &[
            "active_response_backend",
            "backend",
            "dedup_key",
            "evidence",
            "evidence_json",
            "finding_id",
            "firewall_backend",
            "firewall_present",
            "host_id",
            "hostname",
            "id",
            "impact",
            "ip",
            "payload",
            "payload_json",
            "raw_log",
            "recommendations",
            "review",
            "review_signature",
            "reviewer",
            "storage",
            "storage_json",
        ],
        PanelRole::Private => &["review_signature"],
    }
}

fn panel_block_reason_summary(value: &str) -> String {
    let reason = value.to_ascii_lowercase();
    if reason.contains("web") || reason.contains("http") {
        "web_attack".to_string()
    } else if reason.contains("ssh") {
        "ssh_bruteforce".to_string()
    } else if reason.contains("repeated") || reason.contains("permanent") {
        "repeated_risk".to_string()
    } else if reason.trim().is_empty() {
        "policy_match".to_string()
    } else {
        "active_response".to_string()
    }
}

fn public_node_name(value: &str) -> String {
    let redacted = redact_ip_text(value).trim().to_string();
    if redacted.is_empty() || redacted == "redacted" {
        return "unnamed-node".to_string();
    }
    if generated_panel_identity(&redacted) {
        return "legacy-node".to_string();
    }
    redacted
}

fn safe_panel_hostname(value: &str) -> Option<String> {
    let redacted = redact_ip_text(value).trim().to_string();
    if redacted.is_empty()
        || redacted == "redacted"
        || redacted.contains("redacted")
        || generated_panel_identity(&redacted)
        || redacted.chars().any(|ch| {
            ch.is_control() || matches!(ch, '/' | '\\' | '<' | '>' | '"' | '\'' | '`' | '$' | '|')
        })
    {
        return None;
    }
    Some(redacted)
}

fn generated_panel_identity(value: &str) -> bool {
    let Some((prefix, suffix)) = value.split_once('-') else {
        return false;
    };
    matches!(prefix, "node" | "host")
        && suffix.len() == 16
        && suffix.chars().all(|ch| ch.is_ascii_hexdigit())
}

pub(crate) fn redact_ip_text(value: &str) -> String {
    let chars = value.chars().collect::<Vec<_>>();
    let mut out = String::with_capacity(value.len());
    let mut index = 0;
    while index < chars.len() {
        if chars[index].is_ascii_digit() {
            if let Some(next) = ipv4_end_at(&chars, index) {
                out.push_str("redacted");
                index = next;
                continue;
            }
        }
        out.push(chars[index]);
        index += 1;
    }
    redact_ip_tokens(&out)
}

fn ipv4_end_at(chars: &[char], start: usize) -> Option<usize> {
    let mut offset = start;
    for part_index in 0..4 {
        let part_start = offset;
        while offset < chars.len() && chars[offset].is_ascii_digit() {
            offset += 1;
        }
        if part_start == offset || offset - part_start > 3 {
            return None;
        }
        let part = chars[part_start..offset]
            .iter()
            .collect::<String>()
            .parse::<u16>()
            .ok()?;
        if part > 255 {
            return None;
        }
        if part_index < 3 {
            if chars.get(offset) != Some(&'.') {
                return None;
            }
            offset += 1;
        }
    }
    if matches!(chars.get(offset), Some(ch) if ch.is_ascii_digit() || *ch == '.') {
        return None;
    }
    Some(offset)
}

fn redact_ip_tokens(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut token = String::new();
    for ch in value.chars() {
        if ch.is_whitespace() {
            out.push_str(&redact_ip_token(&token));
            token.clear();
            out.push(ch);
        } else {
            token.push(ch);
        }
    }
    if !token.is_empty() {
        out.push_str(&redact_ip_token(&token));
    }
    out
}

fn redact_ip_token(token: &str) -> String {
    if token_contains_ip_literal(token) {
        panel_redacted_ip_value()
    } else {
        token.to_string()
    }
}

fn token_contains_ip_literal(token: &str) -> bool {
    if let Some(bracket_start) = token.find('[') {
        if let Some(bracket_end) = token[bracket_start + 1..].find(']') {
            let candidate = &token[bracket_start + 1..bracket_start + 1 + bracket_end];
            return ip_candidate(candidate);
        }
    }

    let candidate = token.trim_matches(|ch: char| {
        matches!(
            ch,
            ',' | ';' | '"' | '\'' | '(' | ')' | '{' | '}' | '<' | '>' | '[' | ']'
        )
    });
    ip_candidate(candidate)
}

fn ip_candidate(value: &str) -> bool {
    let candidate = value.split('%').next().unwrap_or(value);
    candidate.matches(':').count() >= 2 && candidate.parse::<IpAddr>().is_ok()
}

fn sqlite_path_from_url(url: &str) -> String {
    let trimmed = url.trim();
    let path = trimmed
        .strip_prefix("sqlite://")
        .or_else(|| trimmed.strip_prefix("sqlite:"))
        .unwrap_or(trimmed);
    if path.is_empty() {
        "panel.db".to_string()
    } else {
        path.to_string()
    }
}

fn sqlite_value(value: &DbValue) -> rusqlite::types::Value {
    match value {
        DbValue::Text(value) => rusqlite::types::Value::Text(value.clone()),
        DbValue::Integer(value) => rusqlite::types::Value::Integer(*value),
        DbValue::NullText | DbValue::NullInteger => rusqlite::types::Value::Null,
    }
}

fn sqlite_ref_to_json(value: rusqlite::types::ValueRef<'_>) -> Value {
    match value {
        rusqlite::types::ValueRef::Null => Value::Null,
        rusqlite::types::ValueRef::Integer(value) => json!(value),
        rusqlite::types::ValueRef::Real(value) => json!(value),
        rusqlite::types::ValueRef::Text(value) => {
            Value::String(String::from_utf8_lossy(value).to_string())
        }
        rusqlite::types::ValueRef::Blob(value) => {
            Value::String(format!("<{} bytes blob>", value.len()))
        }
    }
}

fn expand_json_column(row: &mut Value, json_column: &str, output_column: &str) {
    let Some(object) = row.as_object_mut() else {
        return;
    };
    let parsed = object
        .remove(json_column)
        .and_then(|value| value.as_str().map(str::to_string))
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .unwrap_or(Value::Null);
    object.insert(output_column.to_string(), parsed);
}

fn expand_dataset_json_columns(table: &str, rows: &mut Value) {
    let Value::Array(items) = rows else {
        return;
    };
    for row in items {
        if table == "probe_sources" {
            expand_json_column(row, "categories_json", "categories");
            expand_json_column(row, "rule_ids_json", "rule_ids");
        }
        if table == "attack_fingerprints" {
            expand_json_column(row, "categories_json", "categories");
            expand_json_column(row, "rule_ids_json", "rule_ids");
            add_attack_fingerprint_conclusion(row);
        }
        if table == "active_blocks" {
            expand_json_column(row, "categories_json", "categories");
            ensure_active_block_category(row);
        }
        if table == "incidents" {
            expand_json_column(row, "payload_json", "payload");
        }
        if table == "nodes" {
            expand_json_column(row, "storage_json", "storage");
            expand_json_column(row, "metrics_json", "metrics");
        }
    }
}

fn ensure_active_block_category(row: &mut Value) {
    let Some(object) = row.as_object_mut() else {
        return;
    };
    let mut categories = object
        .get("categories")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if categories.is_empty() {
        let category = object
            .get("rule_id")
            .and_then(Value::as_str)
            .map(baseline_category_from_rule)
            .unwrap_or("system");
        categories.push(category.to_string());
        object.insert(
            "categories".to_string(),
            Value::Array(categories.iter().cloned().map(Value::String).collect()),
        );
    }
    if object
        .get("category")
        .and_then(Value::as_str)
        .unwrap_or("")
        .is_empty()
    {
        let category = categories
            .first()
            .cloned()
            .unwrap_or_else(|| "system".to_string());
        object.insert("category".to_string(), Value::String(category));
    }
}

fn add_attack_fingerprint_conclusion(row: &mut Value) {
    let Some(object) = row.as_object_mut() else {
        return;
    };
    let verdict = object
        .get("verdict")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let conclusion = if matches!(verdict.as_str(), "malicious" | "benign") {
        verdict.as_str()
    } else if verdict == "false_positive" {
        "benign"
    } else {
        let score = object
            .get("score")
            .and_then(Value::as_i64)
            .unwrap_or_default();
        let confidence = object
            .get("confidence")
            .and_then(Value::as_i64)
            .unwrap_or_default();
        let source_count = object
            .get("source_count")
            .and_then(Value::as_i64)
            .unwrap_or_default();
        let seen_count = object
            .get("seen_count")
            .and_then(Value::as_i64)
            .unwrap_or_default();
        if score >= 75 || confidence >= 80 || source_count >= 2 || seen_count >= 3 {
            "suspicious"
        } else {
            "needs_review"
        }
    };
    object.insert(
        "conclusion".to_string(),
        Value::String(conclusion.to_string()),
    );
}

fn attach_node_statuses(rows: &mut Value) {
    let Value::Array(items) = rows else {
        return;
    };
    let now = Utc::now();
    for item in items {
        let node_name = item
            .get("node_name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let version = item
            .get("agent_version")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let status = panel_node_status(node_name, version, item.get("last_seen_at"), now);
        item["status"] = Value::String(status.to_string());
    }
}

fn should_redact_dataset(table: &str, role: PanelRole) -> bool {
    if role == PanelRole::Private {
        return false;
    }
    if table == "probe_sources" {
        return false;
    }
    true
}

fn optional_string(value: Option<String>) -> DbValue {
    value.map(DbValue::Text).unwrap_or(DbValue::NullText)
}

fn optional_i64(value: Option<i64>) -> DbValue {
    value.map(DbValue::Integer).unwrap_or(DbValue::NullInteger)
}

fn sqlite_lock_error<T>(err: std::sync::PoisonError<T>) -> PanelApiError {
    PanelApiError::detail(
        StatusCode::INTERNAL_SERVER_ERROR,
        "database_lock_error",
        err,
    )
}

fn summary_cache_lock_error<T>(err: std::sync::PoisonError<T>) -> PanelApiError {
    PanelApiError::detail(
        StatusCode::INTERNAL_SERVER_ERROR,
        "summary_cache_lock_error",
        err,
    )
}

async fn verify_signature(
    state: &AppState,
    headers: &HeaderMap,
    body: &[u8],
    node_id: &str,
) -> Result<(), PanelApiError> {
    let timestamp = header(headers, "x-vps-sentinel-timestamp")?
        .parse::<i64>()
        .map_err(|_| PanelApiError::new(StatusCode::UNAUTHORIZED, "invalid_timestamp"))?;
    let nonce = header(headers, "x-vps-sentinel-nonce")?;
    let body_hash = header(headers, "x-vps-sentinel-body-sha256")?;
    let signature = header(headers, "x-vps-sentinel-signature")?;
    let now = Utc::now().timestamp();
    if (now - timestamp).abs() > SIGNATURE_WINDOW_SECONDS {
        return Err(PanelApiError::new(
            StatusCode::UNAUTHORIZED,
            "signature_timestamp_out_of_window",
        ));
    }
    if !nonce.starts_with(&format!("{node_id}:")) {
        return Err(PanelApiError::new(
            StatusCode::UNAUTHORIZED,
            "nonce_node_mismatch",
        ));
    }
    let actual_hash = panel_body_sha256_hex(body);
    if !constant_time_eq(&actual_hash, &body_hash) {
        return Err(PanelApiError::new(
            StatusCode::UNAUTHORIZED,
            "body_hash_mismatch",
        ));
    }
    let Some(secret) = state.secrets.secret_for(node_id) else {
        return Err(PanelApiError::new(
            StatusCode::UNAUTHORIZED,
            "unknown_node_secret",
        ));
    };
    let expected = panel_signature_hex(
        secret,
        PANEL_INGEST_METHOD,
        PANEL_INGEST_PATH,
        timestamp,
        &nonce,
        &body_hash,
    );
    if !constant_time_eq(&expected, &signature) {
        return Err(PanelApiError::new(
            StatusCode::UNAUTHORIZED,
            "signature_mismatch",
        ));
    }
    Ok(())
}

fn header(headers: &HeaderMap, name: &str) -> Result<String, PanelApiError> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
        .ok_or_else(|| {
            PanelApiError::new(StatusCode::UNAUTHORIZED, format!("missing_header:{name}"))
        })
}

fn optional_header(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
}

fn json_string(value: impl Serialize) -> Result<String, PanelApiError> {
    serde_json::to_string(&value)
        .map_err(|err| PanelApiError::detail(StatusCode::INTERNAL_SERVER_ERROR, "json_error", err))
}

fn is_sqlite_missing_compat_index(error: &rusqlite::Error, statement: &str) -> bool {
    is_compat_review_signature_index(statement)
        && error
            .to_string()
            .to_ascii_lowercase()
            .contains("no such column: review_signature")
}

fn is_compat_review_signature_index(statement: &str) -> bool {
    let normalized = statement.to_ascii_lowercase();
    normalized.contains("create index") && normalized.contains("review_signature")
}

#[derive(Debug)]
struct PanelApiError {
    status: StatusCode,
    code: String,
    detail: String,
}

impl PanelApiError {
    fn new(status: StatusCode, code: impl Into<String>) -> Self {
        let code = code.into();
        Self {
            status,
            detail: code.clone(),
            code,
        }
    }

    fn detail(status: StatusCode, code: impl Into<String>, err: impl std::fmt::Display) -> Self {
        Self {
            status,
            code: code.into(),
            detail: err.to_string(),
        }
    }
}

impl IntoResponse for PanelApiError {
    fn into_response(self) -> Response {
        warn!(
            error = self.code,
            detail = self.detail,
            "panel request failed"
        );
        let public_detail = if self.status.is_server_error() {
            self.code.clone()
        } else {
            self.detail
        };
        (
            self.status,
            Json(ApiError {
                error: self.code,
                detail: public_detail,
            }),
        )
            .into_response()
    }
}

impl From<rusqlite::Error> for PanelApiError {
    fn from(value: rusqlite::Error) -> Self {
        Self::detail(StatusCode::INTERNAL_SERVER_ERROR, "database_error", value)
    }
}

#[cfg(test)]
mod tests;
