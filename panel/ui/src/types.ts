export type PanelRole = "public" | "private";
export type AuthUserRole = "admin" | "operator" | "viewer";
export type Language = "zh" | "en";
export type StreamState = "idle" | "connecting" | "live" | "reconnecting" | "fallback";

export interface AuthUser {
  id: string;
  username: string;
  role: AuthUserRole;
  all_nodes: boolean;
  can_export: boolean;
  can_block: boolean;
  node_ids: string[];
  totp_enabled: boolean;
  disabled_at?: string | null;
  created_at?: string;
  updated_at?: string;
}

export interface ZeroGateDbEncryptionStatus {
  sqlcipher_compiled: boolean;
  file_backed: boolean;
  db_encrypted_on_disk: boolean;
  cipher_version?: string | null;
  algorithm?: string;
}

export interface ZeroGateOfflineTrustSummary {
  ready: boolean;
  has_phone_kms: boolean;
  device_count: number;
  phone_kms_device_count: number;
  expires_at?: string | null;
  fetched_at?: string | null;
  pending_audits: number;
}

export interface ZeroGatePublicStatus {
  oidc_enabled: boolean;
  oidc_only: boolean;
  approval_enabled: boolean;
  approval_required_for_l2: boolean;
  kms_enabled: boolean;
  kms_sealed: boolean;
  sealed_reason?: string | null;
  has_recovery_wrap: boolean;
  plaintext_key_present?: boolean;
  db_encryption?: ZeroGateDbEncryptionStatus;
  offline_emergency_ready?: boolean;
  offline_emergency_has_kms?: boolean;
  offline_emergency_expires_at?: string | null;
  offline_emergency_device_count?: number;
  pending_unseal?: {
    ticket_id: string;
    challenge_code: string;
    approve_page_url: string;
    requested_at: string;
  } | null;
}

export interface ZeroGateConfigResponse {
  issuer_url: string;
  client_id: string;
  has_client_secret: boolean;
  oidc_enabled: boolean;
  oidc_only: boolean;
  oidc_callback_url: string;
  admin_groups: string[];
  operator_groups: string[];
  approval_enabled: boolean;
  approval_channel: string;
  approval_required_for_l2: boolean;
  kms_enabled: boolean;
  kms_require_approval: boolean;
  kms_host_name: string;
  kms_key_id: string;
  has_recovery_wrap: boolean;
  plaintext_key_present?: boolean;
  db_encryption?: ZeroGateDbEncryptionStatus;
  offline_trust?: ZeroGateOfflineTrustSummary;
  vault: {
    sealed: boolean;
    kms_managed: boolean;
    sealed_reason?: string | null;
    lease_id?: string | null;
    heartbeat_seconds: number;
    last_heartbeat_at?: string | null;
    last_heartbeat_error?: string | null;
  };
}

export interface AuthStatus {
  initialized: boolean;
  https_required: boolean;
  legacy_token_enabled: boolean;
  server_time: string;
  zerogate?: ZeroGatePublicStatus;
}

export interface AuthSessionSummary {
  id: string;
  created_at: string;
  last_seen_at: string;
  expires_at: string;
  user_agent: string;
  source_ip: string;
  is_current: boolean;
}

export interface AvailableNodeOption {
  node_id: string;
  node_name: string;
}

export interface AuditLogEntryRecord {
  id: string;
  actor_user_id?: string | null;
  actor: string;
  action: string;
  target_type: string;
  target_id: string;
  result: string;
  detail: Record<string, unknown>;
  source_ip: string;
  request_id: string;
  created_at: string;
}

export interface TotpSetupResponse {
  secret_base32: string;
  otpauth_uri: string;
  request_id?: string;
}
export type PageId =
  | "overview"
  | "findings"
  | "incidents"
  | "baseline_drifts"
  | "active_blocks"
  | "attack_fingerprints"
  | "probe_sources"
  | "audit_logs"
  | "nodes";

export type PanelRecord = Record<string, unknown>;

export interface PanelReviewInput {
  target_type: "finding" | "incident" | "baseline_drift";
  target_id: string;
  verdict: "needs_review" | "confirmed" | "false_positive";
  note?: string;
  reviewer?: string;
}

export interface PanelDictionaryItem {
  value: string;
  labelKey?: string;
  labels?: Partial<Record<Language, string>>;
  tone?: string;
  rank?: number;
}

export type PanelDictionaries = Record<string, PanelDictionaryItem[]>;

export interface PanelSettings {
  version?: string;
  admin_path?: string | null;
  theme?: string;
  themes?: ThemeOption[];
  auth_required?: boolean;
  auth_configured?: boolean;
  initialized?: boolean;
  https_required?: boolean;
  legacy_token_enabled?: boolean;
  management_route?: boolean;
  stream_supported?: boolean;
  public_enabled?: boolean;
  public_pages?: PageId[];
  role?: PanelRole | null;
  user?: AuthUser | null;
  csrf_token?: string | null;
  display_timezone?: string;
  default_timezone?: string;
  freshness_threshold_minutes?: number;
  offline_threshold_minutes?: number;
  node_retired_threshold_minutes?: number;
  dictionaries?: PanelDictionaries;
  server_time?: string;
  zerogate?: ZeroGatePublicStatus;
}

export interface ThemeOption {
  id: string;
  label: string;
}

export interface DatasetPage<T extends PanelRecord = PanelRecord> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

export interface DatasetState {
  from: string;
  to: string;
  limit: number;
  offset: number;
  preset: string;
  query: string;
}

export interface Summary {
  nodes?: number;
  findings?: number;
  incidents?: number;
  baseline_drifts?: number;
  active_blocks?: number;
  attack_fingerprints?: number;
  probe_sources?: number;
  by_severity?: Array<{ severity: string; count: number }>;
  by_category?: Array<{ category: string; count: number }>;
  by_block_status?: Array<{ block_status: string; count: number }>;
  node_status?: Record<string, number>;
  review_feedback?: Array<{ target_type: string; verdict: string; count: number }>;
  data_health?: {
    status?: string;
    latest_heartbeat_at?: string;
    heartbeat_samples?: number;
    collector_errors?: number;
    stale_nodes?: number;
    offline_nodes?: number;
    retired_nodes?: number;
    slowest_stage?: string;
    slowest_stage_ms?: number;
  };
}

export interface TrendPoint {
  bucket?: string;
  total?: number;
  critical?: number;
  high?: number;
  medium?: number;
  low?: number;
  severity?: Record<string, number>;
}

export interface NodeMetrics {
  cpu_cores?: number;
  cpu_percent?: number;
  memory_used_percent?: number;
  memory_total_bytes?: number;
  memory_used_bytes?: number;
  swap_total_bytes?: number;
  swap_used_bytes?: number;
  disk_total_bytes?: number;
  disk_used_bytes?: number;
  disk_used_percent?: number;
  load1?: number;
  load5?: number;
  load15?: number;
  rx_bytes?: number;
  tx_bytes?: number;
  rx_bytes_per_second?: number;
  tx_bytes_per_second?: number;
  network_rx_bytes?: number;
  network_tx_bytes?: number;
  network_rx_rate_bps?: number;
  network_tx_rate_bps?: number;
  network_rx_bytes_per_second?: number;
  network_tx_bytes_per_second?: number;
  network_interfaces?: number;
  uptime_seconds?: number;
  uptime_days?: number;
  agent_rss_bytes?: number;
  agent_rss_kb?: number;
  country?: string;
  country_code?: string;
  os_pretty_name?: string;
  docker_running?: number;
  docker_total?: number;
  region?: string;
  city?: string;
}

export interface NodeRecord extends PanelRecord {
  node_name?: string;
  agent_version?: string;
  privacy_mode?: string;
  last_seen_at?: string;
  metrics?: NodeMetrics;
  metrics_json?: string | NodeMetrics;
  storage?: PanelRecord;
  storage_json?: string | PanelRecord;
  status?: string;
}

export interface PageConfig {
  id: PageId;
  labelKey: string;
  titleKey: string;
  descriptionKey: string;
  minRole: PanelRole;
  endpoint?: string;
  columns?: string[];
  publicColumns?: string[];
  privateColumns?: string[];
}

export type V2MenuId =
  | "overview"
  | "nodes"
  | "events"
  | "defense"
  | "checks"
  | "ai"
  | "notifications"
  | "settings";

export type V2DefenseTab = "protection" | "bans" | "network" | "policy";
export type V2SettingsTab = "general" | "models" | "zerogate" | "account" | "audit";

export type V2EventState =
  | "needs_review"
  | "investigating"
  | "confirmed"
  | "false_positive"
  | "accepted"
  | "closed";

export interface OverviewV2 {
  range: string;
  cards: {
    pending_high: number;
    pending_total?: number;
    pending_groups?: number;
    online_nodes: number;
    stale_nodes: number;
    offline_nodes: number;
    suspicious_offline_nodes?: number;
    total_nodes: number;
    today_attacks: number;
    unique_sources: number;
    active_bans: number;
  };
  urgent_items: Array<{
    kind: string;
    severity: string;
    node_id: string;
    node_name: string;
    title: string;
    rule_id?: string;
    timestamp: string;
    target_type: string;
    target_id: string;
  }>;
  cross_node_correlations?: Array<{
    kind: string;
    severity: string;
    indicator: string;
    node_count: number;
    nodes: string[];
    rules: string[];
    latest_at: string;
    summary: string;
  }>;
  trends: Array<{
    bucket: string;
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
  }>;
  node_rankings: Array<{
    node_id: string;
    node_name: string;
    agent_version: string;
    last_seen_at: string;
    status: string;
    group_name: string;
    pending_count: number;
    high_count: number;
    enabled_features_count: number;
    policy_revision: number;
  }>;
  recent_events: V2EventItem[];
  source_stats: {
    unique_sources: number;
    blocked_sources: number;
    active_bans: number;
  };
  center_health: {
    latest_heartbeat_at?: string | null;
    collector_errors: number;
    db_size_bytes: number;
    wal_size_bytes: number;
    updated_at: string;
  };
}

export interface V2NodeGroup {
  id: string;
  name: string;
  description: string;
  node_count: number;
  created_at: string;
  updated_at: string;
}

export interface V2AgentRelease {
  id: string;
  os: string;
  arch: string;
  version: string;
  sha256: string;
  size_bytes: number;
  filename: string;
  notes: string;
  is_active: boolean;
  uploaded_by: string;
  created_at: string;
  file_present: boolean;
}

export interface V2SshRescueActiveKey {
  id: string;
  username: string;
  fingerprint: string;
  added_at: string;
  expires_at?: string | null;
}

export interface V2SshRescueTempPassword {
  username: string;
  created_at: string;
  expires_at: string;
  prev_password_auth?: string;
  prev_permit_root_login?: string;
}

export interface V2SshRescueStatus {
  active_keys?: V2SshRescueActiveKey[];
  temp_password?: V2SshRescueTempPassword | null;
}

export interface V2HostControlSsh {
  ports?: number[];
  password_auth_enabled?: boolean;
  permit_root_login?: string;
  root_keys?: number;
  non_root_keys?: number;
  authorized_key_count?: number;
  can_disable_password?: boolean;
  can_disable_root?: boolean;
  cloud_init_overwrite_services?: string[];
  rescue?: V2SshRescueStatus;
}

export interface V2HostControlFirewallPort {
  port: number;
  protocol: string;
}

export interface V2HostControlFirewall {
  backend?: string;
  available?: boolean;
  protected_ports?: number[];
  blocked_ports?: V2HostControlFirewallPort[];
}

export interface V2HostControlCmdGuardBlock {
  ts?: string;
  user?: string;
  pwd?: string;
  rule?: string;
  cmd?: string;
}

export interface V2HostControlCmdGuard {
  enabled?: boolean;
  blocked_count?: number;
  recent_blocks?: V2HostControlCmdGuardBlock[];
  protected_rules?: string[];
}

export interface V2HostControlPermissionIssue {
  path: string;
  current_mode: string;
  recommended_mode: string;
  severity: string;
  reason: string;
}

export interface V2HostControlPermissions {
  checked_count?: number;
  issue_count?: number;
  issues?: V2HostControlPermissionIssue[];
}

export interface V2HostControlSnapshot {
  ssh?: V2HostControlSsh;
  firewall?: V2HostControlFirewall;
  cmd_guard?: V2HostControlCmdGuard;
  permissions?: V2HostControlPermissions;
}

export interface V2NodeRow {
  node_id: string;
  node_name: string;
  raw_node_name?: string;
  hostname: string;
  agent_version: string;
  arch?: string;
  binary_sha256?: string;
  self_upgrade_writable?: boolean;
  latest_agent_version?: string | null;
  latest_agent_sha256?: string | null;
  upgrade_available?: boolean;
  privacy_mode: string;
  status: string;
  meta_status: string;
  last_seen_at: string;
  group_id?: string | null;
  group_name: string;
  tags: string[];
  enabled_features: string[];
  metrics: NodeMetrics;
  storage: PanelRecord;
  os_info: PanelRecord;
  host_control?: V2HostControlSnapshot | null;
  pending_risks: number;
  remote_control_enabled: boolean;
  policy_revision: number;
  policy_state: string;
  clock_skew_seconds: number;
  enrolled_at?: string | null;
}

export interface V2NodeDetail {
  node: V2NodeRow & {
    capabilities: PanelRecord;
    max_ban_seconds: number;
  };
  latest_scan?: PanelRecord | null;
  policy_state?: PanelRecord | null;
  recent_events: V2EventItem[];
  ssh_events: V2EventItem[];
  account_events: V2EventItem[];
  integrity_events: V2EventItem[];
  persistence_events: V2EventItem[];
  process_events?: V2EventItem[];
  network_events?: V2EventItem[];
  process_network_events: V2EventItem[];
  baseline_drifts: Array<{
    id: string;
    target_type: string;
    rule_id: string;
    category: string;
    severity: string;
    subject: string;
    timestamp: string;
    tier: string;
    status: string;
    reasons: unknown;
  }>;
  blocks: V2BanRow[];
  checks: V2CheckRow[];
}

export interface V2EventItem {
  id: string;
  target_type: "finding" | "incident" | "baseline_drift";
  node_id: string;
  node_name: string;
  rule_id: string;
  title: string;
  severity: string;
  confidence?: string;
  category: string;
  subject: string;
  summary?: string;
  timestamp: string;
  status: string;
  count?: number;
  evidence?: unknown;
}

export interface V2IntelHit {
  feed_name: string;
  provider_kind: string;
  match_type: string;
  matched_value: string;
  network_cidr: string;
  scenario: string;
  reason: string;
  confidence: string;
  updated_at: string;
}

export interface V2EventDetail extends V2EventItem {
  rule_version: number;
  impact: string[];
  recommendations: string[];
  intel_hits?: V2IntelHit[];
  attack_chain?: Array<Record<string, unknown>>;
  related_finding_ids?: string[];
  review_history: Array<{
    id: string;
    state: string;
    reason: string;
    reviewer: string;
    created_at: string;
  }>;
  disclaimer: string;
}

export interface V2BanRow {
  id: string;
  node_id?: string;
  node_name?: string;
  ip: string;
  rule_id: string;
  finding_id?: string;
  reason: string;
  backend: string;
  origin?: string;
  blocked_at: string;
  expires_at?: string | null;
  expired: boolean;
  firewall_present?: boolean | null;
}

export interface V2WhitelistEntry {
  id: string;
  cidr: string;
  scope: "global" | "group" | "node";
  target_id: string;
  reason: string;
  source: string;
  expires_at?: string | null;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface V2CheckRow {
  id?: string;
  node_id?: string;
  node_name?: string;
  check_id: string;
  title: string;
  category: string;
  severity: string;
  status: "pass" | "fail" | "unknown" | "not_applicable";
  evidence_summary: string;
  rationale?: string;
  remediation: string;
  business_impact?: string;
  verification?: string;
  rule_version?: string;
  applicable_distros?: string;
  checked_at: string;
}

export interface V2ChecksResponse {
  summary: {
    score: number | null;
    coverage_percent: number | null;
    applicable: number;
    determined: number;
    counts: Record<string, number>;
  };
  items: V2CheckRow[];
  total: number;
  limit: number;
  offset: number;
}

export interface V2SystemHealth {
  status: string;
  version: string;
  database: {
    backend: string;
    db_bytes: number;
    wal_bytes: number;
    total_bytes: number;
    soft_limit_bytes: number;
    hard_limit_bytes: number;
  };
  nodes: {
    online: number;
    stale: number;
    offline: number;
    total: number;
    max_clock_skew_seconds: number;
  };
  counts: Record<string, number>;
  security: {
    https_required: boolean;
    anonymous_access: boolean;
  };
  server_time: string;
}

export interface V2EnrollmentRow {
  id: string;
  group_id?: string | null;
  group_name: string;
  label: string;
  created_by: string;
  created_at: string;
  expires_at: string;
  consumed_at?: string | null;
  consumed_node_id?: string | null;
}

export interface V2CreatedEnrollment {
  id: string;
  enrollment_token: string;
  expires_at: string;
  group_id?: string | null;
  label: string;
  install_hint: string;
}

export interface V2RotatedKeyResult {
  node_id: string;
  key_id: string;
  node_secret: string;
  previous_valid_until: string;
}

export interface V2NotificationChannel {
  id: string;
  name: string;
  kind: "smtp" | "telegram" | "webhook";
  config_masked: Record<string, unknown>;
  min_severity: string;
  group_id?: string | null;
  categories: string[];
  dedup_window_seconds: number;
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface V2NotificationJob {
  id: string;
  channel_id: string;
  channel_name: string;
  node_id: string;
  severity: string;
  state: string;
  attempts: number;
  last_error: string;
  created_at: string;
  updated_at: string;
}

export interface ControlPolicyBody {
  ssh_window_seconds?: number;
  ssh_max_failures?: number;
  ssh_ban_seconds?: number;
  web_probe_block_threshold?: number;
  web_exploit_block_threshold?: number;
  heartbeat_seconds?: number;
  checks_interval_seconds?: number;
  active_response_enabled?: boolean;
}

export interface V2PolicyVersion {
  id: string;
  policy_id: string;
  name: string;
  target_scope: "global" | "group" | "node";
  target_id: string;
  description: string;
  revision: number;
  body: ControlPolicyBody;
  digest: string;
  status: "draft" | "published" | "superseded";
  created_by: string;
  created_at: string;
  published_at?: string | null;
}

export interface V2PolicyNodeState {
  node_id: string;
  node_name: string;
  policy_id: string;
  revision: number;
  digest: string;
  state: string;
  reason: string;
  applied_at: string;
  updated_at: string;
}

export interface V2PolicyDiffResponse {
  version_id: string;
  policy_id: string;
  revision: number;
  target_scope: string;
  target_id: string;
  effective: ControlPolicyBody;
  diffs: Array<{ field: string; before: string; after: string }>;
  safety_notes: string[];
  toml_snippet: string;
  local_apply_hint: string;
}

export interface V2CommandRow {
  id: string;
  node_id: string;
  node_name?: string;
  command_type: "temp_ban_ip" | "unban_ip" | "apply_policy" | "run_checks";
  args: Record<string, unknown>;
  state: string;
  requested_by: string;
  approved_by?: string | null;
  expires_at: string;
  created_at: string;
  updated_at: string;
  detail: string;
  actual_firewall_state: string;
}

export interface V2IntelPreset {
  key: string;
  name: string;
  provider_kind: string;
  url: string;
  allow_private_network: boolean;
  description: string;
}

export interface V2IntelFeed {
  id: string;
  name: string;
  provider_kind: string;
  url: string;
  api_key_configured: boolean;
  allow_private_network: boolean;
  enabled: boolean;
  sync_interval_seconds: number;
  last_sync_at?: string | null;
  last_status: string;
  last_error: string;
  indicator_count: number;
  created_at: string;
  updated_at: string;
}

export interface V2ThreatKbEntry {
  id: string;
  pattern_key: string;
  category: string;
  scenario: string;
  risk_level: string;
  title: string;
  summary_plain: string;
  indicators: string[];
  countermeasure: string;
  confidence: string;
  source: string;
  hit_count: number;
  updated_at: string;
}

export interface V2IntelSummary {
  feed_count: number;
  enabled_feeds: number;
  indicator_count: number;
  ip_count?: number;
  cidr_count?: number;
  hash_count?: number;
  domain_count?: number;
  bundle_version?: number;
  auto_sync_enabled?: boolean;
  last_auto_sync_at?: string | null;
  top_scenarios: Array<{ scenario: string; label_zh: string; count: number }>;
  recent_hits: Array<{ ip: string; source: string; matches: V2IntelHit[] }>;
  kb_entries?: V2ThreatKbEntry[];
  presets: V2IntelPreset[];
}

export interface V2UpgradablePackageItem {
  node_id: string;
  node_name: string;
  ecosystem: string;
  package_name: string;
  installed_version: string;
  candidate_version: string;
  impact_tier: "L1" | "L2" | string;
  cve_count: number;
  has_kev: boolean;
  remote_control_enabled: boolean;
}

export interface V2CveSummary {
  kev_catalog_count: number;
  kev_catalog_version: string;
  kev_last_sync_at?: string | null;
  last_scan_at?: string | null;
  last_error?: string;
  last_auto_patch_at?: string | null;
  last_auto_patch_summary?: string;
  auto_patch_l1_enabled?: boolean;
  nodes_with_inventory: number;
  open_total: number;
  open_kev: number;
  open_fixable?: number;
  open_unfixable?: number;
  fixable_l1_packages?: number;
  fixable_l2_packages?: number;
  upgradable_packages?: V2UpgradablePackageItem[];
  open_critical: number;
  open_high: number;
  open_medium: number;
  open_low: number;
  affected_nodes_count: number;
}

export interface V2CveItem {
  id: string;
  node_id: string;
  node_name: string;
  cve_id: string;
  osv_id: string;
  ecosystem: string;
  package_name: string;
  installed_version: string;
  fixed_version: string;
  candidate_version?: string;
  fixable_now?: boolean;
  impact_tier?: "L1" | "L2" | string;
  patch_blocker?: string;
  remote_control_enabled?: boolean;
  severity: string;
  is_kev: boolean;
  summary: string;
  reference_url: string;
  status: string;
  first_seen_at: string;
  last_seen_at: string;
  upgrade_command: string;
}

export interface V2IntelAiRefreshResponse {
  ok: boolean;
  provider_used: string;
  summary: string;
  feed_sync?: {
    feeds_synced: number;
    total_indicators: number;
  };
  kb_update?: {
    added_indicators: number;
    total_kb_indicators: number;
    upserted_kb_entries: number;
    skipped_protected_ips?: string[];
  };
  refreshed_at: string;
}

export interface V2MeshAiAuditResponse {
  ok: boolean;
  provider_used: string;
  risk_level: string;
  report_markdown: string;
  tailscale_acl_json?: string;
  audited_nodes: number;
  tool_trace?: V2BotToolTraceStep[];
  proposals?: V2BotProposal[];
  audited_at: string;
}

export interface V2IntelLookup {
  ip: string;
  is_mesh_ip: boolean;
  matched: boolean;
  intel_hits: V2IntelHit[];
  active_blocks_count: number;
  recent_findings_count: number;
  whitelist_hits: Array<{ cidr: string; scope: string; reason: string }>;
  geo_label?: string;
  geo?: {
    country_code?: string;
    country?: string;
    region?: string;
    city?: string;
    asn?: string;
    organization?: string;
    source?: string;
  } | null;
  plain_advice: string;
}

export interface V2AiProvider {
  id: string;
  name: string;
  protocol: "openai-completions" | "openai-responses" | "anthropic-messages" | "pi-rpc" | string;
  endpoint_mode: "auto" | "exact" | string;
  base_url: string;
  model: string;
  api_key_configured: boolean;
  allow_private_network: boolean;
  enabled: boolean;
  is_default: boolean;
  is_fallback?: boolean;
  priority?: number;
  consecutive_failures?: number;
  cooldown_until?: string;
  in_cooldown?: boolean;
  total_requests?: number;
  total_successes?: number;
  success_rate_pct?: number | null;
  total_failovers_from?: number;
  last_error?: string;
  last_latency_ms?: number;
  rpc_bin_path: string;
  context_window: number;
  max_tokens: number;
  temperature: number;
  top_p: number;
  timeout_seconds: number;
  max_tool_turns: number;
  system_prompt: string;
  last_test_at?: string | null;
  last_test_ok?: boolean | null;
  last_test_message: string;
  created_at: string;
  updated_at: string;
}

export interface V2AiProviderUpsertInput {
  name: string;
  protocol: string;
  endpoint_mode?: "auto" | "exact" | string;
  base_url: string;
  model: string;
  api_key?: string;
  clear_api_key?: boolean;
  allow_private_network?: boolean;
  enabled?: boolean;
  is_default?: boolean;
  is_fallback?: boolean;
  priority?: number;
  rpc_bin_path?: string;
  context_window?: number;
  max_tokens?: number;
  temperature?: number;
  top_p?: number;
  timeout_seconds?: number;
  max_tool_turns?: number;
  system_prompt?: string;
}

export interface V2AiRecommendationItem {
  priority?: string;
  title?: string;
  detail?: string;
  safe_action?: string;
}

export interface V2AiRecommendedAction {
  priority?: string;
  title: string;
  reason?: string;
  node_id?: string;
  command_type: "temp_ban_ip" | "contain_ip" | "remediate_risk" | "run_checks" | "apply_policy" | string;
  args: Record<string, unknown>;
  cli_fallback?: string;
  risk_tier?: string;
  rollback_hint?: string;
}

export interface V2CopilotGuardrailBlock {
  node_id?: string;
  command_type: string;
  reason: string;
}

export interface V2CopilotGuardrailItem {
  id: string;
  label: string;
  detail: string;
}

export interface V2CopilotBatchReviewItem {
  target_type: string;
  target_id: string;
  node_id: string;
  node_name?: string;
  rule_id?: string;
  severity?: string;
  title?: string;
  subject?: string;
}

export interface V2CopilotBatchReviewPlan {
  count: number;
  suggested_state: "accepted" | "closed" | "investigating" | string;
  reason: string;
  breakdown: Array<{ rule_id: string; count: number }>;
  items: V2CopilotBatchReviewItem[];
  safety_notice?: string;
}

export interface V2CopilotAskResponse {
  analysis: V2AiAnalysis;
  intent: string;
  guardrail_blocks: V2CopilotGuardrailBlock[];
  guardrails_active: V2CopilotGuardrailItem[];
  batch_review_plan?: V2CopilotBatchReviewPlan | null;
}

export interface V2AiAnalysis {
  id: string;
  provider_id: string;
  provider_name: string;
  model: string;
  scope: string;
  target_id: string;
  title: string;
  risk_level: string;
  summary_plain: string;
  evidence_chain: string[];
  recommendations: V2AiRecommendationItem[];
  recommended_actions?: V2AiRecommendedAction[];
  suggested_policy?: ControlPolicyBody | null;
  safety_notes?: string[];
  tool_calls_count: number;
  created_by: string;
  created_at: string;
}

export interface V2LiveNetworkItem {
  id: string;
  node_id: string;
  node_name: string;
  direction: "listening" | "outbound" | string;
  protocol: string;
  local_addr: string;
  local_port: number;
  remote_addr: string;
  remote_port: number;
  socket_state: string;
  process_name: string;
  executable: string;
  pid: string;
  scope: "public" | "mesh" | "internal" | "loopback" | string;
  service_hint?: string;
  known_service?: string;
  known_service_category?: string;
  is_mesh_target?: boolean;
  intel_hit?: boolean;
  intel_feed?: string;
  intel_scenario?: string;
  intel_confidence?: string;
  remote_country_code?: string;
  remote_country?: string;
  remote_region?: string;
  remote_city?: string;
  remote_asn?: string;
  remote_org?: string;
  remote_geo_label?: string;
  remote_geo_source?: string;
  is_blocked?: boolean;
  is_contained?: boolean;
  block_rule_id?: string;
  block_expires_at?: string;
  updated_at: string;
}

export interface V2NetworkInventoryResponse {
  counts: {
    total: number;
    listening: number;
    outbound: number;
    public_listeners: number;
    mesh_listeners: number;
    outbound_public: number;
    outbound_mesh: number;
    syn_sent: number;
    intel_hits: number;
  };
  geoip_status?: {
    city_db_loaded: boolean;
    asn_db_loaded: boolean;
    city_db_path?: string;
    asn_db_path?: string;
    geoip_dir?: string;
  };
  items: V2LiveNetworkItem[];
  total: number;
  limit: number;
  offset: number;
}

export interface V2PostureReportSummary {
  generated_at: string;
  scope_node_id: string;
  health_score: number;
  health_grade: string;
  sca_score: number | null;
  headline_plain: string;
  counts: {
    total_nodes: number;
    online_nodes: number;
    unreviewed_critical: number;
    unreviewed_high: number;
    unreviewed_total: number;
    docker_risks: number;
    key_exposure_risks: number;
    mesh_risks: number;
    active_blocks: number;
    contained_blocks: number;
    public_listeners: number;
    mesh_exposed_listeners: number;
    outbound_public: number;
    outbound_mesh: number;
    intel_hits: number;
    sca_pass: number;
    sca_fail: number;
    sca_unknown: number;
    sca_not_applicable: number;
  };
  p0_actions: V2AiRecommendedAction[];
  sca_checks: V2CheckRow[];
  live_network_highlights: V2LiveNetworkItem[];
  latest_ai_analyses: Array<{
    id: string;
    scope: string;
    title: string;
    risk_level: string;
    summary_plain: string;
    model: string;
    created_at: string;
  }>;
}

export interface V2MeshSummary {
  mesh_findings: Array<{
    id: string;
    node_id: string;
    node_name: string;
    rule_id: string;
    title: string;
    severity: string;
    subject: string;
    timestamp: string;
  }>;
  mesh_sca_checks: Array<{
    node_id: string;
    node_name: string;
    check_id: string;
    title: string;
    severity: string;
    status: string;
    evidence_summary: string;
    remediation: string;
    checked_at: string;
  }>;
  anti_lockout_nodes: Array<{
    node_id: string;
    node_name: string;
    active_response_enabled: boolean;
    firewall_backend: string;
    remote_control_enabled: boolean;
    rescue_ips: string[];
    anti_lockout?: {
      protected_count?: number;
      ssh_listen_ports?: number[];
      active_ssh_peers?: string[];
      panel_hosts?: string[];
      default_gateways?: string[];
      local_interfaces?: string[];
    } | null;
    last_seen_at: string;
  }>;
  tailscale_acl_template: string;
}

export interface V2TimezoneOption {
  id: string;
  label_zh: string;
  label_en: string;
}

export interface V2SystemSettings {
  display_timezone: string;
  default_timezone: string;
  timezone_options: V2TimezoneOption[];
  server_time: string;
}

export interface V2RetentionPolicy {
  auto_enabled: boolean;
  heartbeats_days: number;
  resolved_events_days: number;
  commands_and_ai_days: number;
  audit_days: number;
}

export interface V2RetentionCleanupReport {
  ran_at: string;
  trigger: string;
  sessions_deleted: number;
  challenges_deleted: number;
  nonces_deleted: number;
  jobs_deleted: number;
  heartbeats_deleted: number;
  findings_deleted: number;
  incidents_deleted: number;
  drifts_deleted: number;
  reviews_deleted: number;
  commands_deleted: number;
  ai_records_deleted: number;
  audit_logs_deleted: number;
  probe_sources_deleted: number;
  total_deleted: number;
  vacuumed: boolean;
  db_bytes_before: number;
  db_bytes_after: number;
}

export interface V2RetentionStatus {
  policy: V2RetentionPolicy;
  last_run_at: string;
  last_summary: V2RetentionCleanupReport | null;
  storage: {
    db_bytes: number;
    wal_bytes: number;
    reclaimable_bytes: number;
    agent_releases_bytes: number;
    heartbeats_count: number;
    findings_count: number;
    incidents_count: number;
    drifts_count: number;
    commands_count: number;
    audit_log_count: number;
    ai_records_count: number;
  };
}

export interface V2EventGroupItem {
  group_key: string;
  node_id: string;
  node_name: string;
  node_count: number;
  rule_id: string;
  category: string;
  severity: string;
  title: string;
  subject: string;
  display_subject: string;
  match_all_subjects: boolean;
  count: number;
  latest_timestamp: string;
  first_timestamp: string;
  sample_target_type: string;
  sample_target_id: string;
  hint_kind: "verify_risk" | "config_choice" | "likely_noise";
  hint_zh: string;
  hint_en: string;
}

export interface V2EventGroupsResponse {
  items: V2EventGroupItem[];
  summary: {
    total_pending_events: number;
    total_groups: number;
    verify_risk_groups: number;
    config_choice_groups: number;
    likely_noise_groups: number;
    active_suppressions_count: number;
  };
}

export interface V2ReviewSuppression {
  id: string;
  node_id: string;
  node_name: string;
  rule_id: string;
  subject_pattern: string;
  action_state: string;
  reason: string;
  created_by: string;
  created_at: string;
  hit_count: number;
  last_hit_at: string;
}

export interface V2BotSession {
  id: string;
  title: string;
  node_scope: string;
  owner_username: string;
  summary_text?: string;
  created_at: string;
  updated_at: string;
  message_count?: number;
  pending_proposals?: number;
}

export interface V2BotToolTraceStep {
  step: number;
  tool: string;
  kind: "inspect" | "forensic" | "auto_action" | string;
  target: string;
  ok: boolean;
  summary: string;
  duration_ms: number;
}

export interface V2BotMessage {
  id: string;
  role: "user" | "assistant" | "system_note";
  content: string;
  tool_calls_count: number;
  tool_trace?: V2BotToolTraceStep[];
  provider_name: string;
  model_name: string;
  created_at: string;
}

export interface V2BotProposal {
  id: string;
  session_id: string;
  message_id: string;
  source: "chat" | "patrol" | string;
  node_id: string;
  node_name: string;
  title: string;
  plain_reason: string;
  impact_summary: string;
  rollback_hint: string;
  risk_tier: "L1" | "L2" | string;
  action_kind: "node_command" | "triage_events" | string;
  command_type: string;
  args: Record<string, unknown>;
  execution_plan?: string[];
  cli_preview?: string;
  node_online?: boolean;
  status: "pending" | "executing" | "succeeded" | "failed" | "rejected" | string;
  command_id: string;
  result_detail: string;
  decided_by: string;
  decided_at: string;
  created_at: string;
  updated_at: string;
}

export interface V2BotMemory {
  id: string;
  node_id: string;
  node_name?: string;
  category: string;
  fact_text: string;
  source: string;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface V2BotPatrolSettings {
  enabled: boolean;
  interval_hours: number;
  autonomy_mode?: "autonomous_l1" | "approval_only" | string;
  intel_auto_refresh?: boolean;
  intel_last_refresh?: string;
  last_run_at: string;
  last_summary: string;
}

export interface V2KnowledgeMatchSpec {
  rule_id?: string;
  sha256?: string;
  simhash?: string;
  max_hamming_distance?: number;
  path_glob?: string;
  subject_contains?: string;
  content_tokens_all?: string[];
  content_tokens_any?: string[];
  min_entropy_x100?: number;
  process_name?: string;
  remote_ip?: string;
}

export interface V2KnowledgeRule {
  id: string;
  title: string;
  kind: "script_dna" | "behavior_pattern" | "benign_baseline" | "ioc_hash" | "ioc_ip" | string;
  source: "human_locked" | "builtin" | "remote_feed" | "ai_distilled" | "fleet_consensus" | string;
  verdict: "benign" | "malicious" | "suspicious" | string;
  action: "suppress_noise" | "auto_quarantine" | "escalate_alert" | "observe_only" | string;
  confidence: number;
  priority: number;
  scope_node_id: string;
  match_spec: V2KnowledgeMatchSpec;
  explanation_zh: string;
  enabled: boolean;
  override_lock: boolean;
  hit_count: number;
  created_by: string;
  updated_at: string;
}

export interface V2KnowledgeNodeSync {
  node_id: string;
  node_name: string;
  status: string;
  agent_version: string;
  pack_version: number;
  pack_label: string;
  rules_count: number;
  auto_quarantine_enabled: boolean;
  auto_quarantine_threshold: number;
  synced_at?: string | null;
  last_error?: string;
  up_to_date: boolean;
  stats?: {
    total_evaluated?: number;
    benign_suppressed?: number;
    malicious_quarantined?: number;
    malicious_escalated?: number;
    dna_analyzed_files?: number;
    last_evaluated_at?: string | null;
  };
}

export interface V2QuarantineEntry {
  id: string;
  node_id: string;
  node_name: string;
  original_path: string;
  sha256: string;
  size_bytes: number;
  original_mode_octal?: string | null;
  reason: string;
  rule_id: string;
  status: "quarantined" | "restored" | "purged" | string;
  quarantined_at: string;
  restored_at?: string | null;
}

export interface V2KnowledgeRemoteFeed {
  id: string;
  name: string;
  url: string;
  public_key_hex: string;
  allow_private_network: boolean;
  enabled: boolean;
  last_pack_version: number;
  last_synced_at: string;
  last_status: string;
  last_error: string;
  rules_imported: number;
  created_at: string;
  updated_at: string;
}

export interface V2HumanCorrectionLog {
  id: string;
  event_id: string;
  node_id: string;
  rule_id: string;
  subject: string;
  previous_verdict: string;
  human_verdict: string;
  created_kb_rule_id: string;
  superseded_rule_ids: string[];
  restored_quarantine_id: string;
  note: string;
  actor: string;
  created_at: string;
}

export interface V2KnowledgeOverview {
  pack_version: number;
  pack_label: string;
  signer_public_key_hex: string;
  auto_quarantine_enabled: boolean;
  auto_quarantine_threshold: number;
  counts: {
    total: number;
    enabled: number;
    human_locked: number;
    builtin: number;
    remote_feed: number;
    ai_distilled: number;
    synced_nodes: number;
    total_nodes: number;
    active_quarantined: number;
  };
  offline_metrics: {
    panel_offline_resolved_total: number;
    agent_benign_suppressed_total: number;
    agent_quarantined_total: number;
    agent_dna_analyzed_total: number;
  };
  nodes_sync: V2KnowledgeNodeSync[];
  quarantine_entries: V2QuarantineEntry[];
  rules: V2KnowledgeRule[];
  feeds: V2KnowledgeRemoteFeed[];
  recent_corrections: V2HumanCorrectionLog[];
}

export interface V2LiveProcessItem {
  pid: number;
  ppid: number;
  user: string;
  uid: number;
  state: string;
  name: string;
  cpu_percent: number;
  mem_percent: number;
  rss_bytes: number;
  vsz_bytes: number;
  threads: number;
  uptime_seconds: number;
  start_ticks: number;
  exe: string;
  cmdline: string;
  cwd: string;
  container: string;
  protected: boolean;
  protected_reason?: string;
}

export interface V2LiveProcessSummary {
  total_count: number;
  running_count: number;
  sleeping_count: number;
  zombie_count: number;
  total_cpu_percent: number;
  total_rss_bytes: number;
  sampled_at?: string;
}

export interface V2NodeProcessesResponse {
  node_id: string;
  node_name: string;
  node_online: boolean;
  remote_control_enabled: boolean;
  updated_at: string;
  source: "cached_heartbeat" | "live_probe" | string;
  metrics?: NodeMetrics | null;
  summary: V2LiveProcessSummary;
  items: V2LiveProcessItem[];
  total: number;
}
