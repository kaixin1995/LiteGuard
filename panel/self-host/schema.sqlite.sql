CREATE TABLE IF NOT EXISTS nodes (
  node_id TEXT PRIMARY KEY,
  node_name TEXT NOT NULL,
  host_id TEXT NOT NULL,
  hostname TEXT NOT NULL,
  agent_version TEXT NOT NULL,
  privacy_mode TEXT NOT NULL,
  enabled_features_json TEXT NOT NULL,
  storage_json TEXT NOT NULL,
  metrics_json TEXT NOT NULL DEFAULT '{}',
  last_seen_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS heartbeats (
  message_id TEXT PRIMARY KEY,
  node_id TEXT NOT NULL,
  sent_at TEXT NOT NULL,
  received_at TEXT NOT NULL,
  scan_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_heartbeats_received_at ON heartbeats(received_at DESC);
CREATE INDEX IF NOT EXISTS idx_heartbeats_node_received ON heartbeats(node_id, received_at DESC);

CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  node_id TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL,
  confidence TEXT NOT NULL,
  category TEXT NOT NULL,
  subject TEXT NOT NULL,
  review_signature TEXT NOT NULL DEFAULT '',
  timestamp TEXT NOT NULL,
  dedup_key TEXT NOT NULL,
  evidence_json TEXT NOT NULL,
  impact_json TEXT NOT NULL,
  recommendations_json TEXT NOT NULL,
  received_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS finding_reviews (
  finding_id TEXT PRIMARY KEY,
  verdict TEXT NOT NULL,
  note TEXT NOT NULL,
  reviewer TEXT NOT NULL,
  reviewed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS panel_reviews (
  target_type TEXT NOT NULL,
  target_id TEXT NOT NULL,
  verdict TEXT NOT NULL,
  note TEXT NOT NULL,
  reviewer TEXT NOT NULL,
  review_signature TEXT NOT NULL DEFAULT '',
  reviewed_at TEXT NOT NULL,
  PRIMARY KEY (target_type, target_id)
);

CREATE TABLE IF NOT EXISTS panel_audit_logs (
  id TEXT PRIMARY KEY,
  action TEXT NOT NULL,
  actor TEXT NOT NULL,
  target_type TEXT NOT NULL,
  target_id TEXT NOT NULL,
  detail_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS panel_action_requests (
  id TEXT PRIMARY KEY,
  action TEXT NOT NULL,
  target_type TEXT NOT NULL,
  target_id TEXT NOT NULL,
  node_name TEXT NOT NULL DEFAULT '',
  payload_json TEXT NOT NULL,
  status TEXT NOT NULL,
  requested_by TEXT NOT NULL,
  requested_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS attack_fingerprints (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  title TEXT NOT NULL,
  first_seen_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  seen_count INTEGER NOT NULL,
  node_count INTEGER NOT NULL,
  source_count INTEGER NOT NULL,
  nodes_json TEXT NOT NULL,
  source_ips_json TEXT NOT NULL,
  rule_ids_json TEXT NOT NULL,
  categories_json TEXT NOT NULL,
  score INTEGER NOT NULL,
  confidence INTEGER NOT NULL,
  verdict TEXT NOT NULL DEFAULT 'unknown',
  summary TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incidents (
  id TEXT PRIMARY KEY,
  node_id TEXT NOT NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL,
  score INTEGER NOT NULL,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  summary TEXT NOT NULL,
  review_signature TEXT NOT NULL DEFAULT '',
  payload_json TEXT NOT NULL,
  received_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS baseline_drifts (
  id TEXT PRIMARY KEY,
  node_id TEXT NOT NULL,
  finding_id TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  category TEXT NOT NULL DEFAULT 'system',
  severity TEXT NOT NULL,
  subject TEXT NOT NULL,
  review_signature TEXT NOT NULL DEFAULT '',
  timestamp TEXT NOT NULL,
  tier TEXT NOT NULL,
  score INTEGER,
  review_action TEXT NOT NULL,
  reasons_json TEXT NOT NULL,
  received_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS active_blocks (
  id TEXT PRIMARY KEY,
  node_id TEXT NOT NULL,
  ip TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  finding_id TEXT NOT NULL,
  reason TEXT NOT NULL,
  backend TEXT NOT NULL,
  blocked_at TEXT NOT NULL,
  expires_at TEXT,
  expired INTEGER NOT NULL,
  firewall_present INTEGER,
  received_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS probe_sources (
  id TEXT PRIMARY KEY,
  node_id TEXT NOT NULL,
  source_ip TEXT NOT NULL,
  ip_version TEXT NOT NULL,
  network_prefix TEXT NOT NULL,
  country TEXT NOT NULL,
  asn TEXT NOT NULL,
  organization TEXT NOT NULL,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  seen_count INTEGER NOT NULL,
  categories_json TEXT NOT NULL,
  rule_ids_json TEXT NOT NULL,
  latest_reason TEXT NOT NULL,
  block_status TEXT NOT NULL,
  block_reason TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ingest_nonces (
  nonce TEXT PRIMARY KEY,
  node_id TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_nodes_last_seen ON nodes(last_seen_at);
CREATE INDEX IF NOT EXISTS idx_findings_node_time ON findings(node_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_findings_severity_time ON findings(severity, timestamp);
CREATE INDEX IF NOT EXISTS idx_finding_reviews_verdict ON finding_reviews(verdict, reviewed_at);
CREATE INDEX IF NOT EXISTS idx_panel_reviews_verdict ON panel_reviews(target_type, verdict, reviewed_at);
CREATE INDEX IF NOT EXISTS idx_panel_reviews_signature ON panel_reviews(target_type, review_signature, verdict, reviewed_at);
CREATE INDEX IF NOT EXISTS idx_panel_audit_logs_created ON panel_audit_logs(created_at);
CREATE INDEX IF NOT EXISTS idx_panel_action_requests_status ON panel_action_requests(status, requested_at);
CREATE INDEX IF NOT EXISTS idx_panel_action_requests_target ON panel_action_requests(target_type, target_id);
CREATE INDEX IF NOT EXISTS idx_panel_action_requests_node_status ON panel_action_requests(node_name, status, requested_at);
CREATE INDEX IF NOT EXISTS idx_attack_fingerprints_seen ON attack_fingerprints(last_seen_at);
CREATE INDEX IF NOT EXISTS idx_attack_fingerprints_score ON attack_fingerprints(score, last_seen_at);
CREATE INDEX IF NOT EXISTS idx_attack_fingerprints_verdict ON attack_fingerprints(verdict, last_seen_at);
CREATE INDEX IF NOT EXISTS idx_incidents_node_time ON incidents(node_id, last_seen);
CREATE INDEX IF NOT EXISTS idx_incidents_score_time ON incidents(score, last_seen);
CREATE INDEX IF NOT EXISTS idx_incidents_review_signature ON incidents(review_signature);
CREATE INDEX IF NOT EXISTS idx_baseline_node_time ON baseline_drifts(node_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_baseline_review_signature ON baseline_drifts(review_signature);
CREATE INDEX IF NOT EXISTS idx_findings_review_signature ON findings(review_signature);
CREATE INDEX IF NOT EXISTS idx_blocks_node ON active_blocks(node_id);
CREATE INDEX IF NOT EXISTS idx_probe_sources_node_seen ON probe_sources(node_id, last_seen);
CREATE INDEX IF NOT EXISTS idx_probe_sources_ip_seen ON probe_sources(source_ip, last_seen);
CREATE INDEX IF NOT EXISTS idx_nonces_expires ON ingest_nonces(expires_at);

CREATE TABLE IF NOT EXISTS schema_migrations (
  version INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS init_tokens (
  id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  consumed_at TEXT
);

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL,
  username_norm TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer')),
  all_nodes INTEGER NOT NULL DEFAULT 0,
  can_export INTEGER NOT NULL DEFAULT 0,
  can_block INTEGER NOT NULL DEFAULT 0,
  disabled_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_node_scopes (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  node_id TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (user_id, node_id)
);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf_token TEXT NOT NULL,
  created_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  reauth_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  user_agent_summary TEXT NOT NULL DEFAULT '',
  source_ip TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS mfa_challenges (
  id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at TEXT NOT NULL,
  consumed_at TEXT
);

CREATE TABLE IF NOT EXISTS user_totp (
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  secret_ciphertext TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 0,
  last_used_step INTEGER NOT NULL DEFAULT -1,
  created_at TEXT NOT NULL,
  enabled_at TEXT
);

CREATE TABLE IF NOT EXISTS recovery_codes (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
  id TEXT PRIMARY KEY,
  actor_user_id TEXT,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target_type TEXT NOT NULL,
  target_id TEXT NOT NULL,
  result TEXT NOT NULL,
  detail_json TEXT NOT NULL DEFAULT '{}',
  source_ip TEXT NOT NULL DEFAULT '',
  request_id TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_init_tokens_expires ON init_tokens(expires_at);
CREATE INDEX IF NOT EXISTS idx_users_role ON users(role);
CREATE INDEX IF NOT EXISTS idx_user_node_scopes_node ON user_node_scopes(node_id);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id, revoked_at, expires_at);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_mfa_challenges_user ON mfa_challenges(user_id, expires_at);
CREATE INDEX IF NOT EXISTS idx_recovery_codes_user ON recovery_codes(user_id, used_at);
CREATE INDEX IF NOT EXISTS idx_audit_log_created ON audit_log(created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS node_groups (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  description TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS node_meta (
  node_id TEXT PRIMARY KEY,
  display_name TEXT NOT NULL DEFAULT '',
  group_id TEXT REFERENCES node_groups(id) ON DELETE SET NULL,
  tags_json TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'active',
  archived_at TEXT,
  capabilities_json TEXT NOT NULL DEFAULT '{}',
  remote_control_enabled INTEGER NOT NULL DEFAULT 0,
  max_ban_seconds INTEGER NOT NULL DEFAULT 86400,
  rescue_ips_json TEXT NOT NULL DEFAULT '[]',
  policy_revision INTEGER NOT NULL DEFAULT 0,
  os_info_json TEXT NOT NULL DEFAULT '{}',
  clock_skew_seconds INTEGER NOT NULL DEFAULT 0,
  enrolled_at TEXT,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS enrollments (
  id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  group_id TEXT REFERENCES node_groups(id) ON DELETE SET NULL,
  label TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  consumed_node_id TEXT
);

CREATE TABLE IF NOT EXISTS node_credentials (
  id TEXT PRIMARY KEY,
  node_id TEXT NOT NULL,
  key_id TEXT NOT NULL,
  secret_ciphertext TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('active', 'rotating', 'revoked')),
  created_at TEXT NOT NULL,
  valid_until TEXT,
  revoked_at TEXT,
  UNIQUE (node_id, key_id)
);

CREATE TABLE IF NOT EXISTS event_reviews (
  id TEXT PRIMARY KEY,
  target_type TEXT NOT NULL CHECK (target_type IN ('finding', 'incident', 'baseline_drift')),
  target_id TEXT NOT NULL,
  node_id TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('needs_review', 'investigating', 'confirmed', 'false_positive', 'accepted', 'closed')),
  reason TEXT NOT NULL DEFAULT '',
  reviewer_user_id TEXT,
  reviewer_name TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS whitelist_entries (
  id TEXT PRIMARY KEY,
  cidr TEXT NOT NULL,
  scope TEXT NOT NULL CHECK (scope IN ('global', 'group', 'node')),
  target_id TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT 'panel',
  expires_at TEXT,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS check_results (
  id TEXT PRIMARY KEY,
  node_id TEXT NOT NULL,
  check_id TEXT NOT NULL,
  title TEXT NOT NULL,
  category TEXT NOT NULL,
  severity TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pass', 'fail', 'unknown', 'not_applicable')),
  evidence_summary TEXT NOT NULL DEFAULT '',
  rationale TEXT NOT NULL DEFAULT '',
  remediation TEXT NOT NULL DEFAULT '',
  business_impact TEXT NOT NULL DEFAULT '',
  verification TEXT NOT NULL DEFAULT '',
  rule_version TEXT NOT NULL DEFAULT '1',
  applicable_distros TEXT NOT NULL DEFAULT 'linux',
  checked_at TEXT NOT NULL,
  received_at TEXT NOT NULL,
  UNIQUE (node_id, check_id)
);

CREATE TABLE IF NOT EXISTS policies (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  target_scope TEXT NOT NULL CHECK (target_scope IN ('global', 'group', 'node')),
  target_id TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS policy_versions (
  id TEXT PRIMARY KEY,
  policy_id TEXT NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
  revision INTEGER NOT NULL,
  target_scope TEXT NOT NULL,
  target_id TEXT NOT NULL DEFAULT '',
  body_json TEXT NOT NULL,
  digest TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('draft', 'published', 'superseded')),
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  published_at TEXT,
  UNIQUE (policy_id, revision)
);

CREATE TABLE IF NOT EXISTS policy_results (
  node_id TEXT PRIMARY KEY,
  policy_id TEXT NOT NULL,
  revision INTEGER NOT NULL,
  digest TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL CHECK (state IN ('pending', 'applied', 'rejected', 'unsupported', 'rolled_back', 'expired')),
  reason TEXT NOT NULL DEFAULT '',
  applied_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS commands (
  id TEXT PRIMARY KEY,
  node_id TEXT NOT NULL,
  command_type TEXT NOT NULL CHECK (command_type IN ('temp_ban_ip', 'contain_ip', 'unban_ip', 'apply_policy', 'run_checks', 'remediate_risk', 'upgrade_agent')),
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

CREATE TABLE IF NOT EXISTS agent_releases (
  id TEXT PRIMARY KEY,
  os TEXT NOT NULL DEFAULT 'linux',
  arch TEXT NOT NULL,
  version TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  filename TEXT NOT NULL,
  notes TEXT NOT NULL DEFAULT '',
  is_active INTEGER NOT NULL DEFAULT 1,
  uploaded_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS command_results (
  command_id TEXT PRIMARY KEY REFERENCES commands(id) ON DELETE CASCADE,
  attempt INTEGER NOT NULL DEFAULT 1,
  state TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  actual_firewall_state TEXT NOT NULL DEFAULT '',
  reported_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notification_channels (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('smtp', 'telegram', 'webhook')),
  config_ciphertext TEXT NOT NULL,
  min_severity TEXT NOT NULL DEFAULT 'high',
  group_id TEXT,
  categories_json TEXT NOT NULL DEFAULT '[]',
  dedup_window_seconds INTEGER NOT NULL DEFAULT 300,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notification_jobs (
  id TEXT PRIMARY KEY,
  channel_id TEXT NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
  dedup_key TEXT NOT NULL,
  target_type TEXT NOT NULL DEFAULT '',
  target_id TEXT NOT NULL DEFAULT '',
  node_id TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('pending', 'sent', 'failed', 'suppressed')),
  attempts INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT '',
  next_attempt_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS control_signing_keys (
  id TEXT PRIMARY KEY,
  pkcs8_ciphertext TEXT NOT NULL,
  public_key_hex TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_node_meta_group ON node_meta(group_id);
CREATE INDEX IF NOT EXISTS idx_enrollments_expires ON enrollments(expires_at);
CREATE INDEX IF NOT EXISTS idx_node_credentials_node ON node_credentials(node_id, status);
CREATE INDEX IF NOT EXISTS idx_event_reviews_target ON event_reviews(target_type, target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_event_reviews_node ON event_reviews(node_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_whitelist_scope ON whitelist_entries(scope, target_id);
CREATE INDEX IF NOT EXISTS idx_check_results_node_status ON check_results(node_id, status, severity);
CREATE INDEX IF NOT EXISTS idx_policy_versions_policy ON policy_versions(policy_id, revision DESC);
CREATE INDEX IF NOT EXISTS idx_commands_node_state ON commands(node_id, state, expires_at);
CREATE INDEX IF NOT EXISTS idx_agent_releases_arch_active ON agent_releases(os, arch, is_active, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_notification_jobs_state ON notification_jobs(state, next_attempt_at);

CREATE TABLE IF NOT EXISTS threat_intel_feeds (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  provider_kind TEXT NOT NULL,
  url TEXT NOT NULL DEFAULT '',
  api_key_cipher TEXT NOT NULL DEFAULT '',
  allow_private_network INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 1,
  sync_interval_seconds INTEGER NOT NULL DEFAULT 3600,
  last_sync_at TEXT,
  last_status TEXT NOT NULL DEFAULT 'pending',
  last_error TEXT NOT NULL DEFAULT '',
  indicator_count INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS threat_intel_indicators (
  id TEXT PRIMARY KEY,
  feed_id TEXT NOT NULL REFERENCES threat_intel_feeds(id) ON DELETE CASCADE,
  indicator_type TEXT NOT NULL,
  value TEXT NOT NULL,
  network_cidr TEXT NOT NULL DEFAULT '',
  scenario TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  confidence TEXT NOT NULL DEFAULT 'medium',
  expires_at TEXT,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ai_providers (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  protocol TEXT NOT NULL,
  endpoint_mode TEXT NOT NULL DEFAULT 'auto',
  base_url TEXT NOT NULL DEFAULT '',
  model TEXT NOT NULL,
  api_key_cipher TEXT NOT NULL DEFAULT '',
  allow_private_network INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 1,
  is_default INTEGER NOT NULL DEFAULT 0,
  rpc_bin_path TEXT NOT NULL DEFAULT '',
  context_window INTEGER NOT NULL DEFAULT 262144,
  max_tokens INTEGER NOT NULL DEFAULT 2048,
  temperature REAL NOT NULL DEFAULT 0.2,
  top_p REAL NOT NULL DEFAULT 1.0,
  timeout_seconds INTEGER NOT NULL DEFAULT 120,
  max_tool_turns INTEGER NOT NULL DEFAULT 2,
  system_prompt TEXT NOT NULL DEFAULT '',
  last_test_at TEXT,
  last_test_ok INTEGER,
  last_test_message TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ai_analyses (
  id TEXT PRIMARY KEY,
  provider_id TEXT NOT NULL DEFAULT '',
  provider_name TEXT NOT NULL DEFAULT '',
  model TEXT NOT NULL DEFAULT '',
  scope TEXT NOT NULL,
  target_id TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL,
  summary_plain TEXT NOT NULL,
  risk_level TEXT NOT NULL,
  evidence_chain_json TEXT NOT NULL DEFAULT '[]',
  recommendations_json TEXT NOT NULL DEFAULT '[]',
  recommended_actions_json TEXT NOT NULL DEFAULT '[]',
  suggested_policy_json TEXT,
  tool_calls_count INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS node_live_network (
  id TEXT PRIMARY KEY,
  node_id TEXT NOT NULL,
  direction TEXT NOT NULL,
  protocol TEXT NOT NULL,
  local_addr TEXT NOT NULL DEFAULT '',
  local_port INTEGER NOT NULL DEFAULT 0,
  remote_addr TEXT NOT NULL DEFAULT '',
  remote_port INTEGER NOT NULL DEFAULT 0,
  socket_state TEXT NOT NULL DEFAULT '',
  process_name TEXT NOT NULL DEFAULT '',
  executable TEXT NOT NULL DEFAULT '',
  pid TEXT NOT NULL DEFAULT '',
  scope TEXT NOT NULL DEFAULT 'internal',
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ip_geo_cache (
  ip TEXT PRIMARY KEY,
  country_code TEXT NOT NULL DEFAULT '',
  country TEXT NOT NULL DEFAULT '',
  region TEXT NOT NULL DEFAULT '',
  city TEXT NOT NULL DEFAULT '',
  asn TEXT NOT NULL DEFAULT '',
  organization TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS panel_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_intel_indicators_value ON threat_intel_indicators(value);
CREATE INDEX IF NOT EXISTS idx_intel_indicators_feed ON threat_intel_indicators(feed_id, indicator_type);
CREATE INDEX IF NOT EXISTS idx_ai_analyses_scope ON ai_analyses(scope, target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ai_analyses_created ON ai_analyses(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_node_live_network_node ON node_live_network(node_id, direction, updated_at);
CREATE INDEX IF NOT EXISTS idx_ip_geo_cache_updated ON ip_geo_cache(updated_at);
