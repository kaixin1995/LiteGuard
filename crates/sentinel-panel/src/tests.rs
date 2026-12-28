use super::auth_v2::{totp_code_at_step, DualRateLimiter, MasterKey, PasswordHasher};
use super::{
    build_router, normalize_panel_path, panel_node_status, panel_token_from_headers,
    panel_write_body_limit, parse_panel_themes, redact_ip_text, redact_panel_value,
    request_path_matches_admin, resolve_panel_role, scope_panel_value, scope_probe_source_rows,
    settings, verify_private_auth, verify_private_write_auth, AppState, DbValue, FindingReview,
    FindingReviewRequest, PageQuery, PageRequest, PanelDataset, PanelReview, PanelReviewRequest,
    PanelRole, PanelStreamEvent, Repository, ReviewTargetType, SecretResolver, SettingsQuery,
    DEFAULT_ADMIN_PATH, DEFAULT_MAX_BODY_BYTES, DEFAULT_PANEL_WRITE_BODY_BYTES, DEFAULT_THEMES,
    MAX_PAGE_LIMIT,
};
use crate::geoip::PanelGeoIpResolver;
use axum::body::Body;
use axum::extract::{ConnectInfo, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, Request, StatusCode};
use chrono::{TimeZone, Utc};
use http_body_util::BodyExt;
use rusqlite::Connection;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use tokio::sync::broadcast;
use tower::ServiceExt;

#[test]
fn page_request_clamps_limit_and_parses_dates() {
    let request = PageRequest::try_from(PageQuery {
        from: Some("2026-06-01".to_string()),
        to: Some("2026-06-20T10:00:00Z".to_string()),
        q: None,
        limit: Some(MAX_PAGE_LIMIT + 50),
        offset: Some(40),
    })
    .expect("valid page query");

    assert!(request.from.is_some());
    assert!(request.to.is_some());
    assert_eq!(request.limit, MAX_PAGE_LIMIT);
    assert_eq!(request.offset, 40);
}

#[test]
fn page_request_rejects_inverted_time_range() {
    let err = PageRequest::try_from(PageQuery {
        from: Some("2026-06-20T10:00:00Z".to_string()),
        to: Some("2026-06-01T10:00:00Z".to_string()),
        q: None,
        limit: None,
        offset: None,
    })
    .expect_err("inverted time range should fail");

    assert_eq!(err.code, "invalid_time_range");
}

#[test]
fn page_request_normalizes_search_query() {
    let request = PageRequest::try_from(PageQuery {
        from: None,
        to: None,
        q: Some("  ssh\nroot\t%_\\  ".to_string()),
        limit: None,
        offset: None,
    })
    .expect("valid search query");

    assert_eq!(request.query.as_deref(), Some("ssh root %_\\"));
}

#[test]
fn repository_search_clause_binds_and_escapes_like_pattern() {
    let repo = test_repo();
    let request = PageRequest {
        from: None,
        to: None,
        query: Some("%' OR 1=1 --".to_string()),
        limit: 25,
        offset: 0,
    };
    let dataset = PanelDataset {
        table: "findings",
        order_column: "timestamp",
        active_filter: None,
        search_columns: &["title", "subject"],
        columns: &["id"],
    };

    let (where_sql, values) = repo.page_where_clause(dataset, &request, None);

    assert!(where_sql.contains("LIKE ? ESCAPE '\\'"));
    assert!(!where_sql.contains("OR 1=1"));
    assert_eq!(values.len(), 2);
    for value in values {
        match value {
            DbValue::Text(pattern) => assert_eq!(pattern, "%\\%' or 1=1 --%"),
            _ => panic!("search values should be text"),
        }
    }
}

#[test]
fn baseline_drift_review_signature_uses_stored_category() {
    let row = serde_json::json!({
        "node_id": "node-a",
        "rule_id": "NET-001",
        "category": "custom_network",
        "subject": "listener 198.51.100.10:443",
        "tier": "suspicious"
    });
    let signature = super::review_signature_from_row(ReviewTargetType::BaselineDrift, &row);

    assert_eq!(
        signature,
        super::drift_review_signature(
            "node-a",
            "NET-001",
            "custom_network",
            "listener 198.51.100.10:443",
            "suspicious"
        )
    );
    assert_ne!(
        signature,
        super::drift_review_signature(
            "node-a",
            "NET-001",
            super::baseline_category_from_rule("NET-001"),
            "listener 198.51.100.10:443",
            "suspicious"
        )
    );
}

#[test]
fn panel_write_body_limit_uses_default_and_global_cap() {
    assert_eq!(
        panel_write_body_limit(DEFAULT_MAX_BODY_BYTES, 0),
        DEFAULT_PANEL_WRITE_BODY_BYTES
    );
    assert_eq!(panel_write_body_limit(4096, 65536), 4096);
    assert_eq!(panel_write_body_limit(0, 65536), 1);
}

#[test]
fn redacts_ipv4_and_ipv6_from_panel_values() {
    let mut value = serde_json::json!({
        "source_ip": "203.0.113.44",
        "node_name": "node-0123456789abcdef",
        "subject": "root@198.51.100.8 and [2001:db8::1]:443",
        "items": ["fe80::1%eth0", "no network identity"]
    });

    redact_panel_value(&mut value);
    let text = serde_json::to_string(&value).expect("json");

    assert!(!text.contains("203.0.113"));
    assert!(!text.contains("198.51.100"));
    assert!(!text.contains("2001:db8"));
    assert!(!text.contains("fe80::1"));
    assert!(!text.contains("0123456789abcdef"));
    assert_eq!(value["node_name"], "legacy-node");
    assert!(text.contains("redacted"));
}

#[test]
fn redacts_ip_text_without_touching_normal_text() {
    assert_eq!(
        redact_ip_text("attempt from 203.0.113.44 and [2001:db8::5]:22"),
        "attempt from redacted and redacted"
    );
    assert_eq!(
        redact_ip_text("normal service event"),
        "normal service event"
    );
}

#[tokio::test]
async fn repository_read_paths_redact_legacy_raw_ip_rows() {
    let repo = test_repo();
    repo.init_schema().await.expect("schema");
    let now = Utc::now().to_rfc3339();
    repo.execute_write(
        "INSERT INTO findings
             (id, node_id, rule_id, title, severity, confidence, category, subject, timestamp,
              dedup_key, evidence_json, impact_json, recommendations_json, received_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &[
            DbValue::Text("finding-raw".to_string()),
            DbValue::Text("node-a".to_string()),
            DbValue::Text("SSH-001".to_string()),
            DbValue::Text("source 203.0.113.44".to_string()),
            DbValue::Text("High".to_string()),
            DbValue::Text("high".to_string()),
            DbValue::Text("ssh".to_string()),
            DbValue::Text("root@203.0.113.44".to_string()),
            DbValue::Text(now.clone()),
            DbValue::Text("ssh:203.0.113.44".to_string()),
            DbValue::Text(r#"[{"key":"source_ip","value":"203.0.113.44"}]"#.to_string()),
            DbValue::Text(r#"["203.0.113.44 attempted login"]"#.to_string()),
            DbValue::Text(r#"["review 203.0.113.44"]"#.to_string()),
            DbValue::Text(now.clone()),
        ],
    )
    .await
    .expect("insert finding");
    repo.execute_write(
        "INSERT INTO finding_reviews (finding_id, verdict, note, reviewer, reviewed_at)
             VALUES (?, ?, ?, ?, ?)",
        &[
            DbValue::Text("finding-raw".to_string()),
            DbValue::Text("needs_review".to_string()),
            DbValue::Text("note with 203.0.113.44".to_string()),
            DbValue::Text("panel".to_string()),
            DbValue::Text(now.clone()),
        ],
    )
    .await
    .expect("insert review");
    repo.execute_write(
            "INSERT INTO incidents
             (id, node_id, title, severity, score, first_seen, last_seen, summary, payload_json, received_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            &[
                DbValue::Text("incident-raw".to_string()),
                DbValue::Text("node-a".to_string()),
                DbValue::Text("incident 198.51.100.8".to_string()),
                DbValue::Text("High".to_string()),
                DbValue::Integer(90),
                DbValue::Text(now.clone()),
                DbValue::Text(now.clone()),
                DbValue::Text("summary 198.51.100.8".to_string()),
                DbValue::Text(r#"{"source_ip":"198.51.100.8"}"#.to_string()),
                DbValue::Text(now),
            ],
        )
        .await
        .expect("insert incident");

    // Public role MUST redact raw IPs completely
    let (pub_page, pub_total) = repo
        .query_page(
            PanelDataset {
                table: "findings",
                order_column: "timestamp",
                active_filter: None,
                search_columns: &["title", "subject"],
                columns: &[
                    "id",
                    "timestamp",
                    "node_id",
                    "severity",
                    "rule_id",
                    "category",
                    "subject",
                    "title",
                ],
            },
            &PageRequest {
                from: None,
                to: None,
                query: None,
                limit: 10,
                offset: 0,
            },
            PanelRole::Public,
            None,
        )
        .await
        .expect("public page query");
    let pub_finding_detail = repo
        .finding_detail("finding-raw", PanelRole::Public, None)
        .await
        .expect("public finding detail");
    let pub_incident_detail = repo
        .incident_detail("incident-raw", PanelRole::Public, None)
        .await
        .expect("public incident detail");
    let pub_output =
        serde_json::to_string(&(pub_page, pub_finding_detail, pub_incident_detail)).expect("json");

    assert_eq!(pub_total, 1);
    assert!(!pub_output.contains("203.0.113"));
    assert!(!pub_output.contains("198.51.100"));
    assert!(pub_output.contains("redacted"));

    // Private authenticated admin role preserves exact IPs for root-cause forensics
    let (priv_page, priv_total) = repo
        .query_page(
            PanelDataset {
                table: "findings",
                order_column: "timestamp",
                active_filter: None,
                search_columns: &["title", "subject"],
                columns: &[
                    "id",
                    "timestamp",
                    "node_id",
                    "severity",
                    "rule_id",
                    "category",
                    "subject",
                    "title",
                ],
            },
            &PageRequest {
                from: None,
                to: None,
                query: None,
                limit: 10,
                offset: 0,
            },
            PanelRole::Private,
            None,
        )
        .await
        .expect("private page query");
    let priv_finding_detail = repo
        .finding_detail("finding-raw", PanelRole::Private, None)
        .await
        .expect("private finding detail");
    let priv_incident_detail = repo
        .incident_detail("incident-raw", PanelRole::Private, None)
        .await
        .expect("private incident detail");
    let priv_output = serde_json::to_string(&(priv_page, priv_finding_detail, priv_incident_detail))
        .expect("json");

    assert_eq!(priv_total, 1);
    assert!(priv_output.contains("203.0.113.44"));
    assert!(priv_output.contains("198.51.100.8"));
}

#[tokio::test]
async fn probe_source_page_preserves_public_block_source_ip() {
    let repo = test_repo();
    repo.init_schema().await.expect("schema");
    let now = Utc::now().to_rfc3339();
    repo.execute_write(
        "INSERT INTO probe_sources
             (id, node_id, source_ip, ip_version, network_prefix, country, asn, organization,
              first_seen, last_seen, seen_count, categories_json, rule_ids_json, latest_reason,
              block_status, block_reason, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &[
            DbValue::Text("node-a:8.8.8.8".to_string()),
            DbValue::Text("node-a".to_string()),
            DbValue::Text("8.8.8.8".to_string()),
            DbValue::Text("ipv4".to_string()),
            DbValue::Text("8.8.8.0/24".to_string()),
            DbValue::Text("unknown".to_string()),
            DbValue::Text("unknown".to_string()),
            DbValue::Text("unknown".to_string()),
            DbValue::Text(now.clone()),
            DbValue::Text(now.clone()),
            DbValue::Integer(3),
            DbValue::Text(r#"["web"]"#.to_string()),
            DbValue::Text(r#"["WEB-001"]"#.to_string()),
            DbValue::Text("web_probe family=env_file count=3".to_string()),
            DbValue::Text("blocked".to_string()),
            DbValue::Text("web probe request_count=3".to_string()),
            DbValue::Text(now),
        ],
    )
    .await
    .expect("insert probe source");
    let dataset = PanelDataset {
        table: "probe_sources",
        order_column: "last_seen",
        active_filter: None,
        search_columns: &[],
        columns: &[
            "last_seen",
            "node_id AS node_name",
            "source_ip",
            "categories_json",
            "rule_ids_json",
            "latest_reason",
        ],
    };
    let request = PageRequest {
        from: None,
        to: None,
        query: None,
        limit: 10,
        offset: 0,
    };
    let (private_page, _) = repo
        .query_page(dataset, &request, PanelRole::Private, None)
        .await
        .expect("admin query");
    let (mut public_page, _) = repo
        .query_page(dataset, &request, PanelRole::Public, None)
        .await
        .expect("public query");
    scope_panel_value(&mut public_page, PanelRole::Public);
    scope_probe_source_rows(&mut public_page, PanelRole::Public);
    let private_text = serde_json::to_string(&private_page).expect("json");
    let public_text = serde_json::to_string(&public_page).expect("json");

    assert!(private_text.contains("8.8.8.8"));
    assert!(private_text.contains(r#""categories":["web"]"#));
    assert!(private_text.contains("node-a"));
    assert!(public_text.contains("8.8.8.8"));
    assert!(!public_text.contains("node-a"));
    assert!(!public_text.contains("node_name"));
    assert!(!public_text.contains("8.8.8.0/24"));
    assert!(!public_text.contains("web probe request_count=3"));
}

#[test]
fn panel_admin_path_and_theme_config_are_normalized() {
    assert_eq!(normalize_panel_path("secure-admin/"), "/secure-admin");
    assert_eq!(normalize_panel_path(""), DEFAULT_ADMIN_PATH);
    assert!(request_path_matches_admin(
        "/cryptocaigou",
        Some("/cryptocaigou")
    ));
    assert!(request_path_matches_admin(
        "/cryptocaigou",
        Some("cryptocaigou/")
    ));
    assert!(request_path_matches_admin(
        "/cryptocaigou",
        Some("/cryptocaigou?page=nodes")
    ));
    assert!(!request_path_matches_admin("/cryptocaigou", Some("/")));
    assert!(!request_path_matches_admin("/cryptocaigou", Some("")));

    let themes = parse_panel_themes("default:Default, ocean:Ocean Theme, ../bad:Bad");
    assert_eq!(themes[0].id, "default");
    assert_eq!(themes[1].id, "ocean");
    assert_eq!(themes[2].id, "bad");
}

#[test]
fn panel_node_status_uses_explicit_staleness_windows() {
    let now = Utc.with_ymd_and_hms(2026, 6, 25, 8, 0, 0).unwrap();
    let at = |minutes: i64| {
        serde_json::json!(now
            .checked_sub_signed(chrono::Duration::minutes(minutes))
            .expect("timestamp")
            .to_rfc3339())
    };
    let fresh = at(30);
    let stale = at(31);
    let offline = at(91);
    let retired = at(721);

    assert_eq!(
        panel_node_status("node-a", "0.3.0", Some(&fresh), now),
        "fresh"
    );
    assert_eq!(
        panel_node_status("node-a", "0.3.0", Some(&stale), now),
        "stale"
    );
    assert_eq!(
        panel_node_status("node-a", "0.3.0", Some(&offline), now),
        "offline"
    );
    assert_eq!(
        panel_node_status("node-a", "0.3.0", Some(&retired), now),
        "retired"
    );
}

#[tokio::test]
async fn settings_requires_auth_on_management_route_even_with_public_pages() {
    let mut state = test_state(Some("panel-token"));
    state.public_enabled = true;
    state.public_pages.insert("overview".to_string());
    state.public_pages.insert("nodes".to_string());
    state.admin_path = "/cryptocaigou".to_string();

    let axum::Json(value) = settings(
        State(state),
        HeaderMap::new(),
        Query(SettingsQuery {
            path: Some("/cryptocaigou".to_string()),
        }),
    )
    .await;

    assert_eq!(value["management_route"], true);
    assert_eq!(value["auth_required"], true);
    assert_eq!(value["role"], "public");
    assert_eq!(value["admin_path"], serde_json::Value::Null);
}

#[tokio::test]
async fn node_page_expands_probe_metrics_without_sensitive_identity() {
    let repo = test_repo();
    repo.init_schema().await.expect("schema");
    let now = Utc::now().to_rfc3339();
    let old = Utc::now()
        .checked_sub_signed(chrono::Duration::minutes(10))
        .expect("old timestamp")
        .to_rfc3339();
    repo.execute_write(
        "INSERT INTO nodes
             (node_id, node_name, host_id, hostname, agent_version, privacy_mode,
              enabled_features_json, storage_json, metrics_json, last_seen_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &[
            DbValue::Text("legacy-node-a".to_string()),
            DbValue::Text("node-a".to_string()),
            DbValue::Text(String::new()),
            DbValue::Text(String::new()),
            DbValue::Text("0.1.0".to_string()),
            DbValue::Text("strict".to_string()),
            DbValue::Text(r#"["ssh","panel"]"#.to_string()),
            DbValue::Text("{}".to_string()),
            DbValue::Text(r#"{"cpu_percent":99.0,"memory_used_percent":99.0}"#.to_string()),
            DbValue::Text(old.clone()),
            DbValue::Text(old),
        ],
    )
    .await
    .expect("insert legacy node");
    repo.execute_write(
        "INSERT INTO nodes
             (node_id, node_name, host_id, hostname, agent_version, privacy_mode,
              enabled_features_json, storage_json, metrics_json, last_seen_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &[
            DbValue::Text("local-host".to_string()),
            DbValue::Text("local-host".to_string()),
            DbValue::Text(String::new()),
            DbValue::Text(String::new()),
            DbValue::Text("smoke-test".to_string()),
            DbValue::Text("strict".to_string()),
            DbValue::Text(r#"["panel"]"#.to_string()),
            DbValue::Text("{}".to_string()),
            DbValue::Text(r#"{"cpu_percent":1.0}"#.to_string()),
            DbValue::Text(now.clone()),
            DbValue::Text(now.clone()),
        ],
    )
    .await
    .expect("insert placeholder node");
    repo.execute_write(
        "INSERT INTO nodes
             (node_id, node_name, host_id, hostname, agent_version, privacy_mode,
              enabled_features_json, storage_json, metrics_json, last_seen_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &[
            DbValue::Text("node-a".to_string()),
            DbValue::Text("node-a".to_string()),
            DbValue::Text(String::new()),
            DbValue::Text(String::new()),
            DbValue::Text("0.2.0".to_string()),
            DbValue::Text("strict".to_string()),
            DbValue::Text(r#"["ssh","panel"]"#.to_string()),
            DbValue::Text("{}".to_string()),
            DbValue::Text(r#"{"cpu_percent":12.5,"memory_used_percent":44.0}"#.to_string()),
            DbValue::Text(now.clone()),
            DbValue::Text(now),
        ],
    )
    .await
    .expect("insert node");
    let request = PageRequest {
        from: None,
        to: None,
        query: None,
        limit: 10,
        offset: 0,
    };

    let (mut page, total) = repo
        .latest_nodes_page(
            &["last_seen_at", "node_name", "agent_version", "metrics_json"],
            &request,
            PanelRole::Public,
            None,
        )
        .await
        .expect("node query");
    scope_panel_value(&mut page, PanelRole::Public);
    let text = serde_json::to_string(&page).expect("json");

    assert_eq!(total, 1);
    assert_eq!(page[0]["agent_version"], "0.2.0");
    assert_eq!(page[0]["metrics"]["cpu_percent"], 12.5);
    assert_eq!(page[0]["metrics"]["memory_used_percent"], 44.0);
    assert!(!text.contains("node_id"));
    assert!(!text.contains("host_id"));
    assert!(!text.contains("hostname"));
    assert!(!text.contains("metrics_json"));
}

#[test]
fn panel_token_accepts_bearer_authorization() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer panel-token"),
    );

    assert_eq!(panel_token_from_headers(&headers), Some("panel-token"));
}

#[test]
fn panel_token_rejects_legacy_header() {
    let mut headers = HeaderMap::new();
    headers.insert(
        "x-vps-sentinel-view-token",
        HeaderValue::from_static("panel-token"),
    );

    assert_eq!(panel_token_from_headers(&headers), None);
}

#[test]
fn panel_token_rejects_missing_or_malformed_header() {
    let mut headers = HeaderMap::new();
    assert_eq!(panel_token_from_headers(&headers), None);

    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Basic panel-token"),
    );
    assert_eq!(panel_token_from_headers(&headers), None);
}

#[test]
fn per_node_secret_overrides_shared_secret() {
    let mut nodes = BTreeMap::new();
    nodes.insert("node-a".to_string(), "node-secret".to_string());
    let resolver = SecretResolver {
        shared_secret: Some("shared".to_string()),
        node_secrets: nodes,
    };

    assert_eq!(resolver.secret_for("node-a"), Some("node-secret"));
    assert_eq!(resolver.secret_for("node-b"), Some("shared"));
}

#[test]
fn panel_token_can_read_and_write_only_when_explicitly_enabled() {
    let default_state = test_state(Some("panel-token"));
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer panel-token"),
    );

    assert!(verify_private_auth(&default_state, &headers).is_err());
    assert!(verify_private_write_auth(&default_state, &headers).is_err());

    let mut legacy_state = test_state(Some("panel-token"));
    legacy_state.legacy_token_enabled = true;
    assert!(verify_private_auth(&legacy_state, &headers).is_ok());
    assert!(verify_private_write_auth(&legacy_state, &headers).is_ok());
}

#[test]
fn public_role_requires_enabled_public_access() {
    let state = test_state(Some("panel-token"));
    let headers = HeaderMap::new();

    assert_eq!(
        resolve_panel_role(&state, &headers)
            .expect_err("public access is disabled by default")
            .code,
        "authentication_required"
    );

    let mut public_state = test_state(Some("panel-token"));
    public_state.public_enabled = true;
    assert_eq!(
        resolve_panel_role(&public_state, &headers).expect("public role"),
        PanelRole::Public
    );
}

#[test]
fn scope_removes_sensitive_fields_for_public() {
    let mut value = serde_json::json!({
        "id": "finding-1",
        "node_name": "node-a",
        "rule_id": "SSH-001",
        "reason": "web probe family=cgi request_count=10 backend=nft",
        "backend": "nftables",
        "evidence": [{"key": "cmdline", "value": "secret"}],
        "payload": {"token": "secret"},
        "recommendations": ["review service"]
    });

    scope_panel_value(&mut value, PanelRole::Public);
    let text = serde_json::to_string(&value).expect("json");

    assert!(text.contains("SSH-001"));
    assert!(text.contains("web_attack"));
    assert!(!text.contains("nftables"));
    assert!(!text.contains("cmdline"));
    assert!(!text.contains("payload"));
    assert!(!text.contains("recommendations"));
}

#[test]
fn finding_review_rejects_unknown_verdict() {
    let err = FindingReview::try_from(FindingReviewRequest {
        finding_id: "finding-1".to_string(),
        verdict: "ignore_forever".to_string(),
        note: String::new(),
        reviewer: String::new(),
    })
    .expect_err("unknown verdict should fail");

    assert_eq!(err.code, "invalid_review_verdict");
}

#[test]
fn panel_review_accepts_baseline_drift_target() {
    let review = PanelReview::try_from(PanelReviewRequest {
        target_type: "baseline_drifts".to_string(),
        target_id: "drift-1".to_string(),
        verdict: "confirmed".to_string(),
        note: "checked".to_string(),
        reviewer: "panel".to_string(),
    })
    .expect("baseline drift review should be valid");

    assert_eq!(review.target_type, ReviewTargetType::BaselineDrift);
    assert_eq!(review.target_id, "drift-1");
    assert_eq!(review.verdict, "confirmed");
}

#[test]
fn panel_review_rejects_unknown_target_type() {
    let err = PanelReview::try_from(PanelReviewRequest {
        target_type: "node".to_string(),
        target_id: "node-1".to_string(),
        verdict: "confirmed".to_string(),
        note: String::new(),
        reviewer: String::new(),
    })
    .expect_err("unknown target type should fail");

    assert_eq!(err.code, "invalid_review_target_type");
}

fn test_state(panel_token: Option<&str>) -> AppState {
    AppState {
        repo: Arc::new(test_repo()),
        secrets: Arc::new(SecretResolver {
            shared_secret: Some("shared".to_string()),
            node_secrets: BTreeMap::new(),
        }),
        panel_token: panel_token.map(str::to_string),
        legacy_token_enabled: false,
        public_enabled: false,
        public_pages: BTreeSet::new(),
        admin_path: DEFAULT_ADMIN_PATH.to_string(),
        theme: "default".to_string(),
        themes: parse_panel_themes(DEFAULT_THEMES),
        max_body_bytes: 1024 * 1024,
        geoip: Arc::new(std::sync::RwLock::new(PanelGeoIpResolver::default())),
        geoip_dir: std::env::temp_dir().join("liteguard-test-geoip"),
        database_url: "sqlite://:memory:".to_string(),
        master_key_file: None,
        geoip_city_db: None,
        geoip_asn_db: None,
        agent_releases_dir: std::env::temp_dir().join("liteguard-test-agent-releases"),
        events: broadcast::channel::<PanelStreamEvent>(8).0,
        stream_tickets: Arc::new(Mutex::new(BTreeMap::new())),
        summary_cache: Arc::new(Mutex::new(BTreeMap::new())),
        csp_header: HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'",
        ),
        started_at: Utc::now() - chrono::Duration::hours(1),
        liveness_policy: Arc::new(std::sync::RwLock::new(
            super::liveness_v2::NodeLivenessPolicy::default(),
        )),
        master_key: Arc::new(super::auth_v2::MasterKeyVault::from_key(MasterKey::random())),
        zerogate: Arc::new(super::zerogate_v2::ZeroGateRuntime::load("sqlite://:memory:")),
        password_hasher: PasswordHasher::new(),
        rate_limiter: DualRateLimiter::default(),
        trusted_proxies: Arc::new(Vec::new()),
        allow_insecure_http: true,
        default_timezone: super::timezone::DEFAULT_DISPLAY_TIMEZONE.to_string(),
    }
}

fn test_repo() -> Repository {
    let connection = Connection::open_in_memory().expect("memory sqlite");
    connection
        .execute_batch("PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;")
        .expect("pragmas");
    Repository {
        connection: Arc::new(Mutex::new(connection)),
    }
}

async fn send_req(
    app: &axum::Router,
    method: &str,
    uri: &str,
    cookie: Option<&str>,
    csrf: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, HeaderMap, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "127.0.0.1:8858")
        .header("origin", "http://127.0.0.1:8858");
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    if let Some(csrf) = csrf {
        builder = builder.header("x-csrf-token", csrf);
    }
    let req = if let Some(payload) = body {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
        builder
            .body(Body::from(payload.to_string()))
            .expect("request")
    } else {
        builder.body(Body::empty()).expect("request")
    };
    let mut req = req;
    req.extensions_mut().insert(ConnectInfo(
        "127.0.0.1:50000".parse::<SocketAddr>().unwrap(),
    ));
    let response = app.clone().oneshot(req).await.expect("oneshot");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, headers, json)
}

fn extract_session_cookie(headers: &HeaderMap) -> String {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|raw| raw.split(';').next().map(str::trim).map(str::to_string))
        .expect("set-cookie header")
}

#[tokio::test]
async fn at02_unauthenticated_access_is_denied_across_private_endpoints() {
    let state = test_state(Some("legacy-secret"));
    state.repo.init_schema().await.expect("schema");
    let app = build_router(
        state.clone(),
        Path::new("panel/web"),
        64 * 1024,
        1024 * 1024,
    );

    for path in [
        "/api/v1/summary",
        "/api/v1/trends",
        "/api/v1/nodes",
        "/api/v1/findings",
        "/api/v1/incidents",
        "/api/v1/baseline-drifts",
        "/api/v1/active-blocks",
        "/api/v1/attack-fingerprints",
        "/api/v1/probe-sources",
        "/api/v1/audit-logs",
        "/api/v1/stream-ticket",
        "/api/v2/auth/me",
        "/api/v2/users",
        "/api/v2/audit",
    ] {
        let (status, _, _) = send_req(&app, "GET", path, None, None, None).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "path {path} must require auth"
        );
    }

    // Legacy PANEL_TOKEN must be rejected when legacy_token_enabled is false (default).
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/nodes")
        .header("host", "127.0.0.1:8858")
        .header(header::AUTHORIZATION, "Bearer legacy-secret")
        .body(Body::empty())
        .unwrap();
    let mut req = req;
    req.extensions_mut().insert(ConnectInfo(
        "127.0.0.1:50000".parse::<SocketAddr>().unwrap(),
    ));
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // /api/v1/settings must not leak admin_path when unauthenticated.
    let (status, _, settings_val) =
        send_req(&app, "GET", "/api/v1/settings", None, None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(settings_val["auth_required"], true);
    assert_eq!(settings_val["admin_path"], Value::Null);
    assert_eq!(settings_val["public_enabled"], false);
}

#[tokio::test]
async fn at03_and_at04_init_login_totp_recovery_csrf_and_rotation_flow() {
    let state = test_state(None);
    state.repo.init_schema().await.expect("schema");
    let (init_token, _) = state.repo.create_init_token().await.expect("init token");
    let app = build_router(
        state.clone(),
        Path::new("panel/web"),
        64 * 1024,
        1024 * 1024,
    );

    // Wrong init token fails
    let (status, _, _) = send_req(
        &app,
        "POST",
        "/api/v2/auth/init",
        None,
        None,
        Some(json!({
            "init_token": "wrong-token",
            "username": "admin1",
            "password": "correct-horse-battery-staple"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Short password fails
    let (status, _, err_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/init",
        None,
        None,
        Some(json!({
            "init_token": init_token,
            "username": "admin1",
            "password": "short"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err_body["code"], "password_too_short");

    // Valid init succeeds and sets session cookie
    let (status, headers, body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/init",
        None,
        None,
        Some(json!({
            "init_token": init_token,
            "username": "admin1",
            "password": "correct-horse-battery-staple"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let cookie = extract_session_cookie(&headers);
    let csrf = body["csrf_token"].as_str().unwrap().to_string();

    // Reusing init token fails
    let (status, _, _) = send_req(
        &app,
        "POST",
        "/api/v2/auth/init",
        None,
        None,
        Some(json!({
            "init_token": init_token,
            "username": "admin2",
            "password": "correct-horse-battery-staple"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // CSRF protection: POST without X-CSRF-Token fails
    let (status, _, _) = send_req(
        &app,
        "POST",
        "/api/v2/auth/totp/setup",
        Some(&cookie),
        None,
        Some(json!({ "current_password": "correct-horse-battery-staple" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Setup TOTP
    let (status, _, setup_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/totp/setup",
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "current_password": "correct-horse-battery-staple" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let secret_b32 = setup_body["secret_base32"].as_str().unwrap();
    let secret_bytes = data_encoding::BASE32_NOPAD
        .decode(secret_b32.as_bytes())
        .unwrap();
    let step = Utc::now().timestamp().div_euclid(30);
    let code = totp_code_at_step(&secret_bytes, step).unwrap();

    // Enable TOTP -> rotates session & returns recovery codes
    let (status, headers2, enable_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/totp/enable",
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "code": code })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let recovery_codes = enable_body["recovery_codes"].as_array().unwrap().clone();
    assert_eq!(recovery_codes.len(), 8);
    let rotated_cookie = extract_session_cookie(&headers2);
    assert_ne!(rotated_cookie, cookie);

    // Old session cookie is revoked after rotation
    let (status, _, _) = send_req(&app, "GET", "/api/v2/auth/me", Some(&cookie), None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Logout rotated session
    let rotated_csrf = enable_body["csrf_token"].as_str().unwrap();
    let (status, _, _) = send_req(
        &app,
        "POST",
        "/api/v2/auth/logout",
        Some(&rotated_cookie),
        Some(rotated_csrf),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Login requires TOTP challenge
    let (status, _, login_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/login",
        None,
        None,
        Some(json!({
            "username": "admin1",
            "password": "correct-horse-battery-staple"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(login_body["status"], "totp_required");
    let challenge = login_body["challenge_token"].as_str().unwrap().to_string();

    // Use recovery code once -> succeeds
    let rec_code = recovery_codes[0].as_str().unwrap().to_string();
    let (status, _, _) = send_req(
        &app,
        "POST",
        "/api/v2/auth/totp/verify",
        None,
        None,
        Some(json!({ "challenge_token": challenge, "code": rec_code })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Reusing same recovery code fails
    let (_, _, login_body2) = send_req(
        &app,
        "POST",
        "/api/v2/auth/login",
        None,
        None,
        Some(json!({
            "username": "admin1",
            "password": "correct-horse-battery-staple"
        })),
    )
    .await;
    let challenge2 = login_body2["challenge_token"].as_str().unwrap();
    let (status, _, _) = send_req(
        &app,
        "POST",
        "/api/v2/auth/totp/verify",
        None,
        None,
        Some(json!({ "challenge_token": challenge2, "code": rec_code })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn at05_viewer_rbac_and_node_scope_prevent_cross_node_access() {
    let state = test_state(None);
    state.repo.init_schema().await.expect("schema");
    let now = Utc::now().to_rfc3339();
    for (node, finding_id) in [("node-a", "find-a"), ("node-b", "find-b")] {
        state
            .repo
            .execute_write(
                "INSERT INTO nodes (node_id, node_name, host_id, hostname, agent_version, privacy_mode, enabled_features_json, storage_json, metrics_json, last_seen_at, updated_at)
                 VALUES (?, ?, '', '', '0.3.1', 'strict', '[]', '{}', '{}', ?, ?)",
                &[
                    DbValue::Text(node.to_string()),
                    DbValue::Text(node.to_string()),
                    DbValue::Text(now.clone()),
                    DbValue::Text(now.clone()),
                ],
            )
            .await
            .unwrap();
        state
            .repo
            .execute_write(
                "INSERT INTO findings (id, node_id, rule_id, title, severity, confidence, category, subject, timestamp, dedup_key, evidence_json, impact_json, recommendations_json, received_at)
                 VALUES (?, ?, 'SSH-001', ?, 'High', 'high', 'ssh', 'root', ?, ?, '[]', '[]', '[]', ?)",
                &[
                    DbValue::Text(finding_id.to_string()),
                    DbValue::Text(node.to_string()),
                    DbValue::Text(format!("alert on {node}")),
                    DbValue::Text(now.clone()),
                    DbValue::Text(finding_id.to_string()),
                    DbValue::Text(now.clone()),
                ],
            )
            .await
            .unwrap();
    }

    let (init_token, _) = state.repo.create_init_token().await.unwrap();
    let app = build_router(
        state.clone(),
        Path::new("panel/web"),
        64 * 1024,
        1024 * 1024,
    );

    // Init admin & create Viewer scoped ONLY to node-a
    let (_, headers, body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/init",
        None,
        None,
        Some(json!({
            "init_token": init_token,
            "username": "admin1",
            "password": "correct-horse-battery-staple"
        })),
    )
    .await;
    let admin_cookie = extract_session_cookie(&headers);
    let admin_csrf = body["csrf_token"].as_str().unwrap();

    let (status, _, _) = send_req(
        &app,
        "POST",
        "/api/v2/users",
        Some(&admin_cookie),
        Some(admin_csrf),
        Some(json!({
            "username": "viewer1",
            "password": "viewer-password-12345",
            "role": "viewer",
            "all_nodes": false,
            "node_ids": ["node-a"]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Login as viewer1
    let (status, v_headers, v_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/login",
        None,
        None,
        Some(json!({
            "username": "viewer1",
            "password": "viewer-password-12345"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let viewer_cookie = extract_session_cookie(&v_headers);
    let viewer_csrf = v_body["csrf_token"].as_str().unwrap();

    // Viewer sees ONLY node-a and find-a
    let (status, _, nodes_body) = send_req(
        &app,
        "GET",
        "/api/v1/nodes",
        Some(&viewer_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(nodes_body["total"], 1);
    assert_eq!(nodes_body["items"][0]["node_name"], "node-a");

    let (status, _, findings_body) = send_req(
        &app,
        "GET",
        "/api/v1/findings",
        Some(&viewer_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(findings_body["total"], 1);
    assert_eq!(findings_body["items"][0]["id"], "find-a");

    // Viewer cannot read find-b detail (node-b)
    let (status, _, _) = send_req(
        &app,
        "GET",
        "/api/v1/finding?id=find-b",
        Some(&viewer_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Viewer cannot submit review even on find-a
    let (status, _, _) = send_req(
        &app,
        "POST",
        "/api/v1/review",
        Some(&viewer_cookie),
        Some(viewer_csrf),
        Some(json!({ "target_type": "finding", "target_id": "find-a", "verdict": "confirmed" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Viewer cannot access admin users or audit endpoints
    let (status, _, _) = send_req(
        &app,
        "GET",
        "/api/v2/users",
        Some(&viewer_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = send_req(
        &app,
        "GET",
        "/api/v2/audit",
        Some(&viewer_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn https_enforcement_blocks_non_https_login_when_allow_insecure_http_is_false() {
    let mut state = test_state(None);
    state.allow_insecure_http = false;
    state.repo.init_schema().await.expect("schema");
    let app = build_router(
        state.clone(),
        Path::new("panel/web"),
        64 * 1024,
        1024 * 1024,
    );

    let (status, _, body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/login",
        None,
        None,
        Some(json!({ "username": "admin1", "password": "correct-horse-battery-staple" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["code"], "https_required");
}

#[tokio::test]
async fn at06_malicious_inputs_and_admin_available_nodes_are_handled_safely() {
    let state = test_state(None);
    state.repo.init_schema().await.expect("schema");
    let now = Utc::now().to_rfc3339();
    state
        .repo
        .execute_write(
            "INSERT INTO nodes (node_id, node_name, host_id, hostname, agent_version, privacy_mode, enabled_features_json, storage_json, metrics_json, last_seen_at, updated_at)
             VALUES (?, ?, '', '', '0.3.1', 'strict', '[]', '{}', '{}', ?, ?)",
            &[
                DbValue::Text("node-x".to_string()),
                DbValue::Text("edge-hk-01".to_string()),
                DbValue::Text(now.clone()),
                DbValue::Text(now),
            ],
        )
        .await
        .expect("insert node");
    let (init_token, _) = state.repo.create_init_token().await.expect("init token");
    let app = build_router(
        state.clone(),
        Path::new("panel/web"),
        64 * 1024,
        1024 * 1024,
    );

    let (status, headers, init_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/init",
        None,
        None,
        Some(json!({
            "init_token": init_token,
            "username": "secadmin",
            "password": "correct-horse-battery-staple"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let cookie = extract_session_cookie(&headers);
    let csrf = init_body["csrf_token"].as_str().unwrap();

    // XSS username rejected with structured v2 error (never raw reflected HTML or 500)
    let (status, _, err_body) = send_req(
        &app,
        "POST",
        "/api/v2/users",
        Some(&cookie),
        Some(csrf),
        Some(json!({
            "username": "<script>alert(1)</script>",
            "password": "viewer-password-12345",
            "role": "viewer"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(err_body["code"].as_str().is_some());
    assert!(err_body["request_id"].as_str().is_some());
    assert!(!err_body["message"]
        .as_str()
        .unwrap_or("")
        .contains("<script>"));

    // Oversized password rejected cleanly without invoking KDF DoS
    let huge_password = "A".repeat(257);
    let (status, _, err_body) = send_req(
        &app,
        "POST",
        "/api/v2/users",
        Some(&cookie),
        Some(csrf),
        Some(json!({
            "username": "normal_user",
            "password": huge_password,
            "role": "viewer"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err_body["code"], "password_too_long");

    // Parameterized SQL search query handles SQLi payload safely
    let (status, _, findings_body) = send_req(
        &app,
        "GET",
        "/api/v1/findings?q=%27%20OR%201%3D1%20--",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(findings_body["total"], 0);

    // Admin users endpoint exposes available_nodes for scope management UI
    let (status, _, users_body) =
        send_req(&app, "GET", "/api/v2/users", Some(&cookie), None, None).await;
    assert_eq!(status, StatusCode::OK);
    let nodes = users_body["available_nodes"]
        .as_array()
        .expect("available_nodes");
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0]["node_id"], "node-x");
    assert_eq!(nodes[0]["node_name"], "edge-hk-01");
}

#[tokio::test]
async fn m2_v2_endpoints_overview_nodes_events_lifecycle_whitelist_checks_and_health() {
    let state = test_state(None);
    state.repo.init_schema().await.expect("schema");
    let now = Utc::now().to_rfc3339();
    for (node, title, subject, sev) in [
        ("node-a", "=CMD() ssh intrusion", "user root", "High"),
        ("node-b", "node-b finding", "port 6379", "Critical"),
    ] {
        state
            .repo
            .execute_write(
                "INSERT INTO nodes (node_id, node_name, host_id, hostname, agent_version, privacy_mode, enabled_features_json, storage_json, metrics_json, last_seen_at, updated_at)
                 VALUES (?, ?, '', ?, '0.3.1', 'strict', '[\"ssh\",\"fim\"]', '{}', '{\"cpu_percent\":12.5}', ?, ?)",
                &[
                    DbValue::Text(node.to_string()),
                    DbValue::Text(node.to_string()),
                    DbValue::Text(node.to_string()),
                    DbValue::Text(now.clone()),
                    DbValue::Text(now.clone()),
                ],
            )
            .await
            .unwrap();
        state
            .repo
            .execute_write(
                "INSERT INTO findings (id, node_id, rule_id, title, severity, confidence, category, subject, timestamp, dedup_key, evidence_json, impact_json, recommendations_json, received_at)
                 VALUES (?, ?, 'SSH-KEY-01', ?, ?, 'high', 'ssh', ?, ?, ?, '[]', '[]', '[]', ?)",
                &[
                    DbValue::Text(format!("find-{node}")),
                    DbValue::Text(node.to_string()),
                    DbValue::Text(title.to_string()),
                    DbValue::Text(sev.to_string()),
                    DbValue::Text(subject.to_string()),
                    DbValue::Text(now.clone()),
                    DbValue::Text(format!("dedup-{node}")),
                    DbValue::Text(now.clone()),
                ],
            )
            .await
            .unwrap();
    }
    state
        .repo
        .execute_write(
            "INSERT INTO active_blocks (id, node_id, ip, rule_id, finding_id, reason, backend, blocked_at, expires_at, expired, firewall_present, received_at)
             VALUES ('blk-1', 'node-a', '198.51.100.77', 'SSH-002', 'find-node-a', 'bruteforce', 'nftables', ?, NULL, 0, 1, ?)",
            &[DbValue::Text(now.clone()), DbValue::Text(now.clone())],
        )
        .await
        .unwrap();
    state
        .repo
        .execute_write(
            "INSERT INTO check_results (id, node_id, check_id, title, category, severity, status, evidence_summary, rationale, remediation, business_impact, verification, rule_version, applicable_distros, checked_at, received_at)
             VALUES
             ('chk-1', 'node-a', 'SCA-001', 'SSH 密码登录', 'ssh', 'high', 'pass', 'PasswordAuthentication no', '禁用密码登录减少暴力破解面', '保持禁用', '无', 'sshd -T', '1', 'linux', ?, ?),
             ('chk-2', 'node-a', 'SCA-005', '非 root UID 0', 'account', 'critical', 'fail', 'found extra uid0', '仅 root 应拥有 UID 0', '锁定异常账号', '可能影响使用该账号的脚本', 'awk -F: ...', '1', 'linux', ?, ?),
             ('chk-3', 'node-a', 'SCA-009', '系统更新', 'system', 'medium', 'unknown', 'apt metadata unreadable', '', '', '', '', '1', 'linux', ?, ?)",
            &[
                DbValue::Text(now.clone()),
                DbValue::Text(now.clone()),
                DbValue::Text(now.clone()),
                DbValue::Text(now.clone()),
                DbValue::Text(now.clone()),
                DbValue::Text(now.clone()),
            ],
        )
        .await
        .unwrap();

    let (init_token, _) = state.repo.create_init_token().await.unwrap();
    let app = build_router(
        state.clone(),
        Path::new("panel/web"),
        64 * 1024,
        1024 * 1024,
    );

    // Public liveness probe leaks no node data
    let (status, _, healthz_body) =
        send_req(&app, "GET", "/api/v2/healthz", None, None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(healthz_body["status"], "ok");
    assert!(healthz_body.get("nodes").is_none());

    // Init admin & create scoped viewer (node-a only, no export)
    let (_, a_headers, a_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/init",
        None,
        None,
        Some(json!({
            "init_token": init_token,
            "username": "m2admin",
            "password": "correct-horse-battery-staple"
        })),
    )
    .await;
    let admin_cookie = extract_session_cookie(&a_headers);
    let admin_csrf = a_body["csrf_token"].as_str().unwrap().to_string();

    let (status, _, _) = send_req(
        &app,
        "POST",
        "/api/v2/users",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "username": "m2viewer",
            "password": "viewer-password-12345",
            "role": "viewer",
            "all_nodes": false,
            "can_export": false,
            "node_ids": ["node-a"]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (_, v_headers, v_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/login",
        None,
        None,
        Some(json!({
            "username": "m2viewer",
            "password": "viewer-password-12345"
        })),
    )
    .await;
    let viewer_cookie = extract_session_cookie(&v_headers);
    let viewer_csrf = v_body["csrf_token"].as_str().unwrap().to_string();

    // Overview & Nodes enforce node scope for viewer
    let (status, _, ov_body) = send_req(
        &app,
        "GET",
        "/api/v2/overview?range=24h",
        Some(&viewer_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ov_body["cards"]["total_nodes"], 1);
    assert_eq!(ov_body["cards"]["active_bans"], 1);

    let (status, _, _) = send_req(
        &app,
        "GET",
        "/api/v2/nodes/node-b",
        Some(&viewer_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, node_a_body) = send_req(
        &app,
        "GET",
        "/api/v2/nodes/node-a",
        Some(&viewer_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(node_a_body["blocks"].as_array().unwrap().len(), 1);
    assert_eq!(node_a_body["checks"].as_array().unwrap().len(), 3);

    // Viewer cannot export CSV or view system health
    let (status, _, _) = send_req(
        &app,
        "GET",
        "/api/v2/events/export",
        Some(&viewer_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = send_req(
        &app,
        "GET",
        "/api/v2/system/health",
        Some(&viewer_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Viewer cannot review event
    let (status, _, _) = send_req(
        &app,
        "POST",
        "/api/v2/events/find-node-a/review",
        Some(&viewer_cookie),
        Some(&viewer_csrf),
        Some(json!({ "target_type": "finding", "state": "confirmed", "reason": "nope" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Admin reviews event across lifecycle states & verifies append-only history
    for (st, reason) in [
        ("investigating", "检查指纹"),
        ("confirmed", "确认风险"),
        ("closed", "处理完成"),
    ] {
        let (status, _, _) = send_req(
            &app,
            "POST",
            "/api/v2/events/find-node-a/review",
            Some(&admin_cookie),
            Some(&admin_csrf),
            Some(json!({ "target_type": "finding", "state": st, "reason": reason })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
    let (status, _, ev_detail) = send_req(
        &app,
        "GET",
        "/api/v2/events/find-node-a?target_type=finding",
        Some(&admin_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ev_detail["status"], "closed");
    assert_eq!(ev_detail["review_history"].as_array().unwrap().len(), 3);

    // Admin CSV export neutralizes leading '=' spreadsheet formulas
    let export_req = Request::builder()
        .method("GET")
        .uri("/api/v2/events/export")
        .header(header::COOKIE, &admin_cookie)
        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))))
        .body(Body::empty())
        .unwrap();
    let export_resp = app.clone().oneshot(export_req).await.unwrap();
    assert_eq!(export_resp.status(), StatusCode::OK);
    let csv_bytes = export_resp.into_body().collect().await.unwrap().to_bytes();
    let csv_text = String::from_utf8(csv_bytes.to_vec()).unwrap();
    assert!(csv_text.contains("'=CMD() ssh intrusion"));

    // Whitelist creation flags conflicting active ban
    let (status, _, wl_body) = send_req(
        &app,
        "POST",
        "/api/v2/whitelist",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "cidr": "198.51.100.77", "scope": "global", "reason": "rescue" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(wl_body["conflicting_active_bans"], 1);

    // SCA checks compute weighted score (pass high=3 / (high=3 + critical=5) = 38%) & coverage (2/3 = 67%)
    let (status, _, chk_body) = send_req(
        &app,
        "GET",
        "/api/v2/checks",
        Some(&viewer_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(chk_body["summary"]["score"], 38);
    assert_eq!(chk_body["summary"]["coverage_percent"], 67);
    assert_eq!(chk_body["items"][0]["check_id"], "SCA-005");

    // Admin system health reports sqlite sizes and counts
    let (status, _, sys_body) = send_req(
        &app,
        "GET",
        "/api/v2/system/health",
        Some(&admin_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(sys_body["database"]["backend"], "sqlite");
    assert_eq!(sys_body["nodes"]["total"], 2);
}

struct AgentV2Request<'a> {
    method: &'a str,
    path: &'a str,
    node_id: &'a str,
    key_id: &'a str,
    secret: &'a str,
    ts: i64,
    nonce: &'a str,
    body_val: Value,
}

async fn send_agent_v2_req(app: &axum::Router, req: AgentV2Request<'_>) -> (StatusCode, Value) {
    let raw_bytes = if matches!(req.body_val, Value::Null) {
        Vec::new()
    } else {
        serde_json::to_vec(&req.body_val).unwrap()
    };
    let body_hash = sentinel_core::panel_auth::panel_body_sha256_hex(&raw_bytes);
    let sig = sentinel_core::panel_auth::panel_v2_signature_hex(
        req.secret,
        req.method,
        req.path,
        req.ts,
        req.nonce,
        &body_hash,
        req.node_id,
    );
    let http_req = Request::builder()
        .method(req.method)
        .uri(req.path)
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-liteguard-node-id", req.node_id)
        .header("x-liteguard-key-id", req.key_id)
        .header("x-liteguard-timestamp", req.ts.to_string())
        .header("x-liteguard-nonce", req.nonce)
        .header("x-liteguard-body-sha256", body_hash)
        .header("x-liteguard-signature", sig)
        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40001))))
        .body(Body::from(raw_bytes))
        .unwrap();
    let resp = app.clone().oneshot(http_req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

#[tokio::test]
async fn at15_at16_and_at20_enrollment_hmac_replay_dedup_rotation_and_notifications() {
    let state = test_state(None);
    state.repo.init_schema().await.expect("schema");
    let (init_token, _) = state.repo.create_init_token().await.unwrap();
    let app = build_router(
        state.clone(),
        Path::new("panel/web"),
        64 * 1024,
        1024 * 1024,
    );

    // Init admin
    let (_, a_headers, a_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/init",
        None,
        None,
        Some(json!({
            "init_token": init_token,
            "username": "fleetadmin",
            "password": "correct-horse-battery-staple"
        })),
    )
    .await;
    let admin_cookie = extract_session_cookie(&a_headers);
    let admin_csrf = a_body["csrf_token"].as_str().unwrap().to_string();

    // Create notification channel & verify SSRF blocks metadata IP + secret is never echoed back (AT-20)
    let (status, _, ssrf_err) = send_req(
        &app,
        "POST",
        "/api/v2/notification-channels",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "name": "bad-hook",
            "kind": "webhook",
            "config": { "url": "http://169.254.169.254/latest/meta-data" }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(ssrf_err["code"], "ssrf_blocked_ip");

    let (status, _, ch_res) = send_req(
        &app,
        "POST",
        "/api/v2/notification-channels",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "name": "ops-tg",
            "kind": "telegram",
            "min_severity": "medium",
            "dedup_window_seconds": 300,
            "config": { "bot_token": "123456:SECRETTOKEN", "chat_id": "999999" }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let ch_list = send_req(
        &app,
        "GET",
        "/api/v2/notification-channels",
        Some(&admin_cookie),
        None,
        None,
    )
    .await
    .2;
    assert!(!ch_list.to_string().contains("SECRETTOKEN"));
    assert_eq!(
        ch_list["items"][0]["config_masked"]["bot_token_configured"],
        true
    );

    // Issue single-use 15m enrollment token
    let (status, _, enr) = send_req(
        &app,
        "POST",
        "/api/v2/enrollments",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "label": "edge-node-01" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let enr_token = enr["enrollment_token"].as_str().unwrap().to_string();

    // Agent enrolls & gets per-node secret + private UUID
    let (status, _, enrolled) = send_req(
        &app,
        "POST",
        "/api/v2/agent/enroll",
        None,
        None,
        Some(json!({
            "enrollment_token": enr_token,
            "hostname": "edge-01",
            "agent_version": "0.3.1",
            "capabilities": { "firewall": "nftables" }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let node_id = enrolled["node_id"].as_str().unwrap().to_string();
    let key_id_1 = enrolled["key_id"].as_str().unwrap().to_string();
    let secret_1 = enrolled["node_secret"].as_str().unwrap().to_string();

    // Reusing consumed enrollment token fails (409)
    let (status, _, _) = send_req(
        &app,
        "POST",
        "/api/v2/agent/enroll",
        None,
        None,
        Some(json!({
            "enrollment_token": enr_token,
            "hostname": "edge-02",
            "agent_version": "0.3.1"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let now_ts = Utc::now().timestamp();
    // Expired timestamp rejected (AT-15)
    let (status, err) = send_agent_v2_req(
        &app,
        AgentV2Request {
            method: "POST",
            path: "/api/v2/agent/heartbeat",
            node_id: &node_id,
            key_id: &key_id_1,
            secret: &secret_1,
            ts: now_ts - 600,
            nonce: "nonce-old",
            body_val: json!({ "agent_version": "0.3.1" }),
        },
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(err["code"], "timestamp_out_of_window");

    // Valid heartbeat accepted
    let (status, hb_ok) = send_agent_v2_req(
        &app,
        AgentV2Request {
            method: "POST",
            path: "/api/v2/agent/heartbeat",
            node_id: &node_id,
            key_id: &key_id_1,
            secret: &secret_1,
            ts: now_ts,
            nonce: "nonce-hb-1",
            body_val: json!({ "agent_version": "0.3.1", "enabled_features": ["ssh", "sca"] }),
        },
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(hb_ok["ok"], true);

    // Replay nonce rejected (AT-15)
    let (status, err) = send_agent_v2_req(
        &app,
        AgentV2Request {
            method: "POST",
            path: "/api/v2/agent/heartbeat",
            node_id: &node_id,
            key_id: &key_id_1,
            secret: &secret_1,
            ts: now_ts,
            nonce: "nonce-hb-1",
            body_val: json!({ "agent_version": "0.3.1" }),
        },
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["code"], "replay_detected");

    // Send same event_id twice (AT-16 dedup) + verify second is counted as duplicate
    let batch_payload = json!({
        "events": [
            {
                "event_id": "evt-001",
                "kind": "finding",
                "observed_at": Utc::now().to_rfc3339(),
                "rule_id": "SSH-002",
                "title": "SSH brute force",
                "severity": "medium",
                "category": "ssh",
                "summary": "10 failed attempts"
            },
            {
                "event_id": "evt-002",
                "kind": "finding",
                "observed_at": Utc::now().to_rfc3339(),
                "rule_id": "SSH-002",
                "title": "SSH brute force 2",
                "severity": "medium",
                "category": "ssh",
                "summary": "12 failed attempts"
            }
        ],
        "checks": [
            {
                "check_id": "SCA-001",
                "title": "SSH PasswordAuthentication",
                "category": "ssh",
                "severity": "high",
                "status": "pass",
                "evidence_summary": "PasswordAuthentication no"
            }
        ]
    });
    let (status, ev_res1) = send_agent_v2_req(
        &app,
        AgentV2Request {
            method: "POST",
            path: "/api/v2/agent/events",
            node_id: &node_id,
            key_id: &key_id_1,
            secret: &secret_1,
            ts: now_ts,
            nonce: "nonce-ev-1",
            body_val: batch_payload.clone(),
        },
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ev_res1["accepted"], 3); // 2 events + 1 check
    assert_eq!(ev_res1["duplicates"], 0);

    let (status, ev_res2) = send_agent_v2_req(
        &app,
        AgentV2Request {
            method: "POST",
            path: "/api/v2/agent/events",
            node_id: &node_id,
            key_id: &key_id_1,
            secret: &secret_1,
            ts: now_ts,
            nonce: "nonce-ev-2",
            body_val: batch_payload,
        },
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ev_res2["duplicates"], 2);

    // Notification jobs queue reflects 5m dedup (1 pending + 1 suppressed for evt-002 same node+rule)
    let jobs = send_req(
        &app,
        "GET",
        "/api/v2/notification-jobs",
        Some(&admin_cookie),
        None,
        None,
    )
    .await
    .2;
    let job_items = jobs["items"].as_array().unwrap();
    assert_eq!(job_items.len(), 2);
    assert!(job_items.iter().any(|j| j["state"] == "pending"));
    assert!(job_items.iter().any(|j| j["state"] == "suppressed"));

    // Key rotation supports transition window and revocation blocks further telemetry immediately
    let (status, _, rot) = send_req(
        &app,
        "POST",
        &format!("/api/v2/nodes/{node_id}/rotate-key"),
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let key_id_2 = rot["key_id"].as_str().unwrap().to_string();
    let secret_2 = rot["node_secret"].as_str().unwrap().to_string();

    let (status, _) = send_agent_v2_req(
        &app,
        AgentV2Request {
            method: "POST",
            path: "/api/v2/agent/heartbeat",
            node_id: &node_id,
            key_id: &key_id_2,
            secret: &secret_2,
            ts: now_ts,
            nonce: "nonce-hb-rot",
            body_val: json!({ "agent_version": "0.3.1" }),
        },
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, _) = send_req(
        &app,
        "POST",
        &format!("/api/v2/nodes/{node_id}/revoke"),
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, err) = send_agent_v2_req(
        &app,
        AgentV2Request {
            method: "POST",
            path: "/api/v2/agent/heartbeat",
            node_id: &node_id,
            key_id: &key_id_2,
            secret: &secret_2,
            ts: now_ts,
            nonce: "nonce-hb-after-revoke",
            body_val: json!({ "agent_version": "0.3.1" }),
        },
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(err["code"], "node_revoked");
    let _ = ch_res;
}

#[tokio::test]
async fn at17_at18_at19_policies_layered_publish_totp_gate_and_signed_commands() {
    let state = test_state(None);
    state.repo.init_schema().await.expect("schema");
    let (init_token, _) = state.repo.create_init_token().await.unwrap();
    let app = build_router(
        state.clone(),
        Path::new("panel/web"),
        64 * 1024,
        1024 * 1024,
    );

    // Init admin & get session
    let (_, a_headers, a_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/init",
        None,
        None,
        Some(json!({
            "init_token": init_token,
            "username": "secadmin",
            "password": "correct-horse-battery-staple"
        })),
    )
    .await;
    let admin_cookie = extract_session_cookie(&a_headers);
    let admin_csrf = a_body["csrf_token"].as_str().unwrap().to_string();

    // Enroll node (defaults remote_control_enabled=false)
    let (_, _, enr) = send_req(
        &app,
        "POST",
        "/api/v2/enrollments",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "label": "node-ctl-1" })),
    )
    .await;
    let enr_tok = enr["enrollment_token"].as_str().unwrap().to_string();
    let (_, _, enrolled) = send_req(
        &app,
        "POST",
        "/api/v2/agent/enroll",
        None,
        None,
        Some(json!({
            "enrollment_token": enr_tok,
            "hostname": "host-ctl-1",
            "agent_version": "0.3.1"
        })),
    )
    .await;
    let node_id = enrolled["node_id"].as_str().unwrap().to_string();
    let key_id = enrolled["key_id"].as_str().unwrap().to_string();
    let secret = enrolled["node_secret"].as_str().unwrap().to_string();

    // Policy reject unknown/arbitrary TOML fields (AT-19)
    let (status, err, _) = send_req(
        &app,
        "POST",
        "/api/v2/policies",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "target_scope": "global",
            "body": { "arbitrary_shell": "id" }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let _ = err;

    // Create & publish global policy draft, check diff & agent pull
    let (status, _, draft) = send_req(
        &app,
        "POST",
        "/api/v2/policies",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "name": "strict-ssh",
            "target_scope": "global",
            "body": { "ssh_max_failures": 8, "ssh_ban_seconds": 1800 }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let ver_id = draft["version"]["id"].as_str().unwrap().to_string();

    let (status, _, diff_res) = send_req(
        &app,
        "GET",
        &format!("/api/v2/policies/{ver_id}/diff"),
        Some(&admin_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(diff_res["toml_snippet"]
        .as_str()
        .unwrap()
        .contains("block_ttl_seconds = 1800"));

    let (status, _, _) = send_req(
        &app,
        "POST",
        &format!("/api/v2/policies/{ver_id}/publish"),
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let now_ts = Utc::now().timestamp();
    let (status, pulled) = send_agent_v2_req(
        &app,
        AgentV2Request {
            method: "GET",
            path: "/api/v2/agent/policy",
            node_id: &node_id,
            key_id: &key_id,
            secret: &secret,
            ts: now_ts,
            nonce: "nonce-pol-get-1",
            body_val: Value::Null,
        },
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(pulled["policy"]["ssh_ban_seconds"], 1800);
    let ctrl_pub_hex = pulled["control_public_key_hex"]
        .as_str()
        .unwrap()
        .to_string();

    // Admin without TOTP cannot invoke remote command (AT-17)
    let (status, _, cmd_err) = send_req(
        &app,
        "POST",
        "/api/v2/commands",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "node_id": node_id,
            "command_type": "temp_ban_ip",
            "args": { "ip": "8.8.8.8", "ttl_seconds": 600 }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(cmd_err["code"], "totp_required");

    // Enable TOTP for admin
    let (_, _, setup) = send_req(
        &app,
        "POST",
        "/api/v2/auth/totp/setup",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "current_password": "correct-horse-battery-staple" })),
    )
    .await;
    let secret_bytes = data_encoding::BASE32_NOPAD
        .decode(setup["secret_base32"].as_str().unwrap().as_bytes())
        .unwrap();
    let totp_code =
        totp_code_at_step(&secret_bytes, Utc::now().timestamp().div_euclid(30)).unwrap();
    let (status, headers2, enable_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/totp/enable",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "code": totp_code })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let admin_cookie = extract_session_cookie(&headers2);
    let admin_csrf = enable_body["csrf_token"].as_str().unwrap().to_string();

    // Even with TOTP enabled, node default remote_control_enabled=false still rejects command (AT-17)
    let (status, _, cmd_err2) = send_req(
        &app,
        "POST",
        "/api/v2/commands",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "node_id": node_id,
            "command_type": "temp_ban_ip",
            "args": { "ip": "8.8.8.8", "ttl_seconds": 600 }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(cmd_err2["code"], "remote_control_disabled");

    // Node explicitly reports local authorization + rescue IP boundary in signed heartbeat
    let (status, _) = send_agent_v2_req(
        &app,
        AgentV2Request {
            method: "POST",
            path: "/api/v2/agent/heartbeat",
            node_id: &node_id,
            key_id: &key_id,
            secret: &secret,
            ts: now_ts,
            nonce: "nonce-hb-ctl-en",
            body_val: json!({
                "agent_version": "0.3.1",
                "capabilities": {
                    "remote_control_enabled": true,
                    "remote_control_max_ban_seconds": 3600,
                    "remote_control_rescue_ips": ["1.2.3.4/32"]
                }
            }),
        },
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Rescue IP ban rejected even over remote control (AT-18)
    let (status, _, rescue_err) = send_req(
        &app,
        "POST",
        "/api/v2/commands",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "node_id": node_id,
            "command_type": "temp_ban_ip",
            "args": { "ip": "1.2.3.4", "ttl_seconds": 600 }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(rescue_err["code"], "command_validation_failed");

    // Valid command succeeds & Ed25519 signature verifies with pinned control public key
    let (status, _, queued) = send_req(
        &app,
        "POST",
        "/api/v2/commands",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "node_id": node_id,
            "command_type": "temp_ban_ip",
            "args": { "ip": "8.8.8.8", "ttl_seconds": 600 }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let cmd_id = queued["command"]["id"].as_str().unwrap().to_string();

    let (status, polled) = send_agent_v2_req(
        &app,
        AgentV2Request {
            method: "POST",
            path: "/api/v2/agent/commands/poll",
            node_id: &node_id,
            key_id: &key_id,
            secret: &secret,
            ts: now_ts,
            nonce: "nonce-poll-1",
            body_val: json!({}),
        },
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let cmd_item = &polled["items"][0];
    assert_eq!(cmd_item["command_id"], cmd_id);
    assert!(sentinel_core::control_plane::verify_command_ed25519(
        &ctrl_pub_hex,
        &sentinel_core::control_plane::SignedCommandEnvelope {
            command_id: cmd_item["command_id"].as_str().unwrap(),
            node_id: cmd_item["node_id"].as_str().unwrap(),
            command_type: cmd_item["command_type"].as_str().unwrap(),
            args_canonical_json: cmd_item["args_canonical_json"].as_str().unwrap(),
            idempotency_key: cmd_item["idempotency_key"].as_str().unwrap(),
            expires_at_rfc3339: cmd_item["expires_at"].as_str().unwrap(),
        },
        cmd_item["signature_hex"].as_str().unwrap(),
    ));

    let (status, ack) = send_agent_v2_req(
        &app,
        AgentV2Request {
            method: "POST",
            path: &format!("/api/v2/agent/commands/{cmd_id}/result"),
            node_id: &node_id,
            key_id: &key_id,
            secret: &secret,
            ts: now_ts,
            nonce: "nonce-cmd-res-1",
            body_val: json!({
                "attempt": 1,
                "state": "succeeded",
                "detail": "applied temp ban 600s",
                "actual_firewall_state": "nftables:active"
            }),
        },
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ack["ok"], true);
}

#[tokio::test]
async fn at21_and_at22_online_backup_restore_tamper_rejection_and_retention_prune() {
    let dir_path = std::env::temp_dir().join(format!("liteguard-m6-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir_path).unwrap();
    let db_path = dir_path.join("panel.db");
    let db_url = format!("sqlite://{}", db_path.display());
    let repo = Repository::connect(super::DatabaseBackend::Sqlite, &db_url)
        .await
        .unwrap();
    repo.init_schema().await.unwrap();
    let master_key = MasterKey::random();

    // Insert critical admin + expired nonce + old finding
    repo.create_init_token().await.unwrap();
    let old_ts = (Utc::now() - chrono::Duration::days(60)).to_rfc3339();
    {
        let conn = repo.connection.lock().unwrap();
        conn.execute(
            "INSERT INTO nodes (node_id, node_name, host_id, hostname, agent_version, privacy_mode, enabled_features_json, storage_json, metrics_json, last_seen_at, updated_at)
             VALUES ('n1', 'node-1', 'n1', 'h1', '0.3.1', 'strict', '[]', '{}', '{}', ?1, ?1)",
            rusqlite::params![Utc::now().to_rfc3339()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO ingest_nonces (nonce, node_id, expires_at) VALUES ('expired-nonce', 'n1', 100)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO findings (id, node_id, rule_id, title, severity, confidence, category, subject, review_signature, timestamp, dedup_key, evidence_json, impact_json, recommendations_json, received_at)
             VALUES ('f-old-low', 'n1', 'TEST-1', 'old low', 'low', 'low', 'system', 's', '', ?1, 'k1', '[]', '[]', '[]', ?1)",
            rusqlite::params![old_ts],
        )
        .unwrap();
    }

    // Encrypted online backup + tamper rejection (AT-22)
    let enc_bak = dir_path.join("panel-enc.bak");
    let rep = crate::backup::backup_sqlite(&repo, &db_url, Some(&master_key), &enc_bak)
        .await
        .unwrap();
    assert!(rep.encrypted);
    assert!(enc_bak.exists());

    // Tamper backup ciphertext -> restore MUST fail without overwriting live DB
    let tampered_txt = std::fs::read_to_string(&enc_bak).unwrap();
    let bad_bak = dir_path.join("panel-bad.bak");
    let mut env_json: Value = serde_json::from_str(&tampered_txt).unwrap();
    env_json["sha256_plaintext"] = json!("0000");
    std::fs::write(&bad_bak, serde_json::to_vec(&env_json).unwrap()).unwrap();
    let wrong_key = MasterKey::random();
    assert!(crate::backup::restore_sqlite(&db_url, Some(&wrong_key), &enc_bak).is_err());
    assert!(crate::backup::restore_sqlite(&db_url, Some(&master_key), &bad_bak).is_err());

    // Retention prune preserves nodes while cleaning expired nonces and old low findings (AT-21)
    {
        let conn = repo.connection.lock().unwrap();
        let prune = crate::backup::prune_panel_retention(&conn, 30).unwrap();
        assert_eq!(prune.nonces_deleted, 1);
        assert_eq!(prune.findings_deleted, 1);
    }

    // Drop repo & restore encrypted backup -> old low finding & node are recovered cleanly!
    drop(repo);
    let pre_bak = crate::backup::restore_sqlite(&db_url, Some(&master_key), &enc_bak).unwrap();
    assert!(pre_bak.exists());
    let repo2 = Repository::connect(super::DatabaseBackend::Sqlite, &db_url)
        .await
        .unwrap();
    let cnt: i64 = repo2
        .connection
        .lock()
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM findings WHERE id = 'f-old-low'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(cnt, 1);
    drop(repo2);
    let _ = std::fs::remove_dir_all(&dir_path);
}

#[tokio::test]
async fn at26_100k_events_query_and_csv_export_performance() {
    let state = test_state(None);
    state.repo.init_schema().await.expect("schema");
    let (init_token, _) = state.repo.create_init_token().await.unwrap();

    // Seed 1 node + 100,000 findings in one transaction to benchmark realistic scale
    let now_str = Utc::now().to_rfc3339();
    {
        let mut conn = state.repo.connection.lock().unwrap();
        let tx = conn.transaction().unwrap();
        tx.execute(
            "INSERT INTO nodes (node_id, node_name, host_id, hostname, agent_version, privacy_mode, enabled_features_json, storage_json, metrics_json, last_seen_at, updated_at)
             VALUES ('scale-node', 'scale-01', 'scale-node', 'scale-01', '0.3.1', 'strict', '[]', '{}', '{}', ?1, ?1)",
            rusqlite::params![now_str],
        )
        .unwrap();
        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO findings (id, node_id, rule_id, title, severity, confidence, category, subject, review_signature, timestamp, dedup_key, evidence_json, impact_json, recommendations_json, received_at)
                 VALUES (?1, 'scale-node', 'SSH-002', 'SSH brute force', ?2, 'high', 'ssh', 'subj', '', ?3, ?4, '[]', '[]', '[]', ?3)",
            )
            .unwrap();
        for i in 0..100_000_usize {
            let id = format!("f-{i:06}");
            let sev = if i % 100 == 0 {
                "high"
            } else if i % 10 == 0 {
                "medium"
            } else {
                "low"
            };
            stmt.execute(rusqlite::params![id, sev, now_str, id])
                .unwrap();
        }
        drop(stmt);
        tx.commit().unwrap();
    }

    let app = build_router(
        state.clone(),
        Path::new("panel/web"),
        64 * 1024,
        1024 * 1024,
    );
    let (_, a_headers, _) = send_req(
        &app,
        "POST",
        "/api/v2/auth/init",
        None,
        None,
        Some(json!({
            "init_token": init_token,
            "username": "scaleadmin",
            "password": "correct-horse-battery-staple"
        })),
    )
    .await;
    let admin_cookie = extract_session_cookie(&a_headers);

    let t0 = std::time::Instant::now();
    let (status, _, ev_page) = send_req(
        &app,
        "GET",
        "/api/v2/events?target_type=finding&severity=high&limit=50&offset=500",
        Some(&admin_cookie),
        None,
        None,
    )
    .await;
    let query_ms = t0.elapsed().as_millis();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ev_page["items"].as_array().unwrap().len(), 50);

    let t1 = std::time::Instant::now();
    let (status, _, ov) = send_req(
        &app,
        "GET",
        "/api/v2/overview?range=24h",
        Some(&admin_cookie),
        None,
        None,
    )
    .await;
    let overview_ms = t1.elapsed().as_millis();
    assert_eq!(status, StatusCode::OK);
    assert!(ov["cards"]["total_nodes"].as_u64().unwrap() >= 1);

    let t2 = std::time::Instant::now();
    let req = Request::builder()
        .method("GET")
        .uri("/api/v2/events/export?target_type=finding&severity=high")
        .header(header::COOKIE, &admin_cookie)
        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40002))))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let csv_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let export_ms = t2.elapsed().as_millis();
    let csv_str = String::from_utf8_lossy(&csv_bytes);
    assert!(csv_str.starts_with("\u{FEFF}timestamp,target_type,id,"));
    // Verify bounded export row cap (header + <=5000 rows)
    let line_count = csv_str.lines().count();
    assert!(line_count > 100 && line_count <= 5005);
    eprintln!(
        "AT-26 100k-events benchmark: query_50ms={query_ms}ms overview_ms={overview_ms}ms export_csv_ms={export_ms}ms lines={line_count}"
    );
}

#[tokio::test]
async fn at_security_hardening_regression_suite() {
    // 1. public_pages populated while public_enabled=false must NOT open public endpoints.
    let mut pub_guard_state = test_state(None);
    pub_guard_state.public_enabled = false;
    pub_guard_state.public_pages.insert("overview".to_string());
    pub_guard_state.repo.init_schema().await.expect("schema");
    assert!(!crate::panel_public_access_enabled(&pub_guard_state));
    let guard_app = build_router(
        pub_guard_state,
        Path::new("panel/web"),
        64 * 1024,
        1024 * 1024,
    );
    let (st_unauth, _, _) = send_req(&guard_app, "GET", "/api/v1/summary", None, None, None).await;
    assert_eq!(st_unauth, StatusCode::UNAUTHORIZED);

    // 2. CSV formula injection neutralization handles whitespace and newlines.
    assert_eq!(crate::v2_api::csv_escape(" =1+1"), "' =1+1");
    assert_eq!(crate::v2_api::csv_escape("\t@SUM(A1)"), "'\t@SUM(A1)");
    assert_eq!(
        crate::v2_api::csv_escape("ok\n=cmd|'/C calc'!A0"),
        "\"ok\n'=cmd|'/C calc'!A0\""
    );

    // 3. Trusted proxy X-Forwarded-Proto takes right-most hop (client-injected https, http rejected).
    let mut https_state = test_state(None);
    https_state.allow_insecure_http = false;
    https_state.trusted_proxies =
        Arc::new(crate::parse_trusted_proxies(Some("127.0.0.1/32")).expect("trusted proxy"));
    https_state.repo.init_schema().await.expect("schema");
    let https_app = build_router(https_state, Path::new("panel/web"), 64 * 1024, 1024 * 1024);
    let spoof_req = Request::builder()
        .method("POST")
        .uri("/api/v2/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-forwarded-proto", "https, http")
        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40100))))
        .body(Body::from(
            json!({ "username": "admin1", "password": "correct-horse-battery-staple" }).to_string(),
        ))
        .unwrap();
    let spoof_resp = https_app.oneshot(spoof_req).await.unwrap();
    assert_eq!(spoof_resp.status(), StatusCode::FORBIDDEN);

    // 4. Full panel RBAC, IDOR, Reauth, SSRF, and WS Origin checks.
    let state = test_state(None);
    state.repo.init_schema().await.expect("schema");
    let now = Utc::now().to_rfc3339();
    for nid in ["node-sec-a", "node-sec-b"] {
        state
            .repo
            .execute_write(
                "INSERT INTO nodes (node_id, node_name, host_id, hostname, agent_version, privacy_mode, enabled_features_json, storage_json, metrics_json, last_seen_at, updated_at)
                 VALUES (?, ?, '', '', '0.3.1', 'strict', '[]', '{}', '{}', ?, ?)",
                &[
                    DbValue::Text(nid.to_string()),
                    DbValue::Text(nid.to_string()),
                    DbValue::Text(now.clone()),
                    DbValue::Text(now.clone()),
                ],
            )
            .await
            .unwrap();
    }
    state
        .repo
        .execute_write(
            "INSERT INTO commands (id, node_id, command_type, args_json, state, idempotency_key, signature_hex, requested_by, approved_by, expires_at, created_at, updated_at)
             VALUES ('cmd-sec-b', 'node-sec-b', 'run_checks', '{}', 'queued', 'idem-b', '00', 'admin1', 'admin1', ?, ?, ?)",
            &[
                DbValue::Text((Utc::now() + chrono::Duration::minutes(10)).to_rfc3339()),
                DbValue::Text(now.clone()),
                DbValue::Text(now.clone()),
            ],
        )
        .await
        .unwrap();

    let (init_token, _) = state.repo.create_init_token().await.unwrap();
    let app = build_router(
        state.clone(),
        Path::new("panel/web"),
        64 * 1024,
        1024 * 1024,
    );

    let (_, admin_headers, admin_init) = send_req(
        &app,
        "POST",
        "/api/v2/auth/init",
        None,
        None,
        Some(json!({
            "init_token": init_token,
            "username": "secadmin",
            "password": "correct-horse-battery-staple"
        })),
    )
    .await;
    let admin_cookie = extract_session_cookie(&admin_headers);
    let admin_csrf = admin_init["csrf_token"].as_str().unwrap().to_string();

    // Viewer cannot receive can_block=true even when requested
    let (st_uv, _, uv_body) = send_req(
        &app,
        "POST",
        "/api/v2/users",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "username": "secviewer",
            "password": "viewer-password-12345",
            "role": "viewer",
            "all_nodes": false,
            "can_block": true,
            "node_ids": ["node-sec-a"]
        })),
    )
    .await;
    assert_eq!(st_uv, StatusCode::OK);
    assert_eq!(uv_body["user"]["can_block"], false);

    // Scoped operator on node-sec-a only
    let (st_uo, _, _) = send_req(
        &app,
        "POST",
        "/api/v2/users",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "username": "secop",
            "password": "operator-password-12345",
            "role": "operator",
            "all_nodes": false,
            "can_block": true,
            "node_ids": ["node-sec-a"]
        })),
    )
    .await;
    assert_eq!(st_uo, StatusCode::OK);

    let (_, vh, vb) = send_req(
        &app,
        "POST",
        "/api/v2/auth/login",
        None,
        None,
        Some(json!({ "username": "secviewer", "password": "viewer-password-12345" })),
    )
    .await;
    let v_cookie = extract_session_cookie(&vh);
    let v_csrf = vb["csrf_token"].as_str().unwrap();

    // Viewer settings admin_path hidden & policies/commands/notifications blocked
    let (st_set, _, set_body) =
        send_req(&app, "GET", "/api/v1/settings", Some(&v_cookie), None, None).await;
    assert_eq!(st_set, StatusCode::OK);
    assert_eq!(set_body["admin_path"], Value::Null);
    for path in [
        "/api/v2/policies",
        "/api/v2/commands",
        "/api/v2/notification-channels",
    ] {
        let (st, _, _) = send_req(&app, "GET", path, Some(&v_cookie), None, None).await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "expected 403 for viewer on {path}"
        );
    }
    let (st_vc, _, _) = send_req(
        &app,
        "POST",
        "/api/v2/commands/cmd-sec-b/cancel",
        Some(&v_cookie),
        Some(v_csrf),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_vc, StatusCode::FORBIDDEN);

    // Operator scoped to node-sec-a gets 403 canceling node-sec-b command & 404 on unknown
    let (_, oh, ob) = send_req(
        &app,
        "POST",
        "/api/v2/auth/login",
        None,
        None,
        Some(json!({ "username": "secop", "password": "operator-password-12345" })),
    )
    .await;
    let o_cookie = extract_session_cookie(&oh);
    let o_csrf = ob["csrf_token"].as_str().unwrap();
    let (st_oc, _, _) = send_req(
        &app,
        "POST",
        "/api/v2/commands/cmd-sec-b/cancel",
        Some(&o_cookie),
        Some(o_csrf),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_oc, StatusCode::FORBIDDEN);
    let (st_o404, _, _) = send_req(
        &app,
        "POST",
        "/api/v2/commands/nonexistent-cmd/cancel",
        Some(&o_cookie),
        Some(o_csrf),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_o404, StatusCode::NOT_FOUND);

    // Reauth endpoint rejects bad password, accepts valid password
    let (st_reauth_bad, _, _) = send_req(
        &app,
        "POST",
        "/api/v2/auth/reauth",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "current_password": "wrong-password-123" })),
    )
    .await;
    assert_eq!(st_reauth_bad, StatusCode::UNAUTHORIZED);
    let (st_reauth_ok, _, reauth_ok) = send_req(
        &app,
        "POST",
        "/api/v2/auth/reauth",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "current_password": "correct-horse-battery-staple" })),
    )
    .await;
    assert_eq!(st_reauth_ok, StatusCode::OK);
    assert_eq!(reauth_ok["reauth_valid"], true);

    // SSRF & injection validation across notification channel kinds
    for (payload, expected_code) in [
        (
            json!({
                "name": "v6mapped-hook",
                "kind": "webhook",
                "config": { "url": "http://[::ffff:127.0.0.1]/hook" }
            }),
            "ssrf_blocked_ip",
        ),
        (
            json!({
                "name": "v6mapped-smtp",
                "kind": "smtp",
                "config": { "host": "::ffff:127.0.0.1", "port": 587, "from": "a@example.com", "to": "b@example.com" }
            }),
            "ssrf_blocked_ip",
        ),
        (
            json!({
                "name": "tg-path-traversal",
                "kind": "telegram",
                "config": { "bot_token": "123456:../../bad", "chat_id": "999" }
            }),
            "invalid_telegram_config",
        ),
        (
            json!({
                "name": "smtp-crlf",
                "kind": "smtp",
                "config": { "host": "smtp.example.com", "port": 587, "from": "a@example.com\r\nBcc: x@evil.com", "to": "b@example.com" }
            }),
            "invalid_smtp_config",
        ),
    ] {
        let (st, _, err_body) = send_req(
            &app,
            "POST",
            "/api/v2/notification-channels",
            Some(&admin_cookie),
            Some(&admin_csrf),
            Some(payload),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert_eq!(err_body["code"], expected_code);
    }

    // Stream upgrade without Origin header or with cross-site Origin must fail with 403 over real HTTP/1.1
    let (_, _, stkt) = send_req(
        &app,
        "GET",
        "/api/v1/stream-ticket",
        Some(&admin_cookie),
        None,
        None,
    )
    .await;
    let ticket_val = stkt["ticket"].as_str().unwrap().to_string();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = listener.local_addr().unwrap();
    let ws_app = app
        .clone()
        .into_make_service_with_connect_info::<SocketAddr>();
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, ws_app).await;
    });
    for (label, extra_hdr) in [
        ("missing_origin", String::new()),
        (
            "cross_origin",
            "Origin: https://evil.example\r\n".to_string(),
        ),
    ] {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut sock = tokio::net::TcpStream::connect(ws_addr).await.unwrap();
        let raw_req = format!(
            "GET /api/v1/stream?ticket={ticket_val} HTTP/1.1\r\nHost: {ws_addr}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n{extra_hdr}\r\n"
        );
        sock.write_all(raw_req.as_bytes()).await.unwrap();
        let mut buf = [0u8; 1024];
        let n = sock.read(&mut buf).await.unwrap();
        let head = String::from_utf8_lossy(&buf[..n]);
        assert!(
            head.starts_with("HTTP/1.1 403 "),
            "expected 403 for {label}, got: {head}"
        );
    }
    srv_handle.abort();
}

#[tokio::test]
async fn at_ai_crowdsec_intel_ssrf_mesh_and_rbac_suite() {
    use axum::{
        routing::{get as axum_get, post as axum_post},
        Json as AxumJson, Router as AxumRouter,
    };

    // 1. SSRF URL guard: always block cloud metadata; require allow_private_network for LAN
    for meta in [
        "http://169.254.169.254/latest/meta-data",
        "http://100.100.100.200/latest/meta-data",
        "http://[fe80::1]:8080/x",
        "https://metadata.google.internal/computeMetadata/v1/",
    ] {
        assert!(
            crate::intel_v2::validate_intel_or_ai_url_and_resolve(meta, false, "blk", "dns")
                .await
                .is_err(),
            "metadata should fail without private opt-in: {meta}"
        );
        assert!(
            crate::intel_v2::validate_intel_or_ai_url_and_resolve(meta, true, "blk", "dns")
                .await
                .is_err(),
            "metadata MUST fail even WITH private opt-in: {meta}"
        );
    }
    assert!(crate::intel_v2::validate_intel_or_ai_url_and_resolve(
        "http://192.168.10.20:11434",
        false,
        "blk",
        "dns",
    )
    .await
    .is_err());
    assert!(crate::intel_v2::validate_intel_or_ai_url_and_resolve(
        "http://192.168.10.20:11434",
        true,
        "blk",
        "dns",
    )
    .await
    .is_ok());

    // 2. AI policy clamp & unknown-field rejection
    let bad_ai = json!({ "unknown_shell": "id", "ssh_max_failures": 5 });
    assert!(crate::ai_pi::validate_and_clamp_ai_policy(&bad_ai).is_err());
    let out_of_range = json!({ "ssh_ban_seconds": 5, "ssh_max_failures": 1 });
    let (clamped, notes) =
        crate::ai_pi::validate_and_clamp_ai_policy(&out_of_range).expect("clamped policy");
    assert_eq!(clamped.ssh_ban_seconds, Some(60));
    assert_eq!(clamped.ssh_max_failures, Some(3));
    assert!(!notes.is_empty());

    // 3. Spin up local mock Pi multi-protocol AI server (chat/completions, responses, messages)
    let mock_ai_router = AxumRouter::new()
        .route(
            "/v1/chat/completions",
            axum_post(|AxumJson(body): AxumJson<Value>| async move {
                let msgs = body["messages"].as_array().cloned().unwrap_or_default();
                let has_tools = body
                    .get("tools")
                    .and_then(|v| v.as_array())
                    .is_some_and(|a| !a.is_empty());
                let saw_tool_result = msgs.iter().any(|m| m["role"].as_str() == Some("tool"));
                if has_tools && !saw_tool_result && msgs.len() == 2 {
                    return AxumJson(json!({
                        "choices": [{
                            "message": {
                                "role": "assistant",
                                "content": null,
                                "tool_calls": [{
                                    "id": "call_1",
                                    "type": "function",
                                    "function": {
                                        "name": "inspect_policy_bounds",
                                        "arguments": "{}"
                                    }
                                }]
                            }
                        }]
                    }));
                }
                let out_json = json!({
                    "title": "AI 识别为高危 SSH 暴力破解",
                    "risk_level": "high",
                    "summary_plain": "来源 IP 命中 CrowdSec 暴力破解黑名单，建议保持安全底线拦截。",
                    "evidence_chain": ["命中 CrowdSec ssh-bf", "未影响活跃 SSH 管理口"],
                    "recommendations": [{
                        "priority": "recommended",
                        "title": "开启稳健自动封禁",
                        "detail": "6 次失败后封禁 1800 秒，同时自动豁免管理员连接。",
                        "safe_action": "ban_ip"
                    }],
                    "suggested_policy": {
                        "ssh_window_seconds": 300,
                        "ssh_max_failures": 6,
                        "ssh_ban_seconds": 1800,
                        "active_response_enabled": true
                    }
                });
                AxumJson(json!({
                    "choices": [{
                        "message": {
                            "role": "assistant",
                            "content": out_json.to_string()
                        }
                    }]
                }))
            }),
        )
        .route(
            "/v1/responses",
            axum_post(|| async {
                AxumJson(json!({
                    "output_text": json!({
                        "title": "Responses API 通俗解读",
                        "risk_level": "medium",
                        "summary_plain": "Responses 协议验证正常。",
                        "evidence_chain": [],
                        "recommendations": []
                    }).to_string()
                }))
            }),
        )
        .route(
            "/v1/messages",
            axum_post(|| async {
                AxumJson(json!({
                    "content": [{
                        "type": "text",
                        "text": "OK"
                    }]
                }))
            }),
        )
        .route(
            "/v1/models",
            axum_get(|| async {
                AxumJson(json!({
                    "object": "list",
                    "data": [
                        { "id": "test" },
                        { "id": "gpt-4o-mini" },
                        { "id": "deepseek-chat" }
                    ]
                }))
            }),
        )
        .route(
            "/custom/exact-chat",
            axum_post(|| async {
                AxumJson(json!({
                    "choices": [{
                        "message": {
                            "role": "assistant",
                            "content": "OK"
                        }
                    }]
                }))
            }),
        );
    let ai_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ai_addr = ai_listener.local_addr().unwrap();
    let ai_handle = tokio::spawn(async move {
        let _ = axum::serve(ai_listener, mock_ai_router).await;
    });

    // 4. Panel full workflow test (Intel + Mesh + Pi AI + Draft Policy + RBAC)
    let state = test_state(None);
    state.repo.init_schema().await.expect("schema");
    let now = Utc::now().to_rfc3339();
    state
        .repo
        .execute_write(
            "INSERT INTO nodes (node_id, node_name, host_id, hostname, agent_version, privacy_mode, enabled_features_json, storage_json, metrics_json, last_seen_at, updated_at)
             VALUES ('node-ai-1', 'Node-AI', 'h1', 'h1', '0.3.1', 'strict', '[]', '{}', '{}', ?, ?)",
            &[DbValue::Text(now.clone()), DbValue::Text(now.clone())],
        )
        .await
        .unwrap();
    state
        .repo
        .execute_write(
            "INSERT INTO findings (id, node_id, rule_id, title, severity, confidence, category, subject, timestamp, dedup_key, evidence_json, impact_json, recommendations_json, received_at)
             VALUES ('f-ai-1', 'node-ai-1', 'SSH-003', 'SSH brute force', 'high', 'high', 'ssh', '45.33.32.156', ?, 'dk1', '[{\"key\":\"source_ip\",\"value\":\"45.33.32.156\"}]', '[]', '[]', ?)",
            &[DbValue::Text(now.clone()), DbValue::Text(now.clone())],
        )
        .await
        .unwrap();
    state
        .repo
        .execute_write(
            "INSERT INTO check_results (id, node_id, check_id, title, category, severity, status, evidence_summary, rationale, remediation, business_impact, verification, checked_at, received_at)
             VALUES ('chk-16', 'node-ai-1', 'SCA-016', 'Tailscale isolation', 'network', 'high', 'fail', 'ip_forward=1', 'r', 'm', 'i', 'v', ?, ?)",
            &[DbValue::Text(now.clone()), DbValue::Text(now.clone())],
        )
        .await
        .unwrap();

    let (init_token, _) = state.repo.create_init_token().await.unwrap();
    let app = build_router(
        state.clone(),
        Path::new("panel/web"),
        64 * 1024,
        1024 * 1024,
    );
    let (_, admin_hdrs, admin_init) = send_req(
        &app,
        "POST",
        "/api/v2/auth/init",
        None,
        None,
        Some(json!({
            "init_token": init_token,
            "username": "aiadmin",
            "password": "correct-horse-battery-staple"
        })),
    )
    .await;
    let admin_cookie = extract_session_cookie(&admin_hdrs);
    let admin_csrf = admin_init["csrf_token"].as_str().unwrap().to_string();

    // Create viewer for RBAC checks
    let _ = send_req(
        &app,
        "POST",
        "/api/v2/users",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "username": "aiviewer",
            "password": "viewer-password-12345",
            "role": "viewer",
            "all_nodes": true
        })),
    )
    .await;
    let (_, vh, vb) = send_req(
        &app,
        "POST",
        "/api/v2/auth/login",
        None,
        None,
        Some(json!({ "username": "aiviewer", "password": "viewer-password-12345" })),
    )
    .await;
    let v_cookie = extract_session_cookie(&vh);
    let v_csrf = vb["csrf_token"].as_str().unwrap().to_string();

    // Viewer RBAC enforcement
    let (st_vp, _, _) = send_req(
        &app,
        "GET",
        "/api/v2/ai/providers",
        Some(&v_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st_vp, StatusCode::FORBIDDEN);
    let (st_vf, _, _) = send_req(
        &app,
        "POST",
        "/api/v2/intel/feeds",
        Some(&v_cookie),
        Some(&v_csrf),
        Some(json!({ "name": "x", "provider_kind": "manual" })),
    )
    .await;
    assert_eq!(st_vf, StatusCode::FORBIDDEN);

    // Seed CrowdSec LAPI JSON + broad CIDR rejection via /api/v2/intel/feeds
    let (st_feed, _, feed_res) = send_req(
        &app,
        "POST",
        "/api/v2/intel/feeds",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "name": "CrowdSec Demo",
            "provider_kind": "manual",
            "inline_content": r#"[
                {"value":"45.33.32.156","scope":"Ip","scenario":"crowdsecurity/ssh-bf","origin":"crowdsec","type":"ban"},
                {"value":"198.51.100.0/24","scope":"Range","scenario":"crowdsecurity/http-probing","origin":"cscli","type":"ban"},
                {"value":"10.0.0.0/8","scope":"Range","scenario":"too-broad"}
            ]"#
        })),
    )
    .await;
    assert_eq!(st_feed, StatusCode::OK);
    assert_eq!(feed_res["feed"]["indicator_count"], 2);

    // Lookup CIDR IP + Event detail CrowdSec intel enrichment
    let (st_lk, _, lk) = send_req(
        &app,
        "GET",
        "/api/v2/intel/lookup?ip=198.51.100.42",
        Some(&v_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st_lk, StatusCode::OK);
    assert_eq!(lk["matched"], true);

    let (st_evd, _, evd) = send_req(
        &app,
        "GET",
        "/api/v2/events/f-ai-1?target_type=finding",
        Some(&admin_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st_evd, StatusCode::OK);
    assert!(!evd["intel_hits"].as_array().unwrap().is_empty());

    // Mesh summary accessible
    let (st_mesh, _, mesh) = send_req(
        &app,
        "GET",
        "/api/v2/mesh/summary",
        Some(&v_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st_mesh, StatusCode::OK);
    assert_eq!(mesh["mesh_sca_checks"].as_array().unwrap().len(), 1);
    assert!(mesh["tailscale_acl_template"]
        .as_str()
        .unwrap()
        .contains("tag:nas"));

    // Configure Pi AI provider with secret API key and verify masking + connection test + event analysis + policy draft
    let ai_url = format!("http://{ai_addr}");
    let secret_key = "sk-super-secret-regression-token";
    let (st_prov, _, prov_res) = send_req(
        &app,
        "POST",
        "/api/v2/ai/providers",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "name": "Local Pi Test",
            "protocol": "openai-completions",
            "base_url": ai_url,
            "model": "test",
            "api_key": secret_key,
            "allow_private_network": true,
            "is_default": true
        })),
    )
    .await;
    assert_eq!(st_prov, StatusCode::OK);
    let prov_id = prov_res["provider"]["id"].as_str().unwrap().to_string();

    let (st_plist, _, plist) = send_req(
        &app,
        "GET",
        "/api/v2/ai/providers",
        Some(&admin_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st_plist, StatusCode::OK);
    assert!(!plist.to_string().contains(secret_key));
    assert_eq!(plist["items"][0]["api_key_configured"], true);

    let (st_ptest, _, ptest) = send_req(
        &app,
        "POST",
        &format!("/api/v2/ai/providers/{prov_id}/test"),
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_ptest, StatusCode::OK);
    assert_eq!(ptest["ok"], true);

    let (st_ana, _, ana_res) = send_req(
        &app,
        "POST",
        "/api/v2/ai/analyze-event",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "target_id": "f-ai-1", "target_type": "finding" })),
    )
    .await;
    assert_eq!(st_ana, StatusCode::OK);
    assert_eq!(ana_res["analysis"]["tool_calls_count"], 1);
    assert_eq!(ana_res["analysis"]["risk_level"], "high");

    let (st_pol, _, pol_res) = send_req(
        &app,
        "POST",
        "/api/v2/ai/recommend-policy",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "save_as_draft": true,
            "target_scope": "global",
            "goal": "防爆破且不锁死管理员"
        })),
    )
    .await;
    assert_eq!(st_pol, StatusCode::OK);
    assert_eq!(pol_res["created_draft"]["status"], "draft");

    // Also test Anthropic Messages protocol against same mock
    let (_, _, anth_res) = send_req(
        &app,
        "POST",
        "/api/v2/ai/providers",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "name": "Local Anthropic",
            "protocol": "anthropic-messages",
            "base_url": ai_url,
            "model": "test",
            "api_key": secret_key,
            "allow_private_network": true,
            "is_default": false
        })),
    )
    .await;
    let anth_id = anth_res["provider"]["id"].as_str().unwrap();
    let (st_atest, _, atest) = send_req(
        &app,
        "POST",
        &format!("/api/v2/ai/providers/{anth_id}/test"),
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_atest, StatusCode::OK);
    assert_eq!(atest["ok"], true);

    // Probe models via base_url and saved provider_id
    let (st_probe, _, probe_res) = send_req(
        &app,
        "POST",
        "/api/v2/ai/providers/models",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "protocol": "openai-completions",
            "base_url": ai_url,
            "allow_private_network": true,
            "provider_id": prov_id
        })),
    )
    .await;
    assert_eq!(st_probe, StatusCode::OK);
    assert!(probe_res["models"]
        .as_array()
        .unwrap()
        .contains(&json!("deepseek-chat")));

    // Update provider with full customization options (keeping secret api_key when omitted)
    let exact_url = format!("{ai_url}/custom/exact-chat");
    let (st_upd, _, upd_res) = send_req(
        &app,
        "PUT",
        &format!("/api/v2/ai/providers/{prov_id}"),
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "name": "Local Pi Customized",
            "protocol": "openai-completions",
            "endpoint_mode": "exact",
            "base_url": exact_url,
            "model": "deepseek-chat",
            "api_key": "",
            "allow_private_network": true,
            "enabled": true,
            "is_default": false,
            "context_window": 131072,
            "max_tokens": 4096,
            "temperature": 0.15,
            "top_p": 0.9,
            "timeout_seconds": 180,
            "max_tool_turns": 0,
            "system_prompt": "Protect LAN 10.20.0.0/16 and keep SSH alive."
        })),
    )
    .await;
    assert_eq!(st_upd, StatusCode::OK);
    assert_eq!(upd_res["provider"]["api_key_configured"], true);
    assert_eq!(upd_res["provider"]["context_window"], 131072);
    assert_eq!(upd_res["provider"]["endpoint_mode"], "exact");
    assert_eq!(upd_res["provider"]["max_tool_turns"], 0);

    // Test exact endpoint mode works & key was preserved
    let (st_exact_test, _, exact_test) = send_req(
        &app,
        "POST",
        &format!("/api/v2/ai/providers/{prov_id}/test"),
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_exact_test, StatusCode::OK);
    assert_eq!(exact_test["ok"], true);

    // Switch default provider explicitly
    let (st_def, _, def_res) = send_req(
        &app,
        "POST",
        &format!("/api/v2/ai/providers/{anth_id}/default"),
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_def, StatusCode::OK);
    assert_eq!(def_res["default_provider_id"], anth_id);

    let (st_plist2, _, plist2) = send_req(
        &app,
        "GET",
        "/api/v2/ai/providers",
        Some(&admin_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st_plist2, StatusCode::OK);
    assert!(!plist2.to_string().contains(secret_key));
    let updated_row = plist2["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"].as_str() == Some(prov_id.as_str()))
        .unwrap();
    assert_eq!(updated_row["context_window"], 131072);
    assert_eq!(updated_row["timeout_seconds"], 180);
    assert!(updated_row["system_prompt"]
        .as_str()
        .unwrap()
        .contains("10.20.0.0/16"));

    assert_eq!(
        crate::ai_pi::resolve_protocol_endpoint(
            "http://localhost:11434",
            "openai-completions",
            "auto"
        ),
        "http://localhost:11434/v1/chat/completions"
    );
    assert_eq!(
        crate::ai_pi::resolve_protocol_endpoint(
            "http://localhost:11434/custom/exact-chat",
            "openai-completions",
            "exact"
        ),
        "http://localhost:11434/custom/exact-chat"
    );

    // Disabling a provider blocks analysis with 400 ai_provider_disabled while allowing /test
    let (st_dis, _, _) = send_req(
        &app,
        "PUT",
        &format!("/api/v2/ai/providers/{prov_id}"),
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "name": "Disabled Model",
            "protocol": "openai-completions",
            "endpoint_mode": "exact",
            "base_url": exact_url,
            "model": "deepseek-chat",
            "api_key": "",
            "allow_private_network": true,
            "enabled": false,
            "is_default": false
        })),
    )
    .await;
    assert_eq!(st_dis, StatusCode::OK);

    let (st_dis_ana, _, dis_ana) = send_req(
        &app,
        "POST",
        "/api/v2/ai/analyze-fleet",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "provider_id": prov_id })),
    )
    .await;
    assert_eq!(st_dis_ana, StatusCode::BAD_REQUEST);
    assert_eq!(dis_ana["code"], "ai_provider_disabled");

    let (st_dis_test, _, dis_test) = send_req(
        &app,
        "POST",
        &format!("/api/v2/ai/providers/{prov_id}/test"),
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_dis_test, StatusCode::OK);
    assert_eq!(dis_test["ok"], true);

    ai_handle.abort();
}

#[tokio::test]
async fn live_network_inventory_posture_report_and_ai_execute_action_end_to_end() {
    let state = test_state(None);
    state.repo.init_schema().await.expect("schema");
    let (init_token, _) = state.repo.create_init_token().await.unwrap();
    let app = build_router(
        state.clone(),
        Path::new("panel/web"),
        64 * 1024,
        1024 * 1024,
    );

    // 1. Bootstrap admin & enable TOTP (ensuring session has fresh reauth/TOTP)
    let (_, a_headers, a_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/init",
        None,
        None,
        Some(json!({
            "init_token": init_token,
            "username": "secadmin",
            "password": "correct-horse-battery-staple"
        })),
    )
    .await;
    let admin_cookie = extract_session_cookie(&a_headers);
    let admin_csrf = a_body["csrf_token"].as_str().unwrap().to_string();

    let (_, _, setup) = send_req(
        &app,
        "POST",
        "/api/v2/auth/totp/setup",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "current_password": "correct-horse-battery-staple" })),
    )
    .await;
    let secret_bytes = data_encoding::BASE32_NOPAD
        .decode(setup["secret_base32"].as_str().unwrap().as_bytes())
        .unwrap();
    let totp_code =
        totp_code_at_step(&secret_bytes, Utc::now().timestamp().div_euclid(30)).unwrap();
    let (st_totp, h2, e2) = send_req(
        &app,
        "POST",
        "/api/v2/auth/totp/enable",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "code": totp_code })),
    )
    .await;
    assert_eq!(st_totp, StatusCode::OK);
    let admin_cookie = extract_session_cookie(&h2);
    let admin_csrf = e2["csrf_token"].as_str().unwrap().to_string();

    // 2. Enroll node with remote control enabled
    let (_, _, enr) = send_req(
        &app,
        "POST",
        "/api/v2/enrollments",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "label": "node-net-1" })),
    )
    .await;
    let (_, _, enrolled) = send_req(
        &app,
        "POST",
        "/api/v2/agent/enroll",
        None,
        None,
        Some(json!({
            "enrollment_token": enr["enrollment_token"].as_str().unwrap(),
            "hostname": "host-net-1",
            "agent_version": "0.3.1"
        })),
    )
    .await;
    let node_id = enrolled["node_id"].as_str().unwrap().to_string();
    let key_id = enrolled["key_id"].as_str().unwrap().to_string();
    let secret = enrolled["node_secret"].as_str().unwrap().to_string();
    let now_ts = Utc::now().timestamp();

    // 3. Seed CrowdSec IP feed with malicious outbound IP 198.51.100.77
    let (st_feed, _, _) = send_req(
        &app,
        "POST",
        "/api/v2/intel/feeds",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "name": "CrowdSec Test",
            "provider_kind": "manual",
            "inline_content": r#"[{"value":"198.51.100.77","scope":"Ip","scenario":"crowdsecurity/c2-beacon","origin":"crowdsec","type":"ban"}]"#
        })),
    )
    .await;
    assert_eq!(st_feed, StatusCode::OK);

    // 4. Signed heartbeat carrying live_network + remote_control_enabled=true
    let (st_hb, _) = send_agent_v2_req(
        &app,
        AgentV2Request {
            method: "POST",
            path: "/api/v2/agent/heartbeat",
            node_id: &node_id,
            key_id: &key_id,
            secret: &secret,
            ts: now_ts,
            nonce: "nonce-net-hb-1",
            body_val: json!({
                "agent_version": "0.3.1",
                "capabilities": {
                    "remote_control_enabled": true,
                    "remote_control_max_ban_seconds": 3600,
                    "remote_control_rescue_ips": []
                },
                "live_network": [
                    {
                        "direction": "outbound",
                        "protocol": "tcp",
                        "local_addr": "10.0.0.5",
                        "local_port": 51000,
                        "remote_addr": "198.51.100.77",
                        "remote_port": 4444,
                        "socket_state": "syn_sent",
                        "process_name": "<script>alert(1)</script>",
                        "executable": "/tmp/evil",
                        "pid": "999",
                        "scope": "public"
                    },
                    {
                        "direction": "listening",
                        "protocol": "tcp",
                        "local_addr": "0.0.0.0",
                        "local_port": 2375,
                        "remote_addr": "",
                        "remote_port": 0,
                        "socket_state": "listen",
                        "process_name": "dockerd",
                        "executable": "/usr/bin/dockerd",
                        "pid": "500",
                        "scope": "public"
                    }
                ]
            }),
        },
    )
    .await;
    assert_eq!(st_hb, StatusCode::OK);

    // 5. Verify /api/v2/network/inventory enriches intel hit, GeoIP cache & service hint
    {
        let conn = state.repo.connection.lock().unwrap();
        crate::geoip::upsert_ip_geo_cache(
            &conn,
            &[(
                "198.51.100.77".to_string(),
                crate::geoip::PanelGeoLocation {
                    country_code: Some("SG".to_string()),
                    country: Some("新加坡".to_string()),
                    city: Some("新加坡".to_string()),
                    asn: Some("AS64512".to_string()),
                    organization: Some("Example Transit".to_string()),
                    source: Some("ip-api".to_string()),
                    ..Default::default()
                },
            )],
        )
        .unwrap();
    }
    let (st_inv, _, inv) = send_req(
        &app,
        "GET",
        "/api/v2/network/inventory?q=%E6%96%B0%E5%8A%A0%E5%9D%A1",
        Some(&admin_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st_inv, StatusCode::OK);
    assert_eq!(inv["counts"]["intel_hits"], 1);
    assert_eq!(inv["items"][0]["remote_addr"], "198.51.100.77");
    assert_eq!(inv["items"][0]["intel_hit"], true);
    assert_eq!(inv["items"][0]["remote_country"], "新加坡");
    assert_eq!(inv["items"][0]["remote_asn"], "AS64512");
    assert!(inv["items"][0]["remote_geo_label"]
        .as_str()
        .unwrap()
        .contains("Example Transit"));

    // Verify GeoIP enrich ignores private/mesh IPs safely without external calls
    let (st_enr, _, enr) = send_req(
        &app,
        "POST",
        "/api/v2/network/geoip/enrich",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "ips": ["127.0.0.1", "100.68.206.110", "192.168.10.5"] })),
    )
    .await;
    assert_eq!(st_enr, StatusCode::OK);
    assert_eq!(enr["queried_count"], 0);

    // 6. Verify /api/v2/report/summary & /api/v2/report/export (HTML XSS escape + Markdown)
    let (st_rep, _, rep) = send_req(
        &app,
        "GET",
        "/api/v2/report/summary",
        Some(&admin_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st_rep, StatusCode::OK);
    assert!(rep["health_score"].as_i64().unwrap() < 100);
    assert!(rep["p0_actions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["command_type"] == "contain_ip"));

    let mut html_req = Request::builder()
        .method("GET")
        .uri("/api/v2/report/export?format=html")
        .header(header::COOKIE, &admin_cookie)
        .header("host", "127.0.0.1:8858")
        .body(Body::empty())
        .unwrap();
    html_req.extensions_mut().insert(ConnectInfo(
        "127.0.0.1:50000".parse::<SocketAddr>().unwrap(),
    ));
    let html_resp = app.clone().oneshot(html_req).await.unwrap();
    assert_eq!(html_resp.status(), StatusCode::OK);
    let html_bytes = html_resp.into_body().collect().await.unwrap().to_bytes();
    let html_text = String::from_utf8_lossy(&html_bytes);
    assert!(html_text.contains("LiteGuard 服务器安全体检报告"));
    assert!(!html_text.contains("<script>alert(1)</script>"));
    assert!(html_text.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));

    let mut md_req = Request::builder()
        .method("GET")
        .uri("/api/v2/report/export?format=markdown")
        .header(header::COOKIE, &admin_cookie)
        .header("host", "127.0.0.1:8858")
        .body(Body::empty())
        .unwrap();
    md_req.extensions_mut().insert(ConnectInfo(
        "127.0.0.1:50000".parse::<SocketAddr>().unwrap(),
    ));
    let md_resp = app.clone().oneshot(md_req).await.unwrap();
    assert_eq!(md_resp.status(), StatusCode::OK);
    let md_bytes = md_resp.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&md_bytes).contains("# LiteGuard 服务器安全体检报告"));

    // 7. Verify /api/v2/ai/execute-action enforces allowlist & issues signed contain_ip / remediate_risk
    let (st_bad, _, _) = send_req(
        &app,
        "POST",
        "/api/v2/ai/execute-action",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "node_id": node_id,
            "command_type": "shell_exec",
            "args": {}
        })),
    )
    .await;
    assert_eq!(st_bad, StatusCode::BAD_REQUEST);

    let (st_contain, _, contain_res) = send_req(
        &app,
        "POST",
        "/api/v2/ai/execute-action",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "node_id": node_id,
            "command_type": "contain_ip",
            "args": { "ip": "198.51.100.77", "ttl_seconds": 3600 }
        })),
    )
    .await;
    assert_eq!(st_contain, StatusCode::OK);
    assert_eq!(contain_res["command"]["command_type"], "contain_ip");
    assert_eq!(contain_res["command"]["state"], "queued");

    let (st_rem, _, rem_res) = send_req(
        &app,
        "POST",
        "/api/v2/ai/execute-action",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "node_id": node_id,
            "command_type": "remediate_risk",
            "args": { "action": "fix_ssh_key_permissions" }
        })),
    )
    .await;
    assert_eq!(st_rem, StatusCode::OK);
    assert_eq!(rem_res["command"]["command_type"], "remediate_risk");
}

#[tokio::test]
async fn ai_context_overflow_triggers_auto_compaction_and_recovery() {
    use axum::{routing::post as axum_post, Json as AxumJson, Router as AxumRouter};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let attempt = Arc::new(AtomicUsize::new(0));
    let attempt_clone = attempt.clone();

    let mock_ai_router = AxumRouter::new().route(
        "/v1/chat/completions",
        axum_post(move |AxumJson(body): AxumJson<Value>| {
            let attempt_ref = attempt_clone.clone();
            async move {
                let n = attempt_ref.fetch_add(1, Ordering::SeqCst);
                let msgs = body["messages"].as_array().cloned().unwrap_or_default();
                let payload_len = serde_json::to_string(&body).unwrap_or_default().len();
                let max_tok = body["max_tokens"].as_i64().unwrap_or(0);
                // Force a real two-step overflow scenario:
                // Turn 0 requests a huge tool output, Turn 1 overflows upstream limit,
                // then our reactive compactor drops tools + shrinks prompt + lowers max_tokens and recovers!
                if n == 0 && msgs.len() == 2 {
                    return (
                        StatusCode::OK,
                        AxumJson(json!({
                            "choices": [{
                                "message": {
                                    "role": "assistant",
                                    "content": null,
                                    "tool_calls": [
                                        {
                                            "id": "call_big_1",
                                            "type": "function",
                                            "function": { "name": "inspect_security_checks", "arguments": "{}" }
                                        },
                                        {
                                            "id": "call_big_2",
                                            "type": "function",
                                            "function": { "name": "inspect_mesh_exposure", "arguments": "{}" }
                                        }
                                    ]
                                }
                            }]
                        })),
                    );
                }
                if max_tok > 512 || payload_len > 2600 {
                    return (
                        StatusCode::BAD_REQUEST,
                        AxumJson(json!({
                            "error": {
                                "code": "context_length_exceeded",
                                "message": "This model's maximum context length is 2048 tokens."
                            }
                        })),
                    );
                }
                (
                    StatusCode::OK,
                    AxumJson(json!({
                        "choices": [{
                            "message": {
                                "role": "assistant",
                                "content": json!({
                                    "title": "自动压缩后完成安全诊断",
                                    "risk_level": "medium",
                                    "summary_plain": "已触发上下文窗口自动压缩并在安全预算内完成研判。",
                                    "evidence_chain": ["上下文超限触发自动重压缩"],
                                    "recommendations": []
                                }).to_string()
                            }
                        }]
                    })),
                )
            }
        }),
    );

    let ai_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ai_addr = ai_listener.local_addr().unwrap();
    let ai_handle = tokio::spawn(async move {
        let _ = axum::serve(ai_listener, mock_ai_router).await;
    });

    let state = test_state(None);
    state.repo.init_schema().await.expect("schema");
    let (init_token, _) = state.repo.create_init_token().await.unwrap();
    let app = build_router(
        state.clone(),
        Path::new("panel/web"),
        64 * 1024,
        1024 * 1024,
    );

    let (_, a_headers, a_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/init",
        None,
        None,
        Some(json!({
            "init_token": init_token,
            "username": "secadmin",
            "password": "correct-horse-battery-staple"
        })),
    )
    .await;
    let admin_cookie = extract_session_cookie(&a_headers);
    let admin_csrf = a_body["csrf_token"].as_str().unwrap().to_string();

    let ai_url = format!("http://{ai_addr}");
    let (st_prov, _, prov_res) = send_req(
        &app,
        "POST",
        "/api/v2/ai/providers",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "name": "Small 2K Model",
            "protocol": "openai-completions",
            "base_url": ai_url,
            "model": "small-2k",
            "allow_private_network": true,
            "is_default": true,
            "context_window": 2048,
            "max_tokens": 1024,
            "max_tool_turns": 2
        })),
    )
    .await;
    assert_eq!(st_prov, StatusCode::OK);
    let prov_id = prov_res["provider"]["id"].as_str().unwrap().to_string();

    let (st_ana, _, ana_res) = send_req(
        &app,
        "POST",
        "/api/v2/ai/analyze-fleet",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "provider_id": prov_id })),
    )
    .await;
    assert_eq!(st_ana, StatusCode::OK);
    assert_eq!(ana_res["analysis"]["title"], "自动压缩后完成安全诊断");
    assert!(ana_res["analysis"]["safety_notes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s.as_str().unwrap_or("").contains("自动压缩")));
    assert!(attempt.load(Ordering::SeqCst) >= 2);

    ai_handle.abort();
}

#[tokio::test]
async fn agent_release_distribution_and_upgrade_command_end_to_end() {
    let mut state = test_state(None);
    let releases_tmp =
        std::env::temp_dir().join(format!("lg-rel-test-{}", uuid::Uuid::new_v4()));
    let _ = std::fs::create_dir_all(&releases_tmp);
    state.agent_releases_dir = releases_tmp.clone();
    state.repo.init_schema().await.expect("schema");
    let (init_token, _) = state.repo.create_init_token().await.unwrap();
    let app = build_router(
        state.clone(),
        Path::new("panel/web"),
        64 * 1024,
        1024 * 1024,
    );

    let (_, a_headers, a_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/init",
        None,
        None,
        Some(json!({
            "init_token": init_token,
            "username": "secadmin",
            "password": "correct-horse-battery-staple"
        })),
    )
    .await;
    let admin_cookie = extract_session_cookie(&a_headers);
    let admin_csrf = a_body["csrf_token"].as_str().unwrap().to_string();

    // Enable TOTP + reauth to exercise signed upgrade_agent remote command.
    let (st_totp, _, totp_setup) = send_req(
        &app,
        "POST",
        "/api/v2/auth/totp/setup",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "current_password": "correct-horse-battery-staple" })),
    )
    .await;
    assert_eq!(st_totp, StatusCode::OK);
    let secret_bytes = data_encoding::BASE32_NOPAD
        .decode(totp_setup["secret_base32"].as_str().unwrap().as_bytes())
        .unwrap();
    let code = totp_code_at_step(&secret_bytes, Utc::now().timestamp().div_euclid(30)).unwrap();
    let (st_en, h_en, b_en) = send_req(
        &app,
        "POST",
        "/api/v2/auth/totp/enable",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "code": code })),
    )
    .await;
    assert_eq!(st_en, StatusCode::OK);
    let admin_cookie = extract_session_cookie(&h_en);
    let admin_csrf = b_en["csrf_token"].as_str().unwrap().to_string();
    let recovery_code = b_en["recovery_codes"][0].as_str().unwrap().to_string();

    let with_peer = |mut req: Request<Body>| {
        req.extensions_mut().insert(ConnectInfo(
            "127.0.0.1:50000".parse::<SocketAddr>().unwrap(),
        ));
        req
    };

    // Upload a synthetic Linux x86_64 ELF binary (> 64KB).
    let mut elf = vec![0x90u8; 80 * 1024];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // 64-bit
    elf[5] = 1; // little endian
    elf[18..20].copy_from_slice(&0x003eu16.to_le_bytes()); // x86_64
    let expected_sha = crate::auth_v2::sha256_hex(&elf);

    // Simulate expired step-up reauth window to verify upload fails with reauth_required.
    {
        let conn = state.repo.connection.lock().unwrap();
        conn.execute(
            "UPDATE sessions SET reauth_at = '2020-01-01T00:00:00Z'",
            [],
        )
        .unwrap();
    }
    let stale_up_req = with_peer(
        Request::builder()
            .method("POST")
            .uri("/api/v2/releases/agents?version=0.3.2&notes=hotfix")
            .header("host", "127.0.0.1:8858")
            .header("content-type", "application/octet-stream")
            .header("cookie", &admin_cookie)
            .header("x-csrf-token", &admin_csrf)
            .header("origin", "http://127.0.0.1:8858")
            .header("referer", "http://127.0.0.1:8858/")
            .body(Body::from(elf.clone()))
            .unwrap(),
    );
    let stale_resp = app.clone().oneshot(stale_up_req).await.unwrap();
    assert_eq!(stale_resp.status(), StatusCode::FORBIDDEN);
    let stale_body: Value =
        serde_json::from_slice(&stale_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(stale_body["code"], "reauth_required");

    // Re-authenticate with password + recovery code (avoiding same-step TOTP replay) before uploading release binary.
    let (st_reauth, _, _) = send_req(
        &app,
        "POST",
        "/api/v2/auth/reauth",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "current_password": "correct-horse-battery-staple",
            "mfa_code": recovery_code
        })),
    )
    .await;
    assert_eq!(st_reauth, StatusCode::OK);

    let up_req = with_peer(
        Request::builder()
            .method("POST")
            .uri("/api/v2/releases/agents?version=0.3.2&notes=hotfix")
            .header("host", "127.0.0.1:8858")
            .header("content-type", "application/octet-stream")
            .header("cookie", &admin_cookie)
            .header("x-csrf-token", &admin_csrf)
            .header("origin", "http://127.0.0.1:8858")
            .header("referer", "http://127.0.0.1:8858/")
            .body(Body::from(elf.clone()))
            .unwrap(),
    );
    let up_resp = app.clone().oneshot(up_req).await.unwrap();
    assert_eq!(up_resp.status(), StatusCode::OK);
    let up_bytes = up_resp.into_body().collect().await.unwrap().to_bytes();
    let up_json: Value = serde_json::from_slice(&up_bytes).unwrap();
    assert_eq!(up_json["release"]["arch"], "x86_64");
    assert_eq!(up_json["release"]["version"], "0.3.2");
    assert_eq!(up_json["release"]["sha256"], expected_sha);

    // Unauthenticated download is blocked.
    let unauth_dl = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .method("GET")
                .uri("/api/v2/agent/releases/linux/x86_64/download")
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(unauth_dl.status(), StatusCode::UNAUTHORIZED);

    // Create enrollment token & verify bootstrap + manifest + download via Bearer enrollment token.
    let (st_enr, _, enr_json) = send_req(
        &app,
        "POST",
        "/api/v2/enrollments",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "label": "edge-01" })),
    )
    .await;
    assert_eq!(st_enr, StatusCode::OK);
    let raw_token = enr_json["enrollment_token"].as_str().unwrap().to_string();

    let boot_resp = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .method("GET")
                .uri("/api/v2/agent/bootstrap.sh")
                .header("host", "panel.example.test:10144")
                .header("authorization", format!("Bearer {raw_token}"))
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(boot_resp.status(), StatusCode::OK);
    let boot_text = String::from_utf8(
        boot_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(boot_text.contains(&expected_sha));
    assert!(boot_text.contains("/api/v2/agent/releases/linux/$ARCH/download"));
    assert!(boot_text.contains("--max-redirs 0"));
    assert!(!boot_text.contains("curl -fsSL"));
    assert!(boot_text.contains("rollback_bootstrap"));
    assert!(!boot_text.contains("@BIN_DIR@"));
    assert!(!boot_text.contains("@CONFIG_DIR@"));
    assert!(boot_text.contains("ReadWritePaths=/var/lib/vps-sentinel /var/log/vps-sentinel /etc/vps-sentinel /usr/local/bin"));

    // Enroll a node using the token, verify HMAC manifest + download + upgrade_available + remote upgrade command.
    let (st_agent_enr, _, agent_creds) = send_req(
        &app,
        "POST",
        "/api/v2/agent/enroll",
        None,
        None,
        Some(json!({
            "enrollment_token": raw_token,
            "hostname": "edge-01",
            "display_name": "Edge-01",
            "agent_version": "0.3.1",
            "os_info": { "os": "linux", "arch": "x86_64", "binary_sha256": "0000" }
        })),
    )
    .await;
    assert_eq!(st_agent_enr, StatusCode::OK);
    let nid = agent_creds["node_id"].as_str().unwrap().to_string();
    let kid = agent_creds["key_id"].as_str().unwrap().to_string();
    let sec = agent_creds["node_secret"].as_str().unwrap().to_string();

    let (st_nodes, _, nodes_json) =
        send_req(&app, "GET", "/api/v2/nodes", Some(&admin_cookie), None, None).await;
    assert_eq!(st_nodes, StatusCode::OK);
    let node_entry = nodes_json["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["node_id"] == nid)
        .expect("enrolled node");
    assert_eq!(node_entry["upgrade_available"], true);
    assert_eq!(node_entry["latest_agent_version"], "0.3.2");

    // Node fetches release binary with HMAC auth.
    let ts = Utc::now().timestamp();
    let nonce = format!("n-dl-{}", uuid::Uuid::new_v4());
    let body_hash = sentinel_core::panel_auth::panel_body_sha256_hex(&[]);
    let path = "/api/v2/agent/releases/linux/x86_64/download";
    let sig = sentinel_core::panel_auth::panel_v2_signature_hex(
        &sec,
        "GET",
        path,
        ts,
        &nonce,
        &body_hash,
        &nid,
    );
    let dl_resp = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .method("GET")
                .uri(path)
                .header("x-liteguard-node-id", &nid)
                .header("x-liteguard-key-id", &kid)
                .header("x-liteguard-timestamp", ts.to_string())
                .header("x-liteguard-nonce", &nonce)
                .header("x-liteguard-body-sha256", &body_hash)
                .header("x-liteguard-signature", &sig)
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(dl_resp.status(), StatusCode::OK);
    assert_eq!(
        dl_resp
            .headers()
            .get("x-checksum-sha256")
            .unwrap()
            .to_str()
            .unwrap(),
        expected_sha
    );
    assert_eq!(
        dl_resp
            .headers()
            .get("x-content-type-options")
            .unwrap()
            .to_str()
            .unwrap(),
        "nosniff"
    );
    let dl_sig = dl_resp
        .headers()
        .get("x-liteguard-release-ed25519")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(!dl_sig.is_empty());
    let dl_bytes = dl_resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(dl_bytes.as_ref(), elf.as_slice());

    let pub_hex: String = {
        let conn = state.repo.connection.lock().unwrap();
        conn.query_row(
            "SELECT public_key_hex FROM control_signing_keys WHERE id = 'default'",
            [],
            |r| r.get(0),
        )
        .unwrap()
    };
    assert!(sentinel_core::control_plane::verify_release_ed25519(
        &pub_hex,
        &sentinel_core::control_plane::SignedReleaseEnvelope {
            os: "linux",
            arch: "x86_64",
            version: "0.3.2",
            sha256: &expected_sha,
            size_bytes: elf.len() as u64,
        },
        &dl_sig
    ));

    // Mark node remote_control_enabled and queue signed upgrade_agent command.
    {
        let conn = state.repo.connection.lock().unwrap();
        conn.execute(
            "UPDATE node_meta SET remote_control_enabled = 1 WHERE node_id = ?1",
            rusqlite::params![nid],
        )
        .unwrap();
    }
    let (st_cmd, _, cmd_json) = send_req(
        &app,
        "POST",
        "/api/v2/commands",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "node_id": nid,
            "command_type": "upgrade_agent",
            "args": { "version": "0.3.2", "sha256": expected_sha, "arch": "x86_64" }
        })),
    )
    .await;
    assert_eq!(st_cmd, StatusCode::OK);
    assert_eq!(cmd_json["command"]["command_type"], "upgrade_agent");

    let _ = std::fs::remove_dir_all(&releases_tmp);
}

#[tokio::test]
async fn system_settings_timezone_defaults_to_china_and_persists() {
    let state = test_state(None);
    state.repo.init_schema().await.expect("schema");
    let (init_token, _) = state.repo.create_init_token().await.unwrap();
    let app = build_router(
        state.clone(),
        Path::new("panel/web"),
        64 * 1024,
        1024 * 1024,
    );

    let (_, _, init_settings) =
        send_req(&app, "GET", "/api/v1/settings", None, None, None).await;
    assert_eq!(init_settings["display_timezone"], "Asia/Shanghai");

    let (_, a_headers, a_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/init",
        None,
        None,
        Some(json!({
            "init_token": init_token,
            "username": "tzadmin",
            "password": "correct-horse-battery-staple"
        })),
    )
    .await;
    let admin_cookie = extract_session_cookie(&a_headers);
    let admin_csrf = a_body["csrf_token"].as_str().unwrap().to_string();

    let _ = send_req(
        &app,
        "POST",
        "/api/v2/users",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "username": "tzviewer",
            "password": "viewer-password-12345",
            "role": "viewer",
            "all_nodes": true
        })),
    )
    .await;
    let (_, vh, vb) = send_req(
        &app,
        "POST",
        "/api/v2/auth/login",
        None,
        None,
        Some(json!({ "username": "tzviewer", "password": "viewer-password-12345" })),
    )
    .await;
    let v_cookie = extract_session_cookie(&vh);
    let v_csrf = vb["csrf_token"].as_str().unwrap().to_string();

    // Seed node + recent finding to assert overview trend bucketing obeys active timezone
    let now = Utc::now().to_rfc3339();
    {
        let conn = state.repo.connection.lock().unwrap();
        conn.execute(
            "INSERT INTO nodes (node_id, node_name, host_id, hostname, agent_version, privacy_mode, enabled_features_json, storage_json, metrics_json, last_seen_at, updated_at)
             VALUES (?1, 'tz-node', 'host-tz', 'tz-node', '0.3.2', 'redacted', '[]', '{}', '{}', ?2, ?2)",
            rusqlite::params!["node-tz", now],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO findings (id, node_id, rule_id, title, severity, confidence, category, subject, review_signature, timestamp, dedup_key, evidence_json, impact_json, recommendations_json, received_at)
             VALUES ('f-tz-1', 'node-tz', 'SSH-001', 'Test finding', 'high', 'high', 'ssh', 'root', '', ?1, 'k1', '[]', '{}', '[]', ?1)",
            rusqlite::params![now],
        )
        .unwrap();
    }

    // Default China timezone overview trend bucket carries +08:00 offset
    let (st_ov_cn, _, ov_cn) = send_req(
        &app,
        "GET",
        "/api/v2/overview?range=24h",
        Some(&admin_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st_ov_cn, StatusCode::OK);
    assert_eq!(ov_cn["display_timezone"], "Asia/Shanghai");
    let bucket_cn = ov_cn["trends"][0]["bucket"].as_str().unwrap();
    assert!(bucket_cn.ends_with("+08:00"), "unexpected cn bucket: {bucket_cn}");

    // Viewer cannot mutate settings
    let (st_v_put, _, _) = send_req(
        &app,
        "PUT",
        "/api/v2/system/settings",
        Some(&v_cookie),
        Some(&v_csrf),
        Some(json!({ "display_timezone": "UTC" })),
    )
    .await;
    assert_eq!(st_v_put, StatusCode::FORBIDDEN);

    // Invalid timezone rejected
    let (st_bad, _, _) = send_req(
        &app,
        "PUT",
        "/api/v2/system/settings",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "display_timezone": "../bad/zone" })),
    )
    .await;
    assert_eq!(st_bad, StatusCode::BAD_REQUEST);

    // Admin updates timezone to UTC; persists across /api/v1/settings & /api/v2/overview
    let (st_ok, _, updated) = send_req(
        &app,
        "PUT",
        "/api/v2/system/settings",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "display_timezone": "UTC" })),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK);
    assert_eq!(updated["display_timezone"], "UTC");

    let (_, _, cur_v1) = send_req(&app, "GET", "/api/v1/settings", None, None, None).await;
    assert_eq!(cur_v1["display_timezone"], "UTC");

    let (st_ov_utc, _, ov_utc) = send_req(
        &app,
        "GET",
        "/api/v2/overview?range=24h",
        Some(&admin_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st_ov_utc, StatusCode::OK);
    assert_eq!(ov_utc["display_timezone"], "UTC");
    let bucket_utc = ov_utc["trends"][0]["bucket"].as_str().unwrap();
    assert!(bucket_utc.ends_with("+00:00"), "unexpected utc bucket: {bucket_utc}");
}

#[tokio::test]
async fn ai_offline_advisor_generates_fleet_and_policy_reports_without_external_provider() {
    let state = test_state(None);
    state.repo.init_schema().await.expect("schema");
    let (init_token, _) = state.repo.create_init_token().await.unwrap();
    let app = build_router(
        state.clone(),
        Path::new("panel/web"),
        64 * 1024,
        1024 * 1024,
    );

    let (_, a_headers, a_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/init",
        None,
        None,
        Some(json!({
            "init_token": init_token,
            "username": "admin",
            "password": "StrongAdminPassword!123"
        })),
    )
    .await;
    let admin_cookie = extract_session_cookie(&a_headers);
    let admin_csrf = a_body["csrf_token"].as_str().unwrap().to_string();

    // No AI providers configured -> offline advisor works cleanly
    let (st_fleet, _, fleet_res) = send_req(
        &app,
        "POST",
        "/api/v2/ai/analyze-fleet",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_fleet, StatusCode::OK);
    assert_eq!(fleet_res["analysis"]["provider_id"], "offline-rule-engine");
    assert!(fleet_res["analysis"]["title"]
        .as_str()
        .unwrap_or("")
        .contains("离线安全诊断报告"));
    assert!(!fleet_res["analysis"]["summary_plain"]
        .as_str()
        .unwrap_or("")
        .is_empty());

    let (st_pol, _, pol_res) = send_req(
        &app,
        "POST",
        "/api/v2/ai/recommend-policy",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "provider_id": "offline-rule-engine",
            "goal": "观察优先：适合刚上线业务降低误报",
            "save_as_draft": false
        })),
    )
    .await;
    assert_eq!(st_pol, StatusCode::OK);
    assert_eq!(pol_res["analysis"]["provider_id"], "offline-rule-engine");
    assert_eq!(
        pol_res["analysis"]["suggested_policy"]["active_response_enabled"],
        json!(false)
    );

    // Copilot ask works offline across multiple intents (permissions, cmd_guard, resource brief)
    let (st_ask, _, ask_res) = send_req(
        &app,
        "POST",
        "/api/v2/ai/ask",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "question": "帮我检查所有服务器的危险指令拦截状态",
            "provider_id": "offline-rule-engine"
        })),
    )
    .await;
    assert_eq!(st_ask, StatusCode::OK);
    assert_eq!(ask_res["analysis"]["scope"], "copilot");
    assert!(ask_res["analysis"]["title"]
        .as_str()
        .unwrap_or("")
        .contains("危险指令拦截"));

    // Guardrail sanitizer unit check: blocks arbitrary shell, loopback ban, and dynamic SSH port 27413
    {
        let conn = state.repo.connection.lock().unwrap();
        conn.execute(
            "INSERT INTO node_meta (node_id, capabilities_json, updated_at) VALUES (?1, ?2, ?3)",
            rusqlite::params![
                "node-guard-test",
                json!({
                    "host_control": {
                        "ssh": { "ports": [27413], "can_disable_password": false, "can_disable_root": false },
                        "firewall": { "protected_ports": [22, 8858, 10144, 27413, 41641] }
                    }
                })
                .to_string(),
                chrono::Utc::now().to_rfc3339()
            ],
        )
        .unwrap();
        let hostile = vec![
            json!({ "command_type": "exec_shell", "args": { "cmd": "rm -rf /" }, "node_id": "node-guard-test" }),
            json!({ "command_type": "temp_ban_ip", "args": { "ip": "127.0.0.1", "ttl_seconds": 600 }, "node_id": "node-guard-test" }),
            json!({ "command_type": "remediate_risk", "args": { "action": "firewall_block_public_port", "port": 27413, "protocol": "tcp" }, "node_id": "node-guard-test" }),
            json!({ "command_type": "remediate_risk", "args": { "action": "firewall_block_public_port", "port": 25, "protocol": "tcp" }, "node_id": "node-guard-test" }),
            json!({ "command_type": "remediate_risk", "args": { "action": "firewall_block_public_port", "port": 465, "protocol": "tcp" }, "node_id": "node-guard-test" }),
            json!({ "command_type": "remediate_risk", "args": { "action": "firewall_block_public_port", "port": 587, "protocol": "tcp" }, "node_id": "node-guard-test" }),
            json!({ "command_type": "remediate_risk", "args": { "action": "firewall_block_public_port", "port": 993, "protocol": "tcp" }, "node_id": "node-guard-test" }),
            json!({ "command_type": "remediate_risk", "args": { "action": "firewall_block_public_port", "port": 4190, "protocol": "tcp" }, "node_id": "node-guard-test" }),
            json!({ "command_type": "remediate_risk", "args": { "action": "firewall_block_public_port", "port": 443, "protocol": "tcp" }, "node_id": "node-guard-test" }),
            json!({ "command_type": "remediate_risk", "args": { "action": "harden_ssh_password_auth" }, "node_id": "node-guard-test" }),
            json!({ "command_type": "remediate_risk", "args": { "action": "firewall_block_public_port", "port": 6379, "protocol": "tcp" }, "node_id": "node-guard-test", "title": "收口公网 Redis 端口" }),
            json!({ "command_type": "remediate_risk", "args": { "action": "enable_dangerous_cmd_guard" }, "node_id": "node-guard-test", "title": "安全开启拦截" }),
        ];
        let (allowed, blocked) =
            crate::ai_pi::guardrail_filter_copilot_actions(&conn, &hostile, "node-guard-test");
        assert_eq!(allowed.len(), 2, "only safe allowlisted + high-risk DB port block should survive");
        assert_eq!(allowed[0]["args"]["port"], json!(6379));
        assert_eq!(allowed[1]["args"]["action"], "enable_dangerous_cmd_guard");
        assert_eq!(blocked.len(), 10, "all 10 unsafe or standard business-port actions must be vetoed by guardrail");
    }

    // Batch review endpoint enforces <=100 cap and records accepted reviews cleanly
    let (st_batch, _, batch_res) = send_req(
        &app,
        "POST",
        "/api/v2/ai/batch-review",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "items": [{ "target_type": "finding", "target_id": "f-routine-1", "node_id": "node-guard-test" }],
            "state": "accepted",
            "reason": "routine baseline noise"
        })),
    )
    .await;
    assert_eq!(st_batch, StatusCode::OK);
    assert_eq!(batch_res["updated_count"], json!(1));
    assert_eq!(batch_res["state"], json!("accepted"));

    let too_many: Vec<Value> = (0..101)
        .map(|i| json!({ "target_type": "finding", "target_id": format!("f-{i}") }))
        .collect();
    let (st_cap, _, _) = send_req(
        &app,
        "POST",
        "/api/v2/ai/batch-review",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "items": too_many, "state": "accepted" })),
    )
    .await;
    assert_eq!(st_cap, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn at_v050_totp_recovery_session_revocation_and_security_headers() {
    // 1. Strict HTTP security headers (including HSTS when HTTPS mode is enabled)
    let mut https_state = test_state(None);
    https_state.allow_insecure_http = false;
    https_state.csp_header = crate::http_security::panel_csp_header(Path::new("panel/web"));
    https_state.repo.init_schema().await.expect("schema");
    let https_app = build_router(https_state, Path::new("panel/web"), 64 * 1024, 1024 * 1024);
    let (_, hdrs, _) = send_req(&https_app, "GET", "/api/v2/auth/status", None, None, None).await;
    assert_eq!(
        hdrs.get("x-frame-options").and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        hdrs.get("cross-origin-opener-policy")
            .and_then(|v| v.to_str().ok()),
        Some("same-origin")
    );
    assert_eq!(
        hdrs.get("cross-origin-resource-policy")
            .and_then(|v| v.to_str().ok()),
        Some("same-origin")
    );
    assert_eq!(
        hdrs.get("x-permitted-cross-domain-policies")
            .and_then(|v| v.to_str().ok()),
        Some("none")
    );
    assert!(hdrs
        .get("strict-transport-security")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("max-age=")));
    assert!(hdrs
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("form-action 'self'") && v.contains("img-src 'self' data:")));

    // 2. TOTP spaced-code binding, remaining recovery codes, revoke-others, admin reset-totp, CLI reset-password
    let state = test_state(None);
    state.repo.init_schema().await.expect("schema");
    let (init_token, _) = state.repo.create_init_token().await.unwrap();
    let app = build_router(state.clone(), Path::new("panel/web"), 64 * 1024, 1024 * 1024);

    let (st_init, a_hdrs, a_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/init",
        None,
        None,
        Some(json!({
            "init_token": init_token,
            "username": "v050admin",
            "password": "AdminStrongPassword!2026"
        })),
    )
    .await;
    assert_eq!(st_init, StatusCode::OK);
    let admin_cookie = extract_session_cookie(&a_hdrs);
    let admin_csrf = a_body["csrf_token"].as_str().unwrap().to_string();
    let admin_id = a_body["user"]["id"].as_str().unwrap().to_string();

    // Create a second operator user and bind TOTP with a spaced 6-digit code ("123 456")
    let (st_cu, _, cu_body) = send_req(
        &app,
        "POST",
        "/api/v2/users",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "username": "v050op",
            "password": "OperatorPassword!2026",
            "role": "operator",
            "all_nodes": true
        })),
    )
    .await;
    assert_eq!(st_cu, StatusCode::OK);
    let op_id = cu_body["user"]["id"].as_str().unwrap().to_string();

    // Operator logs in on two devices
    let (_, op_h1, op_b1) = send_req(
        &app,
        "POST",
        "/api/v2/auth/login",
        None,
        None,
        Some(json!({ "username": "v050op", "password": "OperatorPassword!2026" })),
    )
    .await;
    let op_cookie_1 = extract_session_cookie(&op_h1);
    let op_csrf_1 = op_b1["csrf_token"].as_str().unwrap().to_string();

    let (_, op_h2, _) = send_req(
        &app,
        "POST",
        "/api/v2/auth/login",
        None,
        None,
        Some(json!({ "username": "v050op", "password": "OperatorPassword!2026" })),
    )
    .await;
    let op_cookie_2 = extract_session_cookie(&op_h2);

    // Revoke other sessions keeps device 1 alive and kills device 2
    let (st_rev, _, rev_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/sessions/revoke-others",
        Some(&op_cookie_1),
        Some(&op_csrf_1),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_rev, StatusCode::OK);
    assert_eq!(rev_body["revoked_count"], json!(1));
    let (st_me1, _, _) =
        send_req(&app, "GET", "/api/v2/auth/me", Some(&op_cookie_1), None, None).await;
    assert_eq!(st_me1, StatusCode::OK);
    let (st_me2, _, _) =
        send_req(&app, "GET", "/api/v2/auth/me", Some(&op_cookie_2), None, None).await;
    assert_eq!(st_me2, StatusCode::UNAUTHORIZED);

    // Operator starts & enables TOTP using spaced code ("XXX YYY")
    let (st_setup, _, setup_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/totp/setup",
        Some(&op_cookie_1),
        Some(&op_csrf_1),
        Some(json!({ "current_password": "OperatorPassword!2026" })),
    )
    .await;
    assert_eq!(st_setup, StatusCode::OK);
    let secret_bytes = data_encoding::BASE32_NOPAD
        .decode(setup_body["secret_base32"].as_str().unwrap().as_bytes())
        .unwrap();
    let code = totp_code_at_step(&secret_bytes, Utc::now().timestamp().div_euclid(30)).unwrap();
    let spaced_code = format!("{} {}", &code[..3], &code[3..]);

    let (st_en, op_en_hdrs, en_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/totp/enable",
        Some(&op_cookie_1),
        Some(&op_csrf_1),
        Some(json!({ "code": spaced_code })),
    )
    .await;
    assert_eq!(st_en, StatusCode::OK);
    let op_cookie_rotated = extract_session_cookie(&op_en_hdrs);
    let op_recovery_0 = en_body["recovery_codes"][0].as_str().unwrap().to_string();

    // /auth/me reports remaining_recovery_codes = 8
    let (st_me_rc, _, me_rc) = send_req(
        &app,
        "GET",
        "/api/v2/auth/me",
        Some(&op_cookie_rotated),
        None,
        None,
    )
    .await;
    assert_eq!(st_me_rc, StatusCode::OK);
    assert_eq!(me_rc["remaining_recovery_codes"], json!(8));

    // Login using recovery code decrements remaining_recovery_codes to 7
    let (st_l1, _, l1_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/login",
        None,
        None,
        Some(json!({ "username": "v050op", "password": "OperatorPassword!2026" })),
    )
    .await;
    assert_eq!(st_l1, StatusCode::OK);
    let challenge = l1_body["challenge_token"].as_str().unwrap().to_string();
    let (st_l2, l2_hdrs, _) = send_req(
        &app,
        "POST",
        "/api/v2/auth/totp/verify",
        None,
        None,
        Some(json!({ "challenge_token": challenge, "code": op_recovery_0 })),
    )
    .await;
    assert_eq!(st_l2, StatusCode::OK);
    let op_cookie_after_rc = extract_session_cookie(&l2_hdrs);
    let (_, _, me_rc2) = send_req(
        &app,
        "GET",
        "/api/v2/auth/me",
        Some(&op_cookie_after_rc),
        None,
        None,
    )
    .await;
    assert_eq!(me_rc2["remaining_recovery_codes"], json!(7));

    // Admin cannot self-reset TOTP via /users/:id/reset-totp (prevents MFA bypass)
    let (st_self_reset, _, _) = send_req(
        &app,
        "POST",
        &format!("/api/v2/users/{admin_id}/reset-totp"),
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "current_password": "AdminStrongPassword!2026" })),
    )
    .await;
    assert_eq!(st_self_reset, StatusCode::BAD_REQUEST);

    // Admin resets operator's TOTP cleanly & invalidates operator sessions
    let (st_reset_op, _, reset_body) = send_req(
        &app,
        "POST",
        &format!("/api/v2/users/{op_id}/reset-totp"),
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "current_password": "AdminStrongPassword!2026" })),
    )
    .await;
    assert_eq!(st_reset_op, StatusCode::OK);
    assert_eq!(reset_body["username"], json!("v050op"));
    let (st_op_dead, _, _) = send_req(
        &app,
        "GET",
        "/api/v2/auth/me",
        Some(&op_cookie_after_rc),
        None,
        None,
    )
    .await;
    assert_eq!(st_op_dead, StatusCode::UNAUTHORIZED);

    // CLI emergency_reset_password_by_username updates password and revokes sessions
    let new_hash = state
        .password_hasher
        .hash_password("EmergencyNewPwd!2026".to_string())
        .await
        .unwrap();
    state
        .repo
        .emergency_reset_password_by_username("v050admin", &new_hash)
        .await
        .unwrap();
    let (st_old_sess, _, _) =
        send_req(&app, "GET", "/api/v2/auth/me", Some(&admin_cookie), None, None).await;
    assert_eq!(st_old_sess, StatusCode::UNAUTHORIZED);
    let (st_new_login, _, _) = send_req(
        &app,
        "POST",
        "/api/v2/auth/login",
        None,
        None,
        Some(json!({ "username": "v050admin", "password": "EmergencyNewPwd!2026" })),
    )
    .await;
    assert_eq!(st_new_login, StatusCode::OK);
}

#[tokio::test]
async fn at_v051_grouped_triage_permanent_suppressions_and_ingest_dedup() {
    let state = test_state(None);
    state.repo.init_schema().await.expect("schema");
    let (init_token, _) = state.repo.create_init_token().await.unwrap();
    let app = build_router(state.clone(), Path::new("panel/web"), 64 * 1024, 1024 * 1024);

    let (_, a_hdrs, a_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/init",
        None,
        None,
        Some(json!({
            "init_token": init_token,
            "username": "triageadmin",
            "password": "AdminStrongPassword!2026"
        })),
    )
    .await;
    let admin_cookie = extract_session_cookie(&a_hdrs);
    let admin_csrf = a_body["csrf_token"].as_str().unwrap().to_string();

    // Seed node + 3 duplicate CONFIG-004 findings + 1 matching baseline_drift + 2 CHAIN-001 findings
    let now = Utc::now().to_rfc3339();
    {
        let conn = state.repo.connection.lock().unwrap();
        conn.execute(
            "INSERT INTO nodes (node_id, node_name, host_id, hostname, agent_version, privacy_mode, enabled_features_json, storage_json, metrics_json, last_seen_at, updated_at)
             VALUES ('node-t1', 'node-t1', 'node-t1', 'node-t1', '0.4.3', 'strict', '[]', '{}', '{}', ?1, ?1)",
            rusqlite::params![now],
        )
        .unwrap();
        for i in 1..=3 {
            conn.execute(
                "INSERT INTO findings (id, node_id, rule_id, title, severity, confidence, category, subject, review_signature, timestamp, dedup_key, evidence_json, impact_json, recommendations_json, received_at)
                 VALUES (?1, 'node-t1', 'CONFIG-004', 'Direct root SSH login enabled', 'high', 'high', 'ssh', '/etc/ssh/sshd_config', '', ?2, ?1, '[]', '[]', '[]', ?2)",
                rusqlite::params![format!("f-cfg-{i}"), now],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO baseline_drifts (id, node_id, finding_id, rule_id, category, severity, subject, review_signature, timestamp, tier, score, review_action, reasons_json, received_at)
             VALUES ('bd-cfg-1', 'node-t1', 'f-cfg-1', 'CONFIG-004', 'ssh', 'high', '/etc/ssh/sshd_config', '', ?1, 'review', 50, 'needs_review', '[]', ?1)",
            rusqlite::params![now],
        )
        .unwrap();
    }

    // 1. Grouped triage collapses all 4 records into 1 group with config_choice hint
    let (st_g, _, g_body) = send_req(
        &app,
        "GET",
        "/api/v2/events/groups",
        Some(&admin_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st_g, StatusCode::OK);
    assert_eq!(g_body["summary"]["total_pending_events"], json!(4));
    assert_eq!(g_body["summary"]["total_groups"], json!(1));
    assert_eq!(g_body["items"][0]["count"], json!(4));
    assert_eq!(g_body["items"][0]["hint_kind"], json!("config_choice"));

    // 2. Triage group with remember_rule=true resolves all 4 items & creates a suppression rule
    let (st_tr, _, tr_body) = send_req(
        &app,
        "POST",
        "/api/v2/events/triage-group",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "node_id": "node-t1",
            "rule_id": "CONFIG-004",
            "subject": "/etc/ssh/sshd_config",
            "state": "accepted",
            "reason": "Root key-only SSH is expected",
            "remember_rule": true
        })),
    )
    .await;
    assert_eq!(st_tr, StatusCode::OK);
    assert_eq!(tr_body["result"]["updated_count"], json!(4));
    let sup_id = tr_body["result"]["suppression_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 3. Suppression rule auto-silences future matching ingest & increments hit_count
    {
        let mut conn = state.repo.connection.lock().unwrap();
        let tx = conn.transaction().unwrap();
        tx.execute(
            "INSERT INTO findings (id, node_id, rule_id, title, severity, confidence, category, subject, review_signature, timestamp, dedup_key, evidence_json, impact_json, recommendations_json, received_at)
             VALUES ('f-cfg-future', 'node-t1', 'CONFIG-004', 'Direct root SSH login enabled', 'high', 'high', 'ssh', '/etc/ssh/sshd_config', '', ?1, 'f-cfg-future', '[]', '[]', '[]', ?1)",
            rusqlite::params![now],
        )
        .unwrap();
        let notify = crate::v2_repo::apply_ingest_suppression_and_dedup(
            &tx,
            "finding",
            "f-cfg-future",
            "node-t1",
            "CONFIG-004",
            "/etc/ssh/sshd_config",
            &now,
        )
        .unwrap();
        assert!(!notify, "suppressed event must not notify");

        // 4. Non-suppressed hourly duplicate CHAIN-001 automatically folds previous unresolved copy
        tx.execute(
            "INSERT INTO findings (id, node_id, rule_id, title, severity, confidence, category, subject, review_signature, timestamp, dedup_key, evidence_json, impact_json, recommendations_json, received_at)
             VALUES ('f-chain-1', 'node-t1', 'CHAIN-001', 'Chain', 'critical', 'high', 'correlation', 'host:node-t1', '', ?1, 'f-chain-1', '[]', '[]', '[]', ?1)",
            rusqlite::params![now],
        )
        .unwrap();
        let n1 = crate::v2_repo::apply_ingest_suppression_and_dedup(
            &tx,
            "finding",
            "f-chain-1",
            "node-t1",
            "CHAIN-001",
            "host:node-t1",
            &now,
        )
        .unwrap();
        assert!(n1);
        tx.execute(
            "INSERT INTO findings (id, node_id, rule_id, title, severity, confidence, category, subject, review_signature, timestamp, dedup_key, evidence_json, impact_json, recommendations_json, received_at)
             VALUES ('f-chain-2', 'node-t1', 'CHAIN-001', 'Chain', 'critical', 'high', 'correlation', 'host:node-t1', '', ?1, 'f-chain-2', '[]', '[]', '[]', ?1)",
            rusqlite::params![now],
        )
        .unwrap();
        let n2 = crate::v2_repo::apply_ingest_suppression_and_dedup(
            &tx,
            "finding",
            "f-chain-2",
            "node-t1",
            "CHAIN-001",
            "host:node-t1",
            &now,
        )
        .unwrap();
        assert!(!n2, "recent duplicate within 6h must suppress repeat notification");
        tx.commit().unwrap();
    }

    // Only 1 pending CHAIN-001 remains (CONFIG-004 auto-suppressed, f-chain-1 folded into f-chain-2!)
    let (_, _, g2) = send_req(
        &app,
        "GET",
        "/api/v2/events/groups",
        Some(&admin_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(g2["summary"]["total_pending_events"], json!(1));
    assert_eq!(g2["items"][0]["rule_id"], json!("CHAIN-001"));

    // 5. Suppressions list shows hit_count=1 and DELETE removes it cleanly
    let (st_sl, _, sl_body) = send_req(
        &app,
        "GET",
        "/api/v2/events/suppressions",
        Some(&admin_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st_sl, StatusCode::OK);
    assert_eq!(sl_body["items"][0]["hit_count"], json!(1));

    let (st_del, _, _) = send_req(
        &app,
        "DELETE",
        &format!("/api/v2/events/suppressions/{sup_id}"),
        Some(&admin_cookie),
        Some(&admin_csrf),
        None,
    )
    .await;
    assert_eq!(st_del, StatusCode::OK);
}

#[tokio::test]
async fn at_v052_posture_auto_recovery_on_heartbeat() {
    let state = test_state(None);
    state.repo.init_schema().await.expect("schema");
    let now = Utc::now().to_rfc3339();
    {
        let conn = state.repo.connection.lock().unwrap();
        conn.execute(
            "INSERT INTO nodes (node_id, node_name, host_id, hostname, agent_version, privacy_mode, enabled_features_json, storage_json, metrics_json, last_seen_at, updated_at)
             VALUES ('node-rec', 'node-rec', 'node-rec', 'node-rec', '0.5.2', 'strict', '[]', '{}', '{}', ?1, ?1)",
            rusqlite::params![now],
        )
        .unwrap();
        for (id, rule, sev, subj) in [
            ("f-d1", "DOCKER-003", "critical", "hubcmd-ui"),
            ("f-d2", "DOCKER-003", "high", "portainer-ce"),
            ("f-m1", "MESH-002", "high", ":::9000"),
            ("f-m2", "MESH-002", "high", ":::5700"),
            ("f-c1", "CONFIG-004", "high", "/etc/ssh/sshd_config"),
            ("f-k1", "KEY-001", "high", "/root/.ssh/id_ed25519"),
            ("f-k2", "KEY-001", "high", "/var/www/.env"),
        ] {
            conn.execute(
                "INSERT INTO findings (id, node_id, rule_id, title, severity, confidence, category, subject, review_signature, timestamp, dedup_key, evidence_json, impact_json, recommendations_json, received_at)
                 VALUES (?1, 'node-rec', ?2, ?2, ?3, 'high', 'system', ?4, '', ?5, ?1, '[]', '[]', '[]', ?5)",
                rusqlite::params![id, rule, sev, subj, now],
            )
            .unwrap();
        }

        // Simulate heartbeat where hubcmd-ui was deleted (only portainer-ce remains),
        // port 9000 was restricted to LAN (only 5700 still exposed), root SSH disabled,
        // and /root/.ssh/id_ed25519 was encrypted/removed (while /var/www/.env is untouched).
        let caps = json!({
            "host_control": { "ssh": { "permit_root_login": "no" } },
            "posture_inventory": {
                "docker_available": true,
                "active_containers": ["portainer-ce"],
                "ssh_keys_checked": true,
                "unencrypted_ssh_keys": []
            }
        });
        let mut exposed_ports = std::collections::BTreeSet::new();
        exposed_ports.insert(5700_i64);

        let recovered = crate::v2_repo::reconcile_posture_auto_recovery(
            &conn,
            "node-rec",
            Some(&caps),
            Some(&exposed_ports),
            &now,
        );
        assert_eq!(recovered, 4, "hubcmd-ui, :::9000, CONFIG-004, and ~/.ssh key should auto-recover");

        // Second identical heartbeat should recover 0 (idempotent)
        let recovered2 = crate::v2_repo::reconcile_posture_auto_recovery(
            &conn,
            "node-rec",
            Some(&caps),
            Some(&exposed_ports),
            &now,
        );
        assert_eq!(recovered2, 0);
    }

    // Verify exact remaining open items via events_v2_groups
    let g = state
        .repo
        .events_v2_groups(
            &crate::v2_repo::EventGroupsFilter {
                node_id: Some("node-rec".to_string()),
                severity: None,
                category: None,
                hint: None,
                group_by: "node_rule_subject".to_string(),
                q: None,
            },
            None,
        )
        .await
        .unwrap();
    let remaining: Vec<String> = g["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| format!("{}:{}", i["rule_id"].as_str().unwrap(), i["subject"].as_str().unwrap()))
        .collect();
    assert_eq!(remaining.len(), 3);
    assert!(remaining.contains(&"DOCKER-003:portainer-ce".to_string()));
    assert!(remaining.contains(&"MESH-002::::5700".to_string()));
    assert!(remaining.contains(&"KEY-001:/var/www/.env".to_string()));
}

#[tokio::test]
async fn at_v060_ai_security_bot_sessions_memory_and_l1_l2_approvals() {
    let state = test_state(None);
    state.repo.init_schema().await.expect("schema");
    let (init_token, _) = state.repo.create_init_token().await.unwrap();
    let app = build_router(
        state.clone(),
        Path::new("panel/web"),
        64 * 1024,
        1024 * 1024,
    );

    let (_, a_headers, a_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/init",
        None,
        None,
        Some(json!({
            "init_token": init_token,
            "username": "botadmin",
            "password": "correct-horse-battery-staple"
        })),
    )
    .await;
    let cookie = extract_session_cookie(&a_headers);
    let csrf = a_body["csrf_token"].as_str().unwrap().to_string();

    // Enroll controllable node and verify enroll returns control_public_key_hex
    let (_, _, enr) = send_req(
        &app,
        "POST",
        "/api/v2/enrollments",
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "label": "dmit-bot" })),
    )
    .await;
    let tok = enr["enrollment_token"].as_str().unwrap().to_string();
    let (st_enr, _, enrolled) = send_req(
        &app,
        "POST",
        "/api/v2/agent/enroll",
        None,
        None,
        Some(json!({
            "enrollment_token": tok,
            "hostname": "dmit-bot",
            "agent_version": "0.6.0",
            "capabilities": {
                "remote_control_enabled": true,
                "host_control": {
                    "permissions": { "checked_count": 18, "issue_count": 1, "issues": [] },
                    "cmd_guard": { "enabled": false }
                }
            }
        })),
    )
    .await;
    assert_eq!(st_enr, StatusCode::OK);
    let node_id = enrolled["node_id"].as_str().unwrap().to_string();
    assert_eq!(enrolled["control_public_key_hex"].as_str().unwrap().len(), 64);

    // Seed SCA-008 failure for port 5029 + save long-term Bot memory for 5029
    {
        let conn = state.repo.connection.lock().unwrap();
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO check_results (id, node_id, check_id, title, category, severity, status, evidence_summary, rationale, remediation, business_impact, verification, rule_version, applicable_distros, checked_at, received_at)
             VALUES ('c1', ?1, 'SCA-008', '公网监听端口', 'network', 'medium', 'fail', '发现未在 allowlist.listening_ports 中的公网绑定端口: 5029', '', '', '', '', '1', 'linux', ?2, ?2)",
            rusqlite::params![node_id, now],
        )
        .unwrap();
    }

    let (st_mem, _, mem_created) = send_req(
        &app,
        "POST",
        "/api/v2/ai/bot/memories",
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "node_id": node_id,
            "category": "business_port",
            "fact_text": "dmit-bot 的 5029 端口是我自用的 AI 服务"
        })),
    )
    .await;
    assert_eq!(st_mem, StatusCode::OK);
    assert!(!mem_created["id"].as_str().unwrap().is_empty());

    // Create persistent Bot session and chat (offline fallback uses live telemetry + memory)
    let (st_sess, _, sess) = send_req(
        &app,
        "POST",
        "/api/v2/ai/bot/sessions",
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "title": "dmit 巡检", "node_scope": node_id })),
    )
    .await;
    assert_eq!(st_sess, StatusCode::OK);
    let sid = sess["id"].as_str().unwrap().to_string();

    let (st_chat, _, chat_res) = send_req(
        &app,
        "POST",
        &format!("/api/v2/ai/bot/sessions/{sid}/chat"),
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "message": "帮我全面检查一下 dmit-bot 并给出可一键执行的提案" })),
    )
    .await;
    assert_eq!(st_chat, StatusCode::OK);
    let proposals = chat_res["proposals"].as_array().unwrap();
    assert!(
        proposals.iter().any(|p| p["args"]["action"] == "allowlist_add_port" && p["args"]["port"] == 5029),
        "expected bot to propose allowlist_add_port 5029 from memory + SCA-008, got {proposals:?}"
    );
    let allow_prop = proposals
        .iter()
        .find(|p| p["args"]["action"] == "allowlist_add_port")
        .unwrap();
    assert_eq!(allow_prop["risk_tier"], "L1");
    assert_eq!(allow_prop["node_name"], "dmit-bot");
    assert!(!allow_prop["plain_reason"].as_str().unwrap_or("").is_empty());
    assert!(!allow_prop["impact_summary"].as_str().unwrap_or("").is_empty());
    assert!(
        allow_prop["execution_plan"]
            .as_array()
            .is_some_and(|arr| !arr.is_empty()),
        "proposal must include concrete execution_plan items"
    );
    let prop_id = allow_prop["id"].as_str().unwrap().to_string();

    // L1 proposal approves in 1 click WITHOUT needing TOTP/reauth!
    let (st_app, _, app_res) = send_req(
        &app,
        "POST",
        &format!("/api/v2/ai/bot/proposals/{prop_id}/approve"),
        Some(&cookie),
        Some(&csrf),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_app, StatusCode::OK);
    assert_eq!(app_res["status"], "executing");
    assert!(!app_res["command_id"].as_str().unwrap().is_empty());

    // Verify conversation history persisted across requests
    let (st_hist, _, hist) = send_req(
        &app,
        "GET",
        &format!("/api/v2/ai/bot/sessions/{sid}/messages"),
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st_hist, StatusCode::OK);
    assert!(hist["messages"].as_array().unwrap().len() >= 2);
}

#[tokio::test]
async fn v2_ai_bot_rbac_blocks_viewer_writes_and_self_artifact_rejects_tmp_spoofing() {
    // 1. Exact-path LiteGuard self-artifact verification (must reject /tmp & traversal spoofing)
    assert!(super::v2_repo::is_trusted_liteguard_self_subject(
        "/usr/local/bin/vps-sentinel"
    ));
    assert!(super::v2_repo::is_trusted_liteguard_self_subject(
        "/etc/systemd/system/liteguard-panel.service"
    ));
    assert!(!super::v2_repo::is_trusted_liteguard_self_subject(
        "/tmp/vps-sentinel-evil.sh"
    ));
    assert!(!super::v2_repo::is_trusted_liteguard_self_subject(
        "/dev/shm/liteguard-panel"
    ));
    assert!(!super::v2_repo::is_trusted_liteguard_self_subject(
        "/etc/liteguard-panel/../../tmp/evil"
    ));

    // 1b. Agent release upgrade check must NEVER offer a downgrade
    assert!(
        !super::v2_api::is_agent_upgrade_available("0.6.3", "aaa", "0.6.1", "bbb"),
        "newer node 0.6.3 must never be offered downgrade to 0.6.1"
    );
    assert!(super::v2_api::is_agent_upgrade_available("0.5.2", "aaa", "0.6.3", "bbb"));
    assert!(!super::v2_api::is_agent_upgrade_available("0.6.3", "aaa", "0.6.3", "aaa"));
    assert!(super::v2_api::is_agent_upgrade_available("0.6.3", "aaa", "0.6.3", "bbb"));

    // 2. Viewer RBAC enforcement across AI Bot & Maintenance write endpoints
    let state = test_state(None);
    state.repo.init_schema().await.expect("schema");
    let (init_token, _) = state.repo.create_init_token().await.unwrap();
    let app = build_router(
        state.clone(),
        Path::new("panel/web"),
        64 * 1024,
        1024 * 1024,
    );
    let (_, a_headers, a_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/init",
        None,
        None,
        Some(json!({
            "init_token": init_token,
            "username": "rbacadmin",
            "password": "correct-horse-battery-staple"
        })),
    )
    .await;
    let admin_cookie = extract_session_cookie(&a_headers);
    let admin_csrf = a_body["csrf_token"].as_str().unwrap().to_string();
    let (st_u, _, _) = send_req(
        &app,
        "POST",
        "/api/v2/users",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "username": "botviewer",
            "password": "viewer-password-12345",
            "role": "viewer",
            "all_nodes": true
        })),
    )
    .await;
    assert_eq!(st_u, StatusCode::OK);

    let (st_l, v_headers, v_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/login",
        None,
        None,
        Some(json!({
            "username": "botviewer",
            "password": "viewer-password-12345"
        })),
    )
    .await;
    assert_eq!(st_l, StatusCode::OK);
    let v_cookie = extract_session_cookie(&v_headers);
    let v_csrf = v_body["csrf_token"].as_str().unwrap().to_string();

    for (method, path, body) in [
        ("POST", "/api/v2/ai/bot/sessions", json!({ "title": "blocked" })),
        (
            "POST",
            "/api/v2/ai/bot/memories",
            json!({ "fact_text": "viewer cannot write" }),
        ),
        ("POST", "/api/v2/ai/bot/patrol/run", json!({})),
        (
            "PUT",
            "/api/v2/ai/bot/patrol/settings",
            json!({ "enabled": false, "interval_hours": 12 }),
        ),
        (
            "PUT",
            "/api/v2/system/maintenance",
            json!({ "enabled": true, "duration_minutes": 60 }),
        ),
    ] {
        let (st, _, _) = send_req(
            &app,
            method,
            path,
            Some(&v_cookie),
            Some(&v_csrf),
            Some(body),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "viewer must be forbidden on {method} {path}"
        );
    }
}

#[tokio::test]
async fn forensic_command_dispatch_enforces_scope_and_preserves_full_receipt() {
    let state = test_state(None);
    state.repo.init_schema().await.expect("schema");
    let now = Utc::now().to_rfc3339();
    state
        .repo
        .execute_write(
            "INSERT INTO nodes (node_id, node_name, host_id, hostname, agent_version, privacy_mode, enabled_features_json, storage_json, metrics_json, last_seen_at, updated_at)
             VALUES ('node-for-1', 'aliyun-shanghai', 'h-for', 'h-for', '0.7.0', 'normal', '[]', '{}', '{}', ?, ?)",
            &[DbValue::Text(now.clone()), DbValue::Text(now.clone())],
        )
        .await
        .unwrap();
    state
        .repo
        .execute_write(
            "INSERT INTO node_meta (node_id, display_name, status, remote_control_enabled, updated_at)
             VALUES ('node-for-1', 'aliyun-shanghai', 'active', 1, ?)",
            &[DbValue::Text(now.clone())],
        )
        .await
        .unwrap();

    // 1. Restricted node scope must be denied
    let denied = crate::policy_v2::dispatch_readonly_forensic_command(
        &state,
        "aliyun-shanghai",
        json!({ "mode": "process_context", "process_name": "php-fpm" }),
        "operator1",
        Some(&["other-node".to_string()]),
        4,
    )
    .await;
    assert_eq!(denied["ok"], json!(false));
    assert_eq!(denied["error"], json!("forbidden_node_scope"));

    // 2. Forbidden secret path must be rejected before queuing
    let secret_denied = crate::policy_v2::dispatch_readonly_forensic_command(
        &state,
        "aliyun-shanghai",
        json!({ "mode": "file_summary", "path": "/etc/shadow" }),
        "admin",
        None,
        4,
    )
    .await;
    assert_eq!(secret_denied["ok"], json!(false));
    assert_eq!(secret_denied["error"], json!("forensic_validation_failed"));

    // 3. Simulated online agent picks up signed `inspect_forensics` command and posts >240-char JSON receipt
    let bg_state = state.clone();
    let responder = tokio::spawn(async move {
        for _ in 0..40 {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            let cmd_row: Option<(String, String)> = bg_state
                .repo
                .connection
                .lock()
                .ok()
                .and_then(|conn| {
                    conn.query_row(
                        "SELECT id, signature_hex FROM commands WHERE node_id = 'node-for-1' AND command_type = 'inspect_forensics' AND state = 'queued' LIMIT 1",
                        [],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .ok()
                });
            if let Some((cmd_id, sig_hex)) = cmd_row {
                assert!(!sig_hex.is_empty(), "forensic command must be Ed25519 signed");
                let large_line = format!("2026-12-17 18:42:57 GET /favicon/index2.php?url=http://100.89.110.106:5244 {}", "x".repeat(400));
                let receipt = json!({
                    "mode": "web_logs",
                    "matched_lines": 1,
                    "matches": [{ "file": "/home/wwwroot/lnmp01/domain/hao/logs/access.log", "line": large_line }]
                })
                .to_string();
                let ts = Utc::now().to_rfc3339();
                let conn = bg_state.repo.connection.lock().unwrap();
                conn.execute(
                    "UPDATE commands SET state = 'succeeded', updated_at = ?1 WHERE id = ?2",
                    rusqlite::params![ts, cmd_id],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO command_results (command_id, attempt, state, detail, actual_firewall_state, reported_at)
                     VALUES (?1, 1, 'succeeded', ?2, '', ?3)",
                    rusqlite::params![cmd_id, receipt, ts],
                )
                .unwrap();
                break;
            }
        }
    });

    let res = crate::policy_v2::dispatch_readonly_forensic_command(
        &state,
        "aliyun-shanghai",
        json!({ "mode": "web_logs", "keyword": "5244" }),
        "admin",
        None,
        6,
    )
    .await;
    responder.await.unwrap();
    assert_eq!(res["ok"], json!(true), "unexpected forensic result: {res}");
    assert_eq!(res["node_id"], json!("node-for-1"));
    assert_eq!(res["forensic"]["matched_lines"], json!(1));
    let matched_line = res["forensic"]["matches"][0]["line"].as_str().unwrap_or("");
    assert!(matched_line.contains("100.89.110.106:5244"));
    assert!(matched_line.len() > 400, "forensic JSON receipt must not be truncated at 240 chars");
}

#[tokio::test]
async fn autonomous_l1_boundary_blocks_l2_and_threat_kb_vetoes_protected_ips() {
    let state = test_state(None);
    state.repo.init_schema().await.expect("schema");
    let now = Utc::now().to_rfc3339();
    state
        .repo
        .execute_write(
            "INSERT INTO nodes (node_id, node_name, host_id, hostname, agent_version, privacy_mode, enabled_features_json, storage_json, metrics_json, last_seen_at, updated_at)
             VALUES ('node-auto-1', 'aliyun-shanghai', 'h-auto', 'h-auto', '0.8.0', 'normal', '[]', '{}', '{}', ?, ?)",
            &[DbValue::Text(now.clone()), DbValue::Text(now.clone())],
        )
        .await
        .unwrap();
    state
        .repo
        .execute_write(
            "INSERT INTO node_meta (node_id, display_name, status, remote_control_enabled, rescue_ips_json, updated_at)
             VALUES ('node-auto-1', 'aliyun-shanghai', 'active', 1, '[\"8.8.4.4\"]', ?)",
            &[DbValue::Text(now.clone())],
        )
        .await
        .unwrap();

    // 1. L2 / lockout-sensitive actions MUST be hard-rejected by autonomous L1 executor
    for (cmd_type, args) in [
        ("temp_ban_ip", json!({ "ip": "45.33.32.156", "ttl_seconds": 600 })),
        ("contain_ip", json!({ "ip": "45.33.32.156", "ttl_seconds": 600 })),
        ("remediate_risk", json!({ "action": "harden_ssh_password_auth" })),
        ("remediate_risk", json!({ "action": "firewall_block_public_port", "port": 5029, "protocol": "tcp" })),
        ("remediate_risk", json!({ "action": "isolate_mesh_ports" })),
        ("remediate_risk", json!({ "action": "fix_path_permission", "path": "/etc/shadow", "mode": "0644" })),
    ] {
        let res = crate::policy_v2::dispatch_autonomous_l1_command(
            &state,
            "aliyun-shanghai",
            cmd_type,
            args,
            "ai-butler",
            None,
            5,
        )
        .await;
        assert_eq!(res["ok"], json!(false), "L2 action {cmd_type} must not auto-execute");
        assert_eq!(res["must_escalate_to_proposal"], json!(true));
    }

    // 1b. Forensic path normalization & flag-injection hardening
    for bad_path in [
        "/etc//shadow",
        "/etc/./shadow",
        "/etc/sudoers.d/90-admin",
        "/proc/1/environ",
        "/etc/vps-sentinel/config.toml",
        "/etc/liteguard-panel/panel.toml",
    ] {
        assert!(
            sentinel_core::control_plane::is_forbidden_forensic_file_path(bad_path),
            "sensitive/unnormalized path must be blocked: {bad_path}"
        );
    }
    assert!(sentinel_core::control_plane::validate_remote_command(
        "inspect_forensics",
        &json!({ "mode": "service_auth", "service": "--version" }),
        &[],
        3600
    )
    .is_err());

    // 2. Threat KB upsert adds public malicious IPs & KB cards while hard-vetoing Tailscale, RFC1918, rescue IPs & covering CIDRs
    let kb_res = crate::intel_v2::upsert_ai_threat_kb_internal(
        &state,
        &[
            json!({ "value": "45.33.32.156", "scenario": "crowdsecurity/ssh-bf", "reason": "verified ssh brute" }),
            json!({ "value": "100.89.110.106", "scenario": "bad", "reason": "tailscale must be vetoed" }),
            json!({ "value": "192.168.3.115", "scenario": "bad", "reason": "lan must be vetoed" }),
            json!({ "value": "8.8.4.4", "scenario": "bad", "reason": "rescue ip must be vetoed" }),
            json!({ "value": "8.8.4.0/24", "scenario": "bad", "reason": "cidr covering rescue ip must be vetoed" }),
        ],
        &[json!({
            "pattern_key": "test-ssrf-kb",
            "category": "web_ssrf",
            "scenario": "ai-butler/ssrf",
            "risk_level": "high",
            "title": "Favicon SSRF 探测防护",
            "summary_plain": "拦截公网代理接口探测内网地址",
            "indicators": ["100.64.0.0/10"],
            "countermeasure": "阻断私网与 CGNAT 目标"
        })],
    )
    .expect("threat kb upsert");
    assert_eq!(kb_res["added_indicators"], json!(1));
    assert_eq!(kb_res["upserted_kb_entries"], json!(1));
    let skipped = kb_res["skipped_protected_ips"].as_array().unwrap();
    assert_eq!(skipped.len(), 4, "tailscale, lan, rescue IP, and CIDR covering rescue IP must all be vetoed");

    // Verify public IP is immediately searchable via lookup_ip_intel
    let conn = state.repo.connection.lock().unwrap();
    let hits = crate::intel_v2::lookup_ip_intel(&conn, "45.33.32.156");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0]["provider_kind"], json!("ai_butler_kb"));
    assert!(crate::intel_v2::lookup_ip_intel(&conn, "100.89.110.106").is_empty());
    assert!(crate::intel_v2::lookup_ip_intel(&conn, "8.8.4.4").is_empty());
}

#[tokio::test]
async fn ai_security_expert_autonomously_triages_batch_persist_and_chain_safely() {
    let state = test_state(None);
    state.repo.init_schema().await.expect("schema");
    let now = Utc::now().to_rfc3339();
    state
        .repo
        .execute_write(
            "INSERT INTO nodes (node_id, node_name, host_id, hostname, agent_version, privacy_mode, enabled_features_json, storage_json, metrics_json, last_seen_at, updated_at)
             VALUES ('node-exp-1', 'MyService', 'h-exp', 'h-exp', '0.8.3', 'normal', '[]', '{}', '{}', ?, ?)",
            &[DbValue::Text(now.clone()), DbValue::Text(now.clone())],
        )
        .await
        .unwrap();
    state
        .repo
        .execute_write(
            "INSERT INTO node_meta (node_id, display_name, status, remote_control_enabled, updated_at)
             VALUES ('node-exp-1', 'MyService', 'active', 1, ?)",
            &[DbValue::Text(now.clone())],
        )
        .await
        .unwrap();

    // Insert pending findings: 2x SERVICE-001, 1x PERSIST-001 (/etc/bash.bashrc), 1x CHAIN-001
    for (fid, rule, sev, subj) in [
        ("f-svc-1", "SERVICE-001", "medium", "0.0.0.0:8080/tcp"),
        ("f-svc-2", "SERVICE-001", "medium", ":::8080/tcp6"),
        ("f-pers-1", "PERSIST-001", "high", "/etc/bash.bashrc"),
        ("f-chain-1", "CHAIN-001", "critical", "host:MyService"),
    ] {
        state
            .repo
            .execute_write(
                "INSERT INTO findings (id, node_id, rule_id, title, severity, confidence, category, subject, review_signature, timestamp, dedup_key, evidence_json, impact_json, recommendations_json, received_at)
                 VALUES (?, 'node-exp-1', ?, 'test', ?, 'high', 'system', ?, ?, ?, ?, '[]', '[]', '[]', ?)",
                &[
                    DbValue::Text(fid.to_string()),
                    DbValue::Text(rule.to_string()),
                    DbValue::Text(sev.to_string()),
                    DbValue::Text(subj.to_string()),
                    DbValue::Text(format!("{rule}:{subj}")),
                    DbValue::Text(now.clone()),
                    DbValue::Text(format!("dk-{fid}")),
                    DbValue::Text(now.clone()),
                ],
            )
            .await
            .unwrap();
    }
    // Insert a stale pending triage proposal for /etc/bash.bashrc to ensure auto-cleanup
    state
        .repo
        .execute_write(
            "INSERT INTO ai_bot_proposals
             (id, session_id, message_id, source, node_id, node_name, title, plain_reason, impact_summary, rollback_hint, risk_tier, action_kind, command_type, args_json, status, command_id, result_detail, decided_by, decided_at, created_at, updated_at)
             VALUES ('p-stale-1', 'butler-patrol-feed', '', 'patrol', 'node-exp-1', 'MyService', '复核 bashrc', 'old', '', '', 'L1', 'triage_events', 'triage_events', '{\"rule_id\":\"PERSIST-001\",\"subject\":\"/etc/bash.bashrc\"}', 'pending', '', '', '', '', ?, ?)",
            &[DbValue::Text(now.clone()), DbValue::Text(now.clone())],
        )
        .await
        .unwrap();

    let ctx = crate::ai_pi::PiToolContext {
        actor_name: "ai-bot-patrol:admin".to_string(),
        allowed_nodes: None,
        autonomy_mode: "autonomous_l1".to_string(),
        session_id: "butler-patrol-feed".to_string(),
        is_admin: true,
        can_execute_commands: true,
    };

    // 1. Batch triage multiple SERVICE-001 Docker subjects in ONE tool call
    let out1 = crate::ai_pi::execute_readonly_security_tool(
        &state,
        &ctx,
        "auto_triage_verified_events",
        &json!({
            "node_id": "MyService",
            "rule_id": "SERVICE-001",
            "subjects": ["0.0.0.0:8080/tcp", ":::8080/tcp6"],
            "state": "accepted",
            "remember_rule": true,
            "forensic_proof": "现场确认 8080 由 FreshRSS Docker 容器正常监听"
        }),
        8000,
    )
    .await;
    let v1: Value = serde_json::from_str(&out1).unwrap();
    assert_eq!(v1["ok"], json!(true));
    assert_eq!(v1["updated_count"], json!(2));
    assert_eq!(v1["subjects_processed"], json!(2));

    // 2. Autonomously resolve LiteGuard-managed /etc/bash.bashrc PERSIST-001 + auto-clear stale proposal
    let out2 = crate::ai_pi::execute_readonly_security_tool(
        &state,
        &ctx,
        "auto_triage_verified_events",
        &json!({
            "node_id": "MyService",
            "rule_id": "PERSIST-001",
            "subject": "/etc/bash.bashrc",
            "state": "false_positive",
            "remember_rule": true,
            "forensic_proof": "尾部检查确认仅包含 LiteGuard Dangerous Command Guard 防误删钩子，无恶意代码"
        }),
        8000,
    )
    .await;
    let v2: Value = serde_json::from_str(&out2).unwrap();
    assert_eq!(v2["ok"], json!(true));
    assert_eq!(v2["remember_rule"], json!(true));

    // 3. Autonomously close historical CHAIN-001 while forcing remember_rule=false
    let out3 = crate::ai_pi::execute_readonly_security_tool(
        &state,
        &ctx,
        "auto_triage_verified_events",
        &json!({
            "node_id": "MyService",
            "rule_id": "CHAIN-001",
            "subject": "host:MyService",
            "state": "closed",
            "remember_rule": true,
            "forensic_proof": "历史装机阶段内网登录关联，现场核实当前无恶意进程与陌生密钥"
        }),
        8000,
    )
    .await;
    let v3: Value = serde_json::from_str(&out3).unwrap();
    assert_eq!(v3["ok"], json!(true));
    assert_eq!(v3["remember_rule"], json!(false), "CHAIN-001 must NEVER be permanently suppressed");

    // Verify stale pending proposal was automatically resolved and 0 pending groups remain
    let pending_out = crate::ai_pi::execute_readonly_security_tool(
        &state,
        &ctx,
        "inspect_pending_events",
        &json!({}),
        8000,
    )
    .await;
    let pv: Value = serde_json::from_str(&pending_out).unwrap();
    assert_eq!(pv["total_pending_groups"], json!(0));

    let conn = state.repo.connection.lock().unwrap();
    let stale_status: String = conn
        .query_row("SELECT status FROM ai_bot_proposals WHERE id = 'p-stale-1'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(stale_status, "succeeded");
}

#[tokio::test]
async fn at_v090_self_evolving_knowledge_hub_e2e() {
    let state = test_state(None);
    state.repo.init_schema().await.expect("schema");
    let now = Utc::now().to_rfc3339();
    let caps_json = json!({
        "local_brain": {
            "pack_version": 1,
            "pack_label": "kb-test.001",
            "rules_count": 18,
            "auto_quarantine_enabled": true,
            "auto_quarantine_threshold": 95,
            "stats": {
                "total_evaluated": 12,
                "benign_suppressed": 4,
                "malicious_quarantined": 1,
                "dna_analyzed_files": 5
            }
        },
        "quarantine": {
            "active_count": 1,
            "restored_count": 0,
            "entries": [{
                "id": "q-20261222-test0001",
                "original_path": "/var/www/html/evil.php",
                "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "size_bytes": 128,
                "reason": "[LocalBrain builtin-ws-php-eval-b64 97%]",
                "rule_id": "WEB-001",
                "status": "quarantined",
                "quarantined_at": now
            }]
        }
    })
    .to_string();

    state
        .repo
        .execute_write(
            "INSERT INTO nodes (node_id, node_name, host_id, hostname, agent_version, privacy_mode, enabled_features_json, storage_json, metrics_json, last_seen_at, updated_at)
             VALUES ('node-kb-1', 'KB-Node', 'h-kb-1', 'h-kb-1', '0.9.0', 'strict', '[]', '{}', '{}', ?, ?)",
            &[DbValue::Text(now.clone()), DbValue::Text(now.clone())],
        )
        .await
        .unwrap();
    state
        .repo
        .execute_write(
            "INSERT INTO node_meta (node_id, display_name, status, capabilities_json, remote_control_enabled, updated_at)
             VALUES ('node-kb-1', 'KB-Node', 'active', ?, 1, ?)",
            &[DbValue::Text(caps_json), DbValue::Text(now.clone())],
        )
        .await
        .unwrap();
    state
        .repo
        .execute_write(
            "INSERT INTO findings (id, node_id, rule_id, title, severity, confidence, category, subject, timestamp, dedup_key, evidence_json, impact_json, recommendations_json, received_at)
             VALUES ('f-kb-1', 'node-kb-1', 'PERSIST-001', 'Persistence changed', 'high', 'high', 'persistence', '/etc/bash.bashrc', ?, 'dk-kb-1', '[{\"key\":\"path\",\"value\":\"/etc/bash.bashrc\"},{\"key\":\"summary\",\"value\":\"# LiteGuard Dangerous Command Guard\"},{\"key\":\"script_dna_score\",\"value\":\"0\"}]', '[]', '[]', ?)",
            &[DbValue::Text(now.clone()), DbValue::Text(now.clone())],
        )
        .await
        .unwrap();
    // Second file-sensitive finding WITHOUT script_dna_score -> must NOT be auto-archived by non-human benign rule (M2 anti-bypass)
    state
        .repo
        .execute_write(
            "INSERT INTO findings (id, node_id, rule_id, title, severity, confidence, category, subject, timestamp, dedup_key, evidence_json, impact_json, recommendations_json, received_at)
             VALUES ('f-kb-no-dna', 'node-kb-1', 'PERSIST-001', 'Persistence changed no dna', 'high', 'high', 'persistence', '/etc/bash.bashrc', ?, 'dk-kb-no-dna', '[{\"key\":\"path\",\"value\":\"/etc/bash.bashrc\"},{\"key\":\"summary\",\"value\":\"# LiteGuard Dangerous Command Guard\"}]', '[]', '[]', ?)",
            &[DbValue::Text(now.clone()), DbValue::Text(now.clone())],
        )
        .await
        .unwrap();

    // Bootstrap admin session
    let app = build_router(
        state.clone(),
        Path::new(crate::DEFAULT_WEB_DIR),
        64 * 1024,
        1024 * 1024,
    );
    let (init_token, _) = state.repo.create_init_token().await.expect("init token");
    let init_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v2/auth/init")
                .header("content-type", "application/json")
                .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 45001))))
                .body(Body::from(
                    json!({
                        "init_token": init_token,
                        "username": "admin",
                        "password": "StrongPassword!2026"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(init_resp.status(), StatusCode::OK);
    let set_cookie = init_resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let init_body: Value = serde_json::from_slice(
        &axum::body::to_bytes(init_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let csrf = init_body["csrf_token"].as_str().unwrap().to_string();

    // 1. GET /api/v2/knowledge/overview succeeds against real SQLite schema (node_meta.capabilities_json)
    let ov_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v2/knowledge/overview")
                .header(header::COOKIE, &set_cookie)
                .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 45001))))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ov_resp.status(), StatusCode::OK);
    let ov: Value = serde_json::from_slice(
        &axum::body::to_bytes(ov_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(ov["counts"]["builtin"].as_u64().unwrap_or(0) >= 15);
    assert_eq!(ov["counts"]["active_quarantined"], json!(1));
    assert_eq!(ov["nodes_sync"].as_array().unwrap().len(), 1);
    assert_eq!(ov["quarantine_entries"].as_array().unwrap().len(), 1);

    // 2. Offline sweep auto-resolves the LiteGuard-managed /etc/bash.bashrc finding without any LLM!
    let sweep_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v2/knowledge/offline-sweep")
                .header(header::COOKIE, &set_cookie)
                .header("x-csrf-token", &csrf)
                .header("content-type", "application/json")
                .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 45001))))
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sweep_resp.status(), StatusCode::OK);
    let sweep: Value = serde_json::from_slice(
        &axum::body::to_bytes(sweep_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(sweep["summary"]["auto_resolved_benign"], json!(1));

    // 3. Human correction locks priority=100 rule and bumps pack_version
    let corr_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v2/knowledge/correct")
                .header(header::COOKIE, &set_cookie)
                .header("x-csrf-token", &csrf)
                .header("content-type", "application/json")
                .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 45001))))
                .body(Body::from(
                    json!({
                        "node_id": "node-kb-1",
                        "rule_id": "WEB-001",
                        "subject": "/var/www/site/custom-tool.php",
                        "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                        "verdict": "benign",
                        "note": "管理员人工验证通过"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(corr_resp.status(), StatusCode::OK);
    let corr: Value = serde_json::from_slice(
        &axum::body::to_bytes(corr_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(corr["pack_version"].as_u64().unwrap_or(0) >= 2);
    let created_id = corr["created_kb_rule_id"].as_str().unwrap();
    assert!(created_id.starts_with("human-"));

    // 4. Signed Knowledge Pack builds cleanly and verifies with Ed25519 pinned public key
    let (_, pub_hex) = crate::policy_v2::ensure_control_signing_key(&state).unwrap();
    let env = crate::knowledge_v2::build_signed_knowledge_pack_for_node(&state, "node-kb-1")
        .expect("build signed pack");
    sentinel_core::knowledge_pack::verify_knowledge_pack_ed25519(&env, &pub_hex)
        .expect("verify Ed25519 knowledge pack");
    assert_eq!(env.pack.target_node_id, "node-kb-1");
    assert!(env.pack.rules.iter().any(|r| r.id == created_id && r.override_lock));

    // 5. Security & input validation hardening regressions (H1, H5, H9, C6)
    // 5a. Invalid non-ASCII sha256 in /knowledge/correct must return 400 (never UTF-8 slice panic!)
    let (st, _, _) = send_req(
        &app,
        "POST",
        "/api/v2/knowledge/correct",
        Some(&set_cookie),
        Some(&csrf),
        Some(json!({
            "node_id": "node-kb-1",
            "rule_id": "FILE-002",
            "subject": "/var/www/site/x.php",
            "sha256": "中文非法哈希测试不允许越界切片崩溃",
            "verdict": "benign"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 5b. Deleting official builtin rule must return 400
    let (st, _, _) = send_req(
        &app,
        "DELETE",
        "/api/v2/knowledge/rules/builtin-ws-php-eval-b64",
        Some(&set_cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 5c. Patching rule with oversized title (>160 chars) must return 400
    let (st, _, _) = send_req(
        &app,
        "PATCH",
        &format!("/api/v2/knowledge/rules/{created_id}"),
        Some(&set_cookie),
        Some(&csrf),
        Some(json!({ "title": "x".repeat(200) })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 5d. Creating rule spoofing source=builtin is forced server-side to human_locked, and duplicate ID returns 409
    let (st, _, created_rule) = send_req(
        &app,
        "POST",
        "/api/v2/knowledge/rules",
        Some(&set_cookie),
        Some(&csrf),
        Some(json!({
            "id": "custom-spoof-test",
            "title": "Server-side source enforcement",
            "kind": "benign_baseline",
            "source": "builtin",
            "verdict": "benign",
            "action": "suppress_noise",
            "scope_node_id": "node-kb-1",
            "match_spec": { "path_glob": "/var/www/site/ok.php" }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(created_rule["rule"]["source"], json!("human_locked"));
    assert_eq!(created_rule["rule"]["priority"], json!(100));

    let (st_dup, _, _) = send_req(
        &app,
        "POST",
        "/api/v2/knowledge/rules",
        Some(&set_cookie),
        Some(&csrf),
        Some(json!({
            "id": "custom-spoof-test",
            "title": "Duplicate overwrite attempt",
            "kind": "benign_baseline",
            "verdict": "benign",
            "action": "suppress_noise",
            "scope_node_id": "node-kb-1",
            "match_spec": { "path_glob": "/var/www/site/ok.php" }
        })),
    )
    .await;
    assert_eq!(st_dup, StatusCode::CONFLICT);

    // 5e. Restricted-node operator RBAC isolation
    let (st, _, _) = send_req(
        &app,
        "POST",
        "/api/v2/users",
        Some(&set_cookie),
        Some(&csrf),
        Some(json!({
            "username": "op-scoped",
            "password": "OperatorPassword!2026",
            "role": "operator",
            "all_nodes": false,
            "node_ids": ["node-kb-1"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, op_headers, op_login) = send_req(
        &app,
        "POST",
        "/api/v2/auth/login",
        None,
        None,
        Some(json!({ "username": "op-scoped", "password": "OperatorPassword!2026" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let op_cookie = extract_session_cookie(&op_headers);
    let op_csrf = op_login["csrf_token"].as_str().unwrap().to_string();

    // Operator cannot change global auto-quarantine settings
    let (st, _, _) = send_req(
        &app,
        "PUT",
        "/api/v2/knowledge/settings",
        Some(&op_cookie),
        Some(&op_csrf),
        Some(json!({ "auto_quarantine_enabled": false, "auto_quarantine_threshold": 98 })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Restricted operator cannot create global (empty scope_node_id) rule
    let (st, _, _) = send_req(
        &app,
        "POST",
        "/api/v2/knowledge/rules",
        Some(&op_cookie),
        Some(&op_csrf),
        Some(json!({
            "title": "Unauthorized global rule",
            "verdict": "benign",
            "action": "suppress_noise",
            "scope_node_id": "",
            "match_spec": { "path_glob": "/var/www/site/a.php" }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Restricted operator cannot submit empty node_id human correction
    let (st, _, _) = send_req(
        &app,
        "POST",
        "/api/v2/knowledge/correct",
        Some(&op_cookie),
        Some(&op_csrf),
        Some(json!({
            "node_id": "",
            "rule_id": "FILE-002",
            "subject": "/var/www/site/a.php",
            "verdict": "benign"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Restricted operator overview hides admin remote feed URLs
    let (st, _, op_ov) = send_req(
        &app,
        "GET",
        "/api/v2/knowledge/overview",
        Some(&op_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(op_ov["feeds"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn at_v092_event_badge_reconciliation_and_live_process_manager_e2e() {
    let state = test_state(None);
    state.repo.init_schema().await.expect("schema");
    let app = build_router(
        state.clone(),
        Path::new(crate::DEFAULT_WEB_DIR),
        64 * 1024,
        1024 * 1024,
    );
    let (init_token, _) = state.repo.create_init_token().await.unwrap();
    let (st, init_headers, init_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/init",
        None,
        None,
        Some(json!({
            "init_token": init_token,
            "username": "admin",
            "password": "StrongPassword!2026"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cookie = extract_session_cookie(&init_headers);
    let csrf = init_body["csrf_token"].as_str().unwrap().to_string();

    let now = Utc::now().to_rfc3339();
    state
        .repo
        .execute_write(
            "INSERT INTO nodes (node_id, node_name, host_id, hostname, agent_version, privacy_mode, enabled_features_json, storage_json, metrics_json, last_seen_at, updated_at)
             VALUES ('node-proc-1', 'ProcNode', 'h-p1', 'h-p1', '0.9.2', 'normal', '[\"process\"]', '{}', '{\"cpu_percent\":12.5,\"memory_used_percent\":45.0,\"agent_rss_kb\":16384}', ?, ?)",
            &[DbValue::Text(now.clone()), DbValue::Text(now.clone())],
        )
        .await
        .unwrap();
    state
        .repo
        .execute_write(
            "INSERT INTO node_meta (node_id, display_name, status, remote_control_enabled, updated_at)
             VALUES ('node-proc-1', 'ProcNode', 'active', 1, ?)",
            &[DbValue::Text(now.clone())],
        )
        .await
        .unwrap();

    // Seed 1 critical + 1 high + 2 identical medium findings (total=4, groups=3, high=2)
    for (id, rule, sev, subj) in [
        ("f-p-1", "CHAIN-001", "critical", "host:ProcNode"),
        ("f-p-2", "SSH-001", "high", "root@192.168.3.100"),
        ("f-p-3", "CONFIG-001", "medium", "/etc/ssh/sshd_config.d/99.conf"),
        ("f-p-4", "CONFIG-001", "medium", "/etc/ssh/sshd_config.d/99.conf"),
    ] {
        state
            .repo
            .execute_write(
                "INSERT INTO findings (id, node_id, rule_id, title, severity, confidence, category, subject, timestamp, dedup_key, evidence_json, impact_json, recommendations_json, received_at)
                 VALUES (?, 'node-proc-1', ?, ?, ?, 'high', 'ssh', ?, ?, ?, '[]', '[]', '[]', ?)",
                &[
                    DbValue::Text(id.to_string()),
                    DbValue::Text(rule.to_string()),
                    DbValue::Text(rule.to_string()),
                    DbValue::Text(sev.to_string()),
                    DbValue::Text(subj.to_string()),
                    DbValue::Text(now.clone()),
                    DbValue::Text(format!("dk-{id}")),
                    DbValue::Text(now.clone()),
                ],
            )
            .await
            .unwrap();
    }

    // 1. Overview pending_groups & pending_total reconcile 1:1 with /api/v2/events/groups
    let (st, _, ov) = send_req(&app, "GET", "/api/v2/overview?range=24h", Some(&cookie), None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ov["cards"]["pending_high"], json!(2));
    assert_eq!(ov["cards"]["pending_total"], json!(4));
    assert_eq!(ov["cards"]["pending_groups"], json!(3));

    let (st, _, grp) = send_req(&app, "GET", "/api/v2/events/groups", Some(&cookie), None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(grp["summary"]["total_pending_events"], ov["cards"]["pending_total"]);
    assert_eq!(grp["summary"]["total_groups"], ov["cards"]["pending_groups"]);

    // 2. Seed live process snapshot & verify search/sort via GET /api/v2/nodes/:id/processes
    let summary_json = json!({
        "total_count": 2,
        "running_count": 1,
        "sleeping_count": 1,
        "zombie_count": 0,
        "total_cpu_percent": 22.5,
        "total_rss_bytes": 41_943_040
    })
    .to_string();
    let items_json = json!([
        {
            "pid": 800,
            "ppid": 1,
            "user": "root",
            "uid": 0,
            "state": "S",
            "name": "sshd",
            "cpu_percent": 0.5,
            "mem_percent": 0.4,
            "rss_bytes": 4_194_304,
            "vsz_bytes": 16_777_216,
            "threads": 1,
            "uptime_seconds": 3600,
            "start_ticks": 100,
            "exe": "/usr/sbin/sshd",
            "cmdline": "sshd: /usr/sbin/sshd -D",
            "cwd": "/",
            "container": "ssh.service",
            "protected": true,
            "protected_reason": "防失联核心进程受保护"
        },
        {
            "pid": 4200,
            "ppid": 1,
            "user": "www-data",
            "uid": 33,
            "state": "R",
            "name": "python3",
            "cpu_percent": 22.0,
            "mem_percent": 3.5,
            "rss_bytes": 37_748_736,
            "vsz_bytes": 90_000_000,
            "threads": 4,
            "uptime_seconds": 600,
            "start_ticks": 500,
            "exe": "/usr/bin/python3",
            "cmdline": "python3 worker.py",
            "cwd": "/srv/app",
            "container": "docker:a1b2c3d4e5f6",
            "protected": false
        }
    ])
    .to_string();
    state
        .repo
        .execute_write(
            "INSERT INTO node_live_processes (node_id, summary_json, items_json, updated_at)
             VALUES ('node-proc-1', ?, ?, ?)",
            &[
                DbValue::Text(summary_json),
                DbValue::Text(items_json),
                DbValue::Text(now.clone()),
            ],
        )
        .await
        .unwrap();

    let (st, _, procs) = send_req(
        &app,
        "GET",
        "/api/v2/nodes/node-proc-1/processes?q=python&sort=cpu",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(procs["items"].as_array().unwrap().len(), 1);
    assert_eq!(procs["items"][0]["pid"], json!(4200));

    // 3. Kill endpoint enforces TOTP gate (L2 high-risk) before accepting terminate_process
    let (st, _, err_body) = send_req(
        &app,
        "POST",
        "/api/v2/nodes/node-proc-1/processes/kill",
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "pid": 4200, "signal": "TERM", "expected_name": "python3" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(err_body["code"], json!("totp_required"));

    // Enable TOTP (session is also fresh after enable -> reauth valid), verify protected sshd is hard-rejected (400)
    let (_, _, setup) = send_req(
        &app,
        "POST",
        "/api/v2/auth/totp/setup",
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "current_password": "StrongPassword!2026" })),
    )
    .await;
    let secret_bytes = data_encoding::BASE32_NOPAD
        .decode(setup["secret_base32"].as_str().unwrap().as_bytes())
        .unwrap();
    let totp_code =
        totp_code_at_step(&secret_bytes, Utc::now().timestamp().div_euclid(30)).unwrap();
    let (st, h2, b2) = send_req(
        &app,
        "POST",
        "/api/v2/auth/totp/enable",
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "code": totp_code })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cookie2 = extract_session_cookie(&h2);
    let csrf2 = b2["csrf_token"].as_str().unwrap().to_string();

    let (st, _, err_sshd) = send_req(
        &app,
        "POST",
        "/api/v2/nodes/node-proc-1/processes/kill",
        Some(&cookie2),
        Some(&csrf2),
        Some(json!({ "pid": 800, "signal": "KILL", "expected_name": "sshd" })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(err_sshd["code"], json!("command_validation_failed"));
}

#[tokio::test]
async fn at_v098_configurable_retention_cleanup_preserves_open_high_alerts_and_memories() {
    use rusqlite::params;
    let state = test_state(None);
    state.repo.init_schema().await.expect("schema");
    let app = build_router(state.clone(), Path::new(crate::DEFAULT_WEB_DIR), 64 * 1024, 1024 * 1024);
    let (init_token, _) = state.repo.create_init_token().await.unwrap();
    let (st, init_headers, init_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/init",
        None,
        None,
        Some(json!({
            "init_token": init_token,
            "username": "admin",
            "password": "StrongPassword!2026"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cookie = extract_session_cookie(&init_headers);
    let csrf = init_body["csrf_token"].as_str().unwrap().to_string();

    let old_45d = (Utc::now() - chrono::Duration::days(45)).to_rfc3339();
    let old_100d = (Utc::now() - chrono::Duration::days(100)).to_rfc3339();
    let old_3d = (Utc::now() - chrono::Duration::days(3)).to_rfc3339();
    let fresh = Utc::now().to_rfc3339();

    {
        let conn = state.repo.connection.lock().unwrap();
        // Heartbeats: 1 stale (3d > 1d) + 1 fresh
        conn.execute(
            "INSERT INTO heartbeats (message_id, node_id, sent_at, received_at, scan_json) VALUES ('hb-old', 'n1', ?1, ?1, '{}')",
            params![old_3d],
        ).unwrap();
        conn.execute(
            "INSERT INTO heartbeats (message_id, node_id, sent_at, received_at, scan_json) VALUES ('hb-new', 'n1', ?1, ?1, '{}')",
            params![fresh],
        ).unwrap();

        // Findings:
        // 1) Old low severity -> SHOULD BE PRUNED
        conn.execute(
            "INSERT INTO findings (id, node_id, rule_id, title, severity, confidence, category, subject, review_signature, timestamp, dedup_key, evidence_json, impact_json, recommendations_json, received_at)
             VALUES ('f-old-low', 'n1', 'TEST-LOW', 'old low', 'low', 'medium', 'system', 'sub1', 'sig1', ?1, 'd1', '[]', '[]', '[]', ?1)",
            params![old_45d],
        ).unwrap();
        // 2) Old high severity ALREADY RESOLVED -> SHOULD BE PRUNED
        conn.execute(
            "INSERT INTO findings (id, node_id, rule_id, title, severity, confidence, category, subject, review_signature, timestamp, dedup_key, evidence_json, impact_json, recommendations_json, received_at)
             VALUES ('f-old-high-resolved', 'n1', 'TEST-HIGH', 'old high resolved', 'high', 'high', 'system', 'sub2', 'sig2', ?1, 'd2', '[]', '[]', '[]', ?1)",
            params![old_45d],
        ).unwrap();
        conn.execute(
            "INSERT INTO event_reviews (id, target_type, target_id, node_id, state, reason, reviewer_name, created_at)
             VALUES ('rev-old', 'finding', 'f-old-high-resolved', 'n1', 'accepted', 'verified safe', 'admin', ?1)",
            params![old_45d],
        ).unwrap();
        // 3) Old high severity STILL UNRESOLVED -> MUST BE PRESERVED!
        conn.execute(
            "INSERT INTO findings (id, node_id, rule_id, title, severity, confidence, category, subject, review_signature, timestamp, dedup_key, evidence_json, impact_json, recommendations_json, received_at)
             VALUES ('f-old-high-open', 'n1', 'TEST-OPEN', 'old high open', 'high', 'high', 'system', 'sub3', 'sig3', ?1, 'd3', '[]', '[]', '[]', ?1)",
            params![old_45d],
        ).unwrap();

        // Commands: 1 old succeeded -> PRUNED, 1 queued -> PRESERVED
        conn.execute(
            "INSERT INTO commands (id, node_id, command_type, args_json, state, requested_by, expires_at, created_at, updated_at)
             VALUES ('cmd-old-done', 'n1', 'run_checks', '{}', 'succeeded', 'admin', ?1, ?1, ?1)",
            params![old_45d],
        ).unwrap();
        conn.execute(
            "INSERT INTO commands (id, node_id, command_type, args_json, state, requested_by, expires_at, created_at, updated_at)
             VALUES ('cmd-queued', 'n1', 'run_checks', '{}', 'queued', 'admin', ?1, ?1, ?1)",
            params![fresh],
        ).unwrap();

        // AI proposals & memories: 1 old executed -> PRUNED, 1 old pending -> PRESERVED, memory -> PRESERVED
        conn.execute(
            "INSERT INTO ai_bot_sessions (id, title, node_scope, owner_username, created_at, updated_at)
             VALUES ('sess-1', 't', '', 'admin', ?1, ?1)",
            params![old_45d],
        ).unwrap();
        conn.execute(
            "INSERT INTO ai_bot_proposals (id, session_id, message_id, source, node_id, node_name, title, plain_reason, impact_summary, rollback_hint, risk_tier, action_kind, command_type, args_json, status, command_id, result_detail, decided_by, decided_at, created_at, updated_at)
             VALUES ('prop-done', 'sess-1', 'm1', 'chat', 'n1', 'n1', 'done', '', '', '', 'L1', 'node_command', 'run_checks', '{}', 'executed', '', '', 'admin', ?1, ?1, ?1)",
            params![old_45d],
        ).unwrap();
        conn.execute(
            "INSERT INTO ai_bot_proposals (id, session_id, message_id, source, node_id, node_name, title, plain_reason, impact_summary, rollback_hint, risk_tier, action_kind, command_type, args_json, status, command_id, result_detail, decided_by, decided_at, created_at, updated_at)
             VALUES ('prop-pending', 'sess-1', 'm2', 'chat', 'n1', 'n1', 'pending', '', '', '', 'L2', 'node_command', 'run_checks', '{}', 'pending', '', '', '', '', ?1, ?1)",
            params![old_45d],
        ).unwrap();
        conn.execute(
            "INSERT INTO ai_bot_memories (id, node_id, category, fact_text, source, created_by, created_at, updated_at)
             VALUES ('mem-1', 'n1', 'business_port', 'mail port 25 is safe', 'user', 'admin', ?1, ?1)",
            params![old_100d],
        ).unwrap();

        // Audit logs: 1 old (100d > 90d) -> PRUNED
        conn.execute(
            "INSERT INTO audit_log (id, actor_user_id, actor, action, target_type, target_id, result, detail_json, source_ip, request_id, created_at)
             VALUES ('aud-old', NULL, 'admin', 'login', 'user', 'u1', 'success', '{}', '127.0.0.1', 'r1', ?1)",
            params![old_100d],
        ).unwrap();
    }

    // 1. GET retention settings
    let (st, _, get_body) = send_req(&app, "GET", "/api/v2/system/retention", Some(&cookie), None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(get_body["policy"]["auto_enabled"], json!(true));
    assert_eq!(get_body["policy"]["heartbeats_days"], json!(1));
    assert_eq!(get_body["policy"]["resolved_events_days"], json!(30));
    assert_eq!(get_body["policy"]["audit_days"], json!(90));

    // 2. PUT retention settings (verify clamping & persistence)
    let (st, _, put_body) = send_req(
        &app,
        "PUT",
        "/api/v2/system/retention",
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "auto_enabled": true,
            "heartbeats_days": 2,
            "resolved_events_days": 30,
            "commands_and_ai_days": 30,
            "audit_days": 90
        })),
    ).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(put_body["policy"]["heartbeats_days"], json!(2));

    // 3. POST run cleanup immediately
    let (st, _, run_body) = send_req(
        &app,
        "POST",
        "/api/v2/system/retention/run",
        Some(&cookie),
        Some(&csrf),
        None,
    ).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(run_body["report"]["heartbeats_deleted"], json!(1));
    assert_eq!(run_body["report"]["findings_deleted"], json!(2));
    assert_eq!(run_body["report"]["commands_deleted"], json!(1));
    assert_eq!(run_body["report"]["ai_records_deleted"], json!(1));
    assert_eq!(run_body["report"]["audit_logs_deleted"], json!(1));

    // 4. Verify critical items were strictly preserved
    {
        let conn = state.repo.connection.lock().unwrap();
        let open_high_exists: i64 = conn
            .query_row("SELECT COUNT(*) FROM findings WHERE id = 'f-old-high-open'", [], |r| r.get(0))
            .unwrap();
        let pending_prop_exists: i64 = conn
            .query_row("SELECT COUNT(*) FROM ai_bot_proposals WHERE id = 'prop-pending'", [], |r| r.get(0))
            .unwrap();
        let memory_exists: i64 = conn
            .query_row("SELECT COUNT(*) FROM ai_bot_memories WHERE id = 'mem-1'", [], |r| r.get(0))
            .unwrap();
        let fresh_hb_exists: i64 = conn
            .query_row("SELECT COUNT(*) FROM heartbeats WHERE message_id = 'hb-new'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(open_high_exists, 1, "unresolved high finding must never be auto-deleted");
        assert_eq!(pending_prop_exists, 1, "pending AI proposal must never be auto-deleted");
        assert_eq!(memory_exists, 1, "security memory must never be auto-deleted");
        assert_eq!(fresh_hb_exists, 1, "fresh heartbeat must remain");
    }
}

#[tokio::test]
async fn at_v099_bootstrap_uninstall_and_node_decommission_delete_e2e() {
    use rusqlite::params;
    let state = test_state(None);
    state.repo.init_schema().await.expect("schema");
    let app = build_router(
        state.clone(),
        Path::new(crate::DEFAULT_WEB_DIR),
        64 * 1024,
        1024 * 1024,
    );
    let (init_token, _) = state.repo.create_init_token().await.unwrap();
    let (st, init_headers, init_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/init",
        None,
        None,
        Some(json!({
            "init_token": init_token,
            "username": "admin",
            "password": "StrongPassword!2026"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cookie = extract_session_cookie(&init_headers);
    let csrf = init_body["csrf_token"].as_str().unwrap().to_string();

    // 1. Uninstall script endpoint returns safe shell script that cleans agent without touching panel
    let uninst_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v2/agent/uninstall.sh")
                .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 45678))))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(uninst_resp.status(), StatusCode::OK);
    let uninst_text = String::from_utf8(
        uninst_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(uninst_text.contains("vps-sentinel"));
    assert!(uninst_text.contains("liteguard-agent"));
    assert!(uninst_text.contains("VPS_SENTINEL_BLOCK"));
    assert!(!uninst_text.contains("rm -rf /opt/liteguard-panel"));

    // 2. AI guardrail must hard-veto uninstall_agent proposals
    {
        let conn = state.repo.connection.lock().unwrap();
        let (allowed, blocked) = crate::ai_pi::guardrail_filter_copilot_actions(
            &conn,
            &[json!({
                "node_id": "n-test",
                "command_type": "remediate_risk",
                "args": { "action": "uninstall_agent" }
            })],
            "n-test",
        );
        assert!(allowed.is_empty(), "AI must never be allowed to propose uninstall_agent");
        assert_eq!(blocked.len(), 1);
    }

    // 3. Create enrollment & enroll an offline node, verify decommission hides it from active fleet & overview
    let (st_enr, _, enr_json) = send_req(
        &app,
        "POST",
        "/api/v2/enrollments",
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "label": "离线测试机" })),
    )
    .await;
    assert_eq!(st_enr, StatusCode::OK);
    let raw_tok = enr_json["enrollment_token"].as_str().unwrap().to_string();

    let (st_agent_enr, _, creds) = send_req(
        &app,
        "POST",
        "/api/v2/agent/enroll",
        None,
        None,
        Some(json!({
            "enrollment_token": raw_tok,
            "hostname": "dead-box",
            "display_name": "离线测试机",
            "agent_version": "0.9.9"
        })),
    )
    .await;
    assert_eq!(st_agent_enr, StatusCode::OK);
    let nid = creds["node_id"].as_str().unwrap().to_string();

    // Age last_seen_at so it counts as offline and seed a queued command + finding
    {
        let conn = state.repo.connection.lock().unwrap();
        let stale_ts = (Utc::now() - chrono::Duration::days(5)).to_rfc3339();
        conn.execute(
            "UPDATE nodes SET last_seen_at = ?1 WHERE node_id = ?2",
            params![stale_ts, nid],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO commands (id, node_id, command_type, args_json, state, requested_by, expires_at, created_at, updated_at)
             VALUES ('cmd-q-1', ?1, 'run_checks', '{}', 'queued', 'admin', ?2, ?2, ?2)",
            params![nid, Utc::now().to_rfc3339()],
        )
        .unwrap();
    }

    // Decommission node
    let (st_dec, _, dec_body) = send_req(
        &app,
        "POST",
        &format!("/api/v2/nodes/{nid}/decommission"),
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "revoke_credentials": true, "reason": "host retired" })),
    )
    .await;
    assert_eq!(st_dec, StatusCode::OK);
    assert_eq!(dec_body["ok"], json!(true));
    assert_eq!(dec_body["credentials_revoked"], json!(true));
    assert_eq!(dec_body["canceled_commands_count"], json!(1));

    // Default active fleet list must exclude decommissioned node; status=archived must show it
    let (_, _, active_list) = send_req(&app, "GET", "/api/v2/nodes?status=all", Some(&cookie), None, None).await;
    assert!(active_list["items"].as_array().unwrap().is_empty());

    let (_, _, arch_list) = send_req(&app, "GET", "/api/v2/nodes?status=archived", Some(&cookie), None, None).await;
    assert_eq!(arch_list["items"].as_array().unwrap().len(), 1);
    assert_eq!(arch_list["items"][0]["node_id"], json!(nid));

    // Overview offline counter must be 0 after decommissioning
    let (_, _, ov) = send_req(&app, "GET", "/api/v2/overview", Some(&cookie), None, None).await;
    assert_eq!(ov["cards"]["offline_nodes"], json!(0));

    // 4. Permanently delete node & verify full cleanup
    let (st_del, _, del_body) = send_req(
        &app,
        "DELETE",
        &format!("/api/v2/nodes/{nid}"),
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st_del, StatusCode::OK);
    assert_eq!(del_body["deleted"], json!(true));

    let (_, _, arch_after) = send_req(&app, "GET", "/api/v2/nodes?status=archived", Some(&cookie), None, None).await;
    assert!(arch_after["items"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn at_v0100_zerogate_oidc_kms_seal_recover_and_approval_e2e() {
    use rusqlite::params;
    let state = test_state(None);
    state.repo.init_schema().await.expect("schema");
    let app = build_router(
        state.clone(),
        Path::new(crate::DEFAULT_WEB_DIR),
        128 * 1024,
        1024 * 1024,
    );

    // Bootstrap admin session
    let (init_token, _) = state.repo.create_init_token().await.unwrap();
    let (st, init_headers, init_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/init",
        None,
        None,
        Some(json!({
            "init_token": init_token,
            "username": "admin",
            "password": "StrongPassword!2026"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cookie = extract_session_cookie(&init_headers);
    let csrf = init_body["csrf_token"].as_str().unwrap().to_string();

    // 1. Auth status includes zerogate metadata
    let (st_status, _, status_body) = send_req(&app, "GET", "/api/v2/auth/status", None, None, None).await;
    assert_eq!(st_status, StatusCode::OK);
    assert_eq!(status_body["zerogate"]["oidc_enabled"], json!(false));
    assert_eq!(status_body["zerogate"]["kms_sealed"], json!(false));

    // 2. Update ZeroGate config via Admin API (OIDC + Approval)
    let (st_upd, _, _) = send_req(
        &app,
        "PUT",
        "/api/v2/zerogate/config",
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "issuer_url": "https://auth.example.com",
            "client_id": "lg-client",
            "client_secret": "super-secret-value",
            "oidc_enabled": true,
            "oidc_only": true,
            "approval_enabled": true,
            "approval_channel": "feishu",
            "approval_required_for_l2": true,
            "admin_groups": ["admin"],
            "operator_groups": ["ops"]
        })),
    )
    .await;
    assert_eq!(st_upd, StatusCode::OK);

    // Config GET must never leak client_secret, only has_client_secret=true
    let (st_cfg, _, cfg_body) = send_req(&app, "GET", "/api/v2/zerogate/config", Some(&cookie), None, None).await;
    assert_eq!(st_cfg, StatusCode::OK);
    assert_eq!(cfg_body["has_client_secret"], json!(true));
    assert!(cfg_body.get("client_secret").is_none());
    assert_eq!(cfg_body["oidc_only"], json!(true));
    assert_eq!(cfg_body["approval_channel"], json!("feishu"));

    // 3. When oidc_only is true, password login must be rejected with 403 oidc_only_enforced
    let (st_pw, _, pw_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/login",
        None,
        None,
        Some(json!({ "username": "admin", "password": "StrongPassword!2026" })),
    )
    .await;
    assert_eq!(st_pw, StatusCode::FORBIDDEN);
    assert_eq!(pw_body["code"], json!("oidc_only_enforced"));

    // 4. Simulate KMS enabled + offline recovery wrap, then seal vault and verify 423 Locked + offline recovery
    let dek = state.master_key.export_bytes().unwrap();
    let (rec_key, rec_wrap) = crate::zerogate_v2::create_offline_recovery_wrap(&dek).unwrap();
    let mut zg_cfg = state.zerogate.config();
    zg_cfg.kms_enabled = true;
    zg_cfg.kms_wrapped_dek = "zgkms1:mock-wrapped".to_string();
    zg_cfg.kms_recovery_wrapped_dek = rec_wrap;
    state.zerogate.save_config(zg_cfg).unwrap();

    // Seal via Admin API -> revokes all sessions & zeroizes in-memory master key
    let (st_seal, _, seal_body) = send_req(
        &app,
        "POST",
        "/api/v2/zerogate/kms/seal",
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st_seal, StatusCode::OK);
    assert_eq!(seal_body["sealed"], json!(true));

    // Protected route must return 423 Locked
    let (st_locked, _, locked_body) = send_req(&app, "GET", "/api/v2/nodes", Some(&cookie), None, None).await;
    assert_eq!(st_locked, StatusCode::LOCKED);
    assert_eq!(locked_body["code"], json!("kms_sealed"));

    // Public-safe KMS status endpoint still works while sealed
    let (st_kms, _, kms_body) = send_req(&app, "GET", "/api/v2/zerogate/kms/status", None, None, None).await;
    assert_eq!(st_kms, StatusCode::OK);
    assert_eq!(kms_body["sealed"], json!(true));
    assert_eq!(kms_body["has_recovery_wrap"], json!(true));

    // Wrong recovery key must fail with 401
    let (st_bad_rec, _, _) = send_req(
        &app,
        "POST",
        "/api/v2/zerogate/kms/recover",
        None,
        None,
        Some(json!({ "recovery_key": "LGRK-INVALID" })),
    )
    .await;
    assert_eq!(st_bad_rec, StatusCode::UNAUTHORIZED);

    // Valid offline recovery key must unseal vault immediately
    let (st_rec, _, rec_body) = send_req(
        &app,
        "POST",
        "/api/v2/zerogate/kms/recover",
        None,
        None,
        Some(json!({ "recovery_key": rec_key })),
    )
    .await;
    assert_eq!(st_rec, StatusCode::OK);
    assert_eq!(rec_body["status"], json!("unsealed"));
    assert!(!state.master_key.is_sealed());

    // Once unsealed, unauthenticated unseal/recover endpoints must reject with 409 already_unsealed
    let (st_dup_unseal, _, dup_body) = send_req(
        &app,
        "POST",
        "/api/v2/zerogate/kms/unseal",
        None,
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(st_dup_unseal, StatusCode::CONFLICT);
    assert_eq!(dup_body["code"], json!("already_unsealed"));

    let (st_dup_rec, _, dup_rec_body) = send_req(
        &app,
        "POST",
        "/api/v2/zerogate/kms/recover",
        None,
        None,
        Some(json!({ "recovery_key": rec_key })),
    )
    .await;
    assert_eq!(st_dup_rec, StatusCode::CONFLICT);
    assert_eq!(dup_rec_body["code"], json!("already_unsealed"));

    // Confirm audit log recorded the seal and recovery events
    let conn = state.repo.connection.lock().unwrap();
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE action IN ('zerogate_kms_manual_seal', 'zerogate_kms_offline_recover')",
            params![],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 2);
}

#[tokio::test]
async fn at_v0101_liveness_policy_keepalive_and_anti_flap_e2e() {
    use rusqlite::params;
    let state = test_state(None);
    state.repo.init_schema().await.expect("schema");
    let app = build_router(
        state.clone(),
        Path::new(crate::DEFAULT_WEB_DIR),
        128 * 1024,
        1024 * 1024,
    );

    let (init_token, _) = state.repo.create_init_token().await.unwrap();
    let (st, init_headers, init_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/init",
        None,
        None,
        Some(json!({
            "init_token": init_token,
            "username": "admin",
            "password": "StrongPassword!2026"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cookie = extract_session_cookie(&init_headers);
    let csrf = init_body["csrf_token"].as_str().unwrap().to_string();

    // 1. Default liveness policy is 120s suspect / 300s offline
    let (st_get, _, get_body) =
        send_req(&app, "GET", "/api/v2/system/liveness", Some(&cookie), None, None).await;
    assert_eq!(st_get, StatusCode::OK);
    assert_eq!(get_body["policy"]["suspect_after_seconds"], json!(120));
    assert_eq!(get_body["policy"]["offline_after_seconds"], json!(300));

    // 2. Admin can update liveness thresholds cleanly
    let (st_put, _, put_body) = send_req(
        &app,
        "PUT",
        "/api/v2/system/liveness",
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "suspect_after_seconds": 90,
            "offline_after_seconds": 240,
            "notify_enabled": true,
            "notify_recovery": true,
            "cooldown_seconds": 900,
            "boot_grace_seconds": 120,
            "mass_outage_ratio_percent": 60
        })),
    )
    .await;
    assert_eq!(st_put, StatusCode::OK);
    assert_eq!(put_body["policy"]["suspect_after_seconds"], json!(90));
    assert_eq!(put_body["policy"]["offline_after_seconds"], json!(240));

    // 3. Enroll a node, seed metrics, send lightweight keepalive -> preserves metrics & refreshes last_seen_at
    let (_, _, enr_json) = send_req(
        &app,
        "POST",
        "/api/v2/enrollments",
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "label": "dmit-test" })),
    )
    .await;
    let raw_tok = enr_json["enrollment_token"].as_str().unwrap().to_string();
    let (_, _, creds) = send_req(
        &app,
        "POST",
        "/api/v2/agent/enroll",
        None,
        None,
        Some(json!({
            "enrollment_token": raw_tok,
            "hostname": "dmit-test",
            "display_name": "dmit-test",
            "agent_version": "0.10.1"
        })),
    )
    .await;
    let nid = creds["node_id"].as_str().unwrap().to_string();
    let kid = creds["key_id"].as_str().unwrap().to_string();
    let secret = creds["node_secret"].as_str().unwrap().to_string();

    {
        let conn = state.repo.connection.lock().unwrap();
        let stale_ts = (Utc::now() - chrono::Duration::seconds(180)).to_rfc3339();
        conn.execute(
            "UPDATE nodes SET metrics_json = ?1, last_seen_at = ?2 WHERE node_id = ?3",
            params![json!({"cpu_percent": 12.5}).to_string(), stale_ts, nid],
        )
        .unwrap();
    }

    // At 180s age (between 90s suspect and 240s offline): node must be "stale", NOT "offline"!
    let (_, _, nodes_mid) =
        send_req(&app, "GET", "/api/v2/nodes?status=all", Some(&cookie), None, None).await;
    assert_eq!(nodes_mid["items"][0]["status"], json!("stale"));

    // Send signed lightweight keepalive heartbeat
    let keepalive_body = serde_json::to_vec(&json!({
        "node_id": nid,
        "agent_version": "0.10.1",
        "privacy_mode": "strict",
        "keepalive": true,
        "sent_at": Utc::now(),
    }))
    .unwrap();
    let ts_now = Utc::now().timestamp();
    let nonce = format!("ka-{}", uuid::Uuid::new_v4());
    let body_hash = sentinel_core::panel_auth::panel_body_sha256_hex(&keepalive_body);
    let sig = sentinel_core::panel_auth::panel_v2_signature_hex(
        &secret,
        "POST",
        "/api/v2/agent/heartbeat",
        ts_now,
        &nonce,
        &body_hash,
        &nid,
    );
    let ka_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v2/agent/heartbeat")
                .header("content-type", "application/json")
                .header("x-liteguard-node-id", &nid)
                .header("x-liteguard-key-id", &kid)
                .header("x-liteguard-timestamp", ts_now.to_string())
                .header("x-liteguard-nonce", &nonce)
                .header("x-liteguard-body-sha256", &body_hash)
                .header("x-liteguard-signature", &sig)
                .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 45679))))
                .body(Body::from(keepalive_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ka_resp.status(), StatusCode::OK);

    // Keepalive must have refreshed status back to "fresh" AND preserved existing metrics_json
    let (_, _, nodes_after) =
        send_req(&app, "GET", "/api/v2/nodes?status=all", Some(&cookie), None, None).await;
    assert_eq!(nodes_after["items"][0]["status"], json!("fresh"));
    assert_eq!(nodes_after["items"][0]["metrics"]["cpu_percent"], json!(12.5));

    // 4. Stale historical Outbox backfill (sent_at 2h ago) MUST NOT overwrite live metrics or corrupt clock_skew_seconds
    let stale_backfill_body = serde_json::to_vec(&json!({
        "node_id": nid,
        "agent_version": "0.10.1",
        "privacy_mode": "strict",
        "sent_at": Utc::now() - chrono::Duration::hours(2),
        "metrics": { "cpu_percent": 99.9, "uptime_seconds": 60 },
    }))
    .unwrap();
    let ts_bf = Utc::now().timestamp();
    let nonce_bf = format!("bf-{}", uuid::Uuid::new_v4());
    let hash_bf = sentinel_core::panel_auth::panel_body_sha256_hex(&stale_backfill_body);
    let sig_bf = sentinel_core::panel_auth::panel_v2_signature_hex(
        &secret,
        "POST",
        "/api/v2/agent/heartbeat",
        ts_bf,
        &nonce_bf,
        &hash_bf,
        &nid,
    );
    let bf_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v2/agent/heartbeat")
                .header("content-type", "application/json")
                .header("x-liteguard-node-id", &nid)
                .header("x-liteguard-key-id", &kid)
                .header("x-liteguard-timestamp", ts_bf.to_string())
                .header("x-liteguard-nonce", &nonce_bf)
                .header("x-liteguard-body-sha256", &hash_bf)
                .header("x-liteguard-signature", &sig_bf)
                .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 45680))))
                .body(Body::from(stale_backfill_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bf_resp.status(), StatusCode::OK);
    let (_, _, nodes_bf) =
        send_req(&app, "GET", "/api/v2/nodes?status=all", Some(&cookie), None, None).await;
    assert_eq!(nodes_bf["items"][0]["status"], json!("fresh"));
    assert_eq!(
        nodes_bf["items"][0]["metrics"]["cpu_percent"],
        json!(12.5),
        "stale Outbox backfill must not overwrite live metrics"
    );

    // 5. During Boot / KMS Unseal Grace Window, recently-active nodes (< 24h) show "stale" instead of flashing "offline"
    let policy_now = crate::liveness_v2::NodeLivenessPolicy::default();
    let ninety_min_ago = json!((Utc::now() - chrono::Duration::minutes(90)).to_rfc3339());
    let two_days_ago = json!((Utc::now() - chrono::Duration::hours(48)).to_rfc3339());
    assert_eq!(
        crate::liveness_v2::classify_node_liveness_status(
            "dmit.io",
            "0.10.1",
            Some(&ninety_min_ago),
            Utc::now(),
            &policy_now,
            true,
        ),
        "stale",
        "within boot/unseal grace window, recently active node must display stale (reconnecting), not offline"
    );
    assert_eq!(
        crate::liveness_v2::classify_node_liveness_status(
            "dead-host",
            "0.10.1",
            Some(&two_days_ago),
            Utc::now(),
            &policy_now,
            true,
        ),
        "offline",
        "multi-day dead host must remain offline even during boot grace window"
    );
}

#[tokio::test]
async fn at_v0121_ssh_rescue_rbac_reauth_redaction_ai_veto_and_sealed_423_e2e() {
    let state = test_state(None);
    state.repo.init_schema().await.expect("schema");
    let app = build_router(
        state.clone(),
        Path::new(crate::DEFAULT_WEB_DIR),
        64 * 1024,
        1024 * 1024,
    );

    // 1. Initialize admin & enable TOTP + create operator with can_block=true
    let (init_token, _) = state.repo.create_init_token().await.unwrap();
    let (st, init_headers, init_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/init",
        None,
        None,
        Some(json!({
            "init_token": init_token,
            "username": "admin",
            "password": "StrongPassword!2026"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let admin_cookie = extract_session_cookie(&init_headers);
    let admin_csrf = init_body["csrf_token"].as_str().unwrap().to_string();

    // Enroll a test node with remote_control_enabled = 1
    let (st, _, enroll_tok) = send_req(
        &app,
        "POST",
        "/api/v2/enrollments",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "label": "rescue-test-node" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, enrolled) = send_req(
        &app,
        "POST",
        "/api/v2/agent/enroll",
        None,
        None,
        Some(json!({
            "enrollment_token": enroll_tok["enrollment_token"].as_str().unwrap(),
            "hostname": "rescue-vps",
            "display_name": "rescue-vps",
            "agent_version": "0.12.1"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let nid = enrolled["node_id"].as_str().unwrap().to_string();
    let kid = enrolled["key_id"].as_str().unwrap().to_string();
    let secret = enrolled["node_secret"].as_str().unwrap().to_string();
    {
        let conn = state.repo.connection.lock().unwrap();
        conn.execute(
            "UPDATE node_meta SET remote_control_enabled = 1 WHERE node_id = ?1",
            rusqlite::params![nid],
        )
        .unwrap();
    }

    // Create operator with can_block = true; operator MUST still be blocked from SSH rescue
    let (st, _, _) = send_req(
        &app,
        "POST",
        "/api/v2/users",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "username": "op-block",
            "password": "OperatorPassword!2026",
            "role": "operator",
            "can_block": true,
            "all_nodes": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, op_headers, op_login) = send_req(
        &app,
        "POST",
        "/api/v2/auth/login",
        None,
        None,
        Some(json!({ "username": "op-block", "password": "OperatorPassword!2026" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let op_cookie = extract_session_cookie(&op_headers);
    let op_csrf = op_login["csrf_token"].as_str().unwrap().to_string();

    let valid_pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl rescue@test";
    let (st, _, body) = send_req(
        &app,
        "POST",
        &format!("/api/v2/nodes/{nid}/ssh-rescue/add-key"),
        Some(&op_cookie),
        Some(&op_csrf),
        Some(json!({ "public_key": valid_pub, "username": "root", "ttl_minutes": 120 })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(body["code"], json!("admin_required"));

    // 2. AI execute-action MUST hard-veto any rescue_* action even for Admin
    let (st, _, veto_body) = send_req(
        &app,
        "POST",
        "/api/v2/ai/execute-action",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "analysis_id": "test-analysis",
            "node_id": nid,
            "command_type": "remediate_risk",
            "args": { "action": "rescue_add_ssh_key", "public_key": valid_pub }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(veto_body["code"], json!("ai_action_vetoed"));

    // 3. Admin without TOTP / recent reauth MUST be rejected with totp_required or reauth_required
    let (st, _, gate_body) = send_req(
        &app,
        "POST",
        &format!("/api/v2/nodes/{nid}/ssh-rescue/add-key"),
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "public_key": valid_pub, "username": "root", "ttl_minutes": 120 })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(gate_body["code"], json!("totp_required"));

    // Enable TOTP via real API flow (which rotates session & stamps reauthenticated_at)
    let (st, _, setup) = send_req(
        &app,
        "POST",
        "/api/v2/auth/totp/setup",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "current_password": "StrongPassword!2026" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let totp_secret_bytes = data_encoding::BASE32_NOPAD
        .decode(setup["secret_base32"].as_str().unwrap().as_bytes())
        .unwrap();
    let totp_code =
        totp_code_at_step(&totp_secret_bytes, Utc::now().timestamp().div_euclid(30)).unwrap();
    let (st, enable_headers, enable_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/totp/enable",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "code": totp_code })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let admin_cookie = extract_session_cookie(&enable_headers);
    let admin_csrf = enable_body["csrf_token"].as_str().unwrap().to_string();

    // Reject malicious SSH public key containing command= option
    let (st, _, bad_key) = send_req(
        &app,
        "POST",
        &format!("/api/v2/nodes/{nid}/ssh-rescue/add-key"),
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "public_key": format!("command=\"/bin/sh\" {valid_pub}"),
            "username": "root"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(bad_key["code"], json!("invalid_public_key"));

    // 4. Trigger temp password rescue -> returns Cache-Control: no-store + 20-char plaintext ONCE,
    // while commands list & audit_log MUST redact password_crypt and NEVER store plaintext!
    let temp_pw_uri = format!("/api/v2/nodes/{nid}/ssh-rescue/temp-password");
    // Spawn a tiny background task that immediately cancels/acknowledges via DB isn't needed;
    // wait_for_signed_command_receipt waits up to 12s unless command finishes — let's simulate fast Agent ack!
    let state_ack = state.clone();
    let nid_ack = nid.clone();
    tokio::spawn(async move {
        for _ in 0..30 {
            tokio::time::sleep(std::time::Duration::from_millis(80)).await;
            let cmd_id_opt: Option<String> = state_ack
                .repo
                .connection
                .lock()
                .ok()
                .and_then(|c| {
                    c.query_row(
                        "SELECT id FROM commands WHERE node_id = ?1 AND state = 'queued' ORDER BY created_at DESC LIMIT 1",
                        rusqlite::params![nid_ack],
                        |r| r.get(0),
                    )
                    .ok()
                });
            if let Some(cid) = cmd_id_opt {
                if let Ok(c) = state_ack.repo.connection.lock() {
                    let now_s = Utc::now().to_rfc3339();
                    let _ = c.execute(
                        "UPDATE commands SET state = 'succeeded', updated_at = ?1 WHERE id = ?2",
                        rusqlite::params![now_s, cid],
                    );
                    let _ = c.execute(
                        "INSERT OR REPLACE INTO command_results (command_id, attempt, state, detail, actual_firewall_state, reported_at)
                         VALUES (?1, 1, 'succeeded', 'mock agent applied rescue password', 'remediated:rescue_temp_ssh_password:applied', ?2)",
                        rusqlite::params![cid, now_s],
                    );
                }
                break;
            }
        }
    });

    let (st, pw_headers, pw_body) = send_req(
        &app,
        "POST",
        &temp_pw_uri,
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "username": "root", "ttl_minutes": 15 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pw_body["ok"], json!(true));
    let otp = pw_body["one_time_password"].as_str().unwrap().to_string();
    assert_eq!(otp.len(), 20);
    let cache_ctrl = pw_headers
        .get("cache-control")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(cache_ctrl.contains("no-store"));

    // Verify GET /api/v2/commands redacts password_crypt AND never leaks plaintext
    let (st, _, cmds_body) =
        send_req(&app, "GET", "/api/v2/commands", Some(&admin_cookie), None, None).await;
    assert_eq!(st, StatusCode::OK);
    let cmds_str = cmds_body.to_string();
    assert!(!cmds_str.contains(&otp));
    assert!(cmds_str.contains("[REDACTED_SHA512_CRYPT]"));

    // Verify audit_log also redacts password_crypt and never leaks plaintext
    let (st, _, audit_body) =
        send_req(&app, "GET", "/api/v2/audit", Some(&admin_cookie), None, None).await;
    assert_eq!(st, StatusCode::OK);
    let audit_str = audit_body.to_string();
    assert!(!audit_str.contains(&otp));
    assert!(!audit_str.contains("$6$"));

    // 5. Verify sealed vault returns 423 Locked (not 500) on signed Agent heartbeat
    state
        .master_key
        .seal_and_zeroize("test sealed vault".to_string());
    let hb_body = br#"{"keepalive":true}"#.to_vec();
    let ts_hb = Utc::now().timestamp();
    let nonce_hb = "nonce-sealed-423-check";
    let hash_hb = sentinel_core::panel_auth::panel_body_sha256_hex(&hb_body);
    let sig_hb = sentinel_core::panel_auth::panel_v2_signature_hex(
        &secret,
        "POST",
        "/api/v2/agent/heartbeat",
        ts_hb,
        nonce_hb,
        &hash_hb,
        &nid,
    );
    let sealed_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v2/agent/heartbeat")
                .header("content-type", "application/json")
                .header("x-liteguard-node-id", &nid)
                .header("x-liteguard-key-id", &kid)
                .header("x-liteguard-timestamp", ts_hb.to_string())
                .header("x-liteguard-nonce", nonce_hb)
                .header("x-liteguard-body-sha256", &hash_hb)
                .header("x-liteguard-signature", &sig_hb)
                .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 45681))))
                .body(Body::from(hb_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sealed_resp.status(), StatusCode::LOCKED);
}

#[tokio::test]
async fn at_v0130_cve_l1_autopatch_and_l2_reauth_gate_e2e() {
    let state = test_state(None);
    state.repo.init_schema().await.expect("schema");
    let app = build_router(
        state.clone(),
        Path::new(crate::DEFAULT_WEB_DIR),
        64 * 1024,
        1024 * 1024,
    );

    let (init_token, _) = state.repo.create_init_token().await.unwrap();
    let (st, init_headers, init_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/init",
        None,
        None,
        Some(json!({
            "init_token": init_token,
            "username": "admin",
            "password": "StrongPassword!2026"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let admin_cookie = extract_session_cookie(&init_headers);
    let admin_csrf = init_body["csrf_token"].as_str().unwrap().to_string();

    // Enroll a node with remote_control_enabled=1 and both an L1 (curl) and L2 (docker-ce) upgradable package
    let (_, _, enroll_tok) = send_req(
        &app,
        "POST",
        "/api/v2/enrollments",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "label": "cve-patch-host" })),
    )
    .await;
    let (_, _, enrolled) = send_req(
        &app,
        "POST",
        "/api/v2/agent/enroll",
        None,
        None,
        Some(json!({
            "enrollment_token": enroll_tok["enrollment_token"].as_str().unwrap(),
            "hostname": "cve-patch-host",
            "display_name": "cve-patch-host",
            "agent_version": "0.13.0"
        })),
    )
    .await;
    let nid = enrolled["node_id"].as_str().unwrap().to_string();
    {
        let conn = state.repo.connection.lock().unwrap();
        let caps = json!({
            "os_packages": {
                "ecosystem": "Debian:12",
                "upgradable": {
                    "curl": "7.88.1-10+deb12u16",
                    "docker-ce": "5:29.10.2-1~debian.12~bookworm"
                },
                "packages": [
                    { "name": "curl", "version": "7.88.1-10+deb12u15", "candidate_version": "7.88.1-10+deb12u16" },
                    { "name": "docker-ce", "version": "5:29.10.1-1~debian.12~bookworm", "candidate_version": "5:29.10.2-1~debian.12~bookworm" }
                ]
            }
        });
        let now_s = Utc::now().to_rfc3339();
        conn.execute(
            "UPDATE node_meta SET remote_control_enabled = 1, capabilities_json = ?1 WHERE node_id = ?2",
            rusqlite::params![caps.to_string(), nid],
        )
        .unwrap();
        conn.execute(
            "UPDATE nodes SET last_seen_at = ?1 WHERE node_id = ?2",
            rusqlite::params![now_s, nid],
        )
        .unwrap();
    }

    // 1. Verify /api/v2/cve/summary reports 1 L1 and 1 L2 upgradable package
    let (st, _, sum) =
        send_req(&app, "GET", "/api/v2/cve/summary", Some(&admin_cookie), None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sum["fixable_l1_packages"], json!(1));
    assert_eq!(sum["fixable_l2_packages"], json!(1));
    assert_eq!(sum["upgradable_packages"].as_array().unwrap().len(), 2);

    // 2. One-click L2 package upgrade (`docker-ce`) MUST be gated by totp_required / reauth_required
    let (st, _, l2_err) = send_req(
        &app,
        "POST",
        "/api/v2/cve/patch",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "node_id": nid, "packages": ["docker-ce"] })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(l2_err["code"], json!("totp_required"));

    // 3. Autonomous L1 patcher upgrades ONLY `curl` (L1) and generates an L2 Proposal for `docker-ce`!
    // Spawn quick mock agent ack so wait loop finishes immediately
    let state_ack = state.clone();
    let nid_ack = nid.clone();
    tokio::spawn(async move {
        for _ in 0..40 {
            tokio::time::sleep(std::time::Duration::from_millis(60)).await;
            let cmd_id_opt: Option<String> = state_ack
                .repo
                .connection
                .lock()
                .ok()
                .and_then(|c| {
                    c.query_row(
                        "SELECT id FROM commands WHERE node_id = ?1 AND state = 'queued' ORDER BY created_at DESC LIMIT 1",
                        rusqlite::params![nid_ack],
                        |r| r.get(0),
                    )
                    .ok()
                });
            if let Some(cid) = cmd_id_opt {
                if let Ok(c) = state_ack.repo.connection.lock() {
                    let now_s = Utc::now().to_rfc3339();
                    let _ = c.execute(
                        "UPDATE commands SET state = 'succeeded', updated_at = ?1 WHERE id = ?2",
                        rusqlite::params![now_s, cid],
                    );
                    let _ = c.execute(
                        "INSERT OR REPLACE INTO command_results (command_id, attempt, state, detail, actual_firewall_state, reported_at)
                         VALUES (?1, 1, 'succeeded', 'mock upgraded curl', 'remediated:upgrade_os_packages:applied', ?2)",
                        rusqlite::params![cid, now_s],
                    );
                }
                break;
            }
        }
    });

    let (st, _, auto_res) = send_req(
        &app,
        "POST",
        "/api/v2/cve/auto-patch-l1",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(auto_res["patched_packages"], json!(1));
    assert_eq!(auto_res["l2_proposals_created"], json!(1));

    // Verify L2 proposal in DB targets docker-ce and status is pending
    let (prop_args, prop_tier, prop_status): (String, String, String) = {
        let conn = state.repo.connection.lock().unwrap();
        conn.query_row(
            "SELECT args_json, risk_tier, status FROM ai_bot_proposals WHERE node_id = ?1 AND source = 'cve_patrol' LIMIT 1",
            rusqlite::params![nid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap()
    };
    assert!(prop_args.contains("docker-ce"));
    assert!(!prop_args.contains("curl"));
    assert_eq!(prop_tier, "L2");
    assert_eq!(prop_status, "pending");

    // Insert an older stale failed upgrade proposal for the same node and re-run auto-patch -> must auto-supersede it!
    let stale_id = "stale-failed-upgrade-prop";
    {
        let conn = state.repo.connection.lock().unwrap();
        let now_s = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO ai_bot_proposals
             (id, session_id, message_id, source, node_id, node_name, title, plain_reason,
              impact_summary, rollback_hint, risk_tier, action_kind, command_type, args_json,
              status, command_id, result_detail, decided_by, decided_at, created_at, updated_at)
             VALUES (?1, 'butler-patrol-feed', '', 'cve_patrol', ?2, 'srv-a', 'old 5 pkgs', 'old',
                     'old', 'old', 'L2', 'node_command', 'remediate_risk',
                     '{\"action\":\"upgrade_os_packages\",\"packages\":[\"containerd.io\",\"docker-ce\"]}',
                     'failed', '', 'old timeout', '', '', ?3, ?3)",
            rusqlite::params![stale_id, nid, now_s],
        )
        .unwrap();
    }
    let (st2, _, _) = send_req(
        &app,
        "POST",
        "/api/v2/cve/auto-patch-l1",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({})),
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    let stale_status: String = {
        let conn = state.repo.connection.lock().unwrap();
        conn.query_row(
            "SELECT status FROM ai_bot_proposals WHERE id = ?1",
            rusqlite::params![stale_id],
            |r| r.get(0),
        )
        .unwrap()
    };
    assert_eq!(stale_status, "rejected");
}

#[tokio::test]
async fn at_v0132_zerogate_reauth_lockdown_dek_rotation_key_wipe_and_sealed_boot_e2e() {
    let state = test_state(None);
    state.repo.init_schema().await.expect("schema");
    let app = build_router(
        state.clone(),
        Path::new(crate::DEFAULT_WEB_DIR),
        128 * 1024,
        1024 * 1024,
    );

    // 1. Initialize admin
    let (init_token, _) = state.repo.create_init_token().await.unwrap();
    let (st, init_headers, init_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/init",
        None,
        None,
        Some(json!({
            "init_token": init_token,
            "username": "admin",
            "password": "StrongPassword!2026"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cookie = extract_session_cookie(&init_headers);
    let csrf = init_body["csrf_token"].as_str().unwrap().to_string();

    // 2. Enable ZeroGate OIDC + mandatory L2 mobile approval
    let (st_upd, _, _) = send_req(
        &app,
        "PUT",
        "/api/v2/zerogate/config",
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "issuer_url": "https://auth.example.com",
            "client_id": "lg-client",
            "client_secret": "super-secret-value",
            "oidc_enabled": true,
            "oidc_only": true,
            "approval_enabled": true,
            "approval_channel": "feishu",
            "approval_required_for_l2": true
        })),
    )
    .await;
    assert_eq!(st_upd, StatusCode::OK);

    // 3. CRITICAL: Local password+TOTP reauth MUST be blocked with 403 zerogate_approval_required!
    let (st_reauth, _, reauth_body) = send_req(
        &app,
        "POST",
        "/api/v2/auth/reauth",
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "current_password": "StrongPassword!2026",
            "mfa_code": ""
        })),
    )
    .await;
    assert_eq!(st_reauth, StatusCode::FORBIDDEN);
    assert_eq!(reauth_body["code"], json!("zerogate_approval_required"));

    // 4. Populate ALL 6 AEAD-encrypted secret tables and verify atomic DEK rotation!
    let old_key = state.master_key.export_master_key().unwrap();
    let now = Utc::now().to_rfc3339();
    let admin_id = init_body["user"]["id"].as_str().unwrap().to_string();
    {
        let conn = state.repo.connection.lock().unwrap();
        let totp_ct = old_key.encrypt_with_aad(&format!("totp:{admin_id}"), b"TOTP-RAW-SECRET-20B!").unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO user_totp (user_id, secret_ciphertext, enabled, last_used_step, created_at) VALUES (?1, ?2, 1, 0, ?3)",
            rusqlite::params![admin_id, totp_ct, now],
        )
        .unwrap();

        let ctrl_ct = old_key.encrypt_with_aad("control-ed25519:default", b"ED25519-PKCS8-MOCK").unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO control_signing_keys (id, pkcs8_ciphertext, public_key_hex, created_at) VALUES ('default', ?1, 'deadbeef', ?2)",
            rusqlite::params![ctrl_ct, now],
        )
        .unwrap();

        let node_ct = old_key.encrypt_with_aad("node-cred:node-1:k-1", b"NODE-HMAC-SECRET").unwrap();
        conn.execute(
            "INSERT INTO node_credentials (id, node_id, key_id, secret_ciphertext, status, created_at) VALUES ('nc-1', 'node-1', 'k-1', ?1, 'active', ?2)",
            rusqlite::params![node_ct, now],
        )
        .unwrap();

        let ai_ct = old_key.encrypt_with_aad("ai-provider:ai-1", b"sk-test-ai-key").unwrap();
        conn.execute(
            "INSERT INTO ai_providers (id, name, protocol, base_url, model, api_key_cipher, created_at, updated_at) VALUES ('ai-1', 'test-ai', 'openai', 'https://api.example.com', 'gpt', ?1, ?2, ?2)",
            rusqlite::params![ai_ct, now],
        )
        .unwrap();

        let notify_ct = old_key.encrypt_with_aad("notify:ch-1", b"{\"token\":\"bot-secret\"}").unwrap();
        conn.execute(
            "INSERT INTO notification_channels (id, name, kind, config_ciphertext, min_severity, categories_json, dedup_window_seconds, enabled, created_at, updated_at) VALUES ('ch-1', 'tg', 'telegram', ?1, 'high', '[]', 300, 1, ?2, ?2)",
            rusqlite::params![notify_ct, now],
        )
        .unwrap();

        let intel_ct = old_key.encrypt_with_aad("intel-feed:if-1", b"intel-api-key-999").unwrap();
        conn.execute(
            "INSERT INTO threat_intel_feeds (id, name, provider_kind, url, api_key_cipher, enabled, sync_interval_seconds, created_at, updated_at) VALUES ('if-1', 'abuseipdb', 'custom', 'https://intel.example.com', ?1, 1, 3600, ?2, ?2)",
            rusqlite::params![intel_ct, now],
        )
        .unwrap();
    }

    let new_key = super::auth_v2::MasterKey::random();
    let counts = {
        let conn = state.repo.connection.lock().unwrap();
        let (counts, _) = super::zerogate_v2::reencrypt_all_db_secrets(
            &conn,
            &state.database_url,
            &old_key,
            &new_key,
        )
        .expect("reencrypt_all_db_secrets should succeed");
        counts
    };
    assert_eq!(counts.get("user_totp"), Some(&1));
    assert_eq!(counts.get("control_signing_keys"), Some(&1));
    assert_eq!(counts.get("node_credentials"), Some(&1));
    assert_eq!(counts.get("ai_providers"), Some(&1));
    assert_eq!(counts.get("notification_channels"), Some(&1));
    assert_eq!(counts.get("threat_intel_feeds"), Some(&1));

    // Verify OLD key can NO LONGER decrypt ANY table, while NEW key decrypts EVERY table verbatim!
    {
        let conn = state.repo.connection.lock().unwrap();
        let check_cases: Vec<(&str, String, &[u8])> = vec![
            (
                "SELECT secret_ciphertext FROM user_totp WHERE user_id = ?1",
                format!("totp:{admin_id}"),
                b"TOTP-RAW-SECRET-20B!",
            ),
            (
                "SELECT pkcs8_ciphertext FROM control_signing_keys WHERE id = 'default'",
                "control-ed25519:default".to_string(),
                b"ED25519-PKCS8-MOCK",
            ),
            (
                "SELECT secret_ciphertext FROM node_credentials WHERE id = 'nc-1'",
                "node-cred:node-1:k-1".to_string(),
                b"NODE-HMAC-SECRET",
            ),
            (
                "SELECT api_key_cipher FROM ai_providers WHERE id = 'ai-1'",
                "ai-provider:ai-1".to_string(),
                b"sk-test-ai-key",
            ),
            (
                "SELECT config_ciphertext FROM notification_channels WHERE id = 'ch-1'",
                "notify:ch-1".to_string(),
                b"{\"token\":\"bot-secret\"}",
            ),
            (
                "SELECT api_key_cipher FROM threat_intel_feeds WHERE id = 'if-1'",
                "intel-feed:if-1".to_string(),
                b"intel-api-key-999",
            ),
        ];
        for (sql, aad, expected) in check_cases {
            let ct: String = if sql.contains("?1") {
                conn.query_row(sql, rusqlite::params![admin_id], |r| r.get(0)).unwrap()
            } else {
                conn.query_row(sql, [], |r| r.get(0)).unwrap()
            };
            assert!(old_key.decrypt_with_aad(&aad, &ct).is_err(), "old key must fail for {aad}");
            assert_eq!(new_key.decrypt_with_aad(&aad, &ct).unwrap(), expected, "new key must decrypt {aad}");
        }
    }

    // 5. Verify residual plaintext master key detector & wiper covers sibling `.master.key` AND `panel.db.master.key`
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("panel.db");
    let db_url = format!("sqlite://{}", db_path.display());
    let dot_key = dir.path().join(".master.key");
    let def_key = dir.path().join("panel.db.master.key");
    std::fs::write(&dot_key, "0000000000000000000000000000000000000000000000000000000000000000").unwrap();
    std::fs::write(&def_key, "1111111111111111111111111111111111111111111111111111111111111111").unwrap();
    assert!(super::zerogate_v2::has_lingering_plaintext_master_key(&db_url, Some(&dot_key)));
    assert!(super::zerogate_v2::wipe_local_plaintext_master_keys(&db_url, Some(&dot_key)));
    assert!(!dot_key.exists());
    assert!(!def_key.exists());
    assert!(!super::zerogate_v2::has_lingering_plaintext_master_key(&db_url, Some(&dot_key)));

    // 6. Verify sealed vault blocks enroll/ingest with 423 while /api/v2/auth/status & /api/v1/settings stay 200 OK
    state.master_key.seal_and_zeroize("test sealed mode".to_string());
    let (st_status, _, status_body) = send_req(&app, "GET", "/api/v2/auth/status", None, None, None).await;
    assert_eq!(st_status, StatusCode::OK);
    assert_eq!(status_body["zerogate"]["kms_sealed"], json!(true));
    let (st_set, _, set_body) = send_req(&app, "GET", "/api/v1/settings", None, None, None).await;
    assert_eq!(st_set, StatusCode::OK);
    assert_eq!(set_body["zerogate"]["kms_sealed"], json!(true));
    let (st_enroll, _, enroll_body) = send_req(
        &app,
        "POST",
        "/api/v2/agent/enroll",
        None,
        None,
        Some(json!({ "enrollment_token": "tok", "hostname": "h1", "agent_version": "0.13.1" })),
    )
    .await;
    assert_eq!(st_enroll, StatusCode::LOCKED);
    assert_eq!(enroll_body["code"], json!("kms_sealed"));
}

#[cfg(feature = "sqlcipher")]
#[tokio::test]
async fn at_v0132_sqlcipher_full_db_migration_rekey_and_zero_plaintext_e2e() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("panel.db");
    let db_url = format!("sqlite://{}", db_path.display());

    // 1. Seed a legacy plaintext SQLite database with sensitive hostnames/messages
    {
        let plain = rusqlite::Connection::open(&db_path).unwrap();
        plain
            .execute_batch(
                "CREATE TABLE demo_secrets (id INTEGER PRIMARY KEY, note TEXT NOT NULL);
                 INSERT INTO demo_secrets (note) VALUES ('SUPER-CONFIDENTIAL-HOSTNAME-192-168-99-88');",
            )
            .unwrap();
    }
    assert!(super::repository::sqlite_file_is_plaintext(&db_path));
    let raw_before = std::fs::read(&db_path).unwrap();
    assert!(raw_before.windows(18).any(|w| w == b"SUPER-CONFIDENTIAL"));

    // 2. Open via Repository::connect_with_key -> MUST atomically migrate plaintext -> SQLCipher 4
    let key1 = super::auth_v2::MasterKey::random();
    let repo = super::Repository::connect_with_key(crate::DatabaseBackend::Sqlite, &db_url, Some(&key1))
        .await
        .expect("connect_with_key must migrate plaintext to SQLCipher");
    repo.init_schema().await.unwrap();
    {
        let conn = repo.connection.lock().unwrap();
        let note: String = conn
            .query_row("SELECT note FROM demo_secrets WHERE id = 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(note, "SUPER-CONFIDENTIAL-HOSTNAME-192-168-99-88");
        assert!(super::repository::query_sqlcipher_version(&conn).is_some());
    }

    // 3. Verify file on disk is 100% encrypted ciphertext (no SQLite header, no plaintext substring!)
    assert!(!super::repository::sqlite_file_is_plaintext(&db_path));
    assert!(super::repository::sqlite_file_is_encrypted(&db_path));
    let raw_after = std::fs::read(&db_path).unwrap();
    assert!(!raw_after.starts_with(b"SQLite format 3\0"));
    assert!(!raw_after.windows(18).any(|w| w == b"SUPER-CONFIDENTIAL"));

    // 4. Rotate DEK -> SQLCipher PRAGMA rekey -> old key MUST fail, new key MUST unlock!
    let key2 = super::auth_v2::MasterKey::random();
    {
        let conn = repo.connection.lock().unwrap();
        let (_, rekeyed) = super::zerogate_v2::reencrypt_all_db_secrets(&conn, &db_url, &key1, &key2)
            .expect("SQLCipher rekey must succeed");
        assert!(rekeyed);
    }
    repo.seal_and_close_file_db(&db_url);

    // Opening with OLD key must fail!
    assert!(super::Repository::open_connection_with_key(&db_url, Some(&key1)).is_err());
    // Opening with NEW key succeeds and preserves all data!
    let reopened = super::Repository::open_connection_with_key(&db_url, Some(&key2))
        .expect("reopen with rotated DEK must succeed");
    let note2: String = reopened
        .query_row("SELECT note FROM demo_secrets WHERE id = 1", [], |r| r.get(0))
        .unwrap();
    assert_eq!(note2, "SUPER-CONFIDENTIAL-HOSTNAME-192-168-99-88");
}
