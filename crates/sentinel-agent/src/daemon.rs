use crate::report::{build_report_finding, send_report_finding, ReportPeriod};
use crate::runtime_probe::{spawn_runtime_probe, RuntimeProbeHandle, RuntimeProbeLaunch};
use crate::scanner::{run_scan, ScanOptions};
use crate::storage::SqliteStore;
use chrono::{DateTime, Local, TimeZone, Utc};
use sentinel_core::{NotificationTimeZone, SentinelConfig, SentinelResult};
use serde::{Deserialize, Serialize};
use std::future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::sleep;
use tracing::{debug, error, info, warn};

const SCHEDULED_REPORT_STATE_RULE_ID: &str = "scheduled_report_state";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ScheduledReportState {
    last_sent_at: Option<DateTime<Utc>>,
    #[serde(default)]
    last_scheduled_for: Option<DateTime<Utc>>,
}

#[cfg(unix)]
type ReloadSignal = tokio::signal::unix::Signal;

#[cfg(not(unix))]
struct ReloadSignal;

/// Run the long-lived agent loop until Ctrl-C is received.
pub async fn run_daemon(
    mut config: SentinelConfig,
    reload_path: Option<PathBuf>,
) -> SentinelResult<()> {
    match crate::upgrade::enforce_pending_upgrade_boot_guard(&config) {
        crate::upgrade::BootGuardOutcome::RolledBack {
            previous_version,
            target_version,
        } => {
            return Err(sentinel_core::SentinelError::Config(format!(
                "upgraded agent v{target_version} failed boot health guard; automatically rolled back to v{previous_version}"
            )));
        }
        crate::upgrade::BootGuardOutcome::Proceeding { attempts_left } => {
            info!(
                attempts_left,
                "monitoring post-upgrade daemon boot health (auto-rollback armed)"
            );
        }
        _ => {}
    }

    let mut reload_signal = reload_signal();
    let interval = Duration::from_secs(config.agent.effective_scan_interval_seconds());
    info!(
        seconds = interval.as_secs(),
        resource_profile = %config.agent.resource_profile,
        defense_level = %config.active_response.effective_defense_level().as_str(),
        "vps-sentinel daemon started"
    );
    let mut runtime_probe = None;
    reconcile_runtime_probe(&mut runtime_probe, &config);
    let mut fast_sensor = crate::fast_sensor::FastSensorHandle::start();
    let mut last_urgent_scan_at = tokio::time::Instant::now() - Duration::from_secs(60);
    let mut pending_upgrade_active = crate::upgrade::has_pending_upgrade(&config);
    let mut healthy_upgrade_ticks: u8 = 0;
    let mut next_storage_maintenance =
        tokio::time::Instant::now() + Duration::from_secs(10 * 60);
    let mut last_storage_maintenance_at: Option<tokio::time::Instant> = None;
    let mut next_io_self_check = tokio::time::Instant::now() + Duration::from_secs(3600);
    let mut last_self_write_bytes = read_self_write_bytes();

    // Hold one persistent SqliteStore handle for the daemon lifetime so transient
    // scan connections do not force repeated WAL checkpoint+unlink churn every 60s.
    let mut daemon_store = SqliteStore::open(config.storage.path.clone()).ok();
    if let Some(store) = daemon_store.as_ref() {
        crate::remediate::reconcile_ssh_rescue_expirations(&config, store, Path::new("/"));
    }

    // Spawn decoupled 30s lightweight keepalive heartbeat task so slow scans never cause false offline alerts.
    let shared_cfg = Arc::new(RwLock::new(config.clone()));
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let keepalive_cfg = Arc::clone(&shared_cfg);
    let keepalive_handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(30));
        ticker.tick().await; // skip immediate boot tick (first scan reports right away)
        let mut cached_store: Option<SqliteStore> = None;
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let cfg_snap = keepalive_cfg.read().ok().map(|g| g.clone());
                    if let Some(cfg) = cfg_snap {
                        if cached_store.as_ref().map(|s| s.path() != cfg.storage.path.as_path()).unwrap_or(true) {
                            cached_store = SqliteStore::open(cfg.storage.path.clone()).ok();
                        }
                        if let Some(store) = cached_store.as_ref() {
                            if let Err(err) = crate::panel::send_lightweight_keepalive(&cfg, store).await {
                                debug!(error = %err, "lightweight keepalive heartbeat attempt failed");
                            }
                        }
                    }
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    });

    loop {
        reconcile_runtime_probe(&mut runtime_probe, &config);
        let scan_ok = match run_scan(config.clone(), ScanOptions::default()).await {
            Ok(report) => {
                info!(
                    raw_events = report.raw_event_count,
                    diff_events = report.diff_event_count,
                    findings = report.finding_count,
                    incidents = report.incident_count,
                    suppressed_duplicates = report.suppressed_duplicate_count,
                    quiet_suppressed = report.quiet_suppressed_count,
                    maintenance_suppressed = report.maintenance_suppressed_count,
                    notification_rate_limited = report.notification_rate_limited_count,
                    notification_attempts = report.notification_attempt_count,
                    notification_successes = report.notification_success_count,
                    notification_failures = report.notification_failure_count,
                    collector_errors = report.collector_errors.len(),
                    "scan completed"
                );
                true
            }
            Err(err) => {
                error!(error = %err, "scan failed");
                if pending_upgrade_active {
                    return Err(err);
                }
                false
            }
        };
        if let Err(err) = maybe_send_scheduled_report(&config).await {
            warn!(error = %err, "scheduled report failed");
        }
        if daemon_store
            .as_ref()
            .map(|s| s.path() != config.storage.path.as_path())
            .unwrap_or(true)
        {
            match SqliteStore::open(config.storage.path.clone()) {
                Ok(opened) => daemon_store = Some(opened),
                Err(err) => {
                    error!(error = %err, "failed opening agent storage");
                    if pending_upgrade_active {
                        return Err(err);
                    }
                    daemon_store = None;
                }
            }
        }
        if let Some(store) = daemon_store.as_ref() {
            crate::remediate::reconcile_ssh_rescue_expirations(
                &config,
                store,
                Path::new("/"),
            );
            let sync_res =
                crate::control::sync_control_plane(&mut config, reload_path.as_deref(), store)
                    .await;
            let sync_ok = match &sync_res {
                Ok(_) => true,
                Err(err) => {
                    warn!(error = %err, "control plane sync failed");
                    false
                }
            };
            if pending_upgrade_active && scan_ok {
                healthy_upgrade_ticks = healthy_upgrade_ticks.saturating_add(1);
                if sync_ok || healthy_upgrade_ticks >= 2 {
                    crate::upgrade::confirm_pending_upgrade_healthy(&config);
                    pending_upgrade_active = false;
                }
            }
            let now_inst = tokio::time::Instant::now();
            let db_limit_bytes = crate::storage::sqlite::effective_db_limit_mb(&config)
                .saturating_mul(1024 * 1024);
            let pressure_triggered = should_trigger_pressure_maintenance(
                now_inst,
                last_storage_maintenance_at,
                db_limit_bytes,
                store.footprint_bytes(),
                store.wal_size_bytes(),
                store.freelist_bytes().unwrap_or(0),
            );
            if now_inst >= next_storage_maintenance || pressure_triggered {
                run_periodic_storage_maintenance(&config, store);
                last_storage_maintenance_at = Some(now_inst);
                next_storage_maintenance = now_inst + Duration::from_secs(6 * 3600);
            }
            if now_inst >= next_io_self_check {
                run_hourly_disk_io_self_check(&mut last_self_write_bytes, store);
                next_io_self_check = now_inst + Duration::from_secs(3600);
            }
        }
        sentinel_core::mem_tune::trim_heap_to_os();

        let interval = Duration::from_secs(config.agent.effective_scan_interval_seconds());
        let deadline = tokio::time::Instant::now() + interval;
        let fast_poll_step = Duration::from_secs(3);
        let urgent_debounce = Duration::from_secs(15);
        let mut should_exit = false;
        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            let wait = (deadline - now).min(fast_poll_step);
            tokio::select! {
                _ = sleep(wait) => {
                    if tokio::time::Instant::now() < deadline {
                        let fast_outcome = crate::fast_sensor::run_fast_local_tick(
                            &config,
                            daemon_store.as_ref(),
                        );
                        if let Some(store) = daemon_store.as_ref() {
                            let _ = crate::control::poll_control_commands_fast(
                                &mut config,
                                reload_path.as_deref(),
                                store,
                            )
                            .await;
                        }
                        if fast_outcome.urgent_scan_needed
                            && last_urgent_scan_at.elapsed() >= urgent_debounce
                        {
                            info!(
                                immediate_blocks = fast_outcome.immediate_blocks_applied,
                                buffered_events = fast_outcome.buffered_fast_events,
                                "fast local sensor triggered urgent scan & upload"
                            );
                            last_urgent_scan_at = tokio::time::Instant::now();
                            break;
                        }
                    }
                }
                signal = tokio::signal::ctrl_c() => {
                    match signal {
                        Ok(()) => info!("shutdown signal received"),
                        Err(err) => error!(error = %err, "failed to listen for shutdown signal"),
                    }
                    should_exit = true;
                    break;
                }
                _ = recv_reload_signal(&mut reload_signal), if reload_path.is_some() => {
                    if let Some(path) = &reload_path {
                        reload_config(&mut config, path);
                        if let Ok(mut guard) = shared_cfg.write() {
                            *guard = config.clone();
                        }
                        reconcile_runtime_probe(&mut runtime_probe, &config);
                    }
                }
            }
        }
        if should_exit {
            break;
        }
    }
    if let Some(store) = daemon_store.as_ref() {
        crate::local_behavior::flush_cached_behavior_state(store);
        crate::service_profile::flush_cached_service_profile(store);
        crate::scanner::flush_cached_process_start_state(store);
    }
    fast_sensor.stop();
    let _ = shutdown_tx.send(true);
    keepalive_handle.abort();
    Ok(())
}

fn read_self_write_bytes() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let raw = std::fs::read_to_string("/proc/self/io").ok()?;
        let mut wb = None;
        let mut cancelled = 0u64;
        for line in raw.lines() {
            if let Some(rest) = line.strip_prefix("write_bytes:") {
                wb = rest.trim().parse::<u64>().ok();
            } else if let Some(rest) = line.strip_prefix("cancelled_write_bytes:") {
                cancelled = rest.trim().parse::<u64>().unwrap_or(0);
            }
        }
        wb.map(|v| v.saturating_sub(cancelled))
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn run_hourly_disk_io_self_check(last_write_bytes: &mut Option<u64>, store: &SqliteStore) {
    const HOURLY_WRITE_WARN_THRESHOLD_BYTES: u64 = 32 * 1024 * 1024; // 32 MiB/hour
    let Some(current) = read_self_write_bytes() else {
        return;
    };
    let delta = last_write_bytes
        .map(|prev| current.saturating_sub(prev))
        .unwrap_or(0);
    *last_write_bytes = Some(current);
    let db_bytes = store.stats().map(|s| s.database_bytes).unwrap_or(0);
    if delta >= HOURLY_WRITE_WARN_THRESHOLD_BYTES {
        warn!(
            hourly_write_mb = format_args!("{:.2}", (delta as f64) / (1024.0 * 1024.0)),
            db_mb = format_args!("{:.2}", (db_bytes as f64) / (1024.0 * 1024.0)),
            "agent self-check: elevated hourly disk write volume detected"
        );
    } else {
        debug!(
            hourly_write_kb = delta / 1024,
            db_kb = db_bytes / 1024,
            "agent hourly disk I/O self-check normal"
        );
    }
}

const PRESSURE_MAINTENANCE_COOLDOWN: Duration = Duration::from_secs(15 * 60);

fn should_trigger_pressure_maintenance(
    now: tokio::time::Instant,
    last_maintenance: Option<tokio::time::Instant>,
    limit_bytes: u64,
    footprint_bytes: u64,
    wal_bytes: u64,
    freelist_bytes: u64,
) -> bool {
    if let Some(last) = last_maintenance {
        if now.saturating_duration_since(last) < PRESSURE_MAINTENANCE_COOLDOWN {
            return false;
        }
    }
    let high_water_bytes = limit_bytes.saturating_mul(85) / 100;
    wal_bytes >= 4 * 1024 * 1024
        || footprint_bytes > limit_bytes
        || (footprint_bytes >= high_water_bytes && freelist_bytes >= 1024 * 1024)
}

fn run_periodic_storage_maintenance(config: &SentinelConfig, store: &SqliteStore) {
    let raw_deleted = store.prune_raw_events_older_than(1).unwrap_or(0);
    let scan_runs_deleted = store.prune_scan_runs_older_than(3).unwrap_or(0);
    let retain_days = config.storage.retention_days.max(7);
    let aged_deleted = store.prune_older_than(retain_days).unwrap_or(0);
    let fp_deleted = store
        .prune_attack_fingerprints(retain_days.max(30))
        .unwrap_or(0);
    let effective_limit_mb = crate::storage::sqlite::effective_db_limit_mb(config);
    let size_report = store
        .enforce_size_limit(effective_limit_mb)
        .unwrap_or(None);
    let total_deleted = raw_deleted + scan_runs_deleted + aged_deleted + fp_deleted;
    // Always reclaim freed pages and truncate WAL incrementally back to the OS filesystem
    // (safe on small disks with zero 2x temp-file spike).
    let reclaimed_bytes = store.reclaim_free_space().unwrap_or(0);
    let freelist_bytes = store.freelist_bytes().unwrap_or(0);
    let mut vacuumed = size_report.as_ref().is_some_and(|r| r.vacuumed) || reclaimed_bytes > 0;
    if freelist_bytes >= 4 * 1024 * 1024 && store.vacuum().is_ok() {
        vacuumed = true;
    }
    if total_deleted > 0 || size_report.is_some() || reclaimed_bytes >= 256 * 1024 || vacuumed {
        info!(
            raw_deleted,
            scan_runs_deleted,
            aged_deleted,
            fp_deleted,
            effective_limit_mb,
            reclaimed_kb = reclaimed_bytes / 1024,
            db_kb = store.footprint_bytes() / 1024,
            size_pruned_rows = size_report.as_ref().map(|r| r.deleted_rows).unwrap_or(0),
            vacuumed,
            "agent periodic storage maintenance completed"
        );
    }
}

fn reconcile_runtime_probe(
    runtime_probe: &mut Option<RuntimeProbeHandle>,
    config: &SentinelConfig,
) {
    if !config.advanced_collectors.ebpf_runtime_probe_enabled {
        if let Some(mut handle) = runtime_probe.take() {
            if let Err(err) = handle.stop() {
                warn!(error = %err, "failed to stop eBPF runtime probe");
            } else {
                info!("eBPF runtime probe stopped");
            }
        }
        return;
    }

    let desired = RuntimeProbeLaunch::from_config(config);
    let needs_start = if let Some(handle) = runtime_probe.as_mut() {
        if handle.launch() == &desired && handle.is_running() {
            false
        } else {
            if let Err(err) = handle.stop() {
                warn!(error = %err, "failed to stop stale eBPF runtime probe");
            }
            true
        }
    } else {
        true
    };
    if !needs_start {
        return;
    }
    match spawn_runtime_probe(desired.clone()) {
        Ok(handle) => {
            info!(
                command = %desired.program,
                output_path = %desired.output_path.display(),
                script_path = %desired.script_path.display(),
                capture_files = desired.options.capture_file_activity,
                "eBPF runtime probe started"
            );
            *runtime_probe = Some(handle);
        }
        Err(err) => {
            warn!(error = %err, "failed to start eBPF runtime probe");
            *runtime_probe = None;
        }
    }
}

async fn maybe_send_scheduled_report(config: &SentinelConfig) -> SentinelResult<()> {
    if !config.reports.scheduled_enabled {
        return Ok(());
    }
    if !any_notification_channel_enabled(config) {
        return Ok(());
    }
    let now = Utc::now();
    let Some(scheduled_for) = scheduled_report_due_slot_at(config, now) else {
        return Ok(());
    };
    let store = SqliteStore::open(config.storage.path.clone())?;
    let state = store
        .load_rule_state::<ScheduledReportState>(SCHEDULED_REPORT_STATE_RULE_ID)?
        .unwrap_or_default();
    if report_already_sent_for_slot(config, &state, scheduled_for) {
        return Ok(());
    }
    if state
        .last_sent_at
        .is_some_and(|last_sent_at| last_sent_at > now + chrono::Duration::minutes(5))
    {
        warn!("scheduled report state is in the future; skipping this scan");
        return Ok(());
    }
    let period = report_period_from_config(config);
    let finding = build_report_finding(config, &store, period)?;
    let delivery = send_report_finding(config, &store, &finding).await?;
    for outcome in &delivery.outcomes {
        if outcome.status == "failed" {
            warn!(
                channel = outcome.channel,
                error = %outcome.error,
                "scheduled report notification failed"
            );
        }
    }
    if delivery.delivered > 0 {
        store.save_rule_state(
            SCHEDULED_REPORT_STATE_RULE_ID,
            &ScheduledReportState {
                last_sent_at: Some(now),
                last_scheduled_for: Some(scheduled_for),
            },
        )?;
        info!(
            channels = delivery.delivered,
            scheduled_for = %scheduled_for,
            "scheduled report sent"
        );
    }
    Ok(())
}

fn any_notification_channel_enabled(config: &SentinelConfig) -> bool {
    config.notifications.telegram.enabled
        || config.notifications.email.enabled
        || config.notifications.webhook.enabled
        || config.notifications.ntfy.enabled
        || config.notifications.gotify.enabled
        || config.notifications.bark.enabled
        || config.notifications.serverchan.enabled
}

fn scheduled_report_due_slot_at(
    config: &SentinelConfig,
    now: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    match config.notifications.time_zone {
        NotificationTimeZone::Local => {
            local_scheduled_report_slot(now, config.reports.scheduled_hour)
        }
        NotificationTimeZone::Utc => utc_scheduled_report_slot(now, config.reports.scheduled_hour),
    }
}

fn utc_scheduled_report_slot(now: DateTime<Utc>, scheduled_hour: u8) -> Option<DateTime<Utc>> {
    let slot = Utc.from_utc_datetime(&now.date_naive().and_hms_opt(scheduled_hour as u32, 0, 0)?);
    (now >= slot).then_some(slot)
}

fn local_scheduled_report_slot(now: DateTime<Utc>, scheduled_hour: u8) -> Option<DateTime<Utc>> {
    let local_now = now.with_timezone(&Local);
    let naive_slot = local_now
        .date_naive()
        .and_hms_opt(scheduled_hour as u32, 0, 0)?;
    let slot = Local.from_local_datetime(&naive_slot).earliest()?;
    (local_now >= slot).then_some(slot.with_timezone(&Utc))
}

fn report_already_sent_for_slot(
    config: &SentinelConfig,
    state: &ScheduledReportState,
    scheduled_for: DateTime<Utc>,
) -> bool {
    if state.last_scheduled_for == Some(scheduled_for) {
        return true;
    }
    state.last_sent_at.is_some_and(|last_sent_at| {
        scheduled_report_due_slot_at(config, last_sent_at) == Some(scheduled_for)
    })
}

fn report_period_from_config(config: &SentinelConfig) -> ReportPeriod {
    match config.reports.scheduled_period.as_str() {
        "last24h" => ReportPeriod::Last24h,
        _ => ReportPeriod::Today,
    }
}

fn reload_config(config: &mut SentinelConfig, path: &Path) {
    match SentinelConfig::load(path) {
        Ok(updated) => {
            let interval = updated.agent.scan_interval_seconds;
            *config = updated;
            info!(
                config_path = %path.display(),
                scan_interval_seconds = interval,
                "configuration reloaded"
            );
        }
        Err(err) => {
            warn!(
                config_path = %path.display(),
                error = %err,
                "configuration reload failed; keeping previous configuration"
            );
        }
    }
}

fn reload_signal() -> Option<ReloadSignal> {
    #[cfg(unix)]
    {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok()
    }
    #[cfg(not(unix))]
    {
        None
    }
}

async fn recv_reload_signal(_signal: &mut Option<ReloadSignal>) {
    #[cfg(unix)]
    {
        if let Some(signal) = _signal {
            signal.recv().await;
            return;
        }
    }
    future::pending::<()>().await;
}

#[cfg(test)]
mod tests {
    use super::{
        report_already_sent_for_slot, scheduled_report_due_slot_at,
        should_trigger_pressure_maintenance, ScheduledReportState,
    };
    use chrono::{TimeZone, Utc};
    use sentinel_core::{NotificationTimeZone, SentinelConfig};
    use std::time::Duration;

    fn utc_report_config(hour: u8) -> SentinelConfig {
        let mut config = SentinelConfig::default();
        config.notifications.time_zone = NotificationTimeZone::Utc;
        config.reports.scheduled_hour = hour;
        config
    }

    #[test]
    fn scheduled_report_waits_until_configured_utc_hour() {
        let config = utc_report_config(8);
        let before = Utc.with_ymd_and_hms(2026, 6, 18, 7, 59, 59).unwrap();
        let due = Utc.with_ymd_and_hms(2026, 6, 18, 8, 0, 0).unwrap();
        let later = Utc.with_ymd_and_hms(2026, 6, 18, 23, 0, 0).unwrap();

        assert_eq!(scheduled_report_due_slot_at(&config, before), None);
        assert_eq!(scheduled_report_due_slot_at(&config, due), Some(due));
        assert_eq!(scheduled_report_due_slot_at(&config, later), Some(due));
    }

    #[test]
    fn scheduled_report_state_suppresses_only_the_same_daily_slot() {
        let config = utc_report_config(8);
        let yesterday_slot = Utc.with_ymd_and_hms(2026, 6, 18, 8, 0, 0).unwrap();
        let today_slot = Utc.with_ymd_and_hms(2026, 6, 19, 8, 0, 0).unwrap();
        let state = ScheduledReportState {
            last_sent_at: Some(Utc.with_ymd_and_hms(2026, 6, 18, 23, 0, 0).unwrap()),
            last_scheduled_for: Some(yesterday_slot),
        };

        assert!(!report_already_sent_for_slot(&config, &state, today_slot));
        assert!(report_already_sent_for_slot(
            &config,
            &state,
            yesterday_slot
        ));
    }

    #[test]
    fn legacy_scheduled_report_state_is_mapped_to_its_daily_slot() {
        let config = utc_report_config(8);
        let slot = Utc.with_ymd_and_hms(2026, 6, 18, 8, 0, 0).unwrap();
        let state = ScheduledReportState {
            last_sent_at: Some(Utc.with_ymd_and_hms(2026, 6, 18, 12, 30, 0).unwrap()),
            last_scheduled_for: None,
        };

        assert!(report_already_sent_for_slot(&config, &state, slot));
    }

    #[test]
    fn pressure_maintenance_avoids_busy_loop_and_enforces_cooldown() {
        let now = tokio::time::Instant::now();
        let limit = 32 * 1024 * 1024;
        // 28 MiB (between 85% and 100%) with 0 freelist and 2 MiB WAL must NOT trigger every 60s
        assert!(!should_trigger_pressure_maintenance(
            now,
            None,
            limit,
            28 * 1024 * 1024,
            2 * 1024 * 1024,
            0,
        ));
        // 28 MiB with >=1 MiB reclaimable freelist SHOULD trigger
        assert!(should_trigger_pressure_maintenance(
            now,
            None,
            limit,
            28 * 1024 * 1024,
            2 * 1024 * 1024,
            1024 * 1024,
        ));
        // Over 100% limit or WAL >= 4 MiB SHOULD trigger when cooldown elapsed
        assert!(should_trigger_pressure_maintenance(
            now,
            None,
            limit,
            33 * 1024 * 1024,
            512 * 1024,
            0,
        ));
        assert!(should_trigger_pressure_maintenance(
            now,
            None,
            limit,
            10 * 1024 * 1024,
            4 * 1024 * 1024,
            0,
        ));
        // Cooldown suppresses repeated runs within 15 minutes even under persistent pressure
        assert!(!should_trigger_pressure_maintenance(
            now + Duration::from_secs(60),
            Some(now),
            limit,
            33 * 1024 * 1024,
            5 * 1024 * 1024,
            2 * 1024 * 1024,
        ));
        assert!(should_trigger_pressure_maintenance(
            now + Duration::from_secs(15 * 60),
            Some(now),
            limit,
            33 * 1024 * 1024,
            512 * 1024,
            0,
        ));
    }
}
