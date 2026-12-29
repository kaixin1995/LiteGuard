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

    // Immediately reconcile any expired temporary SSH rescue keys/passwords left over from before reboot
    if let Ok(store) = SqliteStore::open(config.storage.path.clone()) {
        crate::remediate::reconcile_ssh_rescue_expirations(&config, &store, Path::new("/"));
    }

    // Spawn decoupled 30s lightweight keepalive heartbeat task so slow scans never cause false offline alerts.
    let shared_cfg = Arc::new(RwLock::new(config.clone()));
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let keepalive_cfg = Arc::clone(&shared_cfg);
    let keepalive_handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(30));
        ticker.tick().await; // skip immediate boot tick (first scan reports right away)
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let cfg_snap = keepalive_cfg.read().ok().map(|g| g.clone());
                    if let Some(cfg) = cfg_snap {
                        if let Ok(store) = SqliteStore::open(cfg.storage.path.clone()) {
                            if let Err(err) = crate::panel::send_lightweight_keepalive(&cfg, &store).await {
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
        match SqliteStore::open(config.storage.path.clone()) {
            Ok(store) => {
                crate::remediate::reconcile_ssh_rescue_expirations(
                    &config,
                    &store,
                    Path::new("/"),
                );
                let sync_res =
                    crate::control::sync_control_plane(&mut config, reload_path.as_deref(), &store)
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
                if tokio::time::Instant::now() >= next_storage_maintenance {
                    run_periodic_storage_maintenance(&config, &store);
                    next_storage_maintenance =
                        tokio::time::Instant::now() + Duration::from_secs(24 * 3600);
                }
            }
            Err(err) => {
                error!(error = %err, "failed opening agent storage");
                if pending_upgrade_active {
                    return Err(err);
                }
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
                        let store_opt = SqliteStore::open(config.storage.path.clone()).ok();
                        let fast_outcome = crate::fast_sensor::run_fast_local_tick(
                            &config,
                            store_opt.as_ref(),
                        );
                        if let Some(store) = store_opt.as_ref() {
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
    fast_sensor.stop();
    let _ = shutdown_tx.send(true);
    keepalive_handle.abort();
    Ok(())
}

fn run_periodic_storage_maintenance(config: &SentinelConfig, store: &SqliteStore) {
    let raw_days = config.storage.retention_days.clamp(1, 7);
    let retain_days = config.storage.retention_days.max(7);
    let raw_deleted = store.prune_raw_events_older_than(raw_days).unwrap_or(0);
    let aged_deleted = store.prune_older_than(retain_days).unwrap_or(0);
    let fp_deleted = store
        .prune_attack_fingerprints(retain_days.max(30))
        .unwrap_or(0);
    let size_report = store
        .enforce_size_limit(config.storage.max_database_size_mb.max(16))
        .unwrap_or(None);
    let total_deleted = raw_deleted + aged_deleted + fp_deleted;
    let mut vacuumed = size_report.as_ref().is_some_and(|r| r.vacuumed);
    if !vacuumed && total_deleted >= 200 && store.vacuum().is_ok() {
        vacuumed = true;
    }
    if total_deleted > 0 || size_report.is_some() {
        info!(
            raw_deleted,
            aged_deleted,
            fp_deleted,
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
    use super::{report_already_sent_for_slot, scheduled_report_due_slot_at, ScheduledReportState};
    use chrono::{TimeZone, Utc};
    use sentinel_core::{NotificationTimeZone, SentinelConfig};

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
}
