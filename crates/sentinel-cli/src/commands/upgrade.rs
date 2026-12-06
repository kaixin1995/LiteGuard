use anyhow::Result;
use clap::Args;
use sentinel_agent::storage::SqliteStore;
use sentinel_agent::upgrade::{perform_panel_upgrade, UpgradeOptions};
use sentinel_core::SentinelConfig;
use std::path::Path;

#[derive(Debug, Args)]
pub struct UpgradeArgs {
    /// Only check whether the enrolled panel hosts a different/newer binary without applying changes
    #[arg(long)]
    pub check: bool,

    /// Re-download and reinstall even if the running binary SHA-256 already matches the panel build
    #[arg(long)]
    pub force: bool,

    /// Override target Linux architecture (e.g. x86_64 or aarch64)
    #[arg(long)]
    pub arch: Option<String>,

    /// Override panel base URL instead of using the enrolled panel URL
    #[arg(long)]
    pub panel_url: Option<String>,

    /// Allow plain HTTP when passing an explicit --panel-url on private LANs
    #[arg(long)]
    pub allow_insecure_http: bool,

    /// Replace the binary without automatically restarting systemd service afterwards
    #[arg(long)]
    pub no_restart: bool,

    /// Output structured JSON result
    #[arg(long)]
    pub json: bool,
}

pub async fn run_upgrade(
    config: SentinelConfig,
    config_path: Option<&Path>,
    args: UpgradeArgs,
) -> Result<()> {
    let store = SqliteStore::open(config.storage.path.clone())?;
    let outcome = perform_panel_upgrade(
        &config,
        config_path,
        &store,
        UpgradeOptions {
            target_version: None,
            expected_sha256: None,
            arch_override: args.arch,
            panel_url_override: args.panel_url,
            allow_insecure_http: args.allow_insecure_http,
            check_only: args.check,
            force: args.force,
            restart_service: !args.no_restart,
            from_daemon_control: false,
        },
    )
    .await?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&outcome)?);
    } else {
        println!("status={}", outcome.status);
        println!("previous_version={}", outcome.previous_version);
        println!("target_version={}", outcome.target_version);
        println!("arch={}", outcome.arch);
        println!("previous_sha256={}", outcome.previous_sha256);
        println!("target_sha256={}", outcome.target_sha256);
        println!("binary_path={}", outcome.binary_path);
        if let Some(svc) = &outcome.restarted_service {
            println!("restarted_service={svc}");
        }
        println!("detail={}", outcome.detail);
    }
    Ok(())
}
