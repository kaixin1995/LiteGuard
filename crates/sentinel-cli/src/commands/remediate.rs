use anyhow::Result;
use clap::{Args, ValueEnum};
use sentinel_agent::remediate::execute_remediation_action;
use sentinel_agent::sca::{evaluate_sca, save_latest_sca_checks};
use sentinel_agent::storage::SqliteStore;
use sentinel_core::SentinelConfig;
use std::path::Path;

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum RemediateActionArg {
    #[value(name = "fix_ssh_key_permissions")]
    FixSshKeyPermissions,
    #[value(name = "harden_ssh_root_login")]
    HardenSshRootLogin,
    #[value(name = "harden_ssh_password_auth")]
    HardenSshPasswordAuth,
    #[value(name = "isolate_mesh_ports")]
    IsolateMeshPorts,
    #[value(name = "unisolate_mesh_ports")]
    UnisolateMeshPorts,
}

impl RemediateActionArg {
    fn as_action(self) -> &'static str {
        match self {
            Self::FixSshKeyPermissions => "fix_ssh_key_permissions",
            Self::HardenSshRootLogin => "harden_ssh_root_login",
            Self::HardenSshPasswordAuth => "harden_ssh_password_auth",
            Self::IsolateMeshPorts => "isolate_mesh_ports",
            Self::UnisolateMeshPorts => "unisolate_mesh_ports",
        }
    }
}

#[derive(Debug, Args)]
pub struct RemediateArgs {
    #[arg(value_enum)]
    pub action: RemediateActionArg,
    #[arg(long)]
    pub json: bool,
}

pub fn run_remediate(config: SentinelConfig, args: RemediateArgs) -> Result<()> {
    let outcome = execute_remediation_action(&config, Path::new("/"), args.action.as_action())?;
    if let Ok(store) = SqliteStore::open(config.storage.path.clone()) {
        let checks = evaluate_sca(&config, Path::new("/"), &[], &[], Some(&store));
        let _ = save_latest_sca_checks(&store, &checks);
    }
    if args.json {
        println!("{}", serde_json::to_string_pretty(&outcome)?);
    } else {
        println!(
            "[{}] {}: {}",
            outcome.status, outcome.action, outcome.detail
        );
        if !outcome.changed_files.is_empty() {
            println!("changed: {}", outcome.changed_files.join(", "));
        }
        if !outcome.backup_files.is_empty() {
            println!("backups: {}", outcome.backup_files.join(", "));
        }
    }
    Ok(())
}
