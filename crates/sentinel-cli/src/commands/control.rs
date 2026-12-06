use anyhow::{anyhow, Result};
use clap::Subcommand;
use sentinel_agent::control::{
    load_control_auth, load_last_known_good_policy, save_control_auth, sync_control_plane,
    validate_and_apply_policy, ControlAuthConfig,
};
use sentinel_agent::storage::SqliteStore;
use sentinel_core::control_plane::{ControlPolicyBody, LocalSafetyFloor, MAX_REMOTE_BAN_SECONDS};
use sentinel_core::SentinelConfig;
use std::path::{Path, PathBuf};

#[derive(Debug, Subcommand)]
pub enum ControlCommand {
    /// Inspect local constrained remote-control authorization & applied policy state
    Status,
    /// Explicitly opt in to constrained Ed25519 remote control from a pinned panel key
    Enable {
        #[arg(long)]
        panel_pubkey: String,
        #[arg(long, default_value_t = 3600)]
        max_ban_seconds: u64,
        #[arg(long, value_delimiter = ',')]
        allow_actions: Option<Vec<String>>,
        #[arg(long = "rescue-ip")]
        rescue_ips: Vec<String>,
        #[arg(long)]
        require_active_response: bool,
    },
    /// Immediately revoke remote-control authorization locally without touching local protection
    Disable,
    /// Pull latest central policy (and execute locally authorized commands if enabled)
    Sync,
    /// Validate and atomically apply an exported JSON policy file without remote control
    ApplyPolicy {
        #[arg(long)]
        file: PathBuf,
        #[arg(long, default_value_t = 1)]
        revision: i64,
    },
}

pub async fn run_control(
    mut config: SentinelConfig,
    config_path: Option<&Path>,
    command: ControlCommand,
) -> Result<()> {
    let store = SqliteStore::open(config.storage.path.clone())?;
    match command {
        ControlCommand::Status => {
            let auth = load_control_auth(&config, &store)?;
            let lkg = load_last_known_good_policy(&store)?;
            println!("remote_control_enabled={}", auth.enabled);
            println!("panel_public_key_hex={}", auth.panel_public_key_hex);
            println!("allowed_actions={}", auth.allowed_actions.join(","));
            println!("max_ban_seconds={}", auth.max_ban_seconds);
            println!("rescue_ips={}", auth.rescue_ips.join(","));
            if let Some(policy) = lkg {
                println!("last_policy_id={}", policy.policy_id);
                println!("last_policy_revision={}", policy.revision);
                println!("last_policy_digest={}", policy.digest);
            }
        }
        ControlCommand::Enable {
            panel_pubkey,
            max_ban_seconds,
            allow_actions,
            rescue_ips,
            require_active_response,
        } => {
            let clean_key = panel_pubkey.trim().to_ascii_lowercase();
            if clean_key.len() != 64 || !clean_key.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(anyhow!(
                    "--panel-pubkey must be a 64-char hex Ed25519 verifying key"
                ));
            }
            let current = load_control_auth(&config, &store)?;
            let next = ControlAuthConfig {
                enabled: true,
                panel_public_key_hex: clean_key,
                allowed_actions: allow_actions.unwrap_or(current.allowed_actions),
                max_ban_seconds: max_ban_seconds.clamp(60, MAX_REMOTE_BAN_SECONDS),
                rescue_ips,
                safety_floor: LocalSafetyFloor {
                    require_active_response,
                    ..current.safety_floor
                },
                updated_at: current.updated_at,
            };
            save_control_auth(&config, &store, &next)?;
            println!("remote_control_enabled=true");
            println!("max_ban_seconds={}", next.max_ban_seconds);
        }
        ControlCommand::Disable => {
            let mut auth = load_control_auth(&config, &store)?;
            auth.enabled = false;
            save_control_auth(&config, &store, &auth)?;
            println!("remote_control_enabled=false");
        }
        ControlCommand::Sync => {
            let summary = sync_control_plane(&mut config, config_path, &store).await?;
            println!("policy_state={}", summary.policy_state);
            if let Some(rev) = summary.policy_revision {
                println!("policy_revision={rev}");
            }
            println!("commands_processed={}", summary.commands_processed);
        }
        ControlCommand::ApplyPolicy { file, revision } => {
            let text = std::fs::read_to_string(&file)?;
            let overlay: ControlPolicyBody = serde_json::from_str(&text)
                .map_err(|e| anyhow!("invalid policy JSON {}: {e}", file.display()))?;
            let auth = load_control_auth(&config, &store)?;
            let (lkg, notes) = validate_and_apply_policy(
                &mut config,
                config_path,
                &store,
                "local-file",
                revision,
                &overlay,
                &auth.safety_floor,
            )
            .map_err(|e| anyhow!("policy rejected: {e}"))?;
            println!("policy_applied_revision={}", lkg.revision);
            println!("policy_digest={}", lkg.digest);
            for note in notes {
                println!("safety_floor_note={note}");
            }
        }
    }
    Ok(())
}
