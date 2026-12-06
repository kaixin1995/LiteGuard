use anyhow::Result;
use clap::Subcommand;
use sentinel_agent::forensics::list_forensic_snapshots;
use sentinel_core::SentinelConfig;

#[derive(Debug, Subcommand)]
pub enum ForensicsCommand {
    /// List locally preserved forensic evidence snapshots
    List {
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
}

pub fn run_forensics(config: SentinelConfig, command: ForensicsCommand) -> Result<()> {
    match command {
        ForensicsCommand::List { limit, json } => {
            let snapshots = list_forensic_snapshots(&config, limit)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&snapshots)?);
            } else if snapshots.is_empty() {
                println!("No forensic evidence snapshots found.");
            } else {
                for snap in snapshots {
                    println!(
                        "{} [{}] reason={} findings={} incidents={} size={}B path={}",
                        snap.snapshot_id,
                        snap.defense_level,
                        snap.trigger_reason,
                        snap.finding_count,
                        snap.incident_count,
                        snap.size_bytes,
                        snap.path.display()
                    );
                }
            }
        }
    }
    Ok(())
}
