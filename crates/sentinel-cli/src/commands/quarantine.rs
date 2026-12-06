use anyhow::Result;
use clap::Subcommand;
use sentinel_agent::quarantine::{
    list_quarantined_files, purge_quarantined_file, quarantine_file, restore_quarantined_file,
};
use sentinel_core::SentinelConfig;
use std::path::PathBuf;

#[derive(Debug, Subcommand)]
pub enum QuarantineCommand {
    /// List quarantined Webshell or temporary payload entries
    List {
        #[arg(long)]
        json: bool,
    },
    /// Safely move a suspected Webshell or /tmp payload into reversible quarantine
    Isolate {
        path: PathBuf,
        #[arg(long, default_value = "suspected webshell or malicious payload")]
        reason: String,
        #[arg(long, default_value = "FILE-002")]
        rule_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Verify SHA-256 and restore a quarantined file to its original path
    Restore {
        id: String,
        #[arg(long)]
        overwrite: bool,
        #[arg(long)]
        json: bool,
    },
    /// Permanently remove a quarantined payload file after confirming it is malicious
    Purge { id: String },
}

pub fn run_quarantine(config: SentinelConfig, command: QuarantineCommand) -> Result<()> {
    match command {
        QuarantineCommand::List { json } => {
            let entries = list_quarantined_files(&config)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&entries)?);
            } else if entries.is_empty() {
                println!("No quarantine entries.");
            } else {
                for entry in entries {
                    println!(
                        "{} [{}] {} -> {} (sha256: {}..)",
                        entry.id,
                        entry.status,
                        entry.original_path,
                        entry.quarantined_path,
                        &entry.sha256[..12.min(entry.sha256.len())]
                    );
                }
            }
        }
        QuarantineCommand::Isolate {
            path,
            reason,
            rule_id,
            json,
        } => {
            let entry = quarantine_file(&config, &path, &reason, &rule_id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&entry)?);
            } else {
                println!(
                    "Quarantined {} -> {} (id={}, sha256={})",
                    entry.original_path, entry.quarantined_path, entry.id, entry.sha256
                );
            }
        }
        QuarantineCommand::Restore {
            id,
            overwrite,
            json,
        } => {
            let entry = restore_quarantined_file(&config, &id, overwrite)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&entry)?);
            } else {
                println!("Restored {} -> {}", entry.id, entry.original_path);
            }
        }
        QuarantineCommand::Purge { id } => {
            if purge_quarantined_file(&config, &id)? {
                println!("Purged quarantine entry {id}");
            } else {
                println!("Quarantine entry {id} not found");
            }
        }
    }
    Ok(())
}
