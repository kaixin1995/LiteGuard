use anyhow::{anyhow, Result};
use clap::Subcommand;
use sentinel_agent::panel::{
    enroll_node, flush_outbox, load_enrolled_node_summary, outbox_summary, push_snapshot,
    EnrollNodeRequest,
};
use sentinel_agent::storage::SqliteStore;
use sentinel_core::SentinelConfig;
use std::io::{self, Write};
use std::path::PathBuf;

#[derive(Debug, Subcommand)]
pub enum PanelCommand {
    /// Enroll this node with a LiteGuard management panel using a single-use token
    Enroll {
        #[arg(long)]
        panel_url: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        token_file: Option<PathBuf>,
        #[arg(long)]
        allow_insecure_http: bool,
    },
    Push,
    Flush,
    Outbox,
}

pub async fn run_panel(config: SentinelConfig, command: PanelCommand) -> Result<()> {
    let store = SqliteStore::open(config.storage.path.clone())?;
    if let PanelCommand::Enroll {
        panel_url,
        name,
        token_file,
        allow_insecure_http,
    } = command
    {
        let token = resolve_enrollment_token(token_file.as_deref())?;
        let result = enroll_node(
            &config,
            &store,
            EnrollNodeRequest {
                panel_base_url: &panel_url,
                enrollment_token: &token,
                display_name: name.as_deref(),
                allow_insecure_http,
            },
        )
        .await?;
        println!("panel_base_url={}", result.panel_base_url);
        println!("node_id={}", result.node_id);
        println!("key_id={}", result.key_id);
        println!("enrolled_at={}", result.enrolled_at.to_rfc3339());
        return Ok(());
    }

    if let Some((node_id, key_id, base_url)) = load_enrolled_node_summary(&config, &store)? {
        println!("enrolled_node_id={node_id}");
        println!("enrolled_key_id={key_id}");
        println!("enrolled_panel_url={base_url}");
    }

    let summary = match command {
        PanelCommand::Push => push_snapshot(&config, &store).await?,
        PanelCommand::Flush => flush_outbox(&config, &store).await?,
        PanelCommand::Outbox => outbox_summary(&store)?,
        PanelCommand::Enroll { .. } => unreachable!(),
    };
    println!("pending={}", summary.pending);
    if let Some(value) = summary.oldest_created_at {
        println!("oldest_created_at={}", value.to_rfc3339());
    }
    if let Some(value) = summary.newest_created_at {
        println!("newest_created_at={}", value.to_rfc3339());
    }
    if let Some(value) = summary.last_success_at {
        println!("last_success_at={}", value.to_rfc3339());
    }
    if let Some(value) = summary.last_attempt_at {
        println!("last_attempt_at={}", value.to_rfc3339());
    }
    Ok(())
}

fn resolve_enrollment_token(token_file: Option<&std::path::Path>) -> Result<String> {
    if let Some(path) = token_file {
        let content = std::fs::read_to_string(path)?;
        let token = content.trim().to_string();
        if token.is_empty() {
            return Err(anyhow!("enrollment token file {} is empty", path.display()));
        }
        return Ok(token);
    }
    if let Ok(env_tok) = std::env::var("LITEGUARD_ENROLL_TOKEN") {
        let token = env_tok.trim().to_string();
        if !token.is_empty() {
            return Ok(token);
        }
    }
    print!("Enter LiteGuard enrollment token: ");
    io::stdout().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    let token = input.trim().to_string();
    if token.is_empty() {
        return Err(anyhow!(
            "enrollment token is required via --token-file, LITEGUARD_ENROLL_TOKEN, or stdin"
        ));
    }
    Ok(token)
}
