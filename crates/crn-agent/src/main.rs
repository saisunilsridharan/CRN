mod agent;
mod backend;
mod config;
mod tools;

use anyhow::Result;
use clap::{Parser, Subcommand};
use colored::Colorize;
use config::AgentConfig;

#[derive(Parser, Debug)]
#[command(
    name = "crn-agent",
    about = "AI-powered natural-language agent for crn",
    long_about = "Interact with the crn network scanner using plain English.\n\
                  Supports three AI backends: Ollama (local), OpenRouter, and Claude API."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,

    /// AI backend: ollama | openrouter | claude
    #[arg(short, long, global = true)]
    backend: Option<String>,

    /// Override the AI model for the selected backend
    #[arg(short, long, global = true)]
    model: Option<String>,

    /// crn-server base URL
    #[arg(long, global = true, default_value = "http://localhost:8080")]
    server: String,

    /// Path to config TOML file
    #[arg(short, long, global = true)]
    config: Option<String>,

    /// Run a single natural-language command and exit (non-interactive)
    #[arg(short = 'e', long, global = true)]
    exec: Option<String>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Print the default config path and write an example config there
    InitConfig,
    /// Check that the crn-server is reachable
    Health,
}

#[tokio::main]
async fn main() -> Result<()> {
    // Minimal tracing setup (errors only by default, RUST_LOG overrides)
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("error")),
        )
        .init();

    let cli = Cli::parse();

    // ── Sub-commands that don't need the AI backend ──────────────────────────

    if let Some(Command::InitConfig) = &cli.command {
        match config::write_example_config() {
            Ok(path) => {
                println!(
                    "{} {}",
                    "Example config written to:".bright_green(),
                    path.display().to_string().bold()
                );
                println!("Edit it to add your API keys, then run crn-agent again.");
            }
            Err(e) => eprintln!("{}: {e}", "Failed to write config".bright_red()),
        }
        return Ok(());
    }

    // ── Load and patch config ─────────────────────────────────────────────────

    let mut cfg = AgentConfig::load(cli.config.as_deref())?;

    if let Some(b) = cli.backend {
        cfg.ai.backend = b;
    }
    if let Some(m) = cli.model {
        cfg.ai.model = Some(m);
    }
    // CLI --server flag always wins over config file
    if cli.server != "http://localhost:8080" {
        cfg.server.url = cli.server.clone();
    }

    // ── Health-check sub-command ─────────────────────────────────────────────

    if let Some(Command::Health) = &cli.command {
        health_check(&cfg.server.url).await?;
        return Ok(());
    }

    // ── Validate and build agent ──────────────────────────────────────────────

    cfg.validate()?;

    println!(
        "{} {} {}",
        "crn-agent".bright_cyan().bold(),
        "·".bright_black(),
        format!("backend={} model={}", cfg.ai.backend, cfg.effective_model())
            .bright_black()
    );

    let agent = agent::Agent::new(cfg).await?;

    // ── Single-shot or REPL ───────────────────────────────────────────────────

    if let Some(cmd) = cli.exec {
        agent.run_once(&cmd).await?;
    } else {
        agent.run_interactive().await?;
    }

    Ok(())
}

async fn health_check(server_url: &str) -> Result<()> {
    let client = reqwest::Client::new();
    let url = format!("{server_url}/health");
    match client.get(&url).send().await {
        Ok(r) if r.status().is_success() => {
            println!("{} crn-server is reachable at {server_url}", "✓".bright_green());
        }
        Ok(r) => {
            eprintln!(
                "{} crn-server returned HTTP {}",
                "✗".bright_red(),
                r.status()
            );
        }
        Err(e) => {
            eprintln!("{} Could not reach crn-server at {server_url}: {e}", "✗".bright_red());
            eprintln!("Start the server with: cargo run -p crn-server");
        }
    }
    Ok(())
}
