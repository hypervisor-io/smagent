use clap::Parser;
use std::path::PathBuf;
use tokio::sync::watch;

use servermanager_agent::config::AgentConfig;
use servermanager_agent::nexus::Nexus;

#[derive(Parser)]
#[command(name = "smagent", version, about = "ServerManager.ai Agent")]
enum Cli {
    /// Run the agent daemon
    Run {
        /// Path to config file
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Enroll this agent with a manager
    Enroll {
        /// One-time enrollment token from the dashboard.
        #[arg(long)]
        token: String,
        /// Manager HTTP API base URL (e.g. https://manager.example.com).
        /// Falls back to SM_MANAGER_API_URL env.
        #[arg(long)]
        manager_url: Option<String>,
        /// Path to config file to read/update.
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Print version
    Version,
}

/// Initialize tracing/logging from the RUST_LOG env (default `info`).
fn init_tracing() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    match cli {
        Cli::Run { config } => {
            init_tracing();

            tracing::info!("ServerManager Agent starting…");

            let config = match AgentConfig::load(config) {
                Ok(c) => c,
                Err(e) => {
                    tracing::error!("Failed to load config: {e}");
                    std::process::exit(1);
                }
            };

            let (shutdown_tx, shutdown_rx) = watch::channel(false);

            // Handle SIGINT (Ctrl+C)
            let sigint_tx = shutdown_tx.clone();
            tokio::spawn(async move {
                tokio::signal::ctrl_c().await.ok();
                tracing::info!("Received SIGINT, initiating shutdown...");
                let _ = sigint_tx.send(true);
            });

            // Handle SIGTERM (Unix only)
            #[cfg(unix)]
            {
                let sigterm_tx = shutdown_tx.clone();
                tokio::spawn(async move {
                    let mut term = tokio::signal::unix::signal(
                        tokio::signal::unix::SignalKind::terminate(),
                    )
                    .expect("failed to register SIGTERM handler");
                    term.recv().await;
                    tracing::info!("Received SIGTERM, initiating shutdown...");
                    let _ = sigterm_tx.send(true);
                });
            }

            if let Err(e) = Nexus::run(config, shutdown_rx).await {
                tracing::error!("Agent exited with error: {e}");
                std::process::exit(1);
            }
        }
        Cli::Enroll { token, manager_url, config } => {
            init_tracing();

            let manager_base = match manager_url
                .or_else(|| std::env::var("SM_MANAGER_API_URL").ok())
            {
                Some(u) => u,
                None => {
                    eprintln!(
                        "error: manager URL required: pass --manager-url or set SM_MANAGER_API_URL"
                    );
                    std::process::exit(1);
                }
            };

            let cfg = match AgentConfig::load(config.clone()) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("error: failed to load config: {e}");
                    std::process::exit(1);
                }
            };
            let config_file = config.unwrap_or_else(|| cfg.config_path.clone());

            if let Err(e) = servermanager_agent::enroll::run_enroll(
                &token,
                &manager_base,
                &cfg,
                &config_file,
            )
            .await
            {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
        Cli::Version => {
            println!("smagent {}", env!("CARGO_PKG_VERSION"));
        }
    }
}
