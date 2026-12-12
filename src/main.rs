use std::path::PathBuf;

use anyhow::{Context, bail};
use pq_vault::config::Config;
use pq_vault::detect::Detector;
use pq_vault::policy::Policy;
use pq_vault::server;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

const DEFAULT_CONFIG: &str = "config/pqv.toml";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Load the git-ignored .env first (passwords, RUST_LOG). A missing file is fine;
    // variables already set in the shell are never overridden.
    if let Err(e) = dotenvy::dotenv()
        && !e.not_found()
    {
        return Err(e).context("reading .env");
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let path = config_path()?;
    let config = Config::load(&path).with_context(|| format!("loading {}", path.display()))?;
    let policy = Policy::load(&config.policy_file)
        .with_context(|| format!("loading {}", config.policy_file.display()))?;
    let detector = Detector::new().context("compiling PII detector patterns")?;
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("binding {}", config.listen))?;
    info!(
        listen = %config.listen,
        upstream = %config.upstream.addr,
        pool_size = config.upstream.pool_size,
        users = config.users.len(),
        policy_rules = policy.rules().len(),
        "PQ-Vault listening"
    );

    let shutdown = CancellationToken::new();
    let trigger = shutdown.clone();
    tokio::spawn(async move {
        match tokio::signal::ctrl_c().await {
            Ok(()) => {
                info!("Ctrl+C received, shutting down");
                trigger.cancel();
            }
            Err(e) => error!(error = %e, "cannot listen for Ctrl+C"),
        }
    });

    server::run(listener, config, policy, detector, shutdown).await;
    info!("stopped");
    Ok(())
}

/// `--config <path>`, defaulting to `config/pqv.toml`.
fn config_path() -> anyhow::Result<PathBuf> {
    let mut args = std::env::args().skip(1);
    match (args.next().as_deref(), args.next(), args.next()) {
        (None, _, _) => Ok(PathBuf::from(DEFAULT_CONFIG)),
        (Some("--config"), Some(path), None) => Ok(PathBuf::from(path)),
        _ => bail!("usage: pq-vault [--config <path>]   (default: {DEFAULT_CONFIG})"),
    }
}
