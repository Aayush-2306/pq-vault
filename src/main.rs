use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, bail};
use pq_vault::config::Config;
use pq_vault::crypto::{Keystore, MasterKey};
use pq_vault::detect::Detector;
use pq_vault::policy::Policy;
use pq_vault::server;
use pq_vault::tls;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

const DEFAULT_CONFIG: &str = "config/pqv.toml";
const PASSPHRASE_ENV: &str = "PQV_MASTER_PASSPHRASE";
const USAGE: &str = "usage: pq-vault [--config <path>]        start the proxy (default config: config/pqv.toml)
       pq-vault keygen --out <path>      create a master key file (passphrase from PQV_MASTER_PASSPHRASE)
       pq-vault gen-cert --out-dir <dir> create a self-signed development TLS certificate and key";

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

    match parse_args()? {
        Cli::Keygen { out } => keygen(&out),
        Cli::GenCert { out_dir } => gen_cert(&out_dir),
        Cli::Serve { config } => serve(&config).await,
    }
}

async fn serve(path: &Path) -> anyhow::Result<()> {
    let config = Config::load(path).with_context(|| format!("loading {}", path.display()))?;
    let policy = Policy::load(&config.policy_file)
        .with_context(|| format!("loading {}", config.policy_file.display()))?;
    let detector = Detector::new().context("compiling PII detector patterns")?;
    let keystore = open_keystore(&config, &policy).await?;
    let tls = tls_acceptor(&config)?;
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("binding {}", config.listen))?;
    info!(
        listen = %config.listen,
        upstream = %config.upstream.addr,
        pool_size = config.upstream.pool_size,
        users = config.users.len(),
        policy_rules = policy.rules().len(),
        encryption = keystore.is_some(),
        tls = tls.is_some(),
        require_post_quantum = config.tls.as_ref().is_some_and(|t| t.require_post_quantum),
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

    server::run(listener, config, policy, detector, keystore, tls, shutdown).await;
    info!("stopped");
    Ok(())
}

/// Load the master key and open the keystore if pqv.toml has a `[crypto]` section.
///
/// The keys are loaded whenever the section is there, even if no rule encrypts now, so
/// values encrypted under an earlier policy stay readable.
async fn open_keystore(config: &Config, policy: &Policy) -> anyhow::Result<Option<Arc<Keystore>>> {
    let Some(crypto) = config.crypto.clone() else {
        if policy.encrypts() {
            bail!("the policy has encrypt rules, so pqv.toml needs a [crypto] section");
        }
        return Ok(None);
    };
    let passphrase = passphrase_from_env()?;
    // Argon2id (64 MiB, a few hundred ms) and redb file access: off the runtime threads.
    let keystore = tokio::task::spawn_blocking(move || -> anyhow::Result<Keystore> {
        let master = MasterKey::load(&crypto.master_key_file, &passphrase)
            .with_context(|| format!("loading {}", crypto.master_key_file.display()))?;
        Keystore::open(&crypto.keystore_file, master, crypto.dek_cache_entries)
            .with_context(|| format!("opening keystore {}", crypto.keystore_file.display()))
    })
    .await
    .context("loading the encryption keys")??;
    info!("master key loaded, keystore open");
    Ok(Some(Arc::new(keystore)))
}

/// The TLS acceptor, if pqv.toml has a `[tls]` section.
fn tls_acceptor(config: &Config) -> anyhow::Result<Option<TlsAcceptor>> {
    let Some(t) = &config.tls else {
        return Ok(None);
    };
    let server_config = tls::load_server_config(&t.cert_file, &t.key_file, t.require_post_quantum)
        .with_context(|| {
            format!(
                "loading TLS certificate {} and key {}",
                t.cert_file.display(),
                t.key_file.display()
            )
        })?;
    Ok(Some(TlsAcceptor::from(Arc::new(server_config))))
}

/// Create the master key file. Never overwrites an existing one.
fn keygen(out: &Path) -> anyhow::Result<()> {
    let passphrase = passphrase_from_env()?;
    MasterKey::create(out, &passphrase)
        .with_context(|| format!("creating master key {}", out.display()))?;
    info!(path = %out.display(), "master key created; keep it and the passphrase safe");
    Ok(())
}

/// Create a self-signed development certificate and key. Never overwrites.
fn gen_cert(out_dir: &Path) -> anyhow::Result<()> {
    let written = tls::write_dev_cert(out_dir)
        .with_context(|| format!("creating a TLS certificate in {}", out_dir.display()))?;
    info!(
        cert = %written.cert_file.display(),
        key = %written.key_file.display(),
        hosts = ?tls::DEV_CERT_HOSTS,
        "self-signed development certificate created; the key file is not encrypted"
    );
    Ok(())
}

/// The master key passphrase, from the environment (or `.env`). Never logged.
fn passphrase_from_env() -> anyhow::Result<Zeroizing<String>> {
    match std::env::var(PASSPHRASE_ENV) {
        Ok(value) if !value.is_empty() => Ok(Zeroizing::new(value)),
        _ => bail!("{PASSPHRASE_ENV} is not set (put it in .env or the shell)"),
    }
}

enum Cli {
    Serve { config: PathBuf },
    Keygen { out: PathBuf },
    GenCert { out_dir: PathBuf },
}

fn parse_args() -> anyhow::Result<Cli> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        [] => Ok(Cli::Serve {
            config: PathBuf::from(DEFAULT_CONFIG),
        }),
        ["--config", path] => Ok(Cli::Serve {
            config: PathBuf::from(path),
        }),
        ["keygen", "--out", path] => Ok(Cli::Keygen {
            out: PathBuf::from(path),
        }),
        ["gen-cert", "--out-dir", dir] => Ok(Cli::GenCert {
            out_dir: PathBuf::from(dir),
        }),
        _ => bail!("{USAGE}"),
    }
}
