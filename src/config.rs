//! Loading `pqv.toml`.
//!
//! Loading happens in two steps so it is easy to test:
//! 1. [`FileConfig`] is deserialized straight from TOML. Unknown fields are errors, so a
//!    typo cannot silently fall back to a default.
//! 2. [`Config::resolve`] validates it and turns each user's `password_env` into a password
//!    digest, using a lookup function. `main` passes a real env-var lookup; tests pass a
//!    closure over a map, so they never touch the process environment.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use zeroize::Zeroizing;

use crate::auth::PasswordDigest;
use crate::error::ConfigError;

/// A user's role decides what they may read: an admin gets decrypted values, an analyst a
/// masked copy (see `commands::scan::reveal`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Admin,
    Analyst,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Analyst => "analyst",
        }
    }
}

/// `pqv.toml` exactly as written on disk.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    pub listen: SocketAddr,
    #[serde(default = "default_max_frame_bytes")]
    pub max_frame_bytes: usize,
    pub default_user: String,
    /// Path to policy.toml. A relative path is relative to pqv.toml's own directory.
    pub policy_file: PathBuf,
    pub upstream: UpstreamConfig,
    pub users: Vec<FileUser>,
    /// Required when the policy has an `encrypt` rule.
    pub crypto: Option<CryptoConfig>,
    /// When present, the listener accepts only TLS connections.
    pub tls: Option<TlsConfig>,
    /// Without TLS, `listen` must be a loopback address unless this is set.
    #[serde(default)]
    pub allow_plaintext_non_loopback: bool,
}

/// The client listener's TLS certificate. Relative paths are relative to pqv.toml's
/// directory. `pq-vault gen-cert` makes a self-signed pair for development.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// PEM certificate chain, leaf first.
    pub cert_file: PathBuf,
    /// PEM private key (PKCS#8, PKCS#1 or SEC1).
    pub key_file: PathBuf,
    /// Offer only the hybrid post-quantum group X25519MLKEM768; clients that can't use it
    /// fail the handshake. When false, it is preferred and classical groups are a fallback.
    #[serde(default)]
    pub require_post_quantum: bool,
}

/// Where the encryption keys live. Relative paths are relative to pqv.toml's directory.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CryptoConfig {
    /// The passphrase-protected master key, made with `pq-vault keygen`.
    pub master_key_file: PathBuf,
    /// The redb file of wrapped per-subject data keys. Created if missing.
    pub keystore_file: PathBuf,
    /// How many unwrapped data keys to keep in memory. 0 disables the cache.
    #[serde(default = "default_dek_cache_entries")]
    pub dek_cache_entries: usize,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileUser {
    pub name: String,
    pub role: Role,
    /// Name of the environment variable that holds this user's password.
    pub password_env: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamConfig {
    pub addr: SocketAddr,
    #[serde(default = "default_pool_size")]
    pub pool_size: usize,
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    #[serde(default = "default_request_timeout_ms")]
    pub request_timeout_ms: u64,
}

fn default_dek_cache_entries() -> usize {
    10_000
}
fn default_max_frame_bytes() -> usize {
    1024 * 1024
}
fn default_pool_size() -> usize {
    // Above redis-benchmark's default of 50 clients, so the pool is not the bottleneck.
    64
}
fn default_connect_timeout_ms() -> u64 {
    1000
}
fn default_request_timeout_ms() -> u64 {
    2000
}

/// A configured user, with the password already reduced to a digest.
#[derive(Debug, Clone)]
pub struct User {
    pub name: String,
    pub role: Role,
    pub password: PasswordDigest,
}

/// Validated configuration, ready to run the proxy with.
/// `Debug` is safe to log: passwords only exist as redacted digests.
#[derive(Debug, Clone)]
pub struct Config {
    pub listen: SocketAddr,
    pub max_frame_bytes: usize,
    pub default_user: String,
    /// As written in the file; [`Config::load`] makes a relative path relative to the
    /// config file's directory.
    pub policy_file: PathBuf,
    pub upstream: UpstreamConfig,
    pub users: Vec<User>,
    pub crypto: Option<CryptoConfig>,
    pub tls: Option<TlsConfig>,
}

impl Config {
    /// Read `path`, resolving passwords from the process environment.
    pub fn load(path: &Path) -> Result<Config, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let mut config = Config::from_toml_str(&text, |var| std::env::var(var).ok())?;
        config.policy_file = relative_to_config(path, &config.policy_file);
        if let Some(crypto) = &mut config.crypto {
            crypto.master_key_file = relative_to_config(path, &crypto.master_key_file);
            crypto.keystore_file = relative_to_config(path, &crypto.keystore_file);
        }
        if let Some(tls) = &mut config.tls {
            tls.cert_file = relative_to_config(path, &tls.cert_file);
            tls.key_file = relative_to_config(path, &tls.key_file);
        }
        Ok(config)
    }

    pub fn from_toml_str(
        text: &str,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Config, ConfigError> {
        let file: FileConfig = toml::from_str(text)?;
        Config::resolve(file, lookup)
    }

    pub fn resolve(
        file: FileConfig,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Config, ConfigError> {
        if file.max_frame_bytes == 0 {
            return Err(ConfigError::Invalid("max_frame_bytes must be > 0".into()));
        }
        let up = &file.upstream;
        if up.pool_size == 0 {
            return Err(ConfigError::Invalid(
                "upstream.pool_size must be > 0".into(),
            ));
        }
        if up.connect_timeout_ms == 0 || up.request_timeout_ms == 0 {
            return Err(ConfigError::Invalid("upstream timeouts must be > 0".into()));
        }
        // Plain TCP is only acceptable where nobody else can see it.
        if !file.listen.ip().is_loopback()
            && file.tls.is_none()
            && !file.allow_plaintext_non_loopback
        {
            return Err(ConfigError::PlaintextNonLoopback(file.listen));
        }
        if file.users.is_empty() {
            return Err(ConfigError::Invalid(
                "at least one [[users]] entry is required".into(),
            ));
        }

        let mut users: Vec<User> = Vec::with_capacity(file.users.len());
        for u in file.users {
            if u.name.is_empty() {
                return Err(ConfigError::Invalid("user name must not be empty".into()));
            }
            if users.iter().any(|existing| existing.name == u.name) {
                return Err(ConfigError::DuplicateUser(u.name));
            }
            // The plaintext lives only inside this Zeroizing wrapper and is wiped when it
            // goes out of scope at the end of this iteration.
            let password = Zeroizing::new(lookup(&u.password_env).unwrap_or_default());
            if password.is_empty() {
                return Err(ConfigError::MissingEnv {
                    var: u.password_env,
                    user: u.name,
                });
            }
            users.push(User {
                password: PasswordDigest::of(password.as_bytes()),
                name: u.name,
                role: u.role,
            });
        }

        if !users.iter().any(|u| u.name == file.default_user) {
            return Err(ConfigError::UnknownDefaultUser(file.default_user));
        }

        Ok(Config {
            listen: file.listen,
            max_frame_bytes: file.max_frame_bytes,
            default_user: file.default_user,
            policy_file: file.policy_file,
            upstream: file.upstream,
            users,
            crypto: file.crypto,
            tls: file.tls,
        })
    }
}

/// A relative `file` named in the config at `config_path` is relative to the config's own
/// directory, so `policy_file = "policy.toml"` works whatever the working directory is.
fn relative_to_config(config_path: &Path, file: &Path) -> PathBuf {
    match config_path.parent() {
        Some(dir) if file.is_relative() => dir.join(file),
        _ => file.to_path_buf(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const VALID: &str = r#"
        listen = "127.0.0.1:6390"
        default_user = "analyst"
        policy_file = "policy.toml"

        [upstream]
        addr = "127.0.0.1:6379"

        [[users]]
        name = "admin"
        role = "admin"
        password_env = "TEST_ADMIN_PW"

        [[users]]
        name = "analyst"
        role = "analyst"
        password_env = "TEST_ANALYST_PW"
    "#;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| map.get(k).cloned()
    }

    fn both_passwords() -> impl Fn(&str) -> Option<String> {
        env(&[
            ("TEST_ADMIN_PW", "synthetic-admin"),
            ("TEST_ANALYST_PW", "synthetic-analyst"),
        ])
    }

    #[test]
    fn valid_config_resolves_with_defaults() {
        let cfg = Config::from_toml_str(VALID, both_passwords()).unwrap();
        assert_eq!(cfg.listen, "127.0.0.1:6390".parse().unwrap());
        assert_eq!(cfg.max_frame_bytes, 1024 * 1024);
        assert_eq!(cfg.upstream.pool_size, 64);
        assert_eq!(cfg.upstream.connect_timeout_ms, 1000);
        assert_eq!(cfg.upstream.request_timeout_ms, 2000);
        assert_eq!(cfg.users.len(), 2);
        assert_eq!(cfg.users[0].role, Role::Admin);
        assert_eq!(cfg.users[1].role, Role::Analyst);
        assert!(
            cfg.users[0]
                .password
                .matches(&PasswordDigest::of(b"synthetic-admin"))
        );
    }

    #[test]
    fn shipped_pqv_toml_parses() {
        let text = include_str!("../config/pqv.toml");
        let lookup = env(&[("PQV_ADMIN_PASSWORD", "a"), ("PQV_ANALYST_PASSWORD", "b")]);
        let cfg = Config::from_toml_str(text, lookup).unwrap();
        assert_eq!(cfg.default_user, "analyst");
        assert_eq!(cfg.policy_file, PathBuf::from("policy.toml"));
        let crypto = cfg.crypto.unwrap();
        assert_eq!(
            crypto.master_key_file,
            Path::new("..").join("keys").join("master.key")
        );
        assert_eq!(
            crypto.keystore_file,
            Path::new("..").join("data").join("keystore.redb")
        );
        assert_eq!(crypto.dek_cache_entries, 10_000);
    }

    #[test]
    fn tls_section_is_optional_and_post_quantum_is_preferred_not_required_by_default() {
        let cfg = Config::from_toml_str(VALID, both_passwords()).unwrap();
        assert_eq!(cfg.tls, None);

        let text = format!("{VALID}\n[tls]\ncert_file = \"c.pem\"\nkey_file = \"k.pem\"\n");
        let tls = Config::from_toml_str(&text, both_passwords())
            .unwrap()
            .tls
            .unwrap();
        assert_eq!(tls.cert_file, PathBuf::from("c.pem"));
        assert!(!tls.require_post_quantum);

        let required = format!("{text}require_post_quantum = true\n");
        let tls = Config::from_toml_str(&required, both_passwords())
            .unwrap()
            .tls
            .unwrap();
        assert!(tls.require_post_quantum);

        let typo = text.replace("key_file", "keyfile");
        let err = Config::from_toml_str(&typo, both_passwords()).unwrap_err();
        assert!(matches!(err, ConfigError::Parse(_)), "{err}");
    }

    #[test]
    fn non_loopback_listen_without_tls_is_refused() {
        let text = VALID.replace("127.0.0.1:6390", "0.0.0.0:6390");
        let err = Config::from_toml_str(&text, both_passwords()).unwrap_err();
        assert!(matches!(err, ConfigError::PlaintextNonLoopback(_)), "{err}");
        assert!(err.to_string().contains("[tls]"), "{err}");

        let lan = VALID.replace("127.0.0.1:6390", "192.168.1.20:6390");
        let err = Config::from_toml_str(&lan, both_passwords()).unwrap_err();
        assert!(matches!(err, ConfigError::PlaintextNonLoopback(_)), "{err}");
    }

    #[test]
    fn non_loopback_listen_is_allowed_with_tls_or_an_explicit_opt_out() {
        let open = VALID.replace("127.0.0.1:6390", "0.0.0.0:6390");
        let with_tls = format!("{open}\n[tls]\ncert_file = \"c.pem\"\nkey_file = \"k.pem\"\n");
        assert!(Config::from_toml_str(&with_tls, both_passwords()).is_ok());

        let opted_out = open.replace(
            "default_user",
            "allow_plaintext_non_loopback = true\ndefault_user",
        );
        assert!(Config::from_toml_str(&opted_out, both_passwords()).is_ok());

        let ipv6_loopback = VALID.replace("127.0.0.1:6390", "[::1]:6390");
        assert!(Config::from_toml_str(&ipv6_loopback, both_passwords()).is_ok());
    }

    #[test]
    fn crypto_section_is_optional_and_defaults_the_cache_size() {
        let cfg = Config::from_toml_str(VALID, both_passwords()).unwrap();
        assert_eq!(cfg.crypto, None);

        let text = format!(
            "{VALID}\n[crypto]\nmaster_key_file = \"k.key\"\nkeystore_file = \"ks.redb\"\n"
        );
        let crypto = Config::from_toml_str(&text, both_passwords())
            .unwrap()
            .crypto
            .unwrap();
        assert_eq!(crypto.master_key_file, PathBuf::from("k.key"));
        assert_eq!(crypto.dek_cache_entries, 10_000);

        let typo = text.replace("keystore_file", "keystore_path");
        let err = Config::from_toml_str(&typo, both_passwords()).unwrap_err();
        assert!(matches!(err, ConfigError::Parse(_)), "{err}");
    }

    #[test]
    fn policy_file_is_required() {
        let text = VALID.replace("policy_file = \"policy.toml\"", "");
        let err = Config::from_toml_str(&text, both_passwords()).unwrap_err();
        assert!(matches!(err, ConfigError::Parse(_)), "{err}");
    }

    #[test]
    fn relative_policy_file_is_resolved_next_to_the_config() {
        let config = PathBuf::from("config").join("pqv.toml");
        assert_eq!(
            relative_to_config(&config, Path::new("policy.toml")),
            PathBuf::from("config").join("policy.toml")
        );
        let absolute = std::env::temp_dir().join("policy.toml");
        assert_eq!(relative_to_config(&config, &absolute), absolute);
    }

    #[test]
    fn unknown_field_is_rejected() {
        let text = VALID.replace("default_user", "listen_port = 1\ndefault_user");
        let err = Config::from_toml_str(&text, both_passwords()).unwrap_err();
        assert!(matches!(err, ConfigError::Parse(_)), "{err}");
    }

    #[test]
    fn unknown_role_is_rejected() {
        let text = VALID.replace(r#"role = "analyst""#, r#"role = "superuser""#);
        let err = Config::from_toml_str(&text, both_passwords()).unwrap_err();
        assert!(matches!(err, ConfigError::Parse(_)), "{err}");
    }

    #[test]
    fn duplicate_user_is_rejected() {
        let text = VALID.replace(r#"name = "analyst""#, r#"name = "admin""#);
        let err = Config::from_toml_str(&text, both_passwords()).unwrap_err();
        assert!(
            matches!(err, ConfigError::DuplicateUser(ref n) if n == "admin"),
            "{err}"
        );
    }

    #[test]
    fn unknown_default_user_is_rejected() {
        let text = VALID.replace(r#"default_user = "analyst""#, r#"default_user = "nobody""#);
        let err = Config::from_toml_str(&text, both_passwords()).unwrap_err();
        assert!(matches!(err, ConfigError::UnknownDefaultUser(_)), "{err}");
    }

    #[test]
    fn missing_env_var_names_the_variable() {
        let err = Config::from_toml_str(VALID, env(&[("TEST_ADMIN_PW", "x")])).unwrap_err();
        assert_eq!(
            err.to_string(),
            r#"env var TEST_ANALYST_PW (user "analyst") is missing or empty"#
        );
    }

    #[test]
    fn empty_env_var_is_rejected() {
        let lookup = env(&[("TEST_ADMIN_PW", ""), ("TEST_ANALYST_PW", "x")]);
        let err = Config::from_toml_str(VALID, lookup).unwrap_err();
        assert!(matches!(err, ConfigError::MissingEnv { ref var, .. } if var == "TEST_ADMIN_PW"));
    }

    #[test]
    fn zero_pool_size_is_rejected() {
        let text = VALID.replace(
            r#"addr = "127.0.0.1:6379""#,
            "addr = \"127.0.0.1:6379\"\npool_size = 0",
        );
        let err = Config::from_toml_str(&text, both_passwords()).unwrap_err();
        assert!(matches!(err, ConfigError::Invalid(_)), "{err}");
    }

    #[test]
    fn debug_output_contains_no_password() {
        let cfg = Config::from_toml_str(VALID, both_passwords()).unwrap();
        let printed = format!("{cfg:?}");
        assert!(!printed.contains("synthetic-admin"));
        assert!(!printed.contains("synthetic-analyst"));
    }
}
