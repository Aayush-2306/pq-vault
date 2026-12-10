//! Error types.
//!
//! Errors are split by audience:
//! - [`ConfigError`] stops startup and is shown to the operator.
//! - [`ReplyError`] is sent to the Redis client as a RESP error. It is stable, Redis-shaped
//!   and leaks no internals; the session stays open (except for protocol errors).
//! - [`UpstreamError`] describes what went wrong talking to blobasaur. It is logged in
//!   detail but the client only ever sees [`ReplyError::UpstreamUnavailable`].

use std::path::PathBuf;

/// A problem with `pqv.toml` or the environment it refers to.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read config file {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error("invalid config file: {0}")]
    Parse(#[from] toml::de::Error),

    #[error("env var {var} (user \"{user}\") is missing or empty")]
    MissingEnv { var: String, user: String },

    #[error("user \"{0}\" is defined more than once")]
    DuplicateUser(String),

    #[error("default_user \"{0}\" is not one of the configured users")]
    UnknownDefaultUser(String),

    #[error("invalid config: {0}")]
    Invalid(String),
}
