//! Error types.
//!
//! Errors are split by audience:
//! - [`ConfigError`] stops startup and is shown to the operator.
//! - [`ReplyError`] is sent to the Redis client as a RESP error. It is stable, Redis-shaped
//!   and leaks no internals; the session stays open (except for protocol errors).
//! - [`UpstreamError`] describes what went wrong talking to blobasaur. It is logged in
//!   detail but the client only ever sees [`ReplyError::UpstreamUnavailable`].

use std::net::SocketAddr;
use std::path::PathBuf;

use redis_protocol::error::RedisProtocolError;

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

/// An error sent back to the Redis client. The `Display` text is the exact RESP error
/// line; where Redis has a standard message we use Redis's text, so clients recognise it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReplyError {
    /// The name is sanitised by [`ReplyError::unsupported`]; build this variant through it.
    #[error("ERR command '{0}' is not supported by PQ-Vault")]
    UnsupportedCommand(String),

    /// Holds the lowercase command name, as Redis prints it.
    #[error("ERR wrong number of arguments for '{0}' command")]
    WrongArity(&'static str),

    #[error("ERR syntax error")]
    Syntax,

    #[error("ERR value is not an integer or out of range")]
    NotAnInteger,

    #[error("ERR invalid expire time in '{0}' command")]
    InvalidExpire(&'static str),

    #[error("NOAUTH Authentication required.")]
    NoAuth,

    #[error("WRONGPASS invalid username-password pair or user is disabled.")]
    WrongPass,

    /// Sent for HELLO, so RESP3-capable clients fall back to RESP2.
    #[error("NOPROTO unsupported protocol version")]
    NoProto,

    #[error("ERR Protocol error: {0}")]
    Protocol(String),

    #[error("ERR upstream unavailable")]
    UpstreamUnavailable,
}

impl ReplyError {
    /// Build an "unsupported command" error from a client-supplied name.
    ///
    /// The name is echoed back to the client, so it is sanitised first: a raw `\r\n`
    /// in a RESP error line would let a client inject extra protocol frames. Only
    /// printable ASCII is kept, and the name is truncated.
    pub fn unsupported(name: &str) -> Self {
        const MAX: usize = 64;
        let clean: String = name
            .chars()
            .take(MAX)
            .map(|c| {
                if c.is_ascii_graphic() || c == ' ' {
                    c
                } else {
                    '?'
                }
            })
            .collect();
        ReplyError::UnsupportedCommand(clean)
    }

    pub fn to_frame(&self) -> redis_protocol::resp2::types::BytesFrame {
        redis_protocol::resp2::types::BytesFrame::Error(self.to_string().into())
    }
}

/// A failure talking to the upstream store (blobasaur).
#[derive(Debug, thiserror::Error)]
pub enum UpstreamError {
    #[error("connect to {addr} failed: {source}")]
    Connect {
        addr: SocketAddr,
        source: std::io::Error,
    },

    #[error("connect to {0} timed out")]
    ConnectTimeout(SocketAddr),

    #[error("request timed out")]
    Timeout,

    #[error("protocol or I/O error: {0}")]
    Protocol(#[from] RedisProtocolError),

    #[error("upstream closed the connection")]
    Closed,
}
