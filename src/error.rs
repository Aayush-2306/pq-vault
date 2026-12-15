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

    #[error(
        "listen = {0} is not a loopback address, so passwords and values would cross the \
         network in plain text. Add a [tls] section, or set \
         allow_plaintext_non_loopback = true if the network is trusted"
    )]
    PlaintextNonLoopback(SocketAddr),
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

    /// Values starting with the envelope magic are reserved for the proxy, so a stored
    /// plaintext value can never be mistaken for an encrypted one.
    #[error("ERR value uses a reserved prefix")]
    ReservedPrefix,

    /// The key falls under an `encrypt` rule but its `subject_from` pattern finds no id.
    #[error("ERR key does not identify a subject")]
    NoSubject,

    /// A stored envelope is malformed or failed to decrypt (tampered, moved to another key,
    /// or written under another master key). Nothing of the value is returned.
    #[error("ERR stored value failed integrity check")]
    IntegrityCheck,

    /// The session's role may not run this command. Holds the lowercase command name.
    #[error("NOPERM this user has no permissions to run the '{0}' command")]
    NoPerm(&'static str),

    /// A command that needs the keystore, on a proxy started without `[crypto]`.
    #[error("ERR encryption is not configured")]
    EncryptionNotConfigured,

    /// A failure inside the proxy (e.g. a value scan task failed). Nothing was forwarded.
    #[error("ERR internal error")]
    Internal,
}

impl ReplyError {
    /// Build an "unsupported command" error from a client-supplied name.
    pub fn unsupported(name: &str) -> Self {
        ReplyError::UnsupportedCommand(sanitise(name, 64))
    }

    /// Build a protocol error from a decoder message, which may quote client input.
    pub fn protocol(detail: &str) -> Self {
        ReplyError::Protocol(sanitise(detail, 128))
    }

    pub fn to_frame(&self) -> redis_protocol::resp2::types::BytesFrame {
        redis_protocol::resp2::types::BytesFrame::Error(self.to_string().into())
    }
}

/// Make text safe to put in a RESP error line.
///
/// Error text that quotes client input is echoed back to the client. A raw `\r\n` in a
/// RESP error line would let a client inject extra protocol frames, so only printable
/// ASCII is kept and the text is truncated.
fn sanitise(text: &str, max: usize) -> String {
    text.chars()
        .take(max)
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '?'
            }
        })
        .collect()
}

/// A problem with `policy.toml`. Stops startup.
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("cannot read policy file {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error("invalid policy file: {0}")]
    Parse(#[from] toml::de::Error),

    #[error("policy rule for prefix \"{0}\" uses \"encrypt\" but has no subject_from")]
    EncryptNeedsSubject(String),

    #[error("policy default_action cannot be \"encrypt\" (a default has no subject_from)")]
    EncryptDefault,

    #[error("policy has more than one rule for prefix \"{0}\"")]
    DuplicatePrefix(String),

    #[error("policy rule prefix must not be empty (use default_action instead)")]
    EmptyPrefix,

    #[error("policy rule for prefix \"{prefix}\": invalid subject_from \"{pattern}\": {reason}")]
    InvalidSubject {
        prefix: String,
        pattern: String,
        reason: &'static str,
    },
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
