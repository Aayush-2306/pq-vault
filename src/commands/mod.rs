//! Command parsing, the allowlist and dispatch.
//!
//! Order of checks for every command:
//! 1. **Authenticated?** Before AUTH, everything except `AUTH`, `QUIT` and `HELLO` gets
//!    `NOAUTH`, including unknown commands, so an unauthenticated client learns nothing
//!    about which commands exist. (`HELLO` always fails with `NOPROTO`; answering it with
//!    `NOAUTH` instead could stop RESP3 clients from falling back to RESP2.)
//! 2. **Allowed?** One `match` on the command name is the whole allowlist. Anything not
//!    listed is rejected here and **never forwarded** to the upstream store.
//! 3. **Arguments valid?** Checked by the handler before forwarding, so the proxy knows
//!    exactly what it is passing on.
//! 4. **Value safe?** For SET and HSET, the policy rule for the key decides whether the
//!    value is forwarded as is, redacted or encrypted first ([`scan::protect`]).
//! 5. **Allowed for this role?** `PQV.FORGET` is admin-only ([`pqv`]).
//! 6. **Reply safe?** For GET and HGET, envelopes are decrypted and verified, and the
//!    session's role decides between the plaintext and a masked copy ([`scan::reveal`]).

mod hashes;
mod pqv;
pub mod scan;
mod strings;

use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use redis_protocol::resp2::types::BytesFrame;
use tracing::{debug, info, warn};

use crate::auth::{AuthedUser, Authenticator};
use crate::config::Role;
use crate::crypto::Keystore;
use crate::detect::Detector;
use crate::error::ReplyError;
use crate::policy::Policy;
use crate::upstream::Upstream;

/// Everything shared by all sessions.
pub struct Shared {
    pub auth: Authenticator,
    pub upstream: Upstream,
    pub policy: Policy,
    /// In an `Arc` so a large value can be scanned on the blocking pool.
    pub detector: Arc<Detector>,
    /// Present when the policy has an `encrypt` rule.
    pub keystore: Option<Arc<Keystore>>,
    pub stats: scan::Stats,
}

/// Per-connection state.
#[derive(Debug, Default)]
pub struct SessionState {
    pub user: Option<AuthedUser>,
}

/// What the session should do after a command.
#[derive(Debug, PartialEq)]
pub enum Outcome {
    Reply(BytesFrame),
    /// Send the reply, then close the connection (QUIT).
    Close(BytesFrame),
}

/// A client command: an uppercased name and its raw arguments.
#[derive(Debug, Clone, PartialEq)]
pub struct Command {
    pub name: String,
    pub args: Vec<Bytes>,
}

impl Command {
    /// Clients send commands as an array of bulk strings. Anything else is a protocol error.
    pub fn from_frame(frame: BytesFrame) -> Result<Command, ReplyError> {
        let expected = || ReplyError::Protocol("expected an array of bulk strings".into());
        let BytesFrame::Array(items) = frame else {
            return Err(expected());
        };
        let mut parts = Vec::with_capacity(items.len());
        for item in items {
            match item {
                BytesFrame::BulkString(b) => parts.push(b),
                _ => return Err(expected()),
            }
        }
        if parts.is_empty() {
            return Err(expected());
        }
        let name_bytes = parts.remove(0);
        Ok(Command {
            name: String::from_utf8_lossy(&name_bytes).to_ascii_uppercase(),
            args: parts,
        })
    }

    /// Rebuild the wire frame, for forwarding upstream.
    pub fn to_frame(&self) -> BytesFrame {
        let mut items = Vec::with_capacity(self.args.len() + 1);
        items.push(BytesFrame::BulkString(Bytes::from(self.name.clone())));
        items.extend(self.args.iter().cloned().map(BytesFrame::BulkString));
        BytesFrame::Array(items)
    }

    pub(crate) fn expect_args(&self, n: usize, name: &'static str) -> Result<(), ReplyError> {
        if self.args.len() == n {
            Ok(())
        } else {
            Err(ReplyError::WrongArity(name))
        }
    }
}

/// Handle one command. Errors become RESP error replies; the session stays open.
pub async fn dispatch(state: &mut SessionState, shared: &Shared, cmd: Command) -> Outcome {
    match handle(state, shared, cmd).await {
        Ok(outcome) => outcome,
        Err(e) => Outcome::Reply(e.to_frame()),
    }
}

async fn handle(
    state: &mut SessionState,
    shared: &Shared,
    cmd: Command,
) -> Result<Outcome, ReplyError> {
    if state.user.is_none() && !matches!(cmd.name.as_str(), "AUTH" | "QUIT" | "HELLO") {
        return Err(ReplyError::NoAuth);
    }

    let reply = match cmd.name.as_str() {
        // Handled locally, never forwarded.
        "AUTH" => auth(state, &shared.auth, &cmd)?,
        "QUIT" => return Ok(Outcome::Close(ok())),
        "HELLO" => return Err(ReplyError::NoProto),
        "PING" => ping(&cmd)?,
        "CLIENT" => client(&cmd)?,

        // Validated, then forwarded to the upstream store.
        "SET" | "GET" | "DEL" | "EXISTS" | "TTL" | "EXPIRE" => {
            strings::handle(&cmd, role(state)?, shared).await?
        }
        "HSET" | "HGET" | "HDEL" => hashes::handle(&cmd, role(state)?, shared).await?,

        // Handled locally against the keystore, never forwarded.
        "PQV.FORGET" => pqv::forget(&cmd, role(state)?, shared).await?,

        _ => return Err(ReplyError::unsupported(&cmd.name)),
    };
    Ok(Outcome::Reply(reply))
}

fn ok() -> BytesFrame {
    BytesFrame::SimpleString(Bytes::from_static(b"OK"))
}

fn auth(
    state: &mut SessionState,
    authenticator: &Authenticator,
    cmd: &Command,
) -> Result<BytesFrame, ReplyError> {
    let (username, password) = match cmd.args.as_slice() {
        [password] => (None, password),
        [username, password] => (Some(username.as_ref()), password),
        _ => return Err(ReplyError::WrongArity("auth")),
    };
    match authenticator.verify(username, password) {
        Some(user) => {
            info!(user = %user.name, role = user.role.as_str(), "authenticated");
            tracing::Span::current().record("user", user.name.as_str());
            state.user = Some(user);
            Ok(ok())
        }
        // As in Redis, a failed re-AUTH keeps the session's existing login.
        None => {
            warn!("authentication failed");
            Err(ReplyError::WrongPass)
        }
    }
}

fn ping(cmd: &Command) -> Result<BytesFrame, ReplyError> {
    match cmd.args.as_slice() {
        [] => Ok(BytesFrame::SimpleString(Bytes::from_static(b"PONG"))),
        [message] => Ok(BytesFrame::BulkString(message.clone())),
        _ => Err(ReplyError::WrongArity("ping")),
    }
}

/// Client libraries send `CLIENT SETINFO` / `CLIENT SETNAME` on connect (redis-rs, for
/// example, pipelines two SETINFO calls right after AUTH). We accept them locally so the
/// connection setup succeeds; they are never forwarded.
fn client(cmd: &Command) -> Result<BytesFrame, ReplyError> {
    let Some(sub) = cmd.args.first() else {
        return Err(ReplyError::WrongArity("client"));
    };
    let sub = String::from_utf8_lossy(sub).to_ascii_uppercase();
    match sub.as_str() {
        "SETINFO" if cmd.args.len() == 3 => Ok(ok()),
        "SETNAME" if cmd.args.len() == 2 => Ok(ok()),
        "SETINFO" | "SETNAME" => Err(ReplyError::WrongArity("client")),
        _ => Err(ReplyError::unsupported(&format!("CLIENT {sub}"))),
    }
}

/// The session's role. Always present past the auth gate.
fn role(state: &SessionState) -> Result<Role, ReplyError> {
    state
        .user
        .as_ref()
        .map(|u| u.role)
        .ok_or(ReplyError::NoAuth)
}

/// Send a validated command upstream and return its reply unchanged, including
/// upstream error replies. Only transport failures become `upstream unavailable`.
///
/// Logs carry the command name (always an allowlisted one here), latency and error
/// kind only: never arguments, keys or values.
pub(crate) async fn forward(cmd: &Command, upstream: &Upstream) -> Result<BytesFrame, ReplyError> {
    let started = Instant::now();
    match upstream.request(cmd.to_frame()).await {
        Ok(reply) => {
            let micros = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
            debug!(command = %cmd.name, micros, "forwarded");
            Ok(reply)
        }
        Err(e) => {
            // A timed-out write may still have been applied upstream (see threat model).
            warn!(command = %cmd.name, error = %e, "upstream request failed");
            Err(ReplyError::UpstreamUnavailable)
        }
    }
}

/// Parse a RESP integer argument.
pub(crate) fn parse_int(arg: &[u8]) -> Result<i64, ReplyError> {
    std::str::from_utf8(arg)
        .ok()
        .and_then(|s| s.parse::<i64>().ok())
        .ok_or(ReplyError::NotAnInteger)
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use crate::config::Config;

    pub fn cmd(parts: &[&str]) -> Command {
        Command {
            name: parts[0].to_ascii_uppercase(),
            args: parts[1..]
                .iter()
                .map(|p| Bytes::copy_from_slice(p.as_bytes()))
                .collect(),
        }
    }

    /// A config with synthetic passwords whose upstream (127.0.0.1:9) has nothing listening.
    pub fn config() -> Config {
        let toml = r#"
            listen = "127.0.0.1:6390"
            default_user = "analyst"
            policy_file = "policy.toml"
            [upstream]
            addr = "127.0.0.1:9"
            [[users]]
            name = "admin"
            role = "admin"
            password_env = "A"
            [[users]]
            name = "analyst"
            role = "analyst"
            password_env = "B"
        "#;
        Config::from_toml_str(toml, |k| match k {
            "A" => Some("synthetic-admin".into()),
            "B" => Some("synthetic-analyst".into()),
            _ => None,
        })
        .unwrap()
    }

    /// Shared state whose upstream is never reached by these tests (validation fails
    /// first, or the command is handled locally). Every key is `allow`.
    pub fn shared() -> Shared {
        shared_with(Policy::allow_all())
    }

    /// Like [`shared`], with a policy parsed from `toml`.
    pub fn shared_with_policy(toml: &str) -> Shared {
        shared_with(Policy::from_toml_str(toml).unwrap())
    }

    /// Like [`shared`], with `policy` and a keystore in a temporary directory (kept alive
    /// by the returned `TempDir`) under a new random master key.
    pub fn shared_with_keystore(policy: Policy) -> (tempfile::TempDir, Shared) {
        let dir = tempfile::tempdir().unwrap();
        let master = crate::crypto::MasterKey::generate().unwrap();
        let keystore = Keystore::open(&dir.path().join("ks.redb"), master, 100).unwrap();
        let mut shared = shared_with(policy);
        shared.keystore = Some(Arc::new(keystore));
        (dir, shared)
    }

    fn shared_with(policy: Policy) -> Shared {
        let cfg = config();
        Shared {
            auth: Authenticator::new(&cfg),
            upstream: Upstream::new(&cfg.upstream),
            policy,
            detector: Arc::new(Detector::new().unwrap()),
            keystore: None,
            stats: scan::Stats::default(),
        }
    }

    pub fn error_text(outcome: Outcome) -> String {
        match outcome {
            Outcome::Reply(BytesFrame::Error(e)) => e.to_string(),
            other => panic!("expected an error reply, got {other:?}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use crate::config::Role;

    fn authed() -> SessionState {
        SessionState {
            user: Some(AuthedUser {
                name: "admin".into(),
                role: Role::Admin,
            }),
        }
    }

    async fn run(state: &mut SessionState, parts: &[&str]) -> Outcome {
        dispatch(state, &shared(), cmd(parts)).await
    }

    // ---- Command::from_frame ----

    #[test]
    fn from_frame_uppercases_name_and_keeps_args() {
        let frame = BytesFrame::Array(vec![
            BytesFrame::BulkString(Bytes::from_static(b"get")),
            BytesFrame::BulkString(Bytes::from_static(b"Key")),
        ]);
        assert_eq!(Command::from_frame(frame).unwrap(), cmd(&["GET", "Key"]));
    }

    #[test]
    fn from_frame_rejects_non_array() {
        let frame = BytesFrame::SimpleString(Bytes::from_static(b"PING"));
        assert!(matches!(
            Command::from_frame(frame),
            Err(ReplyError::Protocol(_))
        ));
    }

    #[test]
    fn from_frame_rejects_non_bulk_element() {
        let frame = BytesFrame::Array(vec![
            BytesFrame::BulkString(Bytes::from_static(b"GET")),
            BytesFrame::Integer(1),
        ]);
        assert!(matches!(
            Command::from_frame(frame),
            Err(ReplyError::Protocol(_))
        ));
    }

    #[test]
    fn from_frame_rejects_empty_array() {
        assert!(matches!(
            Command::from_frame(BytesFrame::Array(vec![])),
            Err(ReplyError::Protocol(_))
        ));
    }

    #[test]
    fn to_frame_round_trips() {
        let c = cmd(&["SET", "k", "v", "EX", "10"]);
        assert_eq!(Command::from_frame(c.to_frame()).unwrap(), c);
    }

    // ---- auth gate ----

    #[tokio::test]
    async fn commands_before_auth_get_noauth() {
        for parts in [&["GET", "k"][..], &["PING"], &["CLIENT", "SETNAME", "x"]] {
            let mut state = SessionState::default();
            let text = error_text(run(&mut state, parts).await);
            assert_eq!(text, "NOAUTH Authentication required.");
        }
    }

    #[tokio::test]
    async fn unknown_command_before_auth_gets_noauth_not_unsupported() {
        let mut state = SessionState::default();
        let text = error_text(run(&mut state, &["FLUSHALL"]).await);
        assert_eq!(text, "NOAUTH Authentication required.");
    }

    #[tokio::test]
    async fn quit_is_allowed_before_auth() {
        let mut state = SessionState::default();
        assert_eq!(run(&mut state, &["QUIT"]).await, Outcome::Close(ok()));
    }

    #[tokio::test]
    async fn hello_gets_noproto_before_and_after_auth() {
        let mut state = SessionState::default();
        let text = error_text(run(&mut state, &["HELLO", "3"]).await);
        assert_eq!(text, "NOPROTO unsupported protocol version");
        let text = error_text(run(&mut authed(), &["HELLO", "3"]).await);
        assert_eq!(text, "NOPROTO unsupported protocol version");
    }

    // ---- AUTH ----

    #[tokio::test]
    async fn auth_with_password_only_logs_in_default_user() {
        let mut state = SessionState::default();
        assert_eq!(
            run(&mut state, &["AUTH", "synthetic-analyst"]).await,
            Outcome::Reply(ok())
        );
        assert_eq!(state.user.unwrap().role, Role::Analyst);
    }

    #[tokio::test]
    async fn auth_with_username_logs_in_that_user() {
        let mut state = SessionState::default();
        let out = run(&mut state, &["auth", "admin", "synthetic-admin"]).await;
        assert_eq!(out, Outcome::Reply(ok()));
        assert_eq!(state.user.unwrap().role, Role::Admin);
    }

    #[tokio::test]
    async fn wrong_password_and_unknown_user_get_the_same_error() {
        let wrongpass = "WRONGPASS invalid username-password pair or user is disabled.";
        let mut state = SessionState::default();
        assert_eq!(
            error_text(run(&mut state, &["AUTH", "admin", "nope"]).await),
            wrongpass
        );
        assert_eq!(
            error_text(run(&mut state, &["AUTH", "root", "nope"]).await),
            wrongpass
        );
        assert!(state.user.is_none());
    }

    #[tokio::test]
    async fn failed_reauth_keeps_existing_login() {
        let mut state = authed();
        let _ = run(&mut state, &["AUTH", "analyst", "nope"]).await;
        assert_eq!(state.user.unwrap().name, "admin");
    }

    #[tokio::test]
    async fn auth_arity_uses_redis_message() {
        // redis-rs looks for this exact text to retry AUTH without a username.
        let mut state = SessionState::default();
        assert_eq!(
            error_text(run(&mut state, &["AUTH"]).await),
            "ERR wrong number of arguments for 'auth' command"
        );
    }

    // ---- allowlist and local commands ----

    #[tokio::test]
    async fn unsupported_command_after_auth() {
        let text = error_text(run(&mut authed(), &["flushall"]).await);
        assert_eq!(text, "ERR command 'FLUSHALL' is not supported by PQ-Vault");
    }

    #[tokio::test]
    async fn pqv_forget_is_handled_locally_whatever_its_case() {
        // The test upstream is unreachable: a forwarded command would get
        // "upstream unavailable". This proxy has no keystore, so FORGET answers itself.
        let text = error_text(run(&mut authed(), &["pqv.forget", "42"]).await);
        assert_eq!(text, "ERR encryption is not configured");
        let text = error_text(run(&mut SessionState::default(), &["PQV.FORGET", "42"]).await);
        assert_eq!(text, "NOAUTH Authentication required.");
    }

    #[tokio::test]
    async fn unsupported_command_name_is_sanitised() {
        let text = error_text(run(&mut authed(), &["BAD\r\n+OK"]).await);
        assert_eq!(text, "ERR command 'BAD??+OK' is not supported by PQ-Vault");
    }

    #[tokio::test]
    async fn ping_replies_locally() {
        let pong = BytesFrame::SimpleString(Bytes::from_static(b"PONG"));
        assert_eq!(run(&mut authed(), &["PING"]).await, Outcome::Reply(pong));
        let echo = BytesFrame::BulkString(Bytes::from_static(b"hi"));
        assert_eq!(
            run(&mut authed(), &["PING", "hi"]).await,
            Outcome::Reply(echo)
        );
    }

    #[tokio::test]
    async fn client_setinfo_and_setname_reply_ok_locally() {
        let out = run(
            &mut authed(),
            &["CLIENT", "SETINFO", "LIB-NAME", "redis-rs"],
        )
        .await;
        assert_eq!(out, Outcome::Reply(ok()));
        let out = run(&mut authed(), &["client", "setname", "app-1"]).await;
        assert_eq!(out, Outcome::Reply(ok()));
    }

    #[tokio::test]
    async fn other_client_subcommands_are_unsupported() {
        let text = error_text(run(&mut authed(), &["CLIENT", "KILL", "x"]).await);
        assert_eq!(
            text,
            "ERR command 'CLIENT KILL' is not supported by PQ-Vault"
        );
    }

    #[tokio::test]
    async fn unreachable_upstream_gives_upstream_unavailable() {
        // shared() points at 127.0.0.1:9, where nothing listens.
        let text = error_text(run(&mut authed(), &["GET", "k"]).await);
        assert_eq!(text, "ERR upstream unavailable");
    }

    #[test]
    fn parse_int_accepts_integers_only() {
        assert_eq!(parse_int(b"42"), Ok(42));
        assert_eq!(parse_int(b"-1"), Ok(-1));
        assert_eq!(parse_int(b"4x"), Err(ReplyError::NotAnInteger));
        assert_eq!(parse_int(b""), Err(ReplyError::NotAnInteger));
    }
}
