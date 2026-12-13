//! String commands: SET GET DEL EXISTS TTL EXPIRE.
//!
//! Every command is validated, then forwarded. SET's value first goes through
//! [`scan::protect`](super::scan::protect) (key = `args[0]`, value = `args[1]`). GET's reply
//! goes through [`scan::reveal`](super::scan::reveal) for the session's role.

use redis_protocol::resp2::types::BytesFrame;

use super::scan::{self, Slot};
use super::{Command, Shared, forward, parse_int};
use crate::config::Role;
use crate::error::ReplyError;

pub async fn handle(cmd: &Command, role: Role, shared: &Shared) -> Result<BytesFrame, ReplyError> {
    validate(cmd)?;
    match cmd.name.as_str() {
        "SET" => {
            let protected = scan::protect(cmd, Slot::String, shared).await?;
            forward(&protected, &shared.upstream).await
        }
        "GET" => {
            let reply = forward(cmd, &shared.upstream).await?;
            scan::reveal(cmd, Slot::String, role, reply, shared).await
        }
        _ => forward(cmd, &shared.upstream).await,
    }
}

fn validate(cmd: &Command) -> Result<(), ReplyError> {
    match cmd.name.as_str() {
        "SET" => validate_set(cmd),
        "GET" => cmd.expect_args(1, "get"),
        "TTL" => cmd.expect_args(1, "ttl"),
        // blobasaur supports a single key for EXISTS.
        "EXISTS" => cmd.expect_args(1, "exists"),
        "DEL" if cmd.args.is_empty() => Err(ReplyError::WrongArity("del")),
        "DEL" => Ok(()),
        "EXPIRE" => {
            cmd.expect_args(2, "expire")?;
            parse_int(&cmd.args[1]).map(|_| ())
        }
        _ => Err(ReplyError::unsupported(&cmd.name)),
    }
}

/// `SET key value [EX seconds | PX milliseconds]`.
///
/// blobasaur also rejects NX/XX/GET/KEEPTTL and zero TTLs; we reject them here with
/// Redis's own messages so the client gets a clear answer without a round trip.
fn validate_set(cmd: &Command) -> Result<(), ReplyError> {
    if cmd.args.len() < 2 {
        return Err(ReplyError::WrongArity("set"));
    }
    let mut options = cmd.args[2..].iter();
    let mut seen_ttl = false;
    while let Some(option) = options.next() {
        let option = option.to_ascii_uppercase();
        if option != b"EX" && option != b"PX" {
            return Err(ReplyError::Syntax);
        }
        if seen_ttl {
            return Err(ReplyError::Syntax);
        }
        seen_ttl = true;
        let value = options.next().ok_or(ReplyError::Syntax)?;
        if parse_int(value)? <= 0 {
            return Err(ReplyError::InvalidExpire("set"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::test_support::cmd;
    use super::*;

    fn check(parts: &[&str]) -> Result<(), ReplyError> {
        validate(&cmd(parts))
    }

    #[test]
    fn set_plain_and_with_ttl_is_valid() {
        assert_eq!(check(&["SET", "k", "v"]), Ok(()));
        assert_eq!(check(&["SET", "k", "v", "EX", "10"]), Ok(()));
        assert_eq!(check(&["SET", "k", "v", "px", "1500"]), Ok(()));
    }

    #[test]
    fn set_arity() {
        assert_eq!(check(&["SET", "k"]), Err(ReplyError::WrongArity("set")));
    }

    #[test]
    fn set_ex_without_value_is_syntax_error() {
        assert_eq!(check(&["SET", "k", "v", "EX"]), Err(ReplyError::Syntax));
    }

    #[test]
    fn set_ex_non_integer() {
        assert_eq!(
            check(&["SET", "k", "v", "EX", "abc"]),
            Err(ReplyError::NotAnInteger)
        );
    }

    #[test]
    fn set_ex_zero_or_negative_is_invalid_expire() {
        assert_eq!(
            check(&["SET", "k", "v", "EX", "0"]),
            Err(ReplyError::InvalidExpire("set"))
        );
        assert_eq!(
            check(&["SET", "k", "v", "PX", "-5"]),
            Err(ReplyError::InvalidExpire("set"))
        );
    }

    #[test]
    fn set_unsupported_options_are_syntax_errors() {
        for opt in ["NX", "XX", "GET", "KEEPTTL"] {
            assert_eq!(
                check(&["SET", "k", "v", opt]),
                Err(ReplyError::Syntax),
                "{opt}"
            );
        }
    }

    #[test]
    fn set_duplicate_ttl_is_syntax_error() {
        assert_eq!(
            check(&["SET", "k", "v", "EX", "10", "PX", "100"]),
            Err(ReplyError::Syntax)
        );
    }

    #[test]
    fn single_key_commands_need_exactly_one_arg() {
        for (name, lower) in [("GET", "get"), ("TTL", "ttl"), ("EXISTS", "exists")] {
            assert_eq!(check(&[name, "k"]), Ok(()));
            assert_eq!(check(&[name]), Err(ReplyError::WrongArity(lower)));
            assert_eq!(check(&[name, "a", "b"]), Err(ReplyError::WrongArity(lower)));
        }
    }

    #[test]
    fn del_takes_one_or_more_keys() {
        assert_eq!(check(&["DEL", "a"]), Ok(()));
        assert_eq!(check(&["DEL", "a", "b", "c"]), Ok(()));
        assert_eq!(check(&["DEL"]), Err(ReplyError::WrongArity("del")));
    }

    #[test]
    fn expire_needs_key_and_integer() {
        assert_eq!(check(&["EXPIRE", "k", "60"]), Ok(()));
        assert_eq!(
            check(&["EXPIRE", "k"]),
            Err(ReplyError::WrongArity("expire"))
        );
        assert_eq!(
            check(&["EXPIRE", "k", "soon"]),
            Err(ReplyError::NotAnInteger)
        );
    }
}
