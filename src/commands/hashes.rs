//! Hash commands: HSET HGET HDEL.
//!
//! blobasaur treats the hash key as a namespace and takes one field per call, so
//! `HSET key field value` has exactly three arguments.
//!
//! HSET's value goes through [`scan::protect`](super::scan::protect), HGET's reply through
//! [`scan::reveal`](super::scan::reveal). Policy rules match the hash key (the namespace,
//! `args[0]`); the field name is not scanned.

use redis_protocol::resp2::types::BytesFrame;

use super::scan::{self, Slot};
use super::{Command, Shared, forward};
use crate::config::Role;
use crate::error::ReplyError;

pub async fn handle(cmd: &Command, role: Role, shared: &Shared) -> Result<BytesFrame, ReplyError> {
    validate(cmd)?;
    match cmd.name.as_str() {
        "HSET" => {
            let protected = scan::protect(cmd, Slot::HashField, shared).await?;
            forward(&protected, &shared.upstream).await
        }
        "HGET" => {
            let reply = forward(cmd, &shared.upstream).await?;
            scan::reveal(cmd, Slot::HashField, role, reply, shared).await
        }
        _ => forward(cmd, &shared.upstream).await,
    }
}

fn validate(cmd: &Command) -> Result<(), ReplyError> {
    match cmd.name.as_str() {
        "HSET" => cmd.expect_args(3, "hset"),
        "HGET" => cmd.expect_args(2, "hget"),
        "HDEL" => cmd.expect_args(2, "hdel"),
        _ => Err(ReplyError::unsupported(&cmd.name)),
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::cmd;
    use super::*;

    #[test]
    fn valid_hash_commands() {
        assert_eq!(
            validate(&cmd(&["HSET", "user:1", "email", "value-1"])),
            Ok(())
        );
        assert_eq!(validate(&cmd(&["HGET", "user:1", "email"])), Ok(()));
        assert_eq!(validate(&cmd(&["HDEL", "user:1", "email"])), Ok(()));
    }

    #[test]
    fn hset_takes_exactly_one_field() {
        assert_eq!(
            validate(&cmd(&["HSET", "h", "f1", "v1", "f2", "v2"])),
            Err(ReplyError::WrongArity("hset"))
        );
        assert_eq!(
            validate(&cmd(&["HSET", "h", "f"])),
            Err(ReplyError::WrongArity("hset"))
        );
    }

    #[test]
    fn hget_and_hdel_arity() {
        assert_eq!(
            validate(&cmd(&["HGET", "h"])),
            Err(ReplyError::WrongArity("hget"))
        );
        assert_eq!(
            validate(&cmd(&["HDEL", "h", "f", "g"])),
            Err(ReplyError::WrongArity("hdel"))
        );
    }
}
