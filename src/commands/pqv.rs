//! `PQV.FORGET <subject_id>`: erase everything stored about one data subject.
//!
//! Every value under an `encrypt` rule is encrypted with its subject's own data key (DEK).
//! Deleting that key from the keystore makes all of the subject's envelopes unreadable at
//! once, wherever they are stored: reads return `nil` for every role from then on. This is
//! crypto-shredding; the envelopes themselves stay in blobasaur. A later write for the same
//! subject gets a new key with a new key id, so old envelopes never become readable again.
//!
//! - Admin-only. An analyst gets Redis's `NOPERM` error.
//! - Handled by the proxy against its keystore; never forwarded upstream.
//! - Returns `:1` if the subject had a key and `:0` if not, so running it twice is safe.
//! - The log records that an erasure happened (and, through the session span, which user
//!   ran it), never the subject id.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use redis_protocol::resp2::types::BytesFrame;
use tracing::info;

use super::scan::{blocking, crypto_failure};
use super::{Command, Shared};
use crate::config::Role;
use crate::error::ReplyError;

const NAME: &str = "pqv.forget";

pub async fn forget(cmd: &Command, role: Role, shared: &Shared) -> Result<BytesFrame, ReplyError> {
    if role != Role::Admin {
        return Err(ReplyError::NoPerm(NAME));
    }
    let [subject] = cmd.args.as_slice() else {
        return Err(ReplyError::WrongArity(NAME));
    };
    let keystore = shared
        .keystore
        .as_ref()
        .ok_or(ReplyError::EncryptionNotConfigured)?;

    let keystore = Arc::clone(keystore);
    let subject = subject.clone();
    // redb commits with fsync, so the delete runs on the blocking pool. It also evicts the
    // key from the DEK cache, under the keystore's shred lock.
    let deleted = blocking(&cmd.name, move || keystore.delete(&subject))
        .await?
        .map_err(|e| crypto_failure(&cmd.name, &e))?;

    let existed = deleted.is_some();
    if existed {
        shared
            .stats
            .subjects_forgotten
            .fetch_add(1, Ordering::Relaxed);
    }
    info!(existed, "subject key erased (PQV.FORGET)");
    Ok(BytesFrame::Integer(i64::from(existed)))
}

#[cfg(test)]
mod tests {
    use super::super::test_support::{cmd, shared, shared_with_keystore};
    use super::*;
    use crate::policy::Policy;

    async fn run(shared: &Shared, role: Role, parts: &[&str]) -> Result<BytesFrame, ReplyError> {
        forget(&cmd(parts), role, shared).await
    }

    #[tokio::test]
    async fn deletes_the_key_once_then_reports_nothing_to_delete() {
        let (_dir, shared) = shared_with_keystore(Policy::allow_all());
        let keystore = shared.keystore.clone().unwrap();
        keystore.get_or_create(b"42").unwrap();
        assert!(keystore.cached(b"42").is_some());

        let first = run(&shared, Role::Admin, &["PQV.FORGET", "42"]).await;
        assert_eq!(first, Ok(BytesFrame::Integer(1)));
        assert!(keystore.cached(b"42").is_none(), "evicted from the cache");
        assert!(
            keystore.get(b"42").unwrap().is_none(),
            "gone from the keystore"
        );

        let second = run(&shared, Role::Admin, &["PQV.FORGET", "42"]).await;
        assert_eq!(second, Ok(BytesFrame::Integer(0)));
        assert_eq!(shared.stats.subjects_forgotten(), 1);
    }

    #[tokio::test]
    async fn other_subjects_keep_their_keys() {
        let (_dir, shared) = shared_with_keystore(Policy::allow_all());
        let keystore = shared.keystore.clone().unwrap();
        keystore.get_or_create(b"42").unwrap();
        let other = keystore.get_or_create(b"7").unwrap().key_id;
        run(&shared, Role::Admin, &["PQV.FORGET", "42"])
            .await
            .unwrap();
        assert_eq!(keystore.get(b"7").unwrap().unwrap().key_id, other);
    }

    #[tokio::test]
    async fn analyst_gets_noperm_and_nothing_is_deleted() {
        let (_dir, shared) = shared_with_keystore(Policy::allow_all());
        let keystore = shared.keystore.clone().unwrap();
        keystore.get_or_create(b"42").unwrap();

        let reply = run(&shared, Role::Analyst, &["PQV.FORGET", "42"]).await;
        assert_eq!(reply, Err(ReplyError::NoPerm("pqv.forget")));
        assert_eq!(
            ReplyError::NoPerm("pqv.forget").to_string(),
            "NOPERM this user has no permissions to run the 'pqv.forget' command"
        );
        assert!(keystore.get(b"42").unwrap().is_some());
    }

    #[tokio::test]
    async fn takes_exactly_one_subject_id() {
        let (_dir, shared) = shared_with_keystore(Policy::allow_all());
        for parts in [&["PQV.FORGET"][..], &["PQV.FORGET", "1", "2"]] {
            let reply = run(&shared, Role::Admin, parts).await;
            assert_eq!(reply, Err(ReplyError::WrongArity("pqv.forget")));
        }
    }

    #[tokio::test]
    async fn without_a_keystore_it_says_encryption_is_not_configured() {
        let reply = run(&shared(), Role::Admin, &["PQV.FORGET", "42"]).await;
        assert_eq!(reply, Err(ReplyError::EncryptionNotConfigured));
    }
}
