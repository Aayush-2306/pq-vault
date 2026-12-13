//! Encryption through the proxy, against the fake upstream. No Docker needed.
//!
//! The fake upstream stands in for blobasaur, so the tests can see exactly what would be
//! stored, and write to it directly to play an attacker with access to the store.
//! Every value here is synthetic.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use common::*;
use pq_vault::crypto::Keystore;
use pq_vault::policy::Policy;
use redis_protocol::resp2::types::BytesFrame;

const POLICY: &str = r#"
    default_action = "allow"

    [[rules]]
    prefix = "user:"
    action = "encrypt"
    subject_from = "user:{id}:"

    [[rules]]
    prefix = "user_"
    action = "encrypt"
    subject_from = "user_{id}"
"#;

const PHONE: &str = "98765 43210";
const EMAIL: &str = "test.user@example.com";
const PAN: &str = "ABCPE1234F";
/// A value with PII and with words the detector has no reason to touch.
const NOTE: &str = "hello from Asha, call 98765 43210, mail test.user@example.com, PAN ABCPE1234F";
const MASKED_NOTE: &str = "hello from Asha, call <PHONE_IN>, mail <EMAIL>, PAN <IN_PAN>";

struct Setup {
    fake: FakeUpstream,
    proxy: SocketAddr,
    keystore: Arc<Keystore>,
    _dir: tempfile::TempDir,
}

async fn start() -> Setup {
    let fake = FakeUpstream::start().await;
    let (dir, keystore) = temp_keystore();
    let policy = Policy::from_toml_str(POLICY).unwrap();
    let proxy = start_proxy_full(
        config(fake.addr, 1024 * 1024),
        policy,
        Some(keystore.clone()),
    )
    .await;
    Setup {
        fake,
        proxy,
        keystore,
        _dir: dir,
    }
}

impl Setup {
    /// What the store holds for a string key, from the commands it received.
    fn stored(&self, key: &str) -> Bytes {
        self.fake
            .received_raw()
            .into_iter()
            .rev()
            .find(|c| c[0] == "SET" && c[1] == key)
            .map(|c| c[2].clone())
            .expect("key was stored")
    }

    /// A client connected straight to the store, bypassing the proxy.
    async fn direct(&self) -> Client {
        Client::connect(self.fake.addr).await
    }
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|w| w == needle.as_bytes())
}

/// No argument the upstream ever received contains any of `words`.
fn assert_upstream_never_saw(fake: &FakeUpstream, words: &[&str]) {
    for command in fake.received_raw() {
        for arg in &command {
            for word in words {
                assert!(!contains(arg, word), "upstream received {word:?}");
            }
        }
    }
}

#[tokio::test]
async fn upstream_never_receives_pii_or_any_plain_word() {
    let s = start().await;
    let mut admin = Client::admin(s.proxy).await;
    assert_eq!(
        admin.call(&["SET", "user:42:note", NOTE]).await,
        simple("OK")
    );
    assert_eq!(
        admin.call(&["HSET", "user_42", "note", NOTE]).await,
        BytesFrame::Integer(1)
    );
    assert!(s.stored("user:42:note").starts_with(b"PQV1"));
    assert_upstream_never_saw(&s.fake, &["hello", "Asha", PHONE, EMAIL, PAN]);
}

#[tokio::test]
async fn admin_reads_the_value_and_analyst_a_masked_copy() {
    let s = start().await;
    let mut admin = Client::admin(s.proxy).await;
    let mut analyst = Client::analyst(s.proxy).await;
    admin.call(&["SET", "user:42:note", NOTE]).await;

    assert_eq!(admin.call(&["GET", "user:42:note"]).await, bulk(NOTE));
    assert_eq!(
        analyst.call(&["GET", "user:42:note"]).await,
        bulk(MASKED_NOTE)
    );
}

#[tokio::test]
async fn analyst_reads_a_value_without_pii_unchanged() {
    let s = start().await;
    let mut analyst = Client::analyst(s.proxy).await;
    assert_eq!(
        analyst.call(&["SET", "user:42:note", "hello world"]).await,
        simple("OK")
    );
    assert_eq!(
        analyst.call(&["GET", "user:42:note"]).await,
        bulk("hello world")
    );
    assert_upstream_never_saw(&s.fake, &["hello"]);
}

#[tokio::test]
async fn hset_and_hget_by_role() {
    let s = start().await;
    let mut admin = Client::admin(s.proxy).await;
    let mut analyst = Client::analyst(s.proxy).await;
    admin.call(&["HSET", "user_42", "note", NOTE]).await;

    assert_eq!(admin.call(&["HGET", "user_42", "note"]).await, bulk(NOTE));
    assert_eq!(
        analyst.call(&["HGET", "user_42", "note"]).await,
        bulk(MASKED_NOTE)
    );
    assert_eq!(
        admin.call(&["HGET", "user_42", "other"]).await,
        BytesFrame::Null
    );
}

#[tokio::test]
async fn values_with_the_envelope_prefix_are_refused() {
    let s = start().await;
    let mut admin = Client::admin(s.proxy).await;
    let refused = error("ERR value uses a reserved prefix");
    assert_eq!(
        admin.call(&["SET", "user:42:x", "PQV1 fake"]).await,
        refused
    );
    assert_eq!(admin.call(&["SET", "cache:1", "PQV1 fake"]).await, refused);
    assert_eq!(admin.call(&["HSET", "user_42", "f", "PQV1"]).await, refused);
    assert!(s.fake.received().is_empty(), "nothing was forwarded");
}

#[tokio::test]
async fn key_without_a_subject_is_refused() {
    let s = start().await;
    let mut admin = Client::admin(s.proxy).await;
    assert_eq!(
        admin.call(&["SET", "user:42", NOTE]).await,
        error("ERR key does not identify a subject")
    );
    assert!(s.fake.received().is_empty(), "nothing was forwarded");
}

#[tokio::test]
async fn tampered_envelope_fails_the_integrity_check() {
    let s = start().await;
    let mut admin = Client::admin(s.proxy).await;
    admin.call(&["SET", "user:42:note", NOTE]).await;

    let mut tampered = s.stored("user:42:note").to_vec();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    s.direct()
        .await
        .call_raw(&[b"SET", b"user:42:note", &tampered])
        .await;

    let failed = error("ERR stored value failed integrity check");
    assert_eq!(admin.call(&["GET", "user:42:note"]).await, failed);
    let mut analyst = Client::analyst(s.proxy).await;
    assert_eq!(analyst.call(&["GET", "user:42:note"]).await, failed);
}

#[tokio::test]
async fn envelope_moved_to_another_key_reveals_nothing() {
    let s = start().await;
    let mut admin = Client::admin(s.proxy).await;
    admin.call(&["SET", "user:1:note", NOTE]).await;
    admin
        .call(&["SET", "user:2:note", "subject 2 has a key now"])
        .await;
    let envelope = s.stored("user:1:note");
    let mut direct = s.direct().await;

    // Same subject, another key: the key name is in the AAD, so decryption fails.
    direct.call_raw(&[b"SET", b"user:1:other", &envelope]).await;
    assert_eq!(
        admin.call(&["GET", "user:1:other"]).await,
        error("ERR stored value failed integrity check")
    );

    // Another subject: its key has a different key id, so the envelope can't be opened
    // with it and reads as nil.
    direct.call_raw(&[b"SET", b"user:2:note", &envelope]).await;
    assert_eq!(admin.call(&["GET", "user:2:note"]).await, BytesFrame::Null);
}

#[tokio::test]
async fn deleted_subject_key_reads_as_nil_for_both_roles() {
    let s = start().await;
    let mut admin = Client::admin(s.proxy).await;
    let mut analyst = Client::analyst(s.proxy).await;
    admin.call(&["SET", "user:42:note", NOTE]).await;
    admin.call(&["HSET", "user_42", "note", NOTE]).await;
    admin.call(&["SET", "user:7:note", NOTE]).await;

    assert!(s.keystore.delete(b"42").unwrap().is_some());

    for c in [&mut admin, &mut analyst] {
        assert_eq!(c.call(&["GET", "user:42:note"]).await, BytesFrame::Null);
        assert_eq!(c.call(&["HGET", "user_42", "note"]).await, BytesFrame::Null);
    }
    // Other subjects are untouched.
    assert_eq!(admin.call(&["GET", "user:7:note"]).await, bulk(NOTE));
}

#[tokio::test]
async fn a_new_key_after_deletion_does_not_bring_old_values_back() {
    let s = start().await;
    let mut admin = Client::admin(s.proxy).await;
    admin.call(&["SET", "user:42:old", NOTE]).await;
    s.keystore.delete(b"42").unwrap();

    admin
        .call(&["SET", "user:42:new", "written after the erasure"])
        .await;
    assert_eq!(
        admin.call(&["GET", "user:42:new"]).await,
        bulk("written after the erasure")
    );
    assert_eq!(admin.call(&["GET", "user:42:old"]).await, BytesFrame::Null);
}

#[tokio::test]
async fn plaintext_stored_before_the_rule_is_masked_for_analysts() {
    let s = start().await;
    // Written straight to the store, as if before the encrypt rule existed.
    s.direct()
        .await
        .call(&["SET", "user:42:legacy", NOTE])
        .await;

    let mut analyst = Client::analyst(s.proxy).await;
    assert_eq!(
        analyst.call(&["GET", "user:42:legacy"]).await,
        bulk(MASKED_NOTE)
    );
    let mut admin = Client::admin(s.proxy).await;
    assert_eq!(admin.call(&["GET", "user:42:legacy"]).await, bulk(NOTE));
    // Keys under no rule are not masked.
    s.direct().await.call(&["SET", "cache:1", NOTE]).await;
    assert_eq!(analyst.call(&["GET", "cache:1"]).await, bulk(NOTE));
}

#[tokio::test]
async fn a_value_over_8_kib_round_trips() {
    let s = start().await;
    let mut admin = Client::admin(s.proxy).await;
    let mut analyst = Client::analyst(s.proxy).await;
    let filler = "lorem ".repeat(2000);
    let value = format!("{filler}{NOTE}");
    admin.call(&["SET", "user:42:big", &value]).await;

    assert_eq!(admin.call(&["GET", "user:42:big"]).await, bulk(&value));
    assert_eq!(
        analyst.call(&["GET", "user:42:big"]).await,
        bulk(&format!("{filler}{MASKED_NOTE}"))
    );
}
