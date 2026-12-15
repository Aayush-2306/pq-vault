//! `PQV.FORGET` through the proxy, against the fake upstream. No Docker needed.
//! Every value here is synthetic.

mod common;

use std::net::SocketAddr;

use common::*;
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

const NOTE: &str = "call 98765 43210 or mail test.user@example.com";

struct Setup {
    fake: FakeUpstream,
    proxy: SocketAddr,
    _dir: tempfile::TempDir,
}

async fn start() -> Setup {
    let fake = FakeUpstream::start().await;
    let (dir, keystore) = temp_keystore();
    let policy = Policy::from_toml_str(POLICY).unwrap();
    let proxy = start_proxy_full(config(fake.addr, 1024 * 1024), policy, Some(keystore)).await;
    Setup {
        fake,
        proxy,
        _dir: dir,
    }
}

#[tokio::test]
async fn after_forget_every_value_of_the_subject_reads_nil_for_both_roles() {
    let s = start().await;
    let mut admin = Client::admin(s.proxy).await;
    let mut analyst = Client::analyst(s.proxy).await;
    admin.call(&["SET", "user:42:note", NOTE]).await;
    admin
        .call(&["SET", "user:42:email", "test.user@example.com"])
        .await;
    admin
        .call(&["HSET", "user_42", "phone", "98765 43210"])
        .await;
    admin.call(&["SET", "user:7:note", NOTE]).await;

    assert_eq!(
        admin.call(&["PQV.FORGET", "42"]).await,
        BytesFrame::Integer(1)
    );

    for c in [&mut admin, &mut analyst] {
        assert_eq!(c.call(&["GET", "user:42:note"]).await, BytesFrame::Null);
        assert_eq!(c.call(&["GET", "user:42:email"]).await, BytesFrame::Null);
        assert_eq!(
            c.call(&["HGET", "user_42", "phone"]).await,
            BytesFrame::Null
        );
    }
    // Another subject is untouched.
    assert_eq!(admin.call(&["GET", "user:7:note"]).await, bulk(NOTE));
}

#[tokio::test]
async fn a_write_after_forget_uses_a_fresh_key_and_old_values_stay_nil() {
    let s = start().await;
    let mut admin = Client::admin(s.proxy).await;
    admin.call(&["SET", "user:42:old", NOTE]).await;
    admin.call(&["PQV.FORGET", "42"]).await;

    admin
        .call(&["SET", "user:42:new", "written after FORGET"])
        .await;
    assert_eq!(
        admin.call(&["GET", "user:42:new"]).await,
        bulk("written after FORGET")
    );
    assert_eq!(admin.call(&["GET", "user:42:old"]).await, BytesFrame::Null);
}

#[tokio::test]
async fn forget_twice_returns_one_then_zero() {
    let s = start().await;
    let mut admin = Client::admin(s.proxy).await;
    admin.call(&["SET", "user:42:note", NOTE]).await;
    assert_eq!(
        admin.call(&["PQV.FORGET", "42"]).await,
        BytesFrame::Integer(1)
    );
    assert_eq!(
        admin.call(&["PQV.FORGET", "42"]).await,
        BytesFrame::Integer(0)
    );
    // A subject that never had a key.
    assert_eq!(
        admin.call(&["pqv.forget", "nobody"]).await,
        BytesFrame::Integer(0)
    );
}

#[tokio::test]
async fn analyst_gets_noperm_and_the_subject_stays_readable() {
    let s = start().await;
    let mut admin = Client::admin(s.proxy).await;
    let mut analyst = Client::analyst(s.proxy).await;
    admin.call(&["SET", "user:42:note", NOTE]).await;

    assert_eq!(
        analyst.call(&["PQV.FORGET", "42"]).await,
        error("NOPERM this user has no permissions to run the 'pqv.forget' command")
    );
    assert_eq!(admin.call(&["GET", "user:42:note"]).await, bulk(NOTE));
}

#[tokio::test]
async fn forget_is_never_forwarded_upstream() {
    let s = start().await;
    let mut admin = Client::admin(s.proxy).await;
    let mut analyst = Client::analyst(s.proxy).await;
    admin.call(&["PQV.FORGET", "subject-id-99"]).await;
    analyst.call(&["PQV.FORGET", "subject-id-99"]).await;

    for command in s.fake.received() {
        for arg in &command {
            assert!(!arg.to_ascii_uppercase().contains("PQV"), "{command:?}");
            assert!(!arg.contains("subject-id-99"), "{command:?}");
        }
    }
}
