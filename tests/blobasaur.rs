//! End-to-end tests through the proxy against a real blobasaur.
//!
//! Ignored by default because they need Docker:
//!     docker compose up -d
//!     cargo test -- --ignored
//! The upstream address can be overridden with PQV_TEST_UPSTREAM (default 127.0.0.1:6379).
//! Keys are unique per test run so reruns don't see old data. Values are synthetic.

mod common;

use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use common::*;
use pq_vault::policy::Policy;
use redis::aio::MultiplexedConnection;

fn upstream() -> SocketAddr {
    std::env::var("PQV_TEST_UPSTREAM")
        .unwrap_or_else(|_| "127.0.0.1:6379".into())
        .parse()
        .expect("PQV_TEST_UPSTREAM must be ip:port")
}

/// A key prefix unique to this run.
fn unique(name: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("pqv-test:{nanos}:{name}")
}

async fn connect() -> MultiplexedConnection {
    connect_with(Policy::allow_all()).await
}

async fn connect_with(policy: Policy) -> MultiplexedConnection {
    let proxy = start_proxy_with(config(upstream(), 1024 * 1024), policy).await;
    login(proxy, "admin", ADMIN_PASSWORD).await
}

async fn login(proxy: SocketAddr, user: &str, password: &str) -> MultiplexedConnection {
    redis::Client::open(format!("redis://{user}:{password}@{proxy}/"))
        .unwrap()
        .get_multiplexed_async_connection()
        .await
        .expect("connect through proxy")
}

/// A connection straight to blobasaur, bypassing the proxy, to see what was stored.
async fn connect_direct() -> MultiplexedConnection {
    redis::Client::open(format!("redis://{}/", upstream()))
        .unwrap()
        .get_multiplexed_async_connection()
        .await
        .expect("connect to blobasaur")
}

async fn q<T: redis::FromRedisValue>(con: &mut MultiplexedConnection, cmd: &mut redis::Cmd) -> T {
    cmd.query_async(con).await.unwrap()
}

#[tokio::test]
#[ignore = "needs blobasaur: docker compose up -d"]
async fn set_get_exists_del() {
    let mut con = connect().await;
    let key = unique("string");

    let _: () = q(&mut con, redis::cmd("SET").arg(&key).arg("hello")).await;
    let got: String = q(&mut con, redis::cmd("GET").arg(&key)).await;
    assert_eq!(got, "hello");
    let exists: i64 = q(&mut con, redis::cmd("EXISTS").arg(&key)).await;
    assert_eq!(exists, 1);

    let deleted: i64 = q(&mut con, redis::cmd("DEL").arg(&key)).await;
    assert_eq!(deleted, 1);
    let got: Option<String> = q(&mut con, redis::cmd("GET").arg(&key)).await;
    assert_eq!(got, None);
    let exists: i64 = q(&mut con, redis::cmd("EXISTS").arg(&key)).await;
    assert_eq!(exists, 0);
}

#[tokio::test]
#[ignore = "needs blobasaur: docker compose up -d"]
async fn set_with_ex_then_ttl_and_expire() {
    let mut con = connect().await;
    let key = unique("ttl");

    let _: () = q(
        &mut con,
        redis::cmd("SET")
            .arg(&key)
            .arg("value-1")
            .arg("EX")
            .arg(100),
    )
    .await;
    let ttl: i64 = q(&mut con, redis::cmd("TTL").arg(&key)).await;
    assert!((1..=100).contains(&ttl), "ttl was {ttl}");

    let _: i64 = q(&mut con, redis::cmd("EXPIRE").arg(&key).arg(500)).await;
    let ttl: i64 = q(&mut con, redis::cmd("TTL").arg(&key)).await;
    assert!((101..=500).contains(&ttl), "ttl after EXPIRE was {ttl}");

    let missing: i64 = q(&mut con, redis::cmd("TTL").arg(unique("missing"))).await;
    assert_eq!(missing, -2);
}

#[tokio::test]
#[ignore = "needs blobasaur: docker compose up -d"]
async fn hset_hget_hdel() {
    let mut con = connect().await;
    // blobasaur namespaces must match [A-Za-z0-9_]+.
    let ns = unique("hash").replace([':', '-'], "_");

    let _: i64 = q(
        &mut con,
        redis::cmd("HSET").arg(&ns).arg("field").arg("value-1"),
    )
    .await;
    let got: String = q(&mut con, redis::cmd("HGET").arg(&ns).arg("field")).await;
    assert_eq!(got, "value-1");

    let _: i64 = q(&mut con, redis::cmd("HDEL").arg(&ns).arg("field")).await;
    let got: Option<String> = q(&mut con, redis::cmd("HGET").arg(&ns).arg("field")).await;
    assert_eq!(got, None);
}

#[tokio::test]
#[ignore = "needs blobasaur: docker compose up -d"]
async fn unsupported_command_is_rejected_by_the_proxy() {
    let mut con = connect().await;
    let err = redis::cmd("FLUSHALL")
        .query_async::<()>(&mut con)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("not supported by PQ-Vault"),
        "{err}"
    );
}

#[tokio::test]
#[ignore = "needs blobasaur: docker compose up -d"]
async fn redacted_values_are_what_blobasaur_stores() {
    let policy = Policy::from_toml_str(
        r#"
        default_action = "allow"
        [[rules]]
        prefix = "pqv-test:"
        action = "redact"
        [[rules]]
        prefix = "pqv_test_"
        action = "redact"
        "#,
    )
    .unwrap();
    let mut con = connect_with(policy).await;
    let mut direct = connect_direct().await;
    // Synthetic: a made-up number and the reserved example.com domain.
    let value = "call 98765 43210 or mail test.user@example.com";
    let redacted = "call <PHONE_IN> or mail <EMAIL>";

    let key = unique("redact");
    let _: () = q(&mut con, redis::cmd("SET").arg(&key).arg(value)).await;
    let got: String = q(&mut con, redis::cmd("GET").arg(&key)).await;
    assert_eq!(got, redacted);
    let stored: String = q(&mut direct, redis::cmd("GET").arg(&key)).await;
    assert_eq!(stored, redacted, "blobasaur holds only the redacted value");

    let ns = unique("redact").replace([':', '-'], "_");
    let _: i64 = q(&mut con, redis::cmd("HSET").arg(&ns).arg("note").arg(value)).await;
    let stored: String = q(&mut direct, redis::cmd("HGET").arg(&ns).arg("note")).await;
    assert_eq!(stored, redacted);

    let _: i64 = q(&mut con, redis::cmd("DEL").arg(&key)).await;
    let _: i64 = q(&mut con, redis::cmd("HDEL").arg(&ns).arg("note")).await;
}

#[tokio::test]
#[ignore = "needs blobasaur: docker compose up -d"]
async fn encrypted_values_are_unreadable_in_blobasaur_and_readable_by_role() {
    let policy = Policy::from_toml_str(
        r#"
        default_action = "allow"
        [[rules]]
        prefix = "pqv-test:"
        action = "encrypt"
        subject_from = "pqv-test:{id}:"
        [[rules]]
        prefix = "pqv_test_"
        action = "encrypt"
        subject_from = "pqv_test_{id}"
        "#,
    )
    .unwrap();
    let (_dir, keystore) = temp_keystore();
    let proxy = start_proxy_full(config(upstream(), 1024 * 1024), policy, Some(keystore)).await;
    let mut admin = login(proxy, "admin", ADMIN_PASSWORD).await;
    let mut analyst = login(proxy, "analyst", ANALYST_PASSWORD).await;
    let mut direct = connect_direct().await;
    // Synthetic: a made-up number and the reserved example.com domain.
    let value = "hello, call 98765 43210 or mail test.user@example.com";
    let masked = "hello, call <PHONE_IN> or mail <EMAIL>";

    // The key is pqv-test:<nanos>:enc, so the subject id is the run's timestamp.
    let key = unique("enc");
    let _: () = q(&mut admin, redis::cmd("SET").arg(&key).arg(value)).await;
    let stored: Vec<u8> = q(&mut direct, redis::cmd("GET").arg(&key)).await;
    assert!(stored.starts_with(b"PQV1"));
    for word in ["hello", "98765", "test.user"] {
        let found = stored.windows(word.len()).any(|w| w == word.as_bytes());
        assert!(!found, "blobasaur holds {word:?} in the clear");
    }
    let got: String = q(&mut admin, redis::cmd("GET").arg(&key)).await;
    assert_eq!(got, value);
    let got: String = q(&mut analyst, redis::cmd("GET").arg(&key)).await;
    assert_eq!(got, masked);

    let ns = unique("enc").replace([':', '-'], "_");
    let _: i64 = q(
        &mut admin,
        redis::cmd("HSET").arg(&ns).arg("note").arg(value),
    )
    .await;
    let stored: Vec<u8> = q(&mut direct, redis::cmd("HGET").arg(&ns).arg("note")).await;
    assert!(stored.starts_with(b"PQV1"));
    let got: String = q(&mut analyst, redis::cmd("HGET").arg(&ns).arg("note")).await;
    assert_eq!(got, masked);

    let _: i64 = q(&mut admin, redis::cmd("DEL").arg(&key)).await;
    let _: i64 = q(&mut admin, redis::cmd("HDEL").arg(&ns).arg("note")).await;
}
