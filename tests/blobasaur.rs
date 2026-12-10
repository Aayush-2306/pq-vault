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
    let proxy = start_proxy(config(upstream(), 1024 * 1024)).await;
    redis::Client::open(format!("redis://admin:{ADMIN_PASSWORD}@{proxy}/"))
        .unwrap()
        .get_multiplexed_async_connection()
        .await
        .expect("connect through proxy")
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
