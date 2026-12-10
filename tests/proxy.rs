//! End-to-end proxy behaviour against a fake upstream. Runs everywhere, no Docker needed.

mod common;

use common::*;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_util::codec::FramedRead;

const ONE_MIB: usize = 1024 * 1024;

const NOAUTH: &str = "NOAUTH Authentication required.";
const WRONGPASS: &str = "WRONGPASS invalid username-password pair or user is disabled.";

#[tokio::test]
async fn commands_before_auth_get_noauth_and_are_not_forwarded() {
    let fake = FakeUpstream::start().await;
    let proxy = start_proxy(config(fake.addr, ONE_MIB)).await;
    let mut c = Client::connect(proxy).await;

    assert_eq!(c.call(&["GET", "k"]).await, error(NOAUTH));
    assert_eq!(c.call(&["SET", "k", "v"]).await, error(NOAUTH));
    // Unknown commands also get NOAUTH, so nothing is revealed before login.
    assert_eq!(c.call(&["FLUSHALL"]).await, error(NOAUTH));
    assert!(fake.received().is_empty());
}

#[tokio::test]
async fn auth_with_password_only_uses_default_user() {
    let fake = FakeUpstream::start().await;
    let proxy = start_proxy(config(fake.addr, ONE_MIB)).await;
    let mut c = Client::connect(proxy).await;

    assert_eq!(c.call(&["AUTH", ANALYST_PASSWORD]).await, simple("OK"));
    assert_eq!(c.call(&["GET", "k"]).await, bulk("k"));
}

#[tokio::test]
async fn auth_with_username_and_password() {
    let fake = FakeUpstream::start().await;
    let proxy = start_proxy(config(fake.addr, ONE_MIB)).await;
    let mut c = Client::connect(proxy).await;

    assert_eq!(
        c.call(&["AUTH", "admin", ADMIN_PASSWORD]).await,
        simple("OK")
    );
    assert_eq!(c.call(&["PING"]).await, simple("PONG"));
}

#[tokio::test]
async fn wrong_password_and_unknown_user_look_the_same() {
    let fake = FakeUpstream::start().await;
    let proxy = start_proxy(config(fake.addr, ONE_MIB)).await;
    let mut c = Client::connect(proxy).await;

    assert_eq!(c.call(&["AUTH", "admin", "wrong"]).await, error(WRONGPASS));
    assert_eq!(c.call(&["AUTH", "nobody", "wrong"]).await, error(WRONGPASS));
    assert_eq!(c.call(&["AUTH", "wrong"]).await, error(WRONGPASS));
    assert_eq!(c.call(&["GET", "k"]).await, error(NOAUTH));
}

#[tokio::test]
async fn unsupported_commands_are_rejected_and_never_forwarded() {
    let fake = FakeUpstream::start().await;
    let proxy = start_proxy(config(fake.addr, ONE_MIB)).await;
    let mut c = Client::admin(proxy).await;

    assert_eq!(
        c.call(&["FLUSHALL"]).await,
        error("ERR command 'FLUSHALL' is not supported by PQ-Vault")
    );
    assert_eq!(
        c.call(&["config", "get", "save"]).await,
        error("ERR command 'CONFIG' is not supported by PQ-Vault")
    );
    assert!(fake.received().is_empty());

    // An allowed command after that is forwarded as normal.
    assert_eq!(c.call(&["GET", "k"]).await, bulk("k"));
    assert_eq!(fake.received(), vec![vec!["GET", "k"]]);
}

#[tokio::test]
async fn set_with_ex_reaches_upstream_exactly_as_sent() {
    let fake = FakeUpstream::start().await;
    let proxy = start_proxy(config(fake.addr, ONE_MIB)).await;
    let mut c = Client::admin(proxy).await;

    assert_eq!(
        c.call(&["set", "k", "value-1", "EX", "10"]).await,
        simple("OK")
    );
    assert_eq!(
        fake.received(),
        vec![vec!["SET", "k", "value-1", "EX", "10"]]
    );
}

#[tokio::test]
async fn invalid_arguments_are_rejected_before_forwarding() {
    let fake = FakeUpstream::start().await;
    let proxy = start_proxy(config(fake.addr, ONE_MIB)).await;
    let mut c = Client::admin(proxy).await;

    assert_eq!(
        c.call(&["GET"]).await,
        error("ERR wrong number of arguments for 'get' command")
    );
    assert_eq!(
        c.call(&["SET", "k", "v", "NX"]).await,
        error("ERR syntax error")
    );
    assert!(fake.received().is_empty());
}

#[tokio::test]
async fn client_setinfo_is_answered_locally_and_hello_gets_noproto() {
    let fake = FakeUpstream::start().await;
    let proxy = start_proxy(config(fake.addr, ONE_MIB)).await;
    let mut c = Client::connect(proxy).await;

    assert_eq!(
        c.call(&["HELLO", "3"]).await,
        error("NOPROTO unsupported protocol version")
    );
    assert_eq!(c.call(&["AUTH", ANALYST_PASSWORD]).await, simple("OK"));
    assert_eq!(
        c.call(&["CLIENT", "SETINFO", "LIB-NAME", "test"]).await,
        simple("OK")
    );
    assert_eq!(c.call(&["CLIENT", "SETNAME", "app"]).await, simple("OK"));
    assert!(fake.received().is_empty());
}

#[tokio::test]
async fn pipelined_commands_are_answered_in_order() {
    let fake = FakeUpstream::start().await;
    let proxy = start_proxy(config(fake.addr, ONE_MIB)).await;

    // One write containing AUTH plus 200 GETs; the fake echoes each key back.
    let mut batch = Vec::new();
    let mut codec = redis_protocol::codec::Resp2::default();
    let mut push = |frame| {
        let mut buf = bytes::BytesMut::new();
        tokio_util::codec::Encoder::encode(&mut codec, frame, &mut buf).unwrap();
        batch.extend_from_slice(&buf);
    };
    push(command(&[b"AUTH", b"admin", ADMIN_PASSWORD.as_bytes()]));
    for i in 0..200 {
        push(command(&[b"GET", format!("key-{i}").as_bytes()]));
    }

    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&batch).await.unwrap();
    let mut c = Client(tokio_util::codec::Framed::new(
        stream,
        redis_protocol::codec::Resp2::default(),
    ));
    assert_eq!(c.recv().await, Some(simple("OK")));
    for i in 0..200 {
        assert_eq!(c.recv().await, Some(bulk(&format!("key-{i}"))));
    }
}

#[tokio::test]
async fn pipelined_batch_larger_than_max_frame_succeeds() {
    let fake = FakeUpstream::start().await;
    let proxy = start_proxy(config(fake.addr, ONE_MIB)).await;

    let value = vec![b'v'; 1000];
    let count = 1500; // ~1.5 MB in one batch, each frame ~1 KB
    let mut batch = bytes::BytesMut::new();
    let mut codec = redis_protocol::codec::Resp2::default();
    use tokio_util::codec::Encoder;
    codec
        .encode(
            command(&[b"AUTH", b"admin", ADMIN_PASSWORD.as_bytes()]),
            &mut batch,
        )
        .unwrap();
    for _ in 0..count {
        codec
            .encode(command(&[b"SET", b"k", &value]), &mut batch)
            .unwrap();
    }
    assert!(batch.len() > ONE_MIB);

    // Write from a separate task so a full socket buffer cannot deadlock the test.
    let (read_half, mut write_half) = TcpStream::connect(proxy).await.unwrap().into_split();
    let writer = tokio::spawn(async move { write_half.write_all(&batch).await });

    let mut replies = FramedRead::new(read_half, redis_protocol::codec::Resp2::default());
    use futures_util::StreamExt;
    for _ in 0..=count {
        assert_eq!(replies.next().await.unwrap().unwrap(), simple("OK"));
    }
    writer.await.unwrap().unwrap();
    assert_eq!(fake.received().len(), count);
}

#[tokio::test]
async fn oversized_request_gets_protocol_error_and_connection_closes() {
    let fake = FakeUpstream::start().await;
    let proxy = start_proxy(config(fake.addr, 1024)).await;
    let mut c = Client::admin(proxy).await;

    let big = "x".repeat(4096);
    let reply = c.call(&["SET", "k", &big]).await;
    assert_eq!(
        reply,
        error("ERR Protocol error: request larger than 1024 bytes")
    );
    assert_eq!(c.recv().await, None);
    assert!(fake.received().is_empty());
}

#[tokio::test]
async fn upstream_down_gives_clear_error_and_session_survives() {
    let proxy = start_proxy(config(closed_port().await, ONE_MIB)).await;
    let mut c = Client::admin(proxy).await;

    assert_eq!(
        c.call(&["GET", "k"]).await,
        error("ERR upstream unavailable")
    );
    assert_eq!(c.call(&["PING"]).await, simple("PONG"));
}

#[tokio::test]
async fn quit_replies_ok_and_closes() {
    let fake = FakeUpstream::start().await;
    let proxy = start_proxy(config(fake.addr, ONE_MIB)).await;
    let mut c = Client::connect(proxy).await;

    assert_eq!(c.call(&["QUIT"]).await, simple("OK"));
    assert_eq!(c.recv().await, None);
}

/// A real client library works unchanged: redis-rs pipelines AUTH and two
/// `CLIENT SETINFO` calls on connect, which the proxy must accept.
#[tokio::test]
async fn redis_crate_client_connects_and_runs_commands() {
    let fake = FakeUpstream::start().await;
    let proxy = start_proxy(config(fake.addr, ONE_MIB)).await;

    for url in [
        format!("redis://:{ANALYST_PASSWORD}@{proxy}/"),
        format!("redis://admin:{ADMIN_PASSWORD}@{proxy}/"),
    ] {
        let client = redis::Client::open(url).unwrap();
        let mut con = client.get_multiplexed_async_connection().await.unwrap();
        let _: () = redis::cmd("SET")
            .arg("k")
            .arg("value-1")
            .query_async(&mut con)
            .await
            .unwrap();
        let got: String = redis::cmd("GET")
            .arg("k")
            .query_async(&mut con)
            .await
            .unwrap();
        assert_eq!(got, "k"); // the fake echoes the key
    }
    // CLIENT SETINFO was answered by the proxy, not forwarded.
    assert!(fake.received().iter().all(|c| c[0] != "CLIENT"));
}
