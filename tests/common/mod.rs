//! Test harness: start the proxy in-process, a fake upstream, and a raw RESP client.
//!
//! All passwords and values here are synthetic.

// Each test binary uses a different subset of these helpers.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use pq_vault::config::Config;
use pq_vault::detect::Detector;
use pq_vault::policy::Policy;
use pq_vault::server;
use redis_protocol::codec::Resp2;
use redis_protocol::resp2::types::BytesFrame;
use tokio::net::{TcpListener, TcpStream};
use tokio_util::codec::Framed;
use tokio_util::sync::CancellationToken;

pub const ADMIN_PASSWORD: &str = "synthetic-admin-pw";
pub const ANALYST_PASSWORD: &str = "synthetic-analyst-pw";

/// Build a config in code; passwords come from a closure, never from real env vars.
pub fn config(upstream: SocketAddr, max_frame_bytes: usize) -> Config {
    let toml = format!(
        r#"
        listen = "127.0.0.1:0"
        max_frame_bytes = {max_frame_bytes}
        default_user = "analyst"
        policy_file = "unused-in-tests.toml"

        [upstream]
        addr = "{upstream}"
        pool_size = 8
        connect_timeout_ms = 1000
        request_timeout_ms = 2000

        [[users]]
        name = "admin"
        role = "admin"
        password_env = "ADMIN"

        [[users]]
        name = "analyst"
        role = "analyst"
        password_env = "ANALYST"
        "#
    );
    Config::from_toml_str(&toml, |var| match var {
        "ADMIN" => Some(ADMIN_PASSWORD.to_string()),
        "ANALYST" => Some(ANALYST_PASSWORD.to_string()),
        _ => None,
    })
    .expect("test config is valid")
}

/// Start the proxy on a random local port, with every key `allow`, and return its address.
pub async fn start_proxy(config: Config) -> SocketAddr {
    start_proxy_with(config, Policy::allow_all()).await
}

/// Start the proxy with the given policy.
pub async fn start_proxy_with(config: Config, policy: Policy) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let detector = Detector::new().unwrap();
    // The token is never cancelled: the proxy lives until the test's runtime ends.
    tokio::spawn(server::run(
        listener,
        config,
        policy,
        detector,
        CancellationToken::new(),
    ));
    addr
}

/// An address where nothing is listening.
pub async fn closed_port() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
}

/// A tiny RESP server standing in for blobasaur. It records every command it
/// receives, replies `GET key` with the key itself (so tests can check ordering)
/// and replies `+OK` to everything else.
pub struct FakeUpstream {
    pub addr: SocketAddr,
    received: Arc<Mutex<Vec<Vec<String>>>>,
}

impl FakeUpstream {
    pub async fn start() -> FakeUpstream {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let log = received.clone();
        tokio::spawn(async move {
            loop {
                let (sock, _) = listener.accept().await.unwrap();
                let log = log.clone();
                tokio::spawn(async move {
                    let mut conn = Framed::new(sock, Resp2::default());
                    while let Some(Ok(frame)) = conn.next().await {
                        let parts = to_strings(&frame);
                        let reply = match parts.as_slice() {
                            [get, key] if get == "GET" => bulk(key),
                            _ => simple("OK"),
                        };
                        log.lock().unwrap().push(parts);
                        if conn.send(reply).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        FakeUpstream { addr, received }
    }

    /// Every command received so far, as strings.
    pub fn received(&self) -> Vec<Vec<String>> {
        self.received.lock().unwrap().clone()
    }
}

fn to_strings(frame: &BytesFrame) -> Vec<String> {
    match frame {
        BytesFrame::Array(items) => items
            .iter()
            .map(|i| match i {
                BytesFrame::BulkString(b) => String::from_utf8_lossy(b).into_owned(),
                other => format!("{other:?}"),
            })
            .collect(),
        other => vec![format!("{other:?}")],
    }
}

pub fn simple(s: &str) -> BytesFrame {
    BytesFrame::SimpleString(Bytes::copy_from_slice(s.as_bytes()))
}

pub fn bulk(s: &str) -> BytesFrame {
    BytesFrame::BulkString(Bytes::copy_from_slice(s.as_bytes()))
}

pub fn error(s: &str) -> BytesFrame {
    BytesFrame::Error(s.to_string().into())
}

pub fn command(parts: &[&[u8]]) -> BytesFrame {
    BytesFrame::Array(
        parts
            .iter()
            .map(|p| BytesFrame::BulkString(Bytes::copy_from_slice(p)))
            .collect(),
    )
}

/// A raw RESP client, for checking exact replies.
pub struct Client(pub Framed<TcpStream, Resp2>);

impl Client {
    pub async fn connect(addr: SocketAddr) -> Client {
        Client(Framed::new(
            TcpStream::connect(addr).await.unwrap(),
            Resp2::default(),
        ))
    }

    /// Connect and log in as `admin`.
    pub async fn admin(addr: SocketAddr) -> Client {
        let mut c = Client::connect(addr).await;
        assert_eq!(
            c.call(&["AUTH", "admin", ADMIN_PASSWORD]).await,
            simple("OK")
        );
        c
    }

    pub async fn call(&mut self, parts: &[&str]) -> BytesFrame {
        let parts: Vec<&[u8]> = parts.iter().map(|p| p.as_bytes()).collect();
        self.0.send(command(&parts)).await.unwrap();
        self.recv().await.expect("connection closed unexpectedly")
    }

    /// Next reply, or `None` once the proxy has closed the connection.
    pub async fn recv(&mut self) -> Option<BytesFrame> {
        match self.0.next().await {
            Some(Ok(frame)) => Some(frame),
            Some(Err(_)) | None => None,
        }
    }
}
