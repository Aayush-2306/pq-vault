//! Test harness: start the proxy in-process, a fake upstream, and a raw RESP client.
//!
//! All passwords and values here are synthetic.

// Each test binary uses a different subset of these helpers.
#![allow(dead_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use pq_vault::config::Config;
use pq_vault::crypto::{Keystore, MasterKey};
use pq_vault::detect::Detector;
use pq_vault::policy::Policy;
use pq_vault::server;
use redis_protocol::codec::Resp2;
use redis_protocol::resp2::types::BytesFrame;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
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

/// Start the proxy with the given policy and no keystore.
pub async fn start_proxy_with(config: Config, policy: Policy) -> SocketAddr {
    start_proxy_full(config, policy, None).await
}

/// Start the proxy with the given policy and keystore. The test keeps its own handle on
/// the keystore, e.g. to delete a subject's key.
pub async fn start_proxy_full(
    config: Config,
    policy: Policy,
    keystore: Option<Arc<Keystore>>,
) -> SocketAddr {
    start_proxy_tls(config, policy, keystore, None).await
}

/// Like [`start_proxy_full`], with a TLS acceptor: every client must then use TLS.
pub async fn start_proxy_tls(
    config: Config,
    policy: Policy,
    keystore: Option<Arc<Keystore>>,
    tls: Option<TlsAcceptor>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let detector = Detector::new().unwrap();
    // The token is never cancelled: the proxy lives until the test's runtime ends.
    tokio::spawn(server::run(
        listener,
        config,
        policy,
        detector,
        keystore,
        tls,
        CancellationToken::new(),
    ));
    addr
}

/// A keystore in a temporary directory under a new random master key. Keep the `TempDir`
/// alive for as long as the keystore is used.
pub fn temp_keystore() -> (tempfile::TempDir, Arc<Keystore>) {
    let dir = tempfile::tempdir().unwrap();
    let master = MasterKey::generate().unwrap();
    let keystore = Keystore::open(&dir.path().join("keystore.redb"), master, 100).unwrap();
    (dir, Arc::new(keystore))
}

/// An address where nothing is listening.
pub async fn closed_port() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
}

/// A tiny RESP server standing in for blobasaur. It records every command it receives
/// and keeps an in-memory store:
/// - `SET key value ...` stores the value; `GET key` returns it, or the key itself if
///   nothing was stored (so tests can check reply ordering without setting keys).
/// - `HSET ns field value` stores the value; `HGET ns field` returns it, or a null reply.
/// - Anything else gets `+OK`.
pub struct FakeUpstream {
    pub addr: SocketAddr,
    received: Arc<Mutex<Vec<Vec<Bytes>>>>,
}

/// `(key, None)` for strings, `(namespace, Some(field))` for hash fields.
type Store = HashMap<(Bytes, Option<Bytes>), Bytes>;

impl FakeUpstream {
    pub async fn start() -> FakeUpstream {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let store = Arc::new(Mutex::new(Store::new()));
        let log = received.clone();
        tokio::spawn(async move {
            loop {
                let (sock, _) = listener.accept().await.unwrap();
                let log = log.clone();
                let store = store.clone();
                tokio::spawn(async move {
                    let mut conn = Framed::new(sock, Resp2::default());
                    while let Some(Ok(frame)) = conn.next().await {
                        let parts = to_parts(&frame);
                        let reply = respond(&mut store.lock().unwrap(), &parts);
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

    /// Every command received so far, as (lossy) strings.
    pub fn received(&self) -> Vec<Vec<String>> {
        self.received
            .lock()
            .unwrap()
            .iter()
            .map(|parts| {
                parts
                    .iter()
                    .map(|p| String::from_utf8_lossy(p).into_owned())
                    .collect()
            })
            .collect()
    }

    /// Every command received so far, as raw bytes.
    pub fn received_raw(&self) -> Vec<Vec<Bytes>> {
        self.received.lock().unwrap().clone()
    }
}

fn respond(store: &mut Store, parts: &[Bytes]) -> BytesFrame {
    let Some((name, args)) = parts.split_first() else {
        return error("ERR empty command");
    };
    match (name.as_ref(), args) {
        (b"SET", [key, value, ..]) => {
            store.insert((key.clone(), None), value.clone());
            simple("OK")
        }
        (b"GET", [key]) => {
            let value = store.get(&(key.clone(), None)).unwrap_or(key);
            BytesFrame::BulkString(value.clone())
        }
        (b"HSET", [ns, field, value]) => {
            store.insert((ns.clone(), Some(field.clone())), value.clone());
            BytesFrame::Integer(1)
        }
        (b"HGET", [ns, field]) => match store.get(&(ns.clone(), Some(field.clone()))) {
            Some(value) => BytesFrame::BulkString(value.clone()),
            None => BytesFrame::Null,
        },
        _ => simple("OK"),
    }
}

/// A command's parts as raw bytes (the proxy only ever sends arrays of bulk strings).
fn to_parts(frame: &BytesFrame) -> Vec<Bytes> {
    match frame {
        BytesFrame::Array(items) => items
            .iter()
            .map(|i| match i {
                BytesFrame::BulkString(b) => b.clone(),
                other => Bytes::from(format!("{other:?}")),
            })
            .collect(),
        other => vec![Bytes::from(format!("{other:?}"))],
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

    /// Connect and log in as `analyst`.
    pub async fn analyst(addr: SocketAddr) -> Client {
        let mut c = Client::connect(addr).await;
        assert_eq!(
            c.call(&["AUTH", "analyst", ANALYST_PASSWORD]).await,
            simple("OK")
        );
        c
    }

    pub async fn call(&mut self, parts: &[&str]) -> BytesFrame {
        let parts: Vec<&[u8]> = parts.iter().map(|p| p.as_bytes()).collect();
        self.call_raw(&parts).await
    }

    /// Like [`Client::call`], for arguments that may not be UTF-8.
    pub async fn call_raw(&mut self, parts: &[&[u8]]) -> BytesFrame {
        self.0.send(command(parts)).await.unwrap();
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
