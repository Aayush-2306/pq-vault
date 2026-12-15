//! TLS on the client listener, with rustls clients. No Docker needed.
//!
//! The server certificate is a fresh self-signed one per test (`tls::self_signed`), and the
//! client trusts exactly that certificate. Values are synthetic.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use futures_util::{SinkExt, StreamExt};
use pq_vault::policy::Policy;
use pq_vault::tls;
use redis_protocol::codec::Resp2;
use rustls::client::{KeyShareSelection, KeyShareSelector};
use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, HandshakeKind, NamedGroup, RootCertStore, version};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::codec::Framed;

use aws_lc_rs::kx_group::{SECP384R1, X25519, X25519MLKEM768};

struct Setup {
    proxy: SocketAddr,
    cert_pem: String,
}

/// A proxy whose listener requires TLS, in front of the fake upstream.
async fn start(require_post_quantum: bool) -> Setup {
    let fake = FakeUpstream::start().await;
    let (cert_pem, key_pem) = tls::self_signed(&["localhost", "127.0.0.1"]).unwrap();
    let server_config = tls::server_config(
        cert_pem.as_bytes(),
        key_pem.as_bytes(),
        require_post_quantum,
    )
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_config));
    let proxy = start_proxy_tls(
        config(fake.addr, 1024 * 1024),
        Policy::allow_all(),
        None,
        Some(acceptor),
    )
    .await;
    // The fake upstream lives as long as the test's runtime.
    std::mem::forget(fake);
    Setup { proxy, cert_pem }
}

/// A TLS 1.3 client trusting `cert_pem` and offering `groups`, in that order.
fn client_config(cert_pem: &str, groups: Vec<&'static dyn SupportedKxGroup>) -> ClientConfig {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(cert_pem.as_bytes()) {
        roots.add(cert.unwrap()).unwrap();
    }
    let provider = CryptoProvider {
        kx_groups: groups,
        ..aws_lc_rs::default_provider()
    };
    ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth()
}

async fn connect(
    s: &Setup,
    groups: Vec<&'static dyn SupportedKxGroup>,
    server_name: &str,
) -> std::io::Result<TlsStream<TcpStream>> {
    let connector = TlsConnector::from(Arc::new(client_config(&s.cert_pem, groups)));
    let tcp = TcpStream::connect(s.proxy).await?;
    let name = ServerName::try_from(server_name.to_string()).unwrap();
    connector.connect(name, tcp).await
}

fn group_of(stream: &TlsStream<TcpStream>) -> NamedGroup {
    stream
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .expect("handshake finished")
        .name()
}

/// The client's default groups: aws-lc-rs's, X25519MLKEM768 first.
fn default_groups() -> Vec<&'static dyn SupportedKxGroup> {
    aws_lc_rs::default_provider().kx_groups
}

#[tokio::test]
async fn default_client_negotiates_x25519mlkem768_and_commands_work_over_tls() {
    let s = start(false).await;
    let stream = connect(&s, default_groups(), "localhost").await.unwrap();
    assert_eq!(group_of(&stream), NamedGroup::X25519MLKEM768);
    assert_eq!(
        stream.get_ref().1.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );

    let mut c = Framed::new(stream, Resp2::default());
    let mut call = async |parts: &[&str]| {
        c.send(command(
            &parts.iter().map(|p| p.as_bytes()).collect::<Vec<_>>(),
        ))
        .await
        .unwrap();
        c.next().await.unwrap().unwrap()
    };
    assert_eq!(call(&["AUTH", "admin", ADMIN_PASSWORD]).await, simple("OK"));
    assert_eq!(
        call(&["SET", "greeting", "hello over tls"]).await,
        simple("OK")
    );
    assert_eq!(call(&["GET", "greeting"]).await, bulk("hello over tls"));
}

#[tokio::test]
async fn required_post_quantum_accepts_a_post_quantum_client() {
    let s = start(true).await;
    let stream = connect(&s, vec![X25519MLKEM768], "localhost")
        .await
        .unwrap();
    assert_eq!(group_of(&stream), NamedGroup::X25519MLKEM768);
}

#[tokio::test]
async fn required_post_quantum_rejects_a_classical_only_client() {
    let s = start(true).await;
    let result = connect(&s, vec![X25519], "localhost").await;
    assert!(
        result.is_err(),
        "a classical-only client must fail the handshake"
    );
}

#[tokio::test]
async fn required_post_quantum_accepts_a_client_that_lists_x25519_first() {
    let s = start(true).await;
    let stream = connect(&s, vec![X25519, X25519MLKEM768], "localhost")
        .await
        .unwrap();
    assert_eq!(group_of(&stream), NamedGroup::X25519MLKEM768);
}

/// Sends a key share for the client's first group only. (rustls's default sends one
/// post-quantum and one classical share, whatever the order, so it never needs a retry.)
#[derive(Debug)]
struct FirstGroupShareOnly;

impl KeyShareSelector for FirstGroupShareOnly {
    fn select_key_shares(
        &self,
        _hint: Option<usize>,
        _supported: &[&'static dyn SupportedKxGroup],
    ) -> KeyShareSelection {
        KeyShareSelection::new().with(0)
    }
}

#[tokio::test]
async fn required_post_quantum_asks_again_when_the_only_key_share_is_classical() {
    // The ClientHello lists X25519 then X25519MLKEM768 but carries only an X25519 key share.
    // The server needs X25519MLKEM768, which the client supports, so it sends a
    // HelloRetryRequest and the client retries with that group.
    let s = start(true).await;
    let mut config = client_config(&s.cert_pem, vec![X25519, X25519MLKEM768]);
    config.kx_selector = &FirstGroupShareOnly;
    let connector = TlsConnector::from(Arc::new(config));
    let tcp = TcpStream::connect(s.proxy).await.unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    let stream = connector.connect(name, tcp).await.unwrap();

    assert_eq!(group_of(&stream), NamedGroup::X25519MLKEM768);
    assert_eq!(
        stream.get_ref().1.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
}

#[tokio::test]
async fn without_the_requirement_a_classical_client_falls_back_to_x25519() {
    let s = start(false).await;
    let stream = connect(&s, vec![X25519], "localhost").await.unwrap();
    assert_eq!(group_of(&stream), NamedGroup::X25519);
}

#[tokio::test]
async fn a_classical_client_is_asked_for_p384_when_it_lists_it() {
    // Like OpenSSL 3.0 (redis:7's redis-cli): lists several classical groups, sends an
    // X25519 key share only. rustls ranks P-384 above X25519, so the server asks the
    // client to retry with P-384. (Post-quantum groups rank above both.)
    let s = start(false).await;
    let mut config = client_config(&s.cert_pem, vec![X25519, SECP384R1]);
    config.kx_selector = &FirstGroupShareOnly;
    let connector = TlsConnector::from(Arc::new(config));
    let tcp = TcpStream::connect(s.proxy).await.unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    let stream = connector.connect(name, tcp).await.unwrap();

    assert_eq!(group_of(&stream), NamedGroup::secp384r1);
    assert_eq!(
        stream.get_ref().1.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
}

#[tokio::test]
async fn the_certificate_verifies_for_its_ip_address() {
    let s = start(false).await;
    let stream = connect(&s, default_groups(), "127.0.0.1").await.unwrap();
    assert_eq!(group_of(&stream), NamedGroup::X25519MLKEM768);
}

#[tokio::test]
async fn a_name_not_on_the_certificate_is_rejected_by_the_client() {
    let s = start(false).await;
    assert!(connect(&s, default_groups(), "example.com").await.is_err());
}

#[tokio::test]
async fn a_plain_tcp_client_gets_no_reply_and_is_disconnected() {
    let s = start(false).await;
    let mut tcp = TcpStream::connect(s.proxy).await.unwrap();
    tcp.write_all(b"*1\r\n$4\r\nPING\r\n").await.unwrap();

    let mut received = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut received))
        .await
        .expect("the proxy closes the connection");
    // Either a clean close (possibly after a TLS alert record) or a reset.
    if read.is_ok() {
        assert!(
            !received.starts_with(b"+") && !received.starts_with(b"-"),
            "got a RESP reply: {received:?}"
        );
        assert!(!received.windows(4).any(|w| w == b"PONG"));
        assert!(!received.windows(6).any(|w| w == b"NOAUTH"));
    }
}
