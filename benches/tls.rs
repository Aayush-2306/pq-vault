//! TLS 1.3 handshake cost: X25519MLKEM768 versus X25519 only.
//!
//!     cargo bench --bench tls
//!
//! A rustls client and server run in one thread and exchange records through memory
//! buffers, so this measures CPU time only (no network round trips). Each iteration is a
//! full handshake with a fresh key exchange; the client never resumes. The server's
//! certificate is a self-signed ECDSA P-256 one from `tls::self_signed`.
//!
//! Before timing, one handshake per case prints the bytes sent in each direction. The
//! server sends no session tickets here, so the counts are the handshake alone.

use std::hint::black_box;
use std::sync::Arc;

use criterion::{Criterion, criterion_group, criterion_main};
use pq_vault::tls;
use rustls::client::Resumption;
use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, Connection, NamedGroup, RootCertStore, ServerConfig,
    ServerConnection, version,
};

use aws_lc_rs::kx_group::{X25519, X25519MLKEM768};

fn provider(group: &'static dyn SupportedKxGroup) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: vec![group],
        ..aws_lc_rs::default_provider()
    })
}

/// A client and server that both offer only `group`.
fn configs(group: &'static dyn SupportedKxGroup) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let (cert_pem, key_pem) = tls::self_signed(&["localhost"]).unwrap();
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<_, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();

    let mut server = ServerConfig::builder_with_provider(provider(group))
        .with_protocol_versions(&[&version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs.clone(), key)
        .unwrap();
    server.send_tls13_tickets = 0;

    let mut roots = RootCertStore::empty();
    roots.add(certs[0].clone()).unwrap();
    let mut client = ClientConfig::builder_with_provider(provider(group))
        .with_protocol_versions(&[&version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.resumption = Resumption::disabled();
    (Arc::new(client), Arc::new(server))
}

/// Move every pending record from `from` to `to`. Returns the number of bytes moved.
fn transfer(from: &mut Connection, to: &mut Connection, buf: &mut Vec<u8>) -> usize {
    buf.clear();
    while from.wants_write() {
        from.write_tls(buf).unwrap();
    }
    let mut pending = &buf[..];
    while !pending.is_empty() {
        to.read_tls(&mut pending).unwrap();
        to.process_new_packets().unwrap();
    }
    buf.len()
}

/// One full handshake. Returns (client → server bytes, server → client bytes, group).
fn handshake(client: &Arc<ClientConfig>, server: &Arc<ServerConfig>) -> (usize, usize, NamedGroup) {
    let name = ServerName::try_from("localhost").unwrap();
    let mut c = Connection::Client(ClientConnection::new(client.clone(), name).unwrap());
    let mut s = Connection::Server(ServerConnection::new(server.clone()).unwrap());
    let mut buf = Vec::with_capacity(8192);
    let (mut to_server, mut to_client) = (0, 0);
    while c.is_handshaking() || s.is_handshaking() {
        to_server += transfer(&mut c, &mut s, &mut buf);
        to_client += transfer(&mut s, &mut c, &mut buf);
    }
    let group = c.negotiated_key_exchange_group().unwrap().name();
    (to_server, to_client, group)
}

fn bench_handshake(c: &mut Criterion) {
    let cases: [(&str, &'static dyn SupportedKxGroup); 2] =
        [("X25519MLKEM768", X25519MLKEM768), ("X25519", X25519)];

    let mut group = c.benchmark_group("tls13_handshake");
    for (name, kx) in cases {
        let (client, server) = configs(kx);
        let (to_server, to_client, negotiated) = handshake(&client, &server);
        assert_eq!(negotiated, kx.name());
        println!(
            "{name}: client->server {to_server} B, server->client {to_client} B, total {} B",
            to_server + to_client
        );
        group.bench_function(name, |b| {
            b.iter(|| handshake(black_box(&client), black_box(&server)))
        });
    }
    group.finish();
}

criterion_group!(benches, bench_handshake);
criterion_main!(benches);
