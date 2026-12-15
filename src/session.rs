//! One client connection: read a frame, handle it, write the reply, repeat.
//!
//! With TLS configured, the TLS handshake comes first. It is bounded by
//! [`HANDSHAKE_TIMEOUT`] and by shutdown, and its outcome is logged: the negotiated key
//! exchange group (`kx=X25519MLKEM768` for the hybrid post-quantum exchange), TLS version,
//! cipher suite, and whether the client had to retry with another key share
//! (`handshake=FullWithHelloRetryRequest`). A client that fails the handshake (including a plain TCP client) is
//! disconnected without a reply.
//!
//! Commands are handled strictly one at a time. If a client pipelines, the extra
//! frames wait in the read buffer and their replies go out in the same order, so
//! pipelining works without tracking in-flight requests.

use std::fmt::Debug;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use redis_protocol::error::{RedisProtocolError, RedisProtocolErrorKind};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tokio_util::codec::Framed;
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, debug, info, info_span};

use crate::codec::LimitedResp2;
use crate::commands::{self, Command, Outcome, SessionState, Shared};
use crate::error::ReplyError;
use crate::tls;

/// How long a client gets to finish the TLS handshake.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Serve one client until it disconnects, sends QUIT, breaks the protocol, or the
/// proxy shuts down.
pub async fn run(
    stream: TcpStream,
    peer: SocketAddr,
    tls: Option<TlsAcceptor>,
    shared: Arc<Shared>,
    max_frame_bytes: usize,
    shutdown: CancellationToken,
) {
    // `user` is filled in after a successful AUTH, so every later log line carries it.
    let span = info_span!("session", %peer, user = tracing::field::Empty);
    async move {
        debug!("connected");
        if let Err(e) = stream.set_nodelay(true) {
            debug!(error = %e, "cannot set TCP_NODELAY; closing");
            return;
        }
        let result = match tls {
            None => serve(stream, &shared, max_frame_bytes, &shutdown).await,
            Some(acceptor) => match handshake(&acceptor, stream, &shared, &shutdown).await {
                Some(stream) => serve(stream, &shared, max_frame_bytes, &shutdown).await,
                None => return,
            },
        };
        match result {
            Ok(()) => debug!("disconnected"),
            Err(e) => debug!(error = %e, "disconnected with error"),
        }
    }
    .instrument(span)
    .await
}

/// Run the TLS handshake. `None` if it failed, timed out or the proxy is shutting down.
async fn handshake(
    acceptor: &TlsAcceptor,
    stream: TcpStream,
    shared: &Shared,
    shutdown: &CancellationToken,
) -> Option<TlsStream<TcpStream>> {
    let accepted = tokio::select! {
        _ = shutdown.cancelled() => return None,
        accepted = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)) => accepted,
    };
    match accepted {
        Ok(Ok(stream)) => {
            let (_, conn) = stream.get_ref();
            info!(
                kx = %name_or_none(tls::negotiated_group(conn)),
                version = %name_or_none(conn.protocol_version()),
                suite = %name_or_none(conn.negotiated_cipher_suite().map(|s| s.suite())),
                handshake = %name_or_none(conn.handshake_kind()),
                "TLS established"
            );
            Some(stream)
        }
        Ok(Err(e)) => {
            shared.stats.count_tls_handshake_failure();
            debug!(error = %e, "TLS handshake failed");
            None
        }
        Err(_) => {
            shared.stats.count_tls_handshake_failure();
            debug!("TLS handshake timed out after {HANDSHAKE_TIMEOUT:?}");
            None
        }
    }
}

/// rustls names (`X25519MLKEM768`, `TLSv1_3`) come from their `Debug` output.
fn name_or_none(value: Option<impl Debug>) -> String {
    value.map_or_else(|| "none".to_string(), |v| format!("{v:?}"))
}

async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    shared: &Shared,
    max_frame_bytes: usize,
    shutdown: &CancellationToken,
) -> Result<(), RedisProtocolError> {
    let mut framed = Framed::new(stream, LimitedResp2::new(max_frame_bytes));
    let mut state = SessionState::default();

    loop {
        // Shutdown is only checked between commands, so a command that has started
        // always finishes and gets its reply.
        let next = tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            next = framed.next() => next,
        };

        let frame = match next {
            None => return Ok(()), // client closed the connection
            Some(Ok(frame)) => frame,
            Some(Err(e)) => {
                // Malformed or oversized request: tell the client, then close, as Redis does.
                // (For an I/O error the send fails too, which is fine.)
                if !matches!(e.kind(), RedisProtocolErrorKind::IO(_)) {
                    let reply = ReplyError::protocol(e.details()).to_frame();
                    let _ = framed.send(reply).await;
                }
                return Err(e);
            }
        };

        let outcome = match Command::from_frame(frame) {
            Ok(cmd) => commands::dispatch(&mut state, shared, cmd).await,
            Err(e) => Outcome::Close(e.to_frame()),
        };

        match outcome {
            Outcome::Reply(reply) => framed.send(reply).await?,
            Outcome::Close(reply) => {
                framed.send(reply).await?;
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::test_support::shared;
    use redis_protocol::codec::Resp2;
    use redis_protocol::resp2::types::BytesFrame;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    /// Start one session on a real socket pair; returns the raw client stream.
    async fn start(shutdown: CancellationToken) -> (TcpStream, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server_side, peer) = listener.accept().await.unwrap();
        let handle = tokio::spawn(run(
            server_side,
            peer,
            None,
            Arc::new(shared()),
            1024,
            shutdown,
        ));
        (client, handle)
    }

    async fn expect_error_then_close(client: TcpStream, expected: &str) {
        let mut framed = Framed::new(client, Resp2::default());
        match framed.next().await {
            Some(Ok(BytesFrame::Error(e))) => assert_eq!(&*e, expected),
            other => panic!("expected an error reply, got {other:?}"),
        }
        assert!(framed.next().await.is_none(), "connection should be closed");
    }

    #[tokio::test]
    async fn non_array_frame_gets_protocol_error_and_close() {
        let (mut client, _) = start(CancellationToken::new()).await;
        client.write_all(b"+PING\r\n").await.unwrap();
        expect_error_then_close(
            client,
            "ERR Protocol error: expected an array of bulk strings",
        )
        .await;
    }

    #[tokio::test]
    async fn malformed_bytes_get_protocol_error_and_close() {
        let (mut client, _) = start(CancellationToken::new()).await;
        client.write_all(b"!garbage\r\n").await.unwrap();
        let mut framed = Framed::new(client, Resp2::default());
        match framed.next().await {
            Some(Ok(BytesFrame::Error(e))) => assert!(e.starts_with("ERR Protocol error")),
            other => panic!("expected an error reply, got {other:?}"),
        }
        assert!(framed.next().await.is_none());
    }

    #[tokio::test]
    async fn oversized_frame_gets_protocol_error_and_close() {
        let (mut client, _) = start(CancellationToken::new()).await;
        // Limit is 1024 bytes in `start`.
        client
            .write_all(b"*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$5000\r\n")
            .await
            .unwrap();
        client.write_all(&[b'x'; 2000]).await.unwrap();
        expect_error_then_close(client, "ERR Protocol error: request larger than 1024 bytes").await;
    }

    #[tokio::test]
    async fn shutdown_ends_an_idle_session() {
        let token = CancellationToken::new();
        let (_client, handle) = start(token.clone()).await;
        token.cancel();
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("session should stop after shutdown")
            .unwrap();
    }
}
