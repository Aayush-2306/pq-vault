//! One client connection: read a frame, handle it, write the reply, repeat.
//!
//! Commands are handled strictly one at a time. If a client pipelines, the extra
//! frames wait in the read buffer and their replies go out in the same order, so
//! pipelining works without tracking in-flight requests.

use std::net::SocketAddr;
use std::sync::Arc;

use futures_util::{SinkExt, StreamExt};
use redis_protocol::error::{RedisProtocolError, RedisProtocolErrorKind};
use tokio::net::TcpStream;
use tokio_util::codec::Framed;
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, debug, info_span};

use crate::codec::LimitedResp2;
use crate::commands::{self, Command, Outcome, SessionState, Shared};
use crate::error::ReplyError;

/// Serve one client until it disconnects, sends QUIT, breaks the protocol, or the
/// proxy shuts down.
pub async fn run(
    stream: TcpStream,
    peer: SocketAddr,
    shared: Arc<Shared>,
    max_frame_bytes: usize,
    shutdown: CancellationToken,
) {
    // `user` is filled in after a successful AUTH, so every later log line carries it.
    let span = info_span!("session", %peer, user = tracing::field::Empty);
    async move {
        debug!("connected");
        match serve(stream, &shared, max_frame_bytes, &shutdown).await {
            Ok(()) => debug!("disconnected"),
            Err(e) => debug!(error = %e, "disconnected with error"),
        }
    }
    .instrument(span)
    .await
}

async fn serve(
    stream: TcpStream,
    shared: &Shared,
    max_frame_bytes: usize,
    shutdown: &CancellationToken,
) -> Result<(), RedisProtocolError> {
    stream.set_nodelay(true)?;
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
        let handle = tokio::spawn(run(server_side, peer, Arc::new(shared()), 1024, shutdown));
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
