//! Accept loop: one tokio task per client connection.
//!
//! With TLS configured, every connection must complete a TLS handshake; there's no
//! plaintext fallback. The handshake runs in the connection's own task (see
//! [`session::run`]), so a slow client can't hold up the accept loop.

use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{info, warn};

use crate::auth::Authenticator;
use crate::commands::Shared;
use crate::commands::scan::Stats;
use crate::config::Config;
use crate::crypto::Keystore;
use crate::detect::Detector;
use crate::policy::Policy;
use crate::session;
use crate::upstream::Upstream;

/// How long to wait for open sessions after shutdown is requested.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Serve clients on `listener` until `shutdown` is cancelled, then wait (bounded)
/// for open sessions to finish their current command.
pub async fn run(
    listener: TcpListener,
    config: Config,
    policy: Policy,
    detector: Detector,
    keystore: Option<Arc<Keystore>>,
    tls: Option<TlsAcceptor>,
    shutdown: CancellationToken,
) {
    let shared = Arc::new(Shared {
        auth: Authenticator::new(&config),
        upstream: Upstream::new(&config.upstream),
        policy,
        detector: Arc::new(detector),
        keystore,
        stats: Stats::default(),
    });
    let sessions = TaskTracker::new();

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    sessions.spawn(session::run(
                        stream,
                        peer,
                        tls.clone(),
                        shared.clone(),
                        config.max_frame_bytes,
                        shutdown.child_token(),
                    ));
                }
                Err(e) => {
                    // Usually transient (e.g. out of file handles); back off briefly.
                    warn!(error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
        }
    }

    drop(listener);
    sessions.close();
    info!(
        open_sessions = sessions.len(),
        "no longer accepting; draining sessions"
    );
    if tokio::time::timeout(DRAIN_TIMEOUT, sessions.wait())
        .await
        .is_err()
    {
        warn!("sessions still open after {DRAIN_TIMEOUT:?}; exiting anyway");
    }
    info!(
        values_redacted = shared.stats.values_redacted(),
        non_utf8_skipped = shared.stats.non_utf8_skipped(),
        blocking_scans = shared.stats.blocking_scans(),
        values_encrypted = shared.stats.values_encrypted(),
        erased_reads = shared.stats.erased_reads(),
        integrity_failures = shared.stats.integrity_failures(),
        subjects_forgotten = shared.stats.subjects_forgotten(),
        tls_handshake_failures = shared.stats.tls_handshake_failures(),
        "totals"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::test_support::config;
    use futures_util::{SinkExt, StreamExt};
    use redis_protocol::codec::{Resp2, resp2_encode_command};
    use redis_protocol::resp2::types::BytesFrame;
    use tokio::net::TcpStream;
    use tokio_util::codec::Framed;

    #[tokio::test]
    async fn serves_clients_and_stops_on_shutdown() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token = CancellationToken::new();
        let server = tokio::spawn(run(
            listener,
            config(),
            Policy::allow_all(),
            Detector::new().unwrap(),
            None,
            None,
            token.clone(),
        ));

        // Two clients at once, each served by its own task.
        let mut a = Framed::new(TcpStream::connect(addr).await.unwrap(), Resp2::default());
        let mut b = Framed::new(TcpStream::connect(addr).await.unwrap(), Resp2::default());
        a.send(resp2_encode_command("PING")).await.unwrap();
        b.send(resp2_encode_command("PING")).await.unwrap();
        let noauth = BytesFrame::Error("NOAUTH Authentication required.".into());
        assert_eq!(a.next().await.unwrap().unwrap(), noauth);
        assert_eq!(b.next().await.unwrap().unwrap(), noauth);

        token.cancel();
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("server should stop after shutdown")
            .unwrap();
        // Open sessions were told to stop, so the clients see the connection close.
        assert!(a.next().await.is_none());
    }
}
