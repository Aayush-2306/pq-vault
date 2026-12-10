//! Connection pool to the upstream store (blobasaur).
//!
//! A small hand-written pool: a list of idle connections plus a semaphore that caps the
//! total number of connections at `pool_size`, however many clients are connected to us.
//!
//! Each [`Upstream::request`] borrows one connection for exactly one request/reply.
//! A connection goes back to the pool **only after a successful reply**. If anything
//! fails or times out, the connection is dropped, because it might hold a half-read
//! reply that would otherwise be returned to the next request.
//!
//! Sharing connections between clients is safe because no command we allow keeps
//! per-connection state upstream (no SELECT, MULTI or pub/sub).
//!
//! We don't retry failed requests: if the reply was lost after blobasaur applied a write,
//! a retry could apply it twice (for example, a second DEL returns a different count).

use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use redis_protocol::codec::Resp2;
use redis_protocol::resp2::types::BytesFrame;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_util::codec::Framed;

use crate::config::UpstreamConfig;
use crate::error::UpstreamError;

type Conn = Framed<TcpStream, Resp2>;

pub struct Upstream {
    addr: SocketAddr,
    /// A std mutex is fine here: it is only held to push/pop, never across an `.await`.
    idle: Mutex<Vec<Conn>>,
    permits: Semaphore,
    connect_timeout: Duration,
    request_timeout: Duration,
}

impl Upstream {
    pub fn new(cfg: &UpstreamConfig) -> Self {
        Self {
            addr: cfg.addr,
            idle: Mutex::new(Vec::with_capacity(cfg.pool_size)),
            permits: Semaphore::new(cfg.pool_size),
            connect_timeout: Duration::from_millis(cfg.connect_timeout_ms),
            request_timeout: Duration::from_millis(cfg.request_timeout_ms),
        }
    }

    /// Send one command and wait for its reply.
    pub async fn request(&self, frame: BytesFrame) -> Result<BytesFrame, UpstreamError> {
        // Holding a permit means we own one of the `pool_size` connection slots.
        let _permit = self
            .permits
            .acquire()
            .await
            .map_err(|_| UpstreamError::Closed)?;

        let mut conn = match self.take_idle() {
            Some(conn) => conn,
            None => self.connect().await?,
        };

        let exchange = async {
            conn.send(frame).await?;
            match conn.next().await {
                Some(reply) => Ok(reply?),
                None => Err(UpstreamError::Closed),
            }
        };
        let reply = timeout(self.request_timeout, exchange)
            .await
            .map_err(|_| UpstreamError::Timeout)??;

        self.put_idle(conn);
        Ok(reply)
    }

    async fn connect(&self) -> Result<Conn, UpstreamError> {
        let stream = timeout(self.connect_timeout, TcpStream::connect(self.addr))
            .await
            .map_err(|_| UpstreamError::ConnectTimeout(self.addr))?
            .map_err(|source| UpstreamError::Connect {
                addr: self.addr,
                source,
            })?;
        // Small request/reply messages: disable Nagle so they are sent immediately.
        stream
            .set_nodelay(true)
            .map_err(|source| UpstreamError::Connect {
                addr: self.addr,
                source,
            })?;
        Ok(Framed::new(stream, Resp2::default()))
    }

    fn take_idle(&self) -> Option<Conn> {
        // A poisoned lock only means another task panicked mid push/pop; the Vec is still valid.
        self.idle.lock().unwrap_or_else(|e| e.into_inner()).pop()
    }

    fn put_idle(&self, conn: Conn) {
        self.idle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(conn);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    fn cfg(addr: SocketAddr, pool_size: usize, request_timeout_ms: u64) -> UpstreamConfig {
        UpstreamConfig {
            addr,
            pool_size,
            connect_timeout_ms: 1000,
            request_timeout_ms,
        }
    }

    fn ping() -> BytesFrame {
        BytesFrame::Array(vec![BytesFrame::BulkString(Bytes::from_static(b"PING"))])
    }

    fn ok() -> BytesFrame {
        BytesFrame::SimpleString(Bytes::from_static(b"OK"))
    }

    /// How the stub behaves on the n-th accepted connection (0-based).
    #[derive(Clone, Copy)]
    enum Behaviour {
        ReplyOk,
        CloseWithoutReply,
        NeverReply,
        ReplyOkAfter(Duration),
    }

    /// A stub upstream. Returns its address and a counter of accepted connections.
    async fn stub(
        behaviour: impl Fn(usize) -> Behaviour + Send + 'static,
    ) -> (SocketAddr, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = accepted.clone();
        tokio::spawn(async move {
            loop {
                let (sock, _) = listener.accept().await.unwrap();
                let n = counter.fetch_add(1, Ordering::SeqCst);
                let b = behaviour(n);
                tokio::spawn(async move {
                    let mut conn = Framed::new(sock, Resp2::default());
                    while let Some(Ok(_)) = conn.next().await {
                        match b {
                            Behaviour::ReplyOk => conn.send(ok()).await.unwrap(),
                            Behaviour::CloseWithoutReply => return,
                            Behaviour::NeverReply => {}
                            Behaviour::ReplyOkAfter(d) => {
                                tokio::time::sleep(d).await;
                                conn.send(ok()).await.unwrap();
                            }
                        }
                    }
                });
            }
        });
        (addr, accepted)
    }

    #[tokio::test]
    async fn connection_is_reused_after_success() {
        let (addr, accepted) = stub(|_| Behaviour::ReplyOk).await;
        let up = Upstream::new(&cfg(addr, 4, 1000));
        for _ in 0..3 {
            assert_eq!(up.request(ping()).await.unwrap(), ok());
        }
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn connection_is_dropped_after_error() {
        let (addr, accepted) = stub(|n| {
            if n == 0 {
                Behaviour::CloseWithoutReply
            } else {
                Behaviour::ReplyOk
            }
        })
        .await;
        let up = Upstream::new(&cfg(addr, 4, 1000));
        assert!(matches!(
            up.request(ping()).await,
            Err(UpstreamError::Closed)
        ));
        assert_eq!(up.request(ping()).await.unwrap(), ok());
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn slow_upstream_times_out() {
        let (addr, _) = stub(|_| Behaviour::NeverReply).await;
        let up = Upstream::new(&cfg(addr, 4, 100));
        assert!(matches!(
            up.request(ping()).await,
            Err(UpstreamError::Timeout)
        ));
    }

    #[tokio::test]
    async fn unreachable_upstream_fails_to_connect() {
        // Bind then drop, so the port is very likely closed.
        let addr = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let up = Upstream::new(&cfg(addr, 4, 1000));
        // Linux refuses at once; Windows retries the SYN and may hit the connect timeout.
        assert!(matches!(
            up.request(ping()).await,
            Err(UpstreamError::Connect { .. } | UpstreamError::ConnectTimeout(_))
        ));
    }

    #[tokio::test]
    async fn pool_never_opens_more_than_pool_size_connections() {
        let (addr, accepted) = stub(|_| Behaviour::ReplyOkAfter(Duration::from_millis(20))).await;
        let up = Arc::new(Upstream::new(&cfg(addr, 2, 2000)));
        let tasks: Vec<_> = (0..10)
            .map(|_| {
                let up = up.clone();
                tokio::spawn(async move { up.request(ping()).await.unwrap() })
            })
            .collect();
        for t in tasks {
            assert_eq!(t.await.unwrap(), ok());
        }
        assert!(accepted.load(Ordering::SeqCst) <= 2);
    }
}
