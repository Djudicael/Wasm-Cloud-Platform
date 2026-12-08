use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tracing::{debug, error, info, warn};

const BACKEND_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECTION_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// A simple TCP connection pool proxy.
///
/// This proxy listens on a local port and forwards connections to a backend database server.
/// It limits the number of simultaneous backend connections using a semaphore.
///
/// **Important limitations**:
/// - This does NOT understand the PostgreSQL protocol
/// - It performs raw byte forwarding (bidirectional copy)
/// - Does NOT handle PostgreSQL session state (prepared statements, SET commands, etc.)
///
/// **Recommendation**: Use pgBouncer in transaction mode for PostgreSQL.
/// This proxy is only appropriate for:
/// - Simple TCP services without session state
/// - Redis or similar stateless protocols
/// - Edge/embedded deployments where pgBouncer cannot be installed
pub struct ConnectionProxy {
    /// Maximum simultaneous connections to the real backend.
    pool_semaphore: Arc<Semaphore>,

    /// Bounded queue of accepted connections waiting for a backend slot.
    accept_queue_semaphore: Arc<Semaphore>,

    /// Backend database address (e.g., "db.internal:5432")
    backend_addr: String,
}

impl ConnectionProxy {
    /// Create a new connection proxy.
    ///
    /// # Arguments
    /// * `max_connections` - Maximum number of simultaneous backend connections
    /// * `backend_addr` - Backend database server address (host:port)
    pub fn new(max_connections: usize, backend_addr: String) -> Self {
        let max_queued = max_connections.saturating_mul(4).max(16);
        ConnectionProxy {
            pool_semaphore: Arc::new(Semaphore::new(max_connections)),
            accept_queue_semaphore: Arc::new(Semaphore::new(max_queued)),
            backend_addr,
        }
    }

    /// Run the proxy server.
    ///
    /// This function listens on the specified address and proxies connections to the backend.
    /// It blocks until the server stops (which currently never happens).
    ///
    /// # Arguments
    /// * `listen_addr` - Local address to bind to (e.g., "127.0.0.1:5433")
    pub async fn run(&self, listen_addr: &str) -> Result<(), std::io::Error> {
        let listener = TcpListener::bind(listen_addr).await?;
        info!(addr = listen_addr, backend = %self.backend_addr, "DB connection proxy listening");

        loop {
            let (client, client_addr) = listener.accept().await?;
            debug!(client = %client_addr, "proxy: new client connection");

            // Enforce bounded accept queue so stalled backends cannot accumulate unbounded tasks.
            let queue_permit = match self.accept_queue_semaphore.clone().try_acquire_owned() {
                Ok(permit) => permit,
                Err(_) => {
                    warn!(client = %client_addr, "proxy: accept queue full, dropping connection");
                    let _ = Self::send_error_to_client(client).await;
                    continue;
                }
            };

            let sem = self.pool_semaphore.clone();
            let backend = self.backend_addr.clone();

            tokio::spawn(async move {
                let _queue_permit = queue_permit;

                // Acquire a slot in the pool (bounded wait so queued clients don't hang forever)
                let _permit = match tokio::time::timeout(
                    BACKEND_CONNECT_TIMEOUT,
                    sem.acquire_owned(),
                )
                .await
                {
                    Ok(Ok(permit)) => permit,
                    Ok(Err(e)) => {
                        error!(error = %e, "proxy: failed to acquire semaphore permit");
                        return;
                    }
                    Err(_) => {
                        warn!(client = %client_addr, "proxy: timed out waiting for backend slot");
                        let _ = Self::send_error_to_client(client).await;
                        return;
                    }
                };

                debug!(
                    client = %client_addr,
                    backend = %backend,
                    "proxy: acquired backend connection slot"
                );

                // Connect to the real backend with an explicit timeout
                match tokio::time::timeout(BACKEND_CONNECT_TIMEOUT, TcpStream::connect(&backend))
                    .await
                {
                    Ok(Ok(server)) => {
                        debug!(
                            client = %client_addr,
                            backend = %backend,
                            "proxy: connected to backend"
                        );

                        // Bidirectional copy between client and server (preserves half-close!)
                        if let Err(e) = Self::proxy_connection(client, server).await {
                            warn!(
                                client = %client_addr,
                                backend = %backend,
                                error = %e,
                                "proxy: connection error"
                            );
                        }

                        debug!(
                            client = %client_addr,
                            backend = %backend,
                            "proxy: connection closed"
                        );
                    }
                    Ok(Err(e)) => {
                        error!(
                            backend = %backend,
                            error = %e,
                            "proxy: backend connect failed"
                        );
                        let _ = Self::send_error_to_client(client).await;
                    }
                    Err(_) => {
                        error!(
                            backend = %backend,
                            timeout_secs = BACKEND_CONNECT_TIMEOUT.as_secs(),
                            "proxy: backend connect timed out"
                        );
                        let _ = Self::send_error_to_client(client).await;
                    }
                }

                // _permit and _queue_permit are dropped here → slots returned
            });
        }
    }

    /// Proxy data bidirectionally between client and server using `copy_bidirectional`
    /// so TCP half-closes do not truncate in-flight responses.
    pub async fn proxy_connection(
        mut client: TcpStream,
        mut server: TcpStream,
    ) -> std::io::Result<()> {
        match tokio::time::timeout(
            CONNECTION_IDLE_TIMEOUT,
            tokio::io::copy_bidirectional(&mut client, &mut server),
        )
        .await
        {
            Ok(Ok((_c2s, _s2c))) => Ok(()),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "db proxy connection timed out",
            )),
        }
    }

    /// Send a simple error message to the client when backend connection fails.
    async fn send_error_to_client(mut client: TcpStream) -> std::io::Result<()> {
        client.shutdown().await
    }
}

/// Check if pgBouncer is available at the given URL.
pub async fn check_pgbouncer(url: &str) -> bool {
    match tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(url)).await {
        Ok(Ok(_stream)) => {
            debug!(url = %url, "pgBouncer health check: OK");
            true
        }
        Ok(Err(e)) => {
            warn!(url = %url, error = %e, "pgBouncer health check: connection failed");
            false
        }
        Err(_) => {
            warn!(url = %url, "pgBouncer health check: timeout");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn test_connection_proxy_basic_and_half_close() {
        // Start a backend that waits for client EOF before writing its response
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();

        tokio::spawn(async move {
            let (mut socket, _) = backend.accept().await.unwrap();
            let mut req = Vec::new();
            socket.read_to_end(&mut req).await.unwrap();
            socket.write_all(&req).await.unwrap();
            socket.shutdown().await.unwrap();
        });

        let proxy = ConnectionProxy::new(2, backend_addr.to_string());
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();

        tokio::spawn(async move {
            loop {
                let (client, _) = proxy_listener.accept().await.unwrap();
                let sem = proxy.pool_semaphore.clone();
                let backend = proxy.backend_addr.clone();
                tokio::spawn(async move {
                    let _permit = sem.acquire_owned().await.unwrap();
                    let server = TcpStream::connect(&backend).await.unwrap();
                    ConnectionProxy::proxy_connection(client, server).await.ok();
                });
            }
        });

        tokio::time::sleep(Duration::from_millis(50)).await;

        // Client writes and half-closes; response must NOT be truncated!
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client.write_all(b"hello-half-close").await.unwrap();
        client.shutdown().await.unwrap();

        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"hello-half-close");
    }

    #[tokio::test]
    async fn test_check_pgbouncer() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            listener.accept().await.ok();
        });

        assert!(check_pgbouncer(&addr.to_string()).await);
        assert!(!check_pgbouncer("127.0.0.1:60000").await);
    }
}
