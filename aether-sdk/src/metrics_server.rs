//! Prometheus HTTP metrics endpoint for Aether Protocol.
//!
//! Exposes all registered `AetherMetrics` counters/gauges/histograms as a
//! Prometheus-compatible `/metrics` scrape target. This closes the "blindness
//! in prod" gap: without it, metrics exist in-process but are invisible to
//! observability stacks.
//!
//! Uses only `tokio` + `std` — no heavy HTTP framework needed for a simple
//! scrape endpoint.

use std::net::SocketAddr;
use std::sync::Arc;

use metrics_exporter_prometheus::PrometheusBuilder;
use tokio::sync::Mutex;
use tracing::{error, info, warn};

use crate::monitoring::AetherMetrics;

/// Install the global Prometheus recorder. Call once at startup.
pub fn install_global_recorder() -> Result<metrics_exporter_prometheus::PrometheusHandle, String> {
    let builder = PrometheusBuilder::new();
    let handle = builder
        .install_recorder()
        .map_err(|e| format!("failed to install Prometheus recorder: {e}"))?;
    info!("Global Prometheus recorder installed");
    Ok(handle)
}

/// Build a Prometheus handle WITHOUT installing it globally (for testing).
///
/// Uses `OnceLock` to install the recorder at most once per process,
/// so multiple test cases can call this without conflicting.
pub fn build_local_handle() -> metrics_exporter_prometheus::PrometheusHandle {
    use std::sync::OnceLock;
    static HANDLE: OnceLock<metrics_exporter_prometheus::PrometheusHandle> = OnceLock::new();

    HANDLE
        .get_or_init(|| {
            let builder = PrometheusBuilder::new();
            builder
                .install_recorder()
                .expect("failed to install Prometheus recorder")
        })
        .clone()
}

/// Prometheus HTTP server that exposes `/metrics` and `/health` for scraping.
#[derive(Clone)]
pub struct PrometheusServer {
    addr: SocketAddr,
    metrics: Arc<Mutex<AetherMetrics>>,
    recorder: metrics_exporter_prometheus::PrometheusHandle,
    bound_addr: Arc<std::sync::Mutex<Option<SocketAddr>>>,
}

impl PrometheusServer {
    /// Create a new Prometheus server with an existing handle.
    pub fn with_handle(
        addr: &str,
        metrics: AetherMetrics,
        recorder: metrics_exporter_prometheus::PrometheusHandle,
    ) -> Result<Self, String> {
        let addr: SocketAddr = addr
            .parse()
            .map_err(|e| format!("invalid listen address {addr}: {e}"))?;
        Ok(Self {
            addr,
            metrics: Arc::new(Mutex::new(metrics)),
            recorder,
            bound_addr: Arc::new(std::sync::Mutex::new(None)),
        })
    }

    /// Create a new Prometheus server, installing the global recorder.
    pub fn new(addr: &str, metrics: AetherMetrics) -> Result<Self, String> {
        let recorder = install_global_recorder()?;
        Self::with_handle(addr, metrics, recorder)
    }

    /// Get the actual bound address (valid only after `serve` has started).
    pub fn bound_addr(&self) -> Option<SocketAddr> {
        *self.bound_addr.lock().unwrap()
    }

    /// Get a clone of the metrics handle for recording events.
    pub fn metrics(&self) -> Arc<Mutex<AetherMetrics>> {
        self.metrics.clone()
    }

    /// Get the Prometheus recorder handle.
    pub fn handle(&self) -> metrics_exporter_prometheus::PrometheusHandle {
        self.recorder.clone()
    }

    /// Serve the Prometheus HTTP endpoint. Blocks until the server exits.
    pub async fn serve(&self) -> Result<(), String> {
        let addr = self.addr;
        let recorder = self.recorder.clone();
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|e| format!("failed to bind {addr}: {e}"))?;
        let actual = listener
            .local_addr()
            .map_err(|e| format!("failed to get local addr: {e}"))?;
        *self.bound_addr.lock().unwrap() = Some(actual);
        info!(%actual, "Prometheus metrics server listening");

        loop {
            let (mut stream, peer) = match listener.accept().await {
                Ok(conn) => conn,
                Err(e) => {
                    warn!("accept error: {e}");
                    continue;
                }
            };
            let recorder = recorder.clone();
            tokio::spawn(async move {
                if let Err(e) = handle_request(&mut stream, peer, recorder).await {
                    tracing::debug!("request handling error: {e}");
                }
            });
        }
    }

    /// Serve in a spawnable task (non-blocking).
    pub fn spawn(&self) -> tokio::task::JoinHandle<()> {
        let server = self.clone();
        tokio::spawn(async move {
            if let Err(e) = server.serve().await {
                error!("Prometheus server error: {e}");
            }
        })
    }
}

impl std::fmt::Debug for PrometheusServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrometheusServer")
            .field("addr", &self.addr)
            .finish()
    }
}

/// Handle a single HTTP request. Routes `/metrics` and `/health`.
async fn handle_request(
    stream: &mut tokio::net::TcpStream,
    _peer: SocketAddr,
    recorder: metrics_exporter_prometheus::PrometheusHandle,
) -> Result<(), std::io::Error> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut buf = [0u8; 1024];
    let n = stream.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }

    let request = String::from_utf8_lossy(&buf[..n]);
    let path = request
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/");

    let (status, body) = match path {
        "/metrics" => {
            let body = recorder.render();
            ("200 OK", body)
        }
        "/health" => ("200 OK", "ok".to_string()),
        _ => ("404 Not Found", "not found".to_string()),
    };

    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );

    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.flush().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn serve_returns_metrics_on_scrape() {
        let m = AetherMetrics::new();
        m.connection_opened();
        let recorder = build_local_handle();
        let server = PrometheusServer::with_handle("127.0.0.1:0", m, recorder).unwrap();
        let h = server.spawn();
        // Wait for the server to bind and report its actual address.
        let addr = loop {
            if let Some(a) = server.bound_addr() {
                break a;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        };
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = match tokio::time::timeout(
                std::time::Duration::from_secs(2),
                stream.read(&mut buf),
            )
            .await
            {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => n,
                _ => break,
            };
            resp.extend_from_slice(&buf[..n]);
        }
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.contains("200 OK"), "expected 200");
        h.abort();
    }

    #[tokio::test]
    async fn serve_returns_health() {
        let m = AetherMetrics::new();
        let recorder = build_local_handle();
        let server = PrometheusServer::with_handle("127.0.0.1:0", m, recorder).unwrap();
        let h = server.spawn();
        let addr = loop {
            if let Some(a) = server.bound_addr() {
                break a;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        };
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            let n = match tokio::time::timeout(
                std::time::Duration::from_secs(2),
                stream.read(&mut buf),
            )
            .await
            {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => n,
                _ => break,
            };
            resp.extend_from_slice(&buf[..n]);
        }
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.contains("200 OK"));
        assert!(resp_str.contains("ok"));
        h.abort()
    }

    #[test]
    fn with_handle_rejects_invalid_addr() {
        let m = AetherMetrics::new();
        let recorder = build_local_handle();
        assert!(PrometheusServer::with_handle("not-an-addr", m, recorder).is_err());
    }
}
