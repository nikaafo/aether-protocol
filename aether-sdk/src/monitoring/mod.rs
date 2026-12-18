//! Monitoring & Observability for Aether Protocol.
//!
//! Provides Prometheus metrics and OpenTelemetry tracing for:
//! - Connection lifecycle (active, duration, handshake latency)
//! - Stream statistics (bytes sent/received, flow control blocks)
//! - Multi-path (path migrations, RTT per path)
//! - Crypto operations (key rotations, decrypt errors)

use metrics::{counter, describe_counter, describe_gauge, describe_histogram, gauge, histogram};
use std::time::Instant;

/// Register all Aether metrics descriptions (call once at startup)
pub fn register_metrics() {
    describe_gauge!("aether_connections_active", "Active Aether connections");
    describe_counter!("aether_connections_total", "Total connections opened");
    describe_counter!("aether_handshake_success_total", "Successful handshakes");
    describe_counter!("aether_handshake_failure_total", "Failed handshakes");
    describe_histogram!(
        "aether_handshake_duration_seconds",
        "Handshake duration in seconds"
    );

    describe_counter!("aether_streams_opened_total", "Total streams opened");
    describe_counter!("aether_streams_closed_total", "Total streams closed");
    describe_counter!("aether_stream_bytes_sent_total", "Total bytes sent");
    describe_counter!("aether_stream_bytes_received_total", "Total bytes received");

    describe_counter!("aether_path_migrations_total", "Total path migrations");
    describe_histogram!("aether_path_rtt_microseconds", "Path RTT in microseconds");

    describe_counter!(
        "aether_realtime_budget_violations_total",
        "Realtime segments dropped due to latency-budget breach"
    );
    describe_counter!(
        "aether_realtime_total_received_segments",
        "Total segments received on realtime streams"
    );
    describe_counter!(
        "aether_realtime_stale_segments_total",
        "Realtime segments expired before in-order emission"
    );
    describe_histogram!(
        "aether_realtime_ttft_seconds",
        "Time to first token for LLM streaming"
    );
    describe_histogram!(
        "aether_realtime_tpot_seconds",
        "Time per output token for LLM streaming"
    );
    describe_gauge!(
        "aether_realtime_stale_ratio",
        "Current budget-violation ratio (0.0..=1.0) on realtime streams"
    );

    describe_counter!("aether_key_rotations_total", "Total key rotations");
    describe_counter!("aether_decrypt_errors_total", "Total decrypt errors");
}

/// Aether metrics registry
#[derive(Clone)]
pub struct AetherMetrics {
    start_time: Instant,
}

impl AetherMetrics {
    /// Create a new metrics collector
    pub fn new() -> Self {
        register_metrics();
        Self {
            start_time: Instant::now(),
        }
    }

    /// Record a new connection
    pub fn connection_opened(&self) {
        gauge!("aether_connections_active").increment(1.0);
        counter!("aether_connections_total").increment(1);
    }

    /// Record a closed connection
    pub fn connection_closed(&self) {
        gauge!("aether_connections_active").decrement(1.0);
    }

    /// Record handshake result
    pub fn handshake_completed(&self, success: bool, duration_ms: u64) {
        if success {
            counter!("aether_handshake_success_total").increment(1);
        } else {
            counter!("aether_handshake_failure_total").increment(1);
        }
        histogram!("aether_handshake_duration_seconds").record(duration_ms as f64 / 1000.0);
    }

    /// Record stream opened
    pub fn stream_opened(&self) {
        counter!("aether_streams_opened_total").increment(1);
    }

    /// Record stream closed
    pub fn stream_closed(&self) {
        counter!("aether_streams_closed_total").increment(1);
    }

    /// Record bytes sent on a stream
    pub fn bytes_sent(&self, count: u64) {
        counter!("aether_stream_bytes_sent_total").increment(count);
    }

    /// Record bytes received on a stream
    pub fn bytes_received(&self, count: u64) {
        counter!("aether_stream_bytes_received_total").increment(count);
    }

    /// Record path migration
    pub fn path_migrated(&self) {
        counter!("aether_path_migrations_total").increment(1);
    }

    /// Record path RTT
    pub fn path_rtt(&self, rtt_us: u64) {
        histogram!("aether_path_rtt_microseconds").record(rtt_us as f64);
    }

    // ==== Realtime / KPI metrics (v0.2 realtime streams) ====

    /// Record a latency-budget violation (segment expired on receive).
    pub fn budget_violation(&self) {
        counter!("aether_realtime_budget_violations_total").increment(1);
    }

    /// Record total received segments on a realtime stream.
    pub fn segment_received(&self) {
        counter!("aether_realtime_total_received_segments").increment(1);
    }

    /// Record stale (expired-before-emission) segments, if counted separately.
    pub fn stale_segment(&self) {
        counter!("aether_realtime_stale_segments_total").increment(1);
    }

    /// Record time-to-first-token (TTFT) in seconds.
    pub fn ttft(&self, seconds: f64) {
        histogram!("aether_realtime_ttft_seconds").record(seconds);
    }

    /// Record time-per-output-token (TPOT) in seconds.
    pub fn tpot(&self, seconds: f64) {
        histogram!("aether_realtime_tpot_seconds").record(seconds);
    }

    /// Set the current stale ratio (0.0..=1.0) as a gauge, e.g. after each
    /// enforcement pass: `budget_violations / total_received`.
    pub fn stale_ratio(&self, ratio: f64) {
        gauge!("aether_realtime_stale_ratio").set(ratio.clamp(0.0, 1.0));
    }

    /// Record key rotation
    pub fn key_rotated(&self) {
        counter!("aether_key_rotations_total").increment(1);
    }

    /// Record decrypt error
    pub fn decrypt_error(&self) {
        counter!("aether_decrypt_errors_total").increment(1);
    }

    /// Uptime in seconds
    pub fn uptime_secs(&self) -> u64 {
        self.start_time.elapsed().as_secs()
    }
}

impl Default for AetherMetrics {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_metrics_basics() {
        let m = AetherMetrics::new();

        m.connection_opened();
        m.connection_opened();
        m.connection_closed();

        m.handshake_completed(true, 50);
        m.handshake_completed(false, 500);

        m.stream_opened();
        m.bytes_sent(1024);
        m.bytes_received(512);

        assert!(m.uptime_secs() < 5);
    }

    #[test]
    fn test_realtime_kpi_metrics_record() {
        let m = AetherMetrics::new();

        // Realtime/KPI-методы (v0.2) не паникуют и не ломают регистрацию.
        m.budget_violation();
        m.segment_received();
        m.stale_segment();
        m.ttft(0.42);
        m.tpot(0.022);
        m.stale_ratio(0.5);

        // Повторный вызов не должен паниковать (metrics переиспользует счётчики).
        m.budget_violation();
        m.segment_received();
        assert!(m.uptime_secs() < 5);
    }

    #[test]
    fn test_stale_ratio_clamped() {
        let m = AetherMetrics::new();
        // Доля > 1.0 (переполнение) не должна ломать gauge.
        m.stale_ratio(1.7);
        m.stale_ratio(-0.2); // отрицательные тоже
        m.stale_ratio(0.0);
        m.stale_ratio(1.0);
    }
}
