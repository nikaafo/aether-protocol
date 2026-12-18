//! Телеметрия путей (PathTelemetry) для realtime-стриминга.
//!
//! `AetherStream` собирает статистику по `PathId=1` (статический путь на
//! этапе v0.2). В v0.3 здесь будет multipath: несколько путей, выбор по
//! сигналу качества до потери (`make-before-break`).

use std::fmt;

/// Текущий снапшот телеметрии пути.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelemetrySnapshot {
    pub path_id: u8,
    pub last_rtt_ms: u32,
    pub smoothed_rtt_ms: u32,
    pub send_rate_bps: u64,
    pub recv_rate_bps: u64,
    pub last_update: u64,
}

impl TelemetrySnapshot {
    pub(crate) fn new(
        path_id: u8,
        last_rtt_ms: u32,
        smoothed_rtt_ms: u32,
        send_rate_bps: u64,
        recv_rate_bps: u64,
        last_update: u64,
    ) -> Self {
        Self {
            path_id,
            last_rtt_ms,
            smoothed_rtt_ms,
            send_rate_bps,
            recv_rate_bps,
            last_update,
        }
    }

    /// Признак, что RTT деградировало до степени, требующей переключения
    /// пути (make-before-break): smoothed RTT > 2x базового бюджета.
    pub fn degraded(&self, budget_ms: u32) -> bool {
        self.smoothed_rtt_ms > 2 * budget_ms
    }
}

impl fmt::Display for TelemetrySnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "path={} rtt={}ms srt={}ms send={}bps recv={}bps",
            self.path_id,
            self.last_rtt_ms,
            self.smoothed_rtt_ms,
            self.send_rate_bps,
            self.recv_rate_bps
        )
    }
}

/// Накопитель телеметрии пути (не зависит от aether-core напрямую —
/// thin обёртка для SDK).
#[derive(Debug, Default)]
pub struct PathTelemetry {
    pub snapshots: Vec<TelemetrySnapshot>,
}

impl PathTelemetry {
    pub fn new() -> Self {
        Self {
            snapshots: Vec::new(),
        }
    }

    /// Добавить снапшот (последний — актуальный).
    pub fn record(&mut self, s: TelemetrySnapshot) {
        self.snapshots.push(s);
    }

    /// Последний снапшот / дефолтный для PathId=1.
    pub fn latest(&self) -> TelemetrySnapshot {
        self.snapshots
            .last()
            .cloned()
            .unwrap_or_else(|| TelemetrySnapshot::new(1, 0, 0, 0, 0, 0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_roundtrip_and_degradation() {
        let s = TelemetrySnapshot::new(1, 150, 120, 1_000_000, 900_000, 42);
        assert_eq!(s.path_id, 1);
        // Бюджет 200 мс: smoothed 120 < 400 → не деградировало.
        assert!(!s.degraded(200));
        let s2 = TelemetrySnapshot::new(1, 900, 850, 1_000_000, 900_000, 43);
        // smoothed 850 > 400 → деградация → нужен make-before-break.
        assert!(s2.degraded(200));
    }

    #[test]
    fn telemetry_latest_defaults_when_empty() {
        let t = PathTelemetry::new();
        assert_eq!(t.latest().path_id, 1);
        assert_eq!(t.latest().last_rtt_ms, 0);
    }
}
