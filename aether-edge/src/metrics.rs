//! **Измеримость с первого шага** — Prometheus-метрики edge без feature-gate.
//!
//! `aether-edge` обязан быть измеримым с самого начала: без p99/TPOT/первого
//! токена нельзя ни продавать SLA, ни обнаруживать «тихий обрыв». Здесь мы
//! держим собственный реестр метрик (не полагаясь на необязательный
//! `aether-sdk` feature-gate), и экспонируем `/metrics` + `/health` через
//! мини-сервер (стиль `aether-sdk/src/metrics_server.rs` — только tokio+std).

use std::sync::Mutex;
use std::time::Instant;

use metrics::{counter, gauge, histogram};
use metrics_exporter_prometheus::PrometheusBuilder;

/// Единый источник метрик edge. Это struct со счётчиками, которые затем
/// сбрасываются в Prometheus-гистограммы; храним их в Mutex (тривиально
/// потокобезопасно через std).
#[derive(Debug, Clone, Default)]
pub struct EdgeMetricsInner {
    /// Сумма задержек доставки токенов (мс) — для среднего.
    pub total_latency_ms: f64,
    /// Число токенов (сегментов) доставлено.
    pub total_tokens: u64,
    /// Число просроченных (evicted) токенов.
    pub total_evicted: u64,
    /// Сумма TTFT (мс).
    pub total_ttft_ms: f64,
    /// Число SSE-запросов завершено.
    pub total_requests: u64,
    /// Число «тихих обрывов» (timeout upstream).
    pub total_silent_timeouts: u64,
    /// Число активных SSE-сессий.
    pub active_sessions: u64,
    /// Число бюджет-нарушений (stale).
    pub budget_violations: u64,
    /// Верхние границы histogram-бакетов для TTFT (мс).
    pub ttft_bucket_bounds: Vec<u64>,
    /// Счётчики попаданий в каждый TTFT-bucket (длина == bounds.len()).
    pub ttft_bucket_counts: Vec<u64>,
    /// TTFT сумма (мс) и счётчик — для _sum / _count.
    pub ttft_sum: f64,
    pub ttft_count: u64,
    /// Верхние границы histogram-бакетов для токен-латенсии (мс).
    pub latency_bucket_bounds: Vec<u64>,
    /// Счётчики попаданий в каждый токен-latency-bucket.
    pub latency_bucket_counts: Vec<u64>,
    /// Токен-латенсия сумма (мс) и счётчик.
    pub latency_sum: f64,
    pub latency_count: u64,
}

/// Потокобезопасный реестр метрик edge.
#[derive(Clone)]
pub struct EdgeMetrics {
    inner: std::sync::Arc<Mutex<EdgeMetricsInner>>,
    start: std::sync::Arc<Instant>,
}

impl Default for EdgeMetrics {
    fn default() -> Self {
        Self::new()
    }
}

/// Histogram buckets (мс) для TTFT и токен-латенсии.
/// Схема как в Prometheus-рекомендуемых default buckets, но адаптирована
/// под latency budget 200 мс: [10, 25, 50, 100, 200, 500, 1000].
pub const HIST_BUCKETS: &[u64] = &[10, 25, 50, 100, 200, 500, 1000];

impl EdgeMetrics {
    pub fn new() -> Self {
        Self {
            inner: std::sync::Arc::new(std::sync::Mutex::new(EdgeMetricsInner {
                ttft_bucket_bounds: HIST_BUCKETS.to_vec(),
                ttft_bucket_counts: vec![0; HIST_BUCKETS.len()],
                latency_bucket_bounds: HIST_BUCKETS.to_vec(),
                latency_bucket_counts: vec![0; HIST_BUCKETS.len()],
                ..Default::default()
            })),
            start: std::sync::Arc::new(Instant::now()),
        }
    }

    /// Записать доставку токена (задержка от отправки до доставки мс).
    pub fn record_token(&self, latency_ms: f64, evicted: bool) {
        let mut i = self.inner.lock().unwrap();
        i.total_tokens += 1;
        i.total_latency_ms += latency_ms;
        i.latency_sum += latency_ms;
        i.latency_count += 1;
        // histogram bucket для токен-латенсии.
        let bounds = i.latency_bucket_bounds.clone();
        let mut counts = i.latency_bucket_counts.clone();
        let v = latency_ms as u64;
        for (bi, &b) in bounds.iter().enumerate() {
            if v <= b {
                counts[bi] += 1;
                break;
            }
        }
        i.latency_bucket_bounds = bounds;
        i.latency_bucket_counts = counts;
        if evicted {
            i.total_evicted += 1;
            i.budget_violations += 1;
            counter!("aether_edge_tokens_evicted_total").increment(1);
        } else {
            histogram!("aether_edge_token_latency_milliseconds").record(latency_ms);
        }
        counter!("aether_edge_tokens_total").increment(1);
    }

    /// Записать TTFT (мс) по завершении первого токена сессии.
    pub fn record_ttft(&self, ms: f64) {
        let mut i = self.inner.lock().unwrap();
        i.total_ttft_ms += ms;
        i.ttft_sum += ms;
        i.ttft_count += 1;
        // histogram bucket для TTFT.
        let bounds = i.ttft_bucket_bounds.clone();
        let mut counts = i.ttft_bucket_counts.clone();
        let v = ms as u64;
        for (bi, &b) in bounds.iter().enumerate() {
            if v <= b {
                counts[bi] += 1;
                break;
            }
        }
        i.ttft_bucket_bounds = bounds;
        i.ttft_bucket_counts = counts;
        histogram!("aether_edge_ttft_milliseconds").record(ms);
    }

    /// Записать завершённый SSE-запрос (p99 заполняется из histogram).
    pub fn record_request_completed(&self) {
        let mut i = self.inner.lock().unwrap();
        i.total_requests += 1;
        counter!("aether_edge_requests_total").increment(1);
    }

    /// Записать «тихий обрыв» (timeout upstream).
    pub fn record_silent_timeout(&self) {
        let mut i = self.inner.lock().unwrap();
        i.total_silent_timeouts += 1;
        counter!("aether_edge_silent_timeouts_total").increment(1);
    }

    /// Инкремент активных SSE-сессий.
    pub fn session_open(&self) {
        let mut i = self.inner.lock().unwrap();
        i.active_sessions += 1;
        gauge!("aether_edge_active_sessions").increment(1.0);
    }

    /// Декремент активных SSE-сессий.
    pub fn session_close(&self) {
        let mut i = self.inner.lock().unwrap();
        i.active_sessions = i.active_sessions.saturating_sub(1);
        gauge!("aether_edge_active_sessions").decrement(1.0);
    }

    /// Текущее состояние (для отчёта в `/metrics` и для SLA-квитанции).
    pub fn snapshot(&self) -> EdgeMetricsInner {
        self.inner.lock().unwrap().clone()
    }

    /// Аптайм процесса (сек).
    pub fn uptime_secs(&self) -> u64 {
        self.start.elapsed().as_secs()
    }
}

/// Установить глобальный Prometheus recorder (один раз на процесс).
pub fn install_global_recorder() -> metrics_exporter_prometheus::PrometheusHandle {
    let builder = PrometheusBuilder::new();
    builder
        .install_recorder()
        .expect("failed to install Prometheus recorder")
}
