//! # StreamTransport — realtime-транспорт поверх `aether_core::Connection`
//!
//! Тонкая обёртка над безопасным `aether_core::Connection`, которая даёт
//! aether-stream API для передачи **realtime-сегментов** (CoS + latency
//! budget) по настоящему UDP-соединению Aether:
//!
//! - `StreamTransport::connect` / `StreamTransport::bind` — клиент/листенер.
//! - `open_realtime` / `send_segment` / `recv_segments` — сегментный обмен.
//! - `pump_once` — продвигает приём (read-loop) на сокете.
//!
//! Дополнительно экспонирует телеметрию соединения (`ConnectionStats`),
//! чтобы `aether-streamd --network` мог печатать реальный bandwidth окна.
//!
//! ## Пример
//!
//! ```no_run
//! use aether_core::{Config, Identity};
//! use aether_stream::transport::StreamTransport;
//! # async fn example() -> Result<(), aether_core::Error> {
//! let listener = StreamTransport::bind("127.0.0.1:0", Identity::generate(), Config::default()).await?;
//! let addr = listener.local_addr()?.to_string();
//! // Слушатель → accept в задачах, в основной: connect и сегментообмен.
//! let client = StreamTransport::connect(&addr, Config::default()).await?;
//! # Ok(())
//! # }
//! ```

use std::sync::Arc;

use aether_core::{
    CloseCode, Config, Connection, ConnectionStats, Identity, Listener, RealtimeSegment,
    RealtimeStreamSpec, Result, StreamId,
};

#[cfg(feature = "monitoring")]
use aether_sdk::AetherMetrics;

/// Демон-транспорт: одна безопасная `Connection` + realtime-потоки.
#[derive(Clone)]
pub struct StreamTransport {
    conn: Arc<tokio::sync::Mutex<Connection>>,
    /// KPI-метрики (aether-sdk monitoring), только с feature `monitoring`.
    #[cfg(feature = "monitoring")]
    metrics: Option<AetherMetrics>,
}

impl StreamTransport {
    /// Создать поверх готового соединения (например, из `accept`).
    pub fn wrap(conn: Connection) -> Self {
        Self {
            conn: Arc::new(tokio::sync::Mutex::new(conn)),
            #[cfg(feature = "monitoring")]
            metrics: None,
        }
    }

    /// Прикрепить KPI-метрики (aether-sdk) к транспорту.
    #[cfg(feature = "monitoring")]
    pub fn with_metrics(mut self, metrics: AetherMetrics) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Записать факт нарушения latency-budget (просроченный сегмент).
    #[cfg(feature = "monitoring")]
    pub fn record_budget_violation(&self) {
        if let Some(m) = &self.metrics {
            m.budget_violation();
        }
    }

    /// Записать факт приёма сегмента (для доли stale).
    #[cfg(feature = "monitoring")]
    pub fn record_segment(&self) {
        if let Some(m) = &self.metrics {
            m.segment_received();
        }
    }

    /// Записать TTFT (сек).
    #[cfg(feature = "monitoring")]
    pub fn record_ttft(&self, seconds: f64) {
        if let Some(m) = &self.metrics {
            m.ttft(seconds);
        }
    }

    /// Записать TPOT (сек).
    #[cfg(feature = "monitoring")]
    pub fn record_tpot(&self, seconds: f64) {
        if let Some(m) = &self.metrics {
            m.tpot(seconds);
        }
    }

    /// Обновить gauge доли stale по текущим счётчикам соединения.
    #[cfg(feature = "monitoring")]
    pub fn update_stale_ratio(&self, ratio: f64) {
        if let Some(m) = &self.metrics {
            m.stale_ratio(ratio);
        }
    }

    /// Подключиться как клиент к `addr` (например `"127.0.0.1:9000"`).
    pub async fn connect(addr: &str, config: Config) -> Result<Self> {
        let conn = Connection::connect(addr, config).await?;
        Ok(Self::wrap(conn))
    }

    /// Слушать входящие соединения на `addr` (например `"0.0.0.0:9000"`).
    pub async fn bind(addr: &str, identity: Identity, config: Config) -> Result<TransportListener> {
        let listener = Connection::bind(addr, identity, config).await?;
        Ok(TransportListener { listener })
    }

    /// Закрыть соединение (graceful close).
    pub async fn close(&self) -> Result<()> {
        let mut c = self.conn.lock().await;
        c.close(CloseCode::NoError).await
    }

    /// Открыть realtime-поток с CoS-спеком и приоритетом.
    pub async fn open_realtime(
        &self,
        spec: RealtimeStreamSpec,
        priority: aether_core::Priority,
    ) -> Result<StreamId> {
        let mut c = self.conn.lock().await;
        c.open_realtime_stream(spec, priority).await
    }

    /// Отправить один realtime-сегмент в поток.
    pub async fn send_segment(&self, stream_id: StreamId, seg: RealtimeSegment) -> Result<()> {
        let mut c = self.conn.lock().await;
        c.send_realtime_segment(stream_id, seg).await
    }

    /// Прочитать и удалить накопленные готовые realtime-сегменты.
    pub async fn recv_segments(&self, stream_id: StreamId) -> Result<Vec<RealtimeSegment>> {
        let mut c = self.conn.lock().await;
        c.read_realtime_segments(stream_id)
    }

    /// Продвинуть приёмный цикл: обработать один пакет из UDP-сокета.
    pub async fn pump_once(&self) -> Result<usize> {
        let mut c = self.conn.lock().await;
        c.pump_once().await
    }

    /// Есть ли активный realtime-поток с id `stream_id`?
    pub async fn has_realtime(&self, stream_id: StreamId) -> bool {
        let c = self.conn.lock().await;
        c.streams_has_realtime(stream_id)
    }

    /// Отменить realtime-поток.
    pub async fn cancel_realtime(&self, stream_id: StreamId) -> Result<()> {
        let mut c = self.conn.lock().await;
        c.cancel_realtime_stream(stream_id).await
    }

    /// Отправить Ping (keep-alive) с PathTelemetry — keep-alive и обновление
    /// мнения пира о пути.
    pub async fn ping(&self) -> Result<()> {
        let mut c = self.conn.lock().await;
        c.ping().await
    }

    /// Текущая статистика соединения (телеометрия окна bandwidth/loss) + KPI.
    pub async fn stats(&self) -> ConnectionStats {
        let c = self.conn.lock().await;
        c.stats.clone()
    }

    /// Сырое соединение (для расширенного использования).
    pub fn inner(&self) -> Arc<tokio::sync::Mutex<Connection>> {
        self.conn.clone()
    }
}

/// Листенер realtime-транспорта.
pub struct TransportListener {
    listener: Listener,
}

impl TransportListener {
    /// Принять входящее соединение (ручной accept, как в data_plane_loopback).
    pub async fn accept(&self) -> Result<StreamTransport> {
        let conn = self.listener.accept().await?;
        Ok(StreamTransport::wrap(conn))
    }

    /// Локальный адрес листенера.
    pub fn local_addr(&self) -> Result<std::net::SocketAddr> {
        self.listener.local_addr()
    }
}

impl std::fmt::Debug for TransportListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TransportListener({:?})", self.listener.local_addr())
    }
}

impl std::fmt::Debug for StreamTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "StreamTransport(arc)")
    }
}
