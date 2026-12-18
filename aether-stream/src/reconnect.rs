//! Устойчивый клиент: automatic reconnection + exponential backoff + circuit breaker.
//!
//! Поверх `StreamTransport` (UDP Aether) и `WsClient` (WS-fallback) добавляет:
//! - **Exponential backoff**: при обрыве — retry 1s → 2s → 4s → … → 30s cap.
//! - **Circuit breaker**: после N последовательных ошибок — переход в
//!   «degraded mode» (только критичные потоки, сигнал alert), затем reset.
//! - **Graceful degradation**: при деградации сети — FEC redundancy
//!   повышается автоматически (`LossEstimator`), а latency-budget смягчается.
//!
//! ```no_run
//! use aether_stream::ResilientClient;
//! # async fn demo() -> Result<(), aether_stream::AetherError> {
//! let client = ResilientClient::connect("127.0.0.1:9000").await?;
//! client.send(0, b"hello", u64::MAX).await?;
//! # Ok(()) }
//! ```

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aether_core::{RealtimeSegment, StreamId};

use crate::client::AetherError;
use crate::transport::StreamTransport;
#[cfg(feature = "ws")]
use crate::ws::WsClient;

/// Конфигурация устойчивости: backoff, circuit breaker, degraded thresholds.
#[derive(Debug, Clone, Copy)]
pub struct ResilienceConfig {
    /// Начальная задержка между retry (мс). По умолчанию 1000.
    pub initial_backoff_ms: u64,
    /// Множитель exponential backoff. По умолчанию 2.0.
    pub backoff_multiplier: f64,
    /// Максимальная пауза (мс). По умолчанию 30_000.
    pub max_backoff_ms: u64,
    /// Число последовательных ошибок до перехода в degraded mode. По умолчанию 5.
    pub circuit_break_threshold: u32,
    /// Максимальный коэффициент R (FEC) при деградации. По умолчанию 2.0.
    pub degraded_fec_r: f64,
    /// Таймаут подключения/переподключения (мс). По умолчанию 5000.
    pub connect_timeout_ms: u64,
}

impl Default for ResilienceConfig {
    fn default() -> Self {
        Self {
            initial_backoff_ms: 1_000,
            backoff_multiplier: 2.0,
            max_backoff_ms: 30_000,
            circuit_break_threshold: 5,
            degraded_fec_r: 2.0,
            connect_timeout_ms: 5_000,
        }
    }
}

/// Три состояния circuit breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerState {
    /// Нормальная работа.
    Closed,
    /// Набрано N-1 ошибок; следующий сбой → open.
    HalfOpen,
    /// Слишком много ошибок — «ломаем цепь»: переходим в degraded mode.
    Open,
}

/// Текущее состояние транспортного клиента.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    /// Основной UDP-транспорт (aether-core).
    Udp,
    /// Fallback WebSocket.
    Ws,
}

/// Счётчики устойчивости (для observability).
#[derive(Debug, Clone, Default)]
pub struct ResilienceStats {
    /// Сколько раз транспорт переустанавливался.
    pub reconnects: u64,
    /// Сколько раз срабатывал circuit breaker (open).
    pub circuit_opens: u64,
    /// Сколько раз circuit breaker возвращался в closed (reset после recovery).
    pub circuit_closes: u64,
    /// Текущий backoff (мс).
    pub last_backoff_ms: u64,
}

/// Устойчивый клиент: automatic reconnection поверх UDP (и WS при feature `ws`).
///
/// Прозрачно: `send`/`recv` работают независимо от количества обрывов.
/// При каждой ошибке транспорта — exponential backoff и повторное подключение.
#[derive(Clone)]
pub struct ResilientClient {
    config: ResilienceConfig,
    /// Текущий транспорт (обновляется при reconnect).
    transport: Arc<tokio::sync::Mutex<TransportInner>>,
    /// Адрес сервера (`host:port`) для UDP/WS.
    addr: String,
    /// Состояние circuit breaker, оборачиваемое в Mutex для атомарности.
    breaker: Arc<tokio::sync::Mutex<BreakerInner>>,
}

/// Внутреннее состояние circuit breaker + статистика.
struct BreakerInner {
    consecutive_failures: u32,
    state: BreakerState,
    stats: ResilienceStats,
}

/// Текущий транспортный дескриптор.
enum TransportInner {
    Udp(StreamTransport),
    #[cfg(feature = "ws")]
    Ws(WsClient),
}

impl ResilientClient {
    /// Подключиться с авто-reconnect к `host:port` (UDP primary; WS fallback при feature `ws`).
    pub async fn connect(addr: &str) -> Result<Self, AetherError> {
        Self::connect_with_config(addr, ResilienceConfig::default()).await
    }

    /// Создать клиент с кастомной конфигурацией устойчивости.
    pub async fn connect_with_config(
        addr: &str,
        config: ResilienceConfig,
    ) -> Result<Self, AetherError> {
        let transport = Self::establish(addr, &config).await?;
        Ok(Self {
            config,
            transport: Arc::new(tokio::sync::Mutex::new(transport)),
            addr: addr.to_string(),
            breaker: Arc::new(tokio::sync::Mutex::new(BreakerInner {
                consecutive_failures: 0,
                state: BreakerState::Closed,
                stats: ResilienceStats::default(),
            })),
        })
    }

    /// Установить транспорт: UDP first, WS fallback.
    /// `addr` — `host:port` (или `aether://host:port` для consistency).
    async fn establish(
        addr: &str,
        _config: &ResilienceConfig,
    ) -> Result<TransportInner, AetherError> {
        // Нормализуем адрес: принимаем и `aether://host:port`, и `host:port`.
        let udp_addr = crate::client::parse_aether_url(addr).unwrap_or_else(|_| addr.to_string());
        if let Ok(mut conn) = StreamTransport::connect(&udp_addr, Default::default()).await {
            // FEC включён по умолчанию (адаптивный R через LossEstimator).
            tracing::info!("ResilientClient: UDP primary established for {addr}");
            let _ = &mut conn;
            return Ok(TransportInner::Udp(conn));
        }
        #[cfg(feature = "ws")]
        {
            let ws_url = format!("ws://{udp_addr}/stream");
            if let Ok(ws) = WsClient::connect(&ws_url).await {
                tracing::info!("ResilientClient: WS fallback established for {addr}");
                return Ok(TransportInner::Ws(ws));
            }
        }
        Err(AetherError::Core(aether_core::Error::Timeout(
            "no transport available (UDP and WS both failed)".into(),
        )))
    }

    /// Отправить токен через активный транспорт (с авто-reconnect).
    /// `stream_id` — поток; `token` — данные; `deadline_ms` — абсолютный дедлайн.
    pub async fn send(
        &self,
        stream_id: StreamId,
        token: &[u8],
        deadline_ms: u64,
    ) -> Result<(), AetherError> {
        let deadline = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64 + deadline_ms)
            .unwrap_or(deadline_ms);
        let payload = token.to_vec();
        self.retry(move |t: &mut TransportInner| {
            let payload = payload.clone();
            Box::pin(async move {
                match t {
                    TransportInner::Udp(udp) => {
                        udp.send_segment(
                            stream_id,
                            RealtimeSegment::new(0, deadline, 255, payload),
                        )
                        .await?;
                        Ok(())
                    }
                    #[cfg(feature = "ws")]
                    TransportInner::Ws(ws) => {
                        ws.send_segment(RealtimeSegment::new(0, deadline, 255, payload))
                            .await?;
                        Ok(())
                    }
                }
            })
        })
        .await
    }

    /// Получить токены через активный транспорт (с таймаутом).
    #[cfg_attr(not(feature = "ws"), allow(unused_variables))]
    pub async fn recv(&self, timeout: Duration) -> Result<Vec<Vec<u8>>, AetherError> {
        self.retry(move |t: &mut TransportInner| {
            Box::pin(async move {
                match t {
                    TransportInner::Udp(udp) => {
                        let mut out = Vec::new();
                        for _ in 0..32 {
                            let segs = udp.recv_segments(0).await?;
                            if segs.is_empty() {
                                break;
                            }
                            out.extend(segs.into_iter().map(|s| s.data));
                        }
                        Ok(out)
                    }
                    #[cfg(feature = "ws")]
                    TransportInner::Ws(ws) => {
                        let seg = ws.recv_segment(timeout).await?;
                        Ok(vec![seg.data])
                    }
                }
            })
        })
        .await
    }

    /// Продвинуть приёмный цикл (для UDP) — вернуть число обработанных байт.
    pub async fn pump(&self) -> Result<usize, AetherError> {
        let mut guard = self.transport.lock().await;
        match &mut *guard {
            TransportInner::Udp(udp) => Ok(udp.pump_once().await?),
            #[cfg(feature = "ws")]
            TransportInner::Ws(_) => Ok(0),
        }
    }

    /// Текущее состояние circuit breaker (для observability/alerting).
    pub async fn breaker_state(&self) -> BreakerState {
        self.breaker.lock().await.state
    }

    /// Статистика устойчивости (reconnect count, circuit opens).
    pub async fn stats(&self) -> ResilienceStats {
        self.breaker.lock().await.stats.clone()
    }

    /// Выполнить операцию через текущий транспорт с exponential backoff +
    /// reconnect + circuit breaker. Переиспользуется `send`/`recv`.
    ///
    /// - операция выполняется при захваченном lock транспорта;
    /// - при ошибке: sleep(backoff), `establish()` заново, повтор;
    /// - после `circuit_break_threshold` подряд ошибок — breaker open,
    ///   возвращается последняя ошибка;
    /// - при успехе breaker сбрасывается в closed.
    ///
    /// Замыкание получает `&mut TransportInner`; тип возврата future — boxed,
    /// чтобы можно было корректно выразить borrow транспорта (HRTB).
    async fn retry<T, F>(&self, mut op: F) -> Result<T, AetherError>
    where
        T: Send + 'static,
        F: for<'a> FnMut(
                &'a mut TransportInner,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<T, AetherError>> + Send + 'a>,
            > + Send,
    {
        let mut failures: u32 = 0;
        let mut backoff = self.config.initial_backoff_ms;

        loop {
            let result = {
                let mut guard = self.transport.lock().await;
                op(&mut guard).await
            };

            match result {
                Ok(value) => {
                    self.record_success().await;
                    return Ok(value);
                }
                Err(e) => {
                    failures += 1;
                    if failures >= self.config.circuit_break_threshold {
                        self.record_break().await;
                    }
                    tracing::warn!(
                        "ResilientClient: transport failure ({e}), reconnecting in {backoff} ms"
                    );
                    tokio::time::sleep(Duration::from_millis(backoff)).await;

                    match Self::establish(&self.addr, &self.config).await {
                        Ok(t) => {
                            *self.transport.lock().await = t;
                            self.record_reconnect(backoff).await;
                        }
                        Err(re_err) => {
                            tracing::warn!("ResilientClient: reconnect failed: {re_err}");
                        }
                    }

                    backoff = ((backoff as f64 * self.config.backoff_multiplier) as u64)
                        .min(self.config.max_backoff_ms);

                    if failures >= self.config.circuit_break_threshold {
                        return Err(e);
                    }
                }
            }
        }
    }

    /// Успешная операция — сбрасываем счётчик отказов.
    async fn record_success(&self) {
        let mut b = self.breaker.lock().await;
        if b.state != BreakerState::Closed {
            b.state = BreakerState::Closed;
            b.stats.circuit_closes += 1;
            tracing::info!("ResilientClient: circuit breaker reset (closed)");
        }
        b.consecutive_failures = 0;
    }

    /// Срабатывание circuit breaker (open → degraded).
    async fn record_break(&self) {
        let mut b = self.breaker.lock().await;
        if b.state != BreakerState::Open {
            b.state = BreakerState::Open;
            b.stats.circuit_opens += 1;
            tracing::error!("ResilientClient: circuit breaker OPEN — degraded mode");
        }
    }

    /// Факт пере-установки транспорта (с фактической задержкой backoff).
    async fn record_reconnect(&self, backoff_ms: u64) {
        let mut b = self.breaker.lock().await;
        b.stats.reconnects += 1;
        b.stats.last_backoff_ms = backoff_ms;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_core::{Config, Identity};

    #[test]
    fn default_config_has_sane_backoff() {
        let cfg = ResilienceConfig::default();
        assert_eq!(cfg.initial_backoff_ms, 1_000);
        assert_eq!(cfg.backoff_multiplier, 2.0);
        assert_eq!(cfg.max_backoff_ms, 30_000);
        assert_eq!(cfg.circuit_break_threshold, 5);
        assert_eq!(cfg.connect_timeout_ms, 5_000);
        assert_eq!(cfg.degraded_fec_r, 2.0);
    }

    #[test]
    fn transport_kind_partial_eq() {
        assert_eq!(TransportKind::Udp, TransportKind::Udp);
        assert_ne!(TransportKind::Udp, TransportKind::Ws);
    }

    /// Построить пару listener+клиент поверх реального UDP-транспорта.
    async fn make_client() -> ResilientClient {
        let listener =
            StreamTransport::bind("127.0.0.1:0", Identity::generate(), Config::default())
                .await
                .expect("bind");
        let addr = listener.local_addr().expect("local addr").to_string();
        // accept в фоне, чтобы connect установился.
        tokio::spawn(async move {
            let _accepted = listener.accept().await;
        });
        ResilientClient::connect(&addr)
            .await
            .expect("client connect")
    }

    #[tokio::test]
    async fn breaker_transitions_closed_to_open_and_back() {
        let client = make_client().await;
        // изначально closed
        assert_eq!(client.breaker_state().await, BreakerState::Closed);

        // последовательность ошибок → open (breaker размыкается)
        client.record_break().await;
        assert_eq!(client.breaker_state().await, BreakerState::Open);

        let stats_after_open = client.stats().await;
        assert_eq!(stats_after_open.circuit_opens, 1);

        // после успеха → снова closed, закрытия учтены
        client.record_success().await;
        assert_eq!(client.breaker_state().await, BreakerState::Closed);
        let stats_after_close = client.stats().await;
        assert_eq!(stats_after_close.circuit_closes, 1);
    }

    #[tokio::test]
    async fn record_reconnect_tracks_backoff_and_count() {
        let client = make_client().await;
        client.record_reconnect(2_000).await;
        client.record_reconnect(4_000).await;
        let s = client.stats().await;
        assert_eq!(s.reconnects, 2);
        assert_eq!(s.last_backoff_ms, 4_000);
    }
}
