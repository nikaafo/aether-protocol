//! Zero-config Aether SDK: одна строчка подключения, FEC+SLA включены.
//!
//! Разработчик не думает «включить ли FEC» — как HTTPS шифрует по умолчанию.
//! `AetherClient::connect("aether://host:port")` создаёт `Config` с адаптивным
//! FEC (K=8, R=1.5), CoS=Interactive, latency budget 200 мс и открывает
//! realtime-поток поверх `aether_core::Connection`.
//!
//! ```no_run
//! use aether_stream::AetherClient;
//! # async fn demo() -> Result<(), aether_stream::AetherError> {
//! let (client, stream) = AetherClient::connect_stream("aether://127.0.0.1:9000").await?;
//! client.send_token_with_budget(stream, b"hello", 200).await?;
//! let tokens = client.recv_tokens(stream).await?;
//! # Ok(()) }
//! ```

use std::time::{SystemTime, UNIX_EPOCH};

use aether_core::{Config, ErasureFecConfig, RealtimeSegment, RealtimeStreamSpec, StreamId};

use crate::transport::StreamTransport;
#[cfg(feature = "ws")]
use crate::ws::WsClient;

/// Ошибки Aether SDK.
#[derive(Debug)]
pub enum AetherError {
    /// Некорректный URL (`aether://host:port` или `host:port`).
    Url(String),
    /// Ошибка транспорта aether-core (handshake, сеть, FEC).
    Core(aether_core::Error),
    /// Ошибка WS-туннеля (fallback, feature `ws`).
    #[cfg(feature = "ws")]
    Ws(crate::ws::WsError),
}

impl std::fmt::Display for AetherError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Url(msg) => write!(f, "invalid Aether URL: {msg}"),
            Self::Core(e) => write!(f, "Aether transport error: {e}"),
            #[cfg(feature = "ws")]
            Self::Ws(e) => write!(f, "Aether WS error: {e}"),
        }
    }
}

impl std::error::Error for AetherError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Core(e) => Some(e),
            #[cfg(feature = "ws")]
            Self::Ws(e) => Some(e),
            _ => None,
        }
    }
}

impl From<aether_core::Error> for AetherError {
    fn from(e: aether_core::Error) -> Self {
        Self::Core(e)
    }
}

#[cfg(feature = "ws")]
impl From<crate::ws::WsError> for AetherError {
    fn from(e: crate::ws::WsError) -> Self {
        Self::Ws(e)
    }
}

/// Живой клиент: UDP (предпочтительный) или WS (fallback в корп. сети).
/// Возвращается `connect_with_fallback` — разработчику не важно, какой транспорт.
#[cfg(feature = "ws")]
pub enum LiveClient {
    /// Основной UDP-транспорт (aether-core).
    Udp(AetherClient),
    /// Fallback WebSocket-туннель (корп. сеть без UDP).
    Ws(WsClient),
}

/// Zero-config Aether SDK client: одна строчка подключения, FEC+SLA включены.
///
/// Автоматически включает:
/// - адаптивный erasure-FEC (K=8, R=1.5) — восстанавливает потери без retransmit;
/// - CoS=Interactive + latency budget 200 мс (anti-HOL, anti-bufferbloat);
/// - частичный порядок (partial-order) с окном OOO=8.
#[derive(Clone)]
pub struct AetherClient {
    transport: StreamTransport,
}

impl AetherClient {
    /// Подключиться к серверу `aether://host:port` (или `host:port`) с автоматическим
    /// FEC+SLA. Одна строчка — как `AetherClient::connect(url).await?`.
    pub async fn connect(url: &str) -> Result<Self, AetherError> {
        let addr = parse_aether_url(url)?;
        let config = Self::default_config();
        let transport = StreamTransport::connect(&addr, config).await?;
        Ok(Self { transport })
    }

    /// Подключиться и сразу открыть realtime-поток (FEC включится автоматически
    /// из `config.erasure.enabled`). Возвращает клиент и id потока.
    pub async fn connect_stream(url: &str) -> Result<(Self, StreamId), AetherError> {
        let client = Self::connect(url).await?;
        let stream = client.open_stream().await?;
        Ok((client, stream))
    }

    /// Подключиться через WebSocket-туннель (`ws://host:port/path`) — fallback
    /// для корпоративных сетей без UDP. Требует feature `ws`.
    #[cfg(feature = "ws")]
    pub async fn connect_ws(url: &str) -> Result<WsClient, AetherError> {
        Ok(WsClient::connect(url).await?)
    }

    /// Авто-fallback UDP→WS: пробует UDP (`aether://host:port`), при неудаче
    /// (таймаут/сбой) — WS (`ws://host:port/stream`). Разработчику не важно,
    /// какой транспорт: возвращает `LiveClient` (UDP или WS).
    #[cfg(feature = "ws")]
    pub async fn connect_with_fallback(host: &str, port: u16) -> Result<LiveClient, AetherError> {
        let udp_url = format!("aether://{host}:{port}");
        match Self::connect(&udp_url).await {
            Ok(client) => {
                tracing::info!("AetherClient: UDP transport active for {host}:{port}");
                Ok(LiveClient::Udp(client))
            }
            Err(udp_err) => {
                let ws_url = format!("ws://{host}:{port}/stream");
                tracing::warn!(
                    "AetherClient: UDP failed ({udp_err}), falling back to WS: {ws_url}"
                );
                match WsClient::connect(&ws_url).await {
                    Ok(ws) => {
                        tracing::info!("AetherClient: WS fallback active for {host}:{port}");
                        Ok(LiveClient::Ws(ws))
                    }
                    Err(ws_err) => {
                        tracing::error!("AetherClient: WS fallback also failed: {ws_err}");
                        Err(ws_err.into())
                    }
                }
            }
        }
    }

    /// Открыть realtime-поток с CoS=Interactive, budget=200 мс, partial-order.
    /// FEC активируется автоматически (см. `aether_core::Connection`, строка ≈693).
    pub async fn open_stream(&self) -> Result<StreamId, AetherError> {
        let spec = RealtimeStreamSpec {
            max_ooo: 8,
            max_latency_ms: 200,
            cancel_token: 0xDEAD_BEEF,
            erasure: None, // FEC берётся из config.erasure.enabled
        };
        let id = self.transport.open_realtime(spec, 255).await?;
        Ok(id)
    }
}

// ── Высокоуровневые методы SDK ──────────────────────────────────────────
impl AetherClient {
    /// Отправить один токен (realtime-сегмент) в поток `stream_id`.
    /// `deadline_ms` — абсолютный дедлайн (UNIX epoch, мс); просроченные сегменты
    /// выбрасываются (anti-HOL).
    pub async fn send_token(
        &self,
        stream_id: StreamId,
        token: &[u8],
        deadline_ms: u64,
    ) -> Result<(), AetherError> {
        let seg = RealtimeSegment::new(0, deadline_ms, 255, token.to_vec());
        self.transport.send_segment(stream_id, seg).await?;
        Ok(())
    }

    /// Отправить токен с дедлайном `now + budget_ms` (удобство для пилота).
    pub async fn send_token_with_budget(
        &self,
        stream_id: StreamId,
        token: &[u8],
        budget_ms: u64,
    ) -> Result<(), AetherError> {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        self.send_token(stream_id, token, now_ms + budget_ms).await
    }

    /// Получить накопленные готовые realtime-сегменты (токены) из потока.
    /// Возвращает пустой вектор, если готовых сегментов ещё нет.
    pub async fn recv_tokens(&self, stream_id: StreamId) -> Result<Vec<Vec<u8>>, AetherError> {
        let segs = self.transport.recv_segments(stream_id).await?;
        Ok(segs.into_iter().map(|s| s.data).collect())
    }

    /// Продвинуть приёмный цикл: обработать один пакет из UDP-сокета.
    /// Возвращает число обработанных байт (0 — нет данных).
    pub async fn pump(&self) -> Result<usize, AetherError> {
        let n = self.transport.pump_once().await?;
        Ok(n)
    }

    /// Сырой транспорт (для расширенного использования).
    pub fn transport(&self) -> &StreamTransport {
        &self.transport
    }

    /// Конфигурация по умолчанию: FEC включён (K=8, R=1.5), CoS=Interactive.
    /// Адаптивный FEC (`aether_core::LossEstimator`) сам вернёт R→1.0 на чистом канале.
    pub fn default_config() -> Config {
        Config {
            erasure: ErasureFecConfig {
                enabled: true,
                k: 8,
                symbol_size: 256,
                redundancy: 1.5,
                ..ErasureFecConfig::default()
            },
            ..Default::default()
        }
    }
}

#[cfg(feature = "ws")]
impl LiveClient {
    /// Отправить токен через активный транспорт (UDP или WS).
    /// `deadline_ms` — абсолютный дедлайн (UNIX epoch, мс).
    pub async fn send(&self, token: &[u8], deadline_ms: u64) -> Result<(), AetherError> {
        match self {
            Self::Udp(c) => c.send_token(2, token, deadline_ms).await,
            Self::Ws(ws) => ws
                .send_segment(RealtimeSegment::new(0, deadline_ms, 255, token.to_vec()))
                .await
                .map_err(Into::into),
        }
    }

    /// Получить токены через активный транспорт (с таймаутом).
    pub async fn recv(&self, timeout: std::time::Duration) -> Result<Vec<Vec<u8>>, AetherError> {
        match self {
            Self::Udp(c) => c.recv_tokens(2).await,
            Self::Ws(ws) => {
                let seg = ws.recv_segment(timeout).await.map_err(AetherError::from)?;
                Ok(vec![seg.data])
            }
        }
    }
}

/// Разобрать `aether://host:port` или `host:port` → `host:port`.
pub(crate) fn parse_aether_url(url: &str) -> Result<String, AetherError> {
    let url = url.trim();
    let rest = if let Some(rest) = url.strip_prefix("aether://") {
        rest
    } else if url.contains("://") {
        return Err(AetherError::Url(format!(
            "unsupported scheme, expected aether://: {url}"
        )));
    } else {
        url
    };
    if rest.is_empty() {
        return Err(AetherError::Url("empty host:port".into()));
    }
    if rest.rsplit_once(':').is_some() {
        Ok(rest.to_string())
    } else {
        Err(AetherError::Url(format!("missing port in {url}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_aether_url_valid() {
        assert_eq!(
            parse_aether_url("aether://127.0.0.1:9000").unwrap(),
            "127.0.0.1:9000"
        );
        assert_eq!(
            parse_aether_url("aether://example.com:443").unwrap(),
            "example.com:443"
        );
    }

    #[test]
    fn parse_aether_url_plain() {
        assert_eq!(
            parse_aether_url("127.0.0.1:9000").unwrap(),
            "127.0.0.1:9000"
        );
    }

    #[test]
    fn parse_aether_url_invalid() {
        assert!(parse_aether_url("https://example.com:443").is_err());
        assert!(parse_aether_url("aether://").is_err());
        assert!(parse_aether_url("nocolon").is_err());
    }
}
