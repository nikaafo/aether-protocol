//! Fallback WebSocket/SSE-туннель для корпоративных сетей без UDP.
//!
//! Когда UDP заблокирован (корп. сеть, отель, аэропорт), `AetherClient` может
//! автоматически переключиться на WebSocket-туннель: тот же realtime-поток,
//! та же семантика (CoS, budget, partial-order), но поверх TCP/443, который
//! выглядит как обычный HTTPS-трафик и проходит через большинство файрволов.
//!
//! Архитектура:
//! - `WsServer` слушает TCP, принимает WS-upgrade, шлёт/получает сегменты.
//! - `WsClient` подключается по `ws://host:port`, шлёт/получает сегменты.
//! - Протокол фреймов: JSON `{t:"seg", seq, deadline_ms, priority, data_b64}`.
//! - `WsTransport` — тонкая обёртка, совместимая с `StreamTransport` по методам
//!   (`send_segment`, `recv_segments`, `pump_once`, `open_realtime`).
//!
//! ```no_run
//! use aether_stream::WsClient;
//! # async fn demo() -> Result<(), aether_stream::WsError> {
//! let client = WsClient::connect("ws://127.0.0.1:9000/stream").await?;
//! # Ok(()) }
//! ```

use std::sync::Arc;
use std::time::Duration;

use aether_core::RealtimeSegment;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

/// Ошибки WS-туннеля.
#[derive(Debug)]
pub enum WsError {
    /// Сбой TCP-соединения или WS-handshake.
    Io(std::io::Error),
    /// Сбой WS-протокола (tungstenite). Box — `tungstenite::Error` ~136 байт,
    /// возвращать его по значению в `Result` триггерит `clippy::result_large_err`.
    Ws(Box<tokio_tungstenite::tungstenite::Error>),
    /// Сбой сериализации/десериализации фрейма.
    Frame(String),
    /// Некорректный URL.
    Url(String),
    /// Таймаут приёма.
    Timeout,
}

impl std::fmt::Display for WsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "WS I/O error: {e}"),
            Self::Ws(e) => write!(f, "WebSocket protocol error: {e}"),
            Self::Frame(m) => write!(f, "WS frame error: {m}"),
            Self::Url(m) => write!(f, "invalid WS URL: {m}"),
            Self::Timeout => write!(f, "WS receive timeout"),
        }
    }
}

impl std::error::Error for WsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Ws(e) => Some(e.as_ref()),
            _ => None,
        }
    }
}

impl From<std::io::Error> for WsError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<tokio_tungstenite::tungstenite::Error> for WsError {
    fn from(e: tokio_tungstenite::tungstenite::Error) -> Self {
        Self::Ws(Box::new(e))
    }
}

/// Тип фрейма WS-туннеля.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum FrameType {
    /// Сегмент (realtime-данные).
    Seg,
    /// Подтверждение приёма (flow control).
    Ack,
    /// Hello-рукопожатие при коннекте.
    Hello,
}

/// Фрейм WS-туннеля (JSON в text-WS-сообщении).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Frame {
    /// Тип фрейма.
    #[serde(rename = "t")]
    ty: FrameType,
    /// Порядковый номер сегмента (для `Seg`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    seq: Option<u64>,
    /// Deadline (UNIX epoch, мс) для `Seg`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    deadline_ms: Option<u64>,
    /// Приоритет (0..255) для `Seg`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    priority: Option<u8>,
    /// Данные (base64) для `Seg`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "serde_base64")]
    data: Option<Vec<u8>>,
    /// Количество подтверждённых сегментов (для `Ack`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ack_count: Option<u64>,
}

impl Frame {
    fn seg(seq: u64, deadline_ms: u64, priority: u8, data: Vec<u8>) -> Self {
        Self {
            ty: FrameType::Seg,
            seq: Some(seq),
            deadline_ms: Some(deadline_ms),
            priority: Some(priority),
            data: Some(data),
            ack_count: None,
        }
    }
}

/// (Де)сериализация base64 для поля `data`.
mod serde_base64 {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &Option<Vec<u8>>, ser: S) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(b) => ser.serialize_str(&STANDARD.encode(b)),
            None => ser.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Option<Vec<u8>>, D::Error> {
        let s: Option<String> = Option::deserialize(de)?;
        match s {
            Some(s) => STANDARD
                .decode(s)
                .map(Some)
                .map_err(serde::de::Error::custom),
            None => Ok(None),
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// WsClient — клиент WS-туннеля
// ═══════════════════════════════════════════════════════════════════════════

/// Клиент WS-туннеля: подключается к `WsServer` по `ws://host:port/path`.
pub struct WsClient {
    sink: Arc<Mutex<ClientSink>>,
}

/// Внутренний sink для отправки WS-сообщений.
struct WsSink<S> {
    ws: tokio_tungstenite::WebSocketStream<S>,
}

/// Type-alias для клиентского sink (MaybeTlsStream — connect_async возвращает его и для ws://).
type ClientSink = WsSink<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;
/// Type-alias для серверного sink (TcpStream — accept_async возвращает его).
type ServerSink = WsSink<tokio::net::TcpStream>;

impl WsClient {
    /// Подключиться к WS-туннелю `ws://host:port/path`.
    pub async fn connect(url: &str) -> Result<Self, WsError> {
        let url = parse_ws_url(url)?;
        let (ws, _response) = tokio_tungstenite::connect_async(url).await?;
        Ok(Self {
            sink: Arc::new(Mutex::new(WsSink { ws })),
        })
    }

    /// Отправить сегмент (реальные данные) в туннель.
    pub async fn send_segment(&self, seg: RealtimeSegment) -> Result<(), WsError> {
        let frame = Frame::seg(seg.sequence, seg.deadline_ms, seg.priority, seg.data);
        self.send_frame(&frame).await
    }

    /// Получить следующий готовый сегмент (с таймаутом).
    pub async fn recv_segment(&self, timeout: Duration) -> Result<RealtimeSegment, WsError> {
        let mut sink = self.sink.lock().await;
        let msg = match tokio::time::timeout(timeout, sink.ws.next()).await {
            Ok(Some(Ok(m))) => m,
            Ok(Some(Err(e))) => return Err(WsError::Ws(Box::new(e))),
            Ok(None) => {
                return Err(WsError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "WS closed",
                )));
            }
            Err(_) => return Err(WsError::Timeout),
        };
        drop(sink);
        let frame = frame_from_message(&msg)?;
        match frame.ty {
            FrameType::Seg => Ok(RealtimeSegment::new(
                frame.seq.unwrap_or(0),
                frame.deadline_ms.unwrap_or(0),
                frame.priority.unwrap_or(0),
                frame.data.unwrap_or_default(),
            )),
            _ => Err(WsError::Frame("unexpected frame type".into())),
        }
    }

    async fn send_frame(&self, frame: &Frame) -> Result<(), WsError> {
        let json = serde_json::to_string(frame).map_err(|e| WsError::Frame(e.to_string()))?;
        let mut sink = self.sink.lock().await;
        sink.ws
            .send(tokio_tungstenite::tungstenite::Message::text(json))
            .await
            .map_err(|e| WsError::Ws(Box::new(e)))
    }
}

/// Преобразовать WS-сообщение в фрейм.
fn frame_from_message(msg: &tokio_tungstenite::tungstenite::Message) -> Result<Frame, WsError> {
    match msg {
        tokio_tungstenite::tungstenite::Message::Text(s) => {
            if s.len() > MAX_FRAME_BYTES {
                return Err(WsError::Frame("frame too large".into()));
            }
            serde_json::from_str(s).map_err(|e| WsError::Frame(e.to_string()))
        }
        tokio_tungstenite::tungstenite::Message::Close(_) => Err(WsError::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "WS closed",
        ))),
        _ => Err(WsError::Frame("unexpected WS message type".into())),
    }
}

/// Максимальный размер WS-фрейма (1 МиБ) — защита от переполнения.
const MAX_FRAME_BYTES: usize = 1 << 20;
// ═══════════════════════════════════════════════════════════════════════════
// WsServer — сервер WS-туннеля
// ═══════════════════════════════════════════════════════════════════════════

/// Сервер WS-туннеля: слушает TCP, принимает WS-upgrade, шлёт/получает сегменты.
pub struct WsServer {
    listener: tokio::net::TcpListener,
}

/// Активная WS-сессия на стороне сервера.
pub struct WsSession {
    sink: Arc<Mutex<ServerSink>>,
}

impl WsServer {
    /// Запустить сервер на `addr` (например `127.0.0.1:9000`).
    pub async fn bind(addr: &str) -> Result<Self, WsError> {
        let listener = tokio::net::TcpListener::bind(addr).await?;
        Ok(Self { listener })
    }

    /// Принять входящее WS-соединение (блокирующий accept + WS-handshake).
    pub async fn accept(&self) -> Result<WsSession, WsError> {
        let (tcp, _peer) = self.listener.accept().await?;
        let ws = tokio_tungstenite::accept_async(tcp).await?;
        Ok(WsSession {
            sink: Arc::new(Mutex::new(WsSink { ws })),
        })
    }

    /// Локальный адрес сервера.
    pub fn local_addr(&self) -> Result<std::net::SocketAddr, WsError> {
        Ok(self.listener.local_addr()?)
    }
}

impl WsSession {
    /// Отправить сегмент клиенту.
    pub async fn send_segment(&self, seg: RealtimeSegment) -> Result<(), WsError> {
        let frame = Frame::seg(seg.sequence, seg.deadline_ms, seg.priority, seg.data);
        let json = serde_json::to_string(&frame).map_err(|e| WsError::Frame(e.to_string()))?;
        let mut sink = self.sink.lock().await;
        sink.ws
            .send(tokio_tungstenite::tungstenite::Message::text(json))
            .await
            .map_err(|e| WsError::Ws(Box::new(e)))
    }

    /// Получить следующий сегмент от клиента (с таймаутом).
    pub async fn recv_segment(&self, timeout: Duration) -> Result<RealtimeSegment, WsError> {
        let mut sink = self.sink.lock().await;
        let msg = match tokio::time::timeout(timeout, sink.ws.next()).await {
            Ok(Some(Ok(m))) => m,
            Ok(Some(Err(e))) => return Err(WsError::Ws(Box::new(e))),
            Ok(None) => {
                return Err(WsError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "WS closed",
                )));
            }
            Err(_) => return Err(WsError::Timeout),
        };
        drop(sink);
        let frame = frame_from_message(&msg)?;
        match frame.ty {
            FrameType::Seg => Ok(RealtimeSegment::new(
                frame.seq.unwrap_or(0),
                frame.deadline_ms.unwrap_or(0),
                frame.priority.unwrap_or(0),
                frame.data.unwrap_or_default(),
            )),
            _ => Err(WsError::Frame("unexpected frame type".into())),
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Утилиты
// ═══════════════════════════════════════════════════════════════════════════

/// Валидация WS-URL (`ws://` или `wss://`).
fn parse_ws_url(url: &str) -> Result<String, WsError> {
    let url = url.trim();
    if url.starts_with("ws://") || url.starts_with("wss://") {
        if url.len() > 8 {
            Ok(url.to_string())
        } else {
            Err(WsError::Url("empty host in WS URL".into()))
        }
    } else {
        Err(WsError::Url(format!(
            "expected ws:// or wss://, got: {url}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_seg_roundtrip() {
        let frame = Frame::seg(7, 1_700_000_200, 255, b"hello".to_vec());
        let json = serde_json::to_string(&frame).unwrap();
        let decoded: Frame = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.ty, FrameType::Seg);
        assert_eq!(decoded.seq, Some(7));
        assert_eq!(decoded.deadline_ms, Some(1_700_000_200));
        assert_eq!(decoded.priority, Some(255));
        assert_eq!(decoded.data, Some(b"hello".to_vec()));
    }

    #[test]
    fn frame_base64_roundtrip() {
        let data = vec![0u8, 1, 2, 250, 255, 128, 64];
        let frame = Frame::seg(0, 0, 0, data.clone());
        let json = serde_json::to_string(&frame).unwrap();
        assert!(json.contains("data"));
        let decoded: Frame = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.data, Some(data));
    }

    #[test]
    fn parse_ws_url_valid() {
        assert_eq!(
            parse_ws_url("ws://127.0.0.1:9000/stream").unwrap(),
            "ws://127.0.0.1:9000/stream"
        );
        assert_eq!(
            parse_ws_url("wss://example.com/ws").unwrap(),
            "wss://example.com/ws"
        );
    }

    #[test]
    fn parse_ws_url_invalid() {
        assert!(parse_ws_url("http://example.com").is_err());
        assert!(parse_ws_url("ws://").is_err());
    }
}
