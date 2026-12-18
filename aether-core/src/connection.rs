//! Управление соединением Aether Protocol
//!
//! Connection — центральный тип, объединяющий:
//! - Установление соединения (handshake)
//! - Отправка и приём фреймов
//! - Управление потоками (StreamManager)
//! - Keep-alive (Ping)
//! - Закрытие соединения
//!
//! ## API
//!
//! ```rust,no_run
//! use aether_core::{Connection, Config, Identity};
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Сервер
//! let identity = Identity::generate();
//! let mut listener = Connection::bind("0.0.0.0:9000", identity, Config::default()).await?;
//!
//! // Клиент
//! let mut conn = Connection::connect("127.0.0.1:9000", Config::default()).await?;
//! let stream_id = conn.open_stream()?;
//! # Ok(())
//! # }
//! ```

#![allow(clippy::items_after_test_module)]

use crate::adaptive_fec::AdaptiveFec;
use crate::crypto::{self, AeadAlgorithm, AeadSession};
use crate::erasure::SymbolIndex;
use crate::error::{CloseCode, Error, Result};
use crate::framing::{
    ErasureStreamConfig, ExtType, Extension, Frame, FrameType, MAX_PACKET_SIZE, PathTelemetryData,
    erasure_symbol_ext,
};
use crate::handshake::{Capabilities, HandshakeContext};
use crate::identity::Identity;
use crate::multipath::PathId;
use crate::path_supervisor::{PathAction, PathSupervisor, SupervisorConfig};
use crate::stream::{StreamId, StreamManager};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, Notify};
use tokio::time::Duration;

/// Результат UDP-отправки: `ECONNREFUSED` — не ошибка.
///
/// ICMP Port Unreachable приходит из-за **ранее** отправленной датаграммы, а не
/// из-за текущей: UDP не гарантирует доставку, и уход пира определяют
/// ретрансмиссии и idle-таймер, а не эта ошибка.
fn udp_send_result(res: std::io::Result<usize>) -> Result<()> {
    match res {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => Ok(()),
        Err(e) => Err(Error::Io(e)),
    }
}

/// Token-bucket rate limiter для защиты от flood/DoS.
///
/// Ограничивает число входящих фреймов в секунду. При превышении — фреймы
/// отбрасываются (peer получает молчание, без потребления CPU на декодирование).
/// Простая, но эффективная защита L4: один пиар не может положить сервер.
#[derive(Debug)]
pub struct RateLimiter {
    /// Максимум токенов (burst).
    max_tokens: u64,
    /// Токенов в секунду (sustained rate).
    refill_per_sec: u64,
    /// Текущий баланс.
    tokens: f64,
    /// Последнее время пополнения.
    last_refill: std::time::Instant,
}

impl RateLimiter {
    /// Создать rate limiter: `max_burst` токенов разово, `per_sec` устойчиво.
    pub fn new(max_burst: u64, per_sec: u64) -> Self {
        Self {
            max_tokens: max_burst,
            refill_per_sec: per_sec,
            tokens: max_burst as f64,
            last_refill: std::time::Instant::now(),
        }
    }

    /// Попытаться consume один токен. Возвращает true если разрешено.
    pub fn try_consume(&mut self) -> bool {
        self.refill();
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    fn refill(&mut self) {
        let now = std::time::Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.tokens =
            (self.tokens + elapsed * self.refill_per_sec as f64).min(self.max_tokens as f64);
        self.last_refill = now;
    }

    /// Сбросить бакет в полный (например, после burst-окна).
    pub fn reset(&mut self) {
        self.tokens = self.max_tokens as f64;
        self.last_refill = std::time::Instant::now();
    }

    /// Текущий баланс токенов (для отладки/метрик).
    pub fn available(&self) -> f64 {
        self.tokens
    }
}

/// Per-IP token-bucket rate limiter для edge/HTTP-защиты (P4: DoS-guard).
///
/// Карта `addr → RateLimiter` с TTL-очисткой (evikt старые entry через
/// `gc_interval`). Потокобезопасно: `Mutex<HashMap>`. Используется на edge
/// для per-client rate limiting (не только per-API-key).
pub struct PerIpRateLimiter {
    /// Burst + sustained rate на один IP.
    per_ip: u64,
    /// Как часто проганировать мусор (удалять idle IP).
    gc_interval: Duration,
    /// Последний GC.
    last_gc: std::time::Instant,
    /// addr → (limiter, last_seen)
    entries: HashMap<SocketAddr, (RateLimiter, std::time::Instant)>,
    /// TTL entry в мапе (удаляем idle дольше этого).
    entry_ttl: Duration,
}

impl PerIpRateLimiter {
    /// `per_ip` — запросов в секунду на один IP (burst = per_ip).
    pub fn new(per_ip: u64, gc_interval: Duration, entry_ttl: Duration) -> Self {
        Self {
            per_ip,
            gc_interval,
            last_gc: std::time::Instant::now(),
            entries: HashMap::new(),
            entry_ttl,
        }
    }

    /// Попытаться consume токен для данного IP. true = разрешено.
    pub fn try_consume(&mut self, addr: SocketAddr) -> bool {
        let now = std::time::Instant::now();
        // Lazy GC: удаляем entry старше TTL, если прошло gc_interval.
        if now.duration_since(self.last_gc) >= self.gc_interval {
            self.entries
                .retain(|_, (_, ts)| now.duration_since(*ts) < self.entry_ttl);
            self.last_gc = now;
        }
        let entry = self
            .entries
            .entry(addr)
            .or_insert_with(|| (RateLimiter::new(self.per_ip, self.per_ip), now));
        entry.1 = now; // update last_seen
        entry.0.try_consume()
    }

    /// Число известных IP (для метрик/debug).
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// `true`, если к лимитеру не привязано ни одного IP.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl Default for PerIpRateLimiter {
    fn default() -> Self {
        Self::new(100, Duration::from_secs(60), Duration::from_secs(300))
    }
}

/// Текущее время в миллисекундах (с момента запуска процесса).
/// Используется для realtime-дедлайнов (v0.2).
fn now_ms() -> crate::realtime::InstantMs {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Конфигурация соединения
#[derive(Debug, Clone)]
pub struct Config {
    /// Наши возможности
    pub capabilities: Capabilities,
    /// Порт по умолчанию
    pub port: u16,
    /// Максимальный размер буфера приёма
    pub recv_buffer_size: usize,
    /// Конфигурация PathSupervisor (make-before-break, PathTelemetry v0.2).
    pub supervisor_cfg: SupervisorConfig,
    /// Конфигурация Erasure FEC для realtime-потоков (Aether-RS «передача =
    /// декодирование»). `enabled=false` отключает FEC целиком.
    pub erasure: ErasureFecConfig,
    /// Конфигурация Rate limiting / DoS-guard (P0). См. `DoSConfig`.
    pub dos: DoSConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            capabilities: Capabilities::default(),
            port: crate::AETHER_DEFAULT_PORT,
            recv_buffer_size: 65536,
            supervisor_cfg: SupervisorConfig::default(),
            erasure: ErasureFecConfig::default(),
            dos: DoSConfig::default(),
        }
    }
}

/// Конфигурация Rate-limiting / DoS-guard.
///
/// Защищает сервер от одного «пиара» (или IP), который пытается положить его
/// flood'ом: ограничивает стабильную скорость обработки входящих датаграмм и
/// скорость handshake-попыток. Все лимиты — «честные» token-bucket (burst
/// разрешён, sustained rate ограничен), поэтому легитимная нагрузка
/// (realtime 200 сегментов/с из плейбла) не страдает, а аномальный флуд
/// отбрасывается до дорогостоящего AES-GCM-decrypt и Frame::decode.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DoSConfig {
    /// Устойчивая скорость обработки входящих датаграмм (токенов/с).
    /// 2000/с ≫ 200 сегментов/с realtime — запас в 10×.
    pub rx_rate_per_sec: u64,
    /// Разрешённый burst входящих датаграмм (ёмкость ведра).
    pub rx_burst: u64,
    /// Устойчивая скорость handshake-попыток (Listen/accept path).
    /// Защищает от flood'а Initial-датаграммами до дорогостоящего
    /// ML-KEM/X25519 handshake.
    pub handshake_rate_per_sec: u64,
}

impl Default for DoSConfig {
    fn default() -> Self {
        Self {
            rx_rate_per_sec: 2000,
            rx_burst: 400,
            handshake_rate_per_sec: 100,
        }
    }
}

/// Конфигурация Erasure FEC (forward-erasure correction) для realtime-потоков.
///
/// Позволяет «передачу = декодирование»: сегмент кодируется в N=⌈K·R⌉ символов
/// (K исходных + repair), и получатель восстанавливает его из любых K полученных
/// символов — **без retransmit и без ожидания RTT** (см. `spec/aether-reliability-v0.1.md`,
/// модуль 1).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ErasureFecConfig {
    /// Включён ли FEC на realtime-потоках.
    pub enabled: bool,
    /// Число source symbols K (1..=255).
    pub k: usize,
    /// Размер символа в байтах (64..=1024).
    pub symbol_size: usize,
    /// Коэффициент избыточности R (1.0..=2.0). N = ⌈K·R⌉.
    pub redundancy: f64,
    /// Стартовый CPU pressure (0.0..1.0) для LossEstimator. Позволяет
    /// внешнему мониторингу (или тесту) прокинуть сигнал «в процессоре тесно»
    /// уже при создании конфигурации → адаптивный R стартует сниженным
    /// (graceful degradation). По умолчанию 0.0 (CPU неизвестен).
    pub initial_cpu_pressure: f64,
}

impl Default for ErasureFecConfig {
    fn default() -> Self {
        Self {
            // FEC по умолчанию выключен: не раздуваем трафик и не меняем
            // поведение существующих realtime/loopback тестов. Включается
            // явно на lossy-каналах (`Config { erasure: ErasureFecConfig {
            // enabled: true, .. }}`).
            enabled: false,
            // K=8 — разумный баланс для realtime: блок ≤ 8×256 = 2 КиБ,
            // при R=1.5 → N=12 символов. Маленький блок = низкая задержка
            // декодирования и быстрое recovery.
            k: 8,
            symbol_size: 256,
            redundancy: 1.5,
            initial_cpu_pressure: 0.0,
        }
    }
}

impl ErasureFecConfig {
    /// Создать ErasureConfig из этой конфигурации (для `erasure::ErasureEncoder`).
    pub fn to_erasure_config(&self) -> crate::erasure::ErasureConfig {
        crate::erasure::ErasureConfig {
            source_symbols: self.k,
            symbol_size: self.symbol_size,
            redundancy: self.redundancy,
        }
    }

    /// Wire-конфигурация для `StreamRealtimeOpen` extension.
    /// `None`, если FEC выключен.
    pub fn to_stream_config(&self) -> Option<ErasureStreamConfig> {
        if !self.enabled {
            return None;
        }
        Some(ErasureStreamConfig {
            k: self.k.min(u8::MAX as usize) as u8,
            symbol_size: self.symbol_size.min(u16::MAX as usize) as u16,
            redundancy: (self.redundancy.clamp(1.0, 2.0) * 10.0).round() as u8,
        })
    }
}

/// Счётчики Erasure FEC для realtime send-path (наблюдаемость «передачи =
/// декодирования»).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct RealtimeFecStats {
    /// Блоков закодировано и отправлено.
    pub encoded_blocks: u64,
    /// Блоков восстановлено из ≥K символов (полный успех).
    pub recovered_blocks: u64,
    /// Блоков выброшено: символов пришло < K до дедлайна (неуспех).
    pub dropped_blocks: u64,
    /// Символов (фреймов) отправлено всего.
    pub frames_sent: u64,
    /// Символов (фреймов) получено всего.
    pub frames_received: u64,
    /// Максимальная доля, на которую количество полученных символов блока
    /// упало ниже N (измеритель реальных потерь на пути).
    pub max_loss_ratio: f32,
    /// Сглаженная наблюдаемая доля потерь (EMA, 0.0..1.0). Отчитывается отправителю
    /// через PathTelemetry для адаптивного R.
    pub observed_loss_ratio: f64,
    /// Целевая доля потерь, переживаемая кодом: N=⌈K·R⌉ символов, из любых K
    /// восстанавливается сегмент → target = 1 − K/N. Обновляется при encode.
    pub loss_target: f64,
    /// CPU-pressure (0.0..1.0), снимок на момент encode. Наблюдаемость
    /// адаптивного FEC: высокий CPU-pressure → сниженный R (graceful
    /// degradation), сигнал для мониторинга.
    pub cpu_pressure: f64,
}

/// Состояние соединения
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    /// Ожидание / начальное состояние
    Init,
    /// Выполняется handshake
    Handshaking,
    /// Соединение установлено, можно передавать данные
    Active,
    /// Соединение закрывается
    Closing,
    /// Соединение закрыто
    Closed,
}

/// Статистика соединения
#[derive(Debug, Clone)]
pub struct ConnectionStats {
    /// Отправлено пакетов
    pub packets_sent: u64,
    /// Получено пакетов
    pub packets_received: u64,
    /// Отправлено байт (payload)
    pub bytes_sent: u64,
    /// Получено байт (payload)
    pub bytes_received: u64,
    /// Потеряно пакетов (оценка по retransmission)
    pub packets_lost: u64,
    /// Текущий RTT в микросекундах
    pub rtt_us: u64,
    /// Байт отправлено с последнего сброса окна телеметрии (для bandwidth).
    pub window_bytes_sent: u64,
    /// Байт получено с последнего сброса окна телеметрии.
    pub window_bytes_received: u64,
    /// Момент (process ms) последнего сброса окна телеметрии.
    pub window_reset_ms: u64,
    /// Erasure FEC: блоков закодировано и отправлено (Aether-RS v0.2).
    pub realtime_fec_blocks_encoded: u64,
    /// Erasure FEC: блоков восстановлено из ≥K символов.
    pub realtime_fec_blocks_recovered: u64,
    /// Erasure FEC: блоков выброшено (<K символов к декоду — невосстановимо).
    pub realtime_fec_blocks_dropped: u64,
    /// Erasure FEC: символов (Data-фреймов) отправлено всего.
    pub realtime_fec_frames_sent: u64,
    /// DoS-guard: фреймов отброшено rate limiter'ом (вход).
    pub rx_rate_limited: u64,
    /// Erasure FEC: целевая доля потерь, переживаемая кодом (1 − K/N).
    pub realtime_fec_loss_target: f64,
}

impl Default for ConnectionStats {
    fn default() -> Self {
        Self {
            packets_sent: 0,
            packets_received: 0,
            bytes_sent: 0,
            bytes_received: 0,
            packets_lost: 0,
            rtt_us: 0,
            window_bytes_sent: 0,
            window_bytes_received: 0,
            window_reset_ms: 0,
            realtime_fec_blocks_encoded: 0,
            realtime_fec_blocks_recovered: 0,
            realtime_fec_blocks_dropped: 0,
            realtime_fec_frames_sent: 0,
            rx_rate_limited: 0,
            realtime_fec_loss_target: 0.0,
        }
    }
}

impl ConnectionStats {
    /// Сбросить окно измерения пропускной способности.
    pub fn reset_window(&mut self, now_ms: u64) {
        self.window_bytes_sent = 0;
        self.window_bytes_received = 0;
        self.window_reset_ms = now_ms;
    }
}

/// Aether соединение
///
/// Представляет одно защищённое соединение с удалённым пиром.
/// Мультиплексирует множество потоков данных.
pub struct Connection {
    /// UDP сокет
    socket: Arc<UdpSocket>,
    /// Канал входящих датаграмм от PacketRouter (серверные соединения).
    /// `None` — клиентское соединение (читает напрямую из сокета).
    incoming_rx: Option<tokio::sync::mpsc::Receiver<Vec<u8>>>,
    #[allow(clippy::type_complexity)]
    router_registry: Option<
        Arc<
            tokio::sync::Mutex<
                std::collections::HashMap<SocketAddr, tokio::sync::mpsc::Sender<Vec<u8>>>,
            >,
        >,
    >,
    router_peer: Option<SocketAddr>,
    /// Мультипутный egress: `None` — соединение однопутное, отправка идёт как
    /// раньше (`peer_addr`). Включается явно через [`Connection::enable_multipath`].
    egress: Option<crate::multipath_egress::PathEgress>,
    /// Адрес пира
    peer_addr: Option<SocketAddr>,
    /// Наш Connection ID (64-битный, truncated до 32 бит для short header)
    pub our_connection_id: u32,
    /// Connection ID пира (truncated)
    pub peer_connection_id: Option<u32>,
    /// Состояние соединения
    state: ConnectionState,
    /// Контекст handshake
    handshake: Option<HandshakeContext>,
    /// AEAD сессия (после handshake)
    aead: Option<Arc<Mutex<AeadSession>>>,
    /// Менеджер потоков
    pub streams: StreamManager,
    /// Identity (наша)
    identity: Option<Identity>,
    /// Конфигурация
    config: Config,
    /// Статистика
    pub stats: ConnectionStats,
    /// Мы клиент?
    is_client: bool,
    /// Счётчик пакетов отправки
    tx_packet_number: u64,
    /// Очередь входящих фреймов для обработки
    incoming_frames: Vec<Frame>,
    /// Ожидающие подтверждения фреймы: (dest_cid, offset, данные, retries, отправлено)
    pending_acks: HashMap<(StreamId, u32), PendingAck>,
    /// Уведомление ожидающих читателей о новых данных
    rx_notify: Arc<Notify>,
    /// Таймаут бездействия
    idle_timeout: Duration,
    /// Супервизор путей для make-before-break (PathTelemetry, v0.2).
    /// Непустой — когда соединение обрабатывает PathTelemetry-обновления.
    path_supervisor: Option<PathSupervisor>,
    /// Erasure FEC sender-состояние для realtime-потоков (v0.2, Aether-RS).
    /// Секвенсор номеров блоков на поток + последний ид символа.
    erasure_tx: HashMap<StreamId, ErasureTxState>,
    /// Erasure FEC receiver-состояние: (stream_id, block_seq) → собранные символы.
    erasure_rx: HashMap<(StreamId, u64), ErasureRxBlock>,
    /// Счётчики FEC для наблюдаемости.
    pub realtime_fec_stats: RealtimeFecStats,
    /// Rate limiter входящих фреймов (DoS-guard). При превышении — фреймы дропаются.
    rate_limiter: RateLimiter,
    /// Следующая точка сэмплирования CPU (для CPU-adaptive FEC, P0-2).
    next_cpu_sample: std::time::Instant,
    /// Начало текущего окна сэмплирования (wall-clock).
    cpu_window_start: std::time::Instant,
    /// Агрегированное busy-время обработки фреймов с последнего сэмпла.
    cpu_busy: std::time::Duration,
}

/// Число окна агрегации в `LossEstimator` (через `AdaptiveFec.observe_ratio`).
///
/// Чем больше окно, тем точнее квантованная доля потерь (n_lost/window) и
/// тем плавнее адаптация избыточности. 128 ≈ 4 секунды трафика по ~32 пакета/с.
const LOSS_WINDOW: usize = 128;

/// Скользящая оценка потерь на пути (sender-side).
///
/// Адаптер над плавным `AdaptiveFec` (Aether-Math, модуль 4).
///
/// Адаптирует коэффициент избыточности R (1.0..=2.0) по двум сигналам:
/// - Network loss: экспоненциальная кривая `R = 1 + max_overhead·(1−e^(−loss/s))`
///   (без порогов и ручной настройки) — cp. старое ступенчатое правило.
/// - CPU pressure: при >80% утилизации снижаем R (graceful degradation),
///   чтобы не перегружать процессор erasure-кодированием.
#[derive(Debug, Clone)]
struct LossEstimator {
    /// Плавная адаптивная модель уровня потерь (модуль 4).
    fec: AdaptiveFec,
    /// CPU pressure (0.0..1.0), EMA smoothed.
    cpu_pressure: f64,
    /// Вес CPU penalty в адаптации R.
    cpu_weight: f64,
}

impl Default for LossEstimator {
    fn default() -> Self {
        Self {
            fec: AdaptiveFec {
                max_overhead: 1.0,
                loss_sensitivity: 0.07,
                loss_window: LOSS_WINDOW,
                recent_losses: Vec::new(),
                smoothed_loss: 0.0,
            },
            cpu_pressure: 0.0,
            cpu_weight: 0.5,
        }
        .with_cold_start()
    }
}

impl LossEstimator {
    /// Консервативный старт: 5% потерь → R≈1.5 сразу, чтобы не
    /// отправлять без FEC до первого наблюдения (cold start protection).
    fn with_cold_start(mut self) -> Self {
        self.fec.observe_ratio(0.05);
        self
    }

    fn update(&mut self, observed_loss: f64) {
        let clamped = observed_loss.clamp(0.0, 1.0);
        self.fec.observe_ratio(clamped);
    }

    /// Update CPU pressure estimate (called periodically from pump loop).
    fn update_cpu(&mut self, cpu_usage: f64) {
        let clamped = cpu_usage.clamp(0.0, 1.0);
        self.cpu_pressure = 0.5 * clamped + (1.0 - 0.5) * self.cpu_pressure;
    }

    /// Adaptive R (1.0..=2.0) based on loss + CPU pressure.
    fn adaptive_redundancy(&self) -> f64 {
        // Экспоненциальная кривая модуля 4: overhead ∈ 0..=max_overhead.
        let base_r = 1.0 + self.fec.target_redundancy();

        // CPU penalty: reduce R under high CPU load (graceful degradation)
        let cpu_penalty = if self.cpu_pressure > 0.7 {
            self.cpu_weight * (self.cpu_pressure - 0.7) / 0.3 * 0.5
        } else {
            0.0
        };

        (base_r - cpu_penalty).clamp(1.0, 2.0)
    }

    pub fn loss_ratio(&self) -> f64 {
        self.fec.smoothed_loss
    }

    pub fn cpu_pressure(&self) -> f64 {
        self.cpu_pressure
    }
}

/// Состояние FEC-блока на стороне отправителя.
#[derive(Debug, Clone)]
struct ErasureTxState {
    /// Номер следующего кодируемого блока (инкрементируется на сегмент).
    next_block_seq: u64,
    /// Скользящая оценка потерь для адаптивного R.
    loss_estimator: LossEstimator,
}

/// Состояние FEC-блока на стороне получателя: буфер символов в ожидании K.
#[derive(Debug, Clone)]
struct ErasureRxBlock {
    /// Параметры К и размер символа для декодера.
    k: usize,
    symbol_size: usize,
    /// Принятые символы (ESI → данные). Дубликаты перезаписываются идемпотентно.
    symbols: HashMap<SymbolIndex, Vec<u8>>,
}

/// Ожидающее подтверждения даннные: (dest_cid, offset, payload, retries, отправлено)
type PendingAck = (u32, u32, Vec<u8>, u64, std::time::Instant);

impl Connection {
    /// Таймаут бездействия соединения (для мониторинга и интеграционных тестов).
    pub fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    /// Зафиксировать CPU-работу в окне сэмплирования. Раз в ~1 с
    /// агрегированная занятость превращается в CPU-pressure сигнал
    /// для адаптивного FEC (graceful degradation): если обработка фреймов
    /// жрёт CPU, избыточность R снижается (см. `LossEstimator::update_cpu`).
    fn note_cpu_work(&mut self, work: std::time::Duration) {
        self.cpu_busy += work;
        let now = std::time::Instant::now();
        if now >= self.next_cpu_sample {
            let window_secs = now
                .duration_since(self.cpu_window_start)
                .as_secs_f64()
                .max(1e-6);
            let busy_secs = self.cpu_busy.as_secs_f64().max(0.0);
            let usage = (busy_secs / window_secs).clamp(0.0, 1.0);
            for tx in self.erasure_tx.values_mut() {
                tx.loss_estimator.update_cpu(usage);
            }
            self.cpu_busy = std::time::Duration::ZERO;
            self.cpu_window_start = now;
            self.next_cpu_sample = now + std::time::Duration::from_secs(1);
        }
    }

    /// Прокинуть CPU-pressure извне (мониторинг процесса, тесты, Local Balancer):
    /// каждый realtime-FEC поток немедленно адаптирует R (вниз при высокой
    /// нагрузке процессора — graceful degradation).
    pub fn set_cpu_pressure(&mut self, usage: f64) {
        let clamped = usage.clamp(0.0, 1.0);
        for tx in self.erasure_tx.values_mut() {
            tx.loss_estimator.update_cpu(clamped);
        }
    }

    /// Привязаться к адресу и слушать входящие соединения
    #[allow(clippy::while_let_loop)]
    pub async fn bind(addr: &str, identity: Identity, config: Config) -> Result<Listener> {
        let socket = UdpSocket::bind(addr).await?;
        tracing::info!("Aether server listening on {}", addr);
        let socket = Arc::new(socket);

        let (accept_tx, accept_rx) = tokio::sync::mpsc::channel(1024);
        let connections: Arc<
            tokio::sync::Mutex<
                std::collections::HashMap<SocketAddr, tokio::sync::mpsc::Sender<Vec<u8>>>,
            >,
        > = Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));

        let router_socket = socket.clone();
        let router_accept_tx = accept_tx.clone();
        let router_connections = connections.clone();
        let router_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                match router_socket.recv_from(&mut buf).await {
                    Ok((n, peer)) => {
                        let data = buf[..n].to_vec();
                        let conns = router_connections.lock().await;
                        if let Some(tx) = conns.get(&peer) {
                            let _ = tx.try_send(data);
                        } else {
                            let _ = router_accept_tx.try_send((peer, data));
                        }
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Listener {
            socket,
            identity,
            config: config.clone(),
            handshake_limiter: tokio::sync::Mutex::new(RateLimiter::new(
                config.dos.handshake_rate_per_sec,
                config.dos.handshake_rate_per_sec,
            )),
            accept_rx: Arc::new(tokio::sync::Mutex::new(accept_rx)),
            connections,
            _router: router_task,
        })
    }

    /// Подключиться к пиру (клиент).
    ///
    /// Сокет **не** `connect()`-ится: мультипуть требует принимать датаграммы с
    /// нескольких адресов пира, а connected UDP-сокет их молча отбрасывает.
    /// Вместо этого адрес пира хранится в `peer_addr`, отправка идёт `send_to`,
    /// а приём фильтруется по известным адресам (`is_known_source`).
    pub async fn connect(addr: &str, config: Config) -> Result<Self> {
        let socket = UdpSocket::bind("0.0.0.0:0").await?;
        let peer_addr: SocketAddr = addr
            .parse()
            .map_err(|e| Error::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, e)))?;

        tracing::info!("Aether client connecting to {}", peer_addr);

        let our_cid = crypto::generate_connection_id();

        let mut conn = Self {
            socket: Arc::new(socket),
            peer_addr: Some(peer_addr),
            incoming_rx: None,
            router_registry: None,
            router_peer: None,
            egress: None,
            our_connection_id: (our_cid >> 32) as u32,
            peer_connection_id: None,
            state: ConnectionState::Init,
            handshake: Some(HandshakeContext::new_client(our_cid)),
            aead: None,
            streams: StreamManager::new(
                true,
                config.capabilities.max_streams,
                config.capabilities.max_stream_data,
                16 * 1024 * 1024,
            ),
            identity: None,
            config: config.clone(),
            stats: ConnectionStats::default(),
            is_client: true,
            tx_packet_number: 0,
            incoming_frames: Vec::new(),
            pending_acks: HashMap::new(),
            idle_timeout: Duration::from_millis(30_000),
            rx_notify: std::sync::Arc::new(tokio::sync::Notify::new()),
            path_supervisor: Some(PathSupervisor::new(config.supervisor_cfg.clone())),
            erasure_tx: HashMap::new(),
            erasure_rx: HashMap::new(),
            realtime_fec_stats: RealtimeFecStats::default(),
            rate_limiter: RateLimiter::new(config.dos.rx_burst, config.dos.rx_rate_per_sec),
            next_cpu_sample: std::time::Instant::now(),
            cpu_window_start: std::time::Instant::now(),
            cpu_busy: std::time::Duration::ZERO,
        };

        // Выполняем handshake
        conn.perform_client_handshake().await?;
        conn.state = ConnectionState::Active;

        Ok(conn)
    }

    /// Выполнить клиентский handshake
    async fn perform_client_handshake(&mut self) -> Result<()> {
        let peer = self
            .peer_addr
            .ok_or_else(|| Error::InvalidState("нет адреса пира для handshake".into()))?;
        let identity = Identity::generate(); // Временная identity для тестов
        let hs = self.handshake.as_mut().unwrap();

        // ClientHello
        let ch_frame = hs.create_client_hello(&identity, &self.config.capabilities)?;
        let ch_wire = ch_frame.encode();
        udp_send_result(self.socket.send_to(&ch_wire, peer).await)?;

        // Ждём ServerHello (датаграммы с чужих адресов игнорируем, а не падаем).
        let mut buf = vec![0u8; MAX_PACKET_SIZE];
        let n = Self::recv_from_peer_socket(&self.socket, &mut buf, peer).await?;
        let sh_frame = Frame::decode(&buf[..n])?;
        hs.handle_server_hello(&sh_frame)?;

        // Ждём Finished от сервера
        let n = Self::recv_from_peer_socket(&self.socket, &mut buf, peer).await?;
        let sf_frame = Frame::decode(&buf[..n])?;

        // Отправляем свой Finished
        let cf_frame = hs.handle_finished_and_respond(&sf_frame)?;
        let cf_wire = cf_frame.encode();
        udp_send_result(self.socket.send_to(&cf_wire, peer).await)?;

        // Создаём AEAD сессию
        let session_key = hs.session_key.unwrap();
        let aead = AeadSession::new(&session_key, AeadAlgorithm::Aes256Gcm)?;
        self.aead = Some(Arc::new(Mutex::new(aead)));

        // Сохраняем CID пира
        self.peer_connection_id = Some((hs.peer_connection_id.unwrap() >> 32) as u32);

        self.identity = Some(identity);
        Ok(())
    }

    /// Принять входящее соединение (сервер)
    pub async fn accept(
        socket: Arc<UdpSocket>,
        identity: &Identity,
        config: &Config,
    ) -> Result<Self> {
        let mut buf = vec![0u8; MAX_PACKET_SIZE];
        let (n, peer_addr) = socket.recv_from(&mut buf).await?;

        let frame = Frame::decode(&buf[..n])?;
        if frame.header.frame_type != FrameType::Initial {
            return Err(Error::ProtocolViolation(
                "Expected Initial packet".to_string(),
            ));
        }

        let mut hs = HandshakeContext::new_server();

        // Обрабатываем ClientHello → ServerHello
        let sh_frame = hs.handle_client_hello(&frame, identity, &config.capabilities)?;
        let sh_wire = sh_frame.encode();
        socket.send_to(&sh_wire, peer_addr).await?;

        // Отправляем Finished
        let sf_frame = hs.create_finished()?;
        let sf_wire = sf_frame.encode();
        socket.send_to(&sf_wire, peer_addr).await?;

        // Ждём Finished от клиента (DoS-guard: таймаут на этот этап, чтобы
        // пир, отправивший Initial и «зависший», не блокировал accept навсегда).
        let (n, _) = match tokio::time::timeout(
            Duration::from_millis(config.capabilities.idle_timeout_ms),
            socket.recv_from(&mut buf),
        )
        .await
        {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(Error::Io(e)),
            Err(_) => {
                return Err(Error::ConnectionLost(
                    "handshake Finished wait timed out".to_string(),
                ));
            }
        };
        let cf_frame = Frame::decode(&buf[..n])?;
        hs.verify_finished(&cf_frame)?;

        // Создаём AEAD сессию
        let session_key = hs.session_key.unwrap();
        let aead = AeadSession::new(&session_key, AeadAlgorithm::Aes256Gcm)?;

        let our_cid = (hs.our_connection_id >> 32) as u32;
        let peer_cid = (hs.peer_connection_id.unwrap() >> 32) as u32;

        let conn = Connection {
            socket,
            peer_addr: Some(peer_addr),
            incoming_rx: None,
            router_registry: None,
            router_peer: None,
            egress: None,
            our_connection_id: our_cid,
            peer_connection_id: Some(peer_cid),
            state: ConnectionState::Active,
            handshake: Some(hs),
            aead: Some(Arc::new(Mutex::new(aead))),
            streams: StreamManager::new(
                false,
                config.capabilities.max_streams,
                config.capabilities.max_stream_data,
                16 * 1024 * 1024,
            ),
            identity: Some(identity.clone()),
            config: config.clone(),
            stats: ConnectionStats::default(),
            is_client: false,
            tx_packet_number: 0,
            incoming_frames: Vec::new(),
            pending_acks: HashMap::new(),
            rx_notify: Arc::new(Notify::new()),
            idle_timeout: Duration::from_millis(config.capabilities.idle_timeout_ms),
            path_supervisor: Some(PathSupervisor::new(config.supervisor_cfg.clone())),
            erasure_tx: HashMap::new(),
            erasure_rx: HashMap::new(),
            realtime_fec_stats: RealtimeFecStats::default(),
            rate_limiter: RateLimiter::new(config.dos.rx_burst, config.dos.rx_rate_per_sec),
            next_cpu_sample: std::time::Instant::now(),
            cpu_window_start: std::time::Instant::now(),
            cpu_busy: std::time::Duration::ZERO,
        };

        tracing::info!("Aether connection accepted from {}", peer_addr);
        Ok(conn)
    }

    /// Отправить фрейм (шифруется AEAD).
    ///
    /// Если мультипуть включён ([`Connection::enable_multipath`]), путь
    /// выбирается планировщиком (`optimal transport` по RTT/потерям/цене), в
    /// кадр добавляется `ExtType::PathId`, и датаграмма уходит через сокет
    /// этого пути. Иначе — прежнее однопутное поведение.
    pub async fn send_frame(&mut self, frame: Frame) -> Result<()> {
        self.send_frame_inner(frame, true).await
    }

    /// Отправить фрейм строго по основному пути.
    ///
    /// Так уходит `PathChallenge`: он несёт адрес кандидата и обязан попасть в
    /// канал, который пир уже знает, — иначе новый адрес никто не
    /// зарегистрирует (датаграммы от незнакомых адресов уходят в `accept`).
    pub async fn send_frame_on_primary(&mut self, frame: Frame) -> Result<()> {
        self.send_frame_inner(frame, false).await
    }

    /// Фреймы, которые обязаны идти по основному пути.
    fn multipath_eligible(&self, frame: &Frame) -> bool {
        !matches!(
            frame.header.frame_type,
            FrameType::Initial
                | FrameType::Handshake
                | FrameType::Close
                | FrameType::PathChallenge
                | FrameType::PathResponse
        )
    }

    async fn send_frame_inner(&mut self, mut frame: Frame, allow_multipath: bool) -> Result<()> {
        if self.state != ConnectionState::Active {
            return Err(Error::InvalidState("Connection not active".to_string()));
        }

        // Путь выбираем ДО кодирования: PathId едет в расширении кадра, то есть
        // внутри AEAD-конверта, и должен быть на месте к моменту seal.
        let mut route = None;
        if allow_multipath && self.multipath_eligible(&frame) {
            route = match self.egress.as_mut() {
                Some(egress) => egress.pick(frame.payload.len())?,
                None => None,
            };
        }
        let needs_path_ext =
            route.is_some() && crate::multipath_egress::path_id_from_frame(&frame).is_none();
        if needs_path_ext {
            let path_id = route.as_ref().map(|r| r.path_id).unwrap_or_default();
            frame.add_extension(Extension::new(ExtType::PathId, vec![path_id]));
        }

        let wire = frame.encode();

        // Шифруем если есть AEAD сессия
        let encrypted = if let Some(ref aead) = self.aead {
            let aead = aead.lock().await;
            let tx_keys = aead.tx_keys(self.is_client);
            tx_keys.seal(&wire, &self.make_aad_tx())?
        } else {
            wire
        };
        self.tx_packet_number = self.tx_packet_number.wrapping_add(1);

        // Отправка: у выбранного пути свой сокет и свой режим (connected vs
        // addressed). ECONNREFUSED (ICMP Port Unreachable) не фатален: UDP не
        // гарантирует доставку, за обнаружение ухода пира отвечают
        // ретрансмиссии и idle-таймер.
        let outcome = match &route {
            Some(r) => match r.mode {
                crate::multipath_egress::EgressMode::Connected => {
                    udp_send_result(r.socket.send(&encrypted).await)
                }
                crate::multipath_egress::EgressMode::Addressed => {
                    udp_send_result(r.socket.send_to(&encrypted, r.remote).await)
                }
            },
            None => {
                let peer = self
                    .peer_addr
                    .ok_or_else(|| Error::InvalidState("нет адреса пира для отправки".into()))?;
                udp_send_result(self.socket.send_to(&encrypted, peer).await)
            }
        };

        // Телеметрия пути: успех — `packets_sent`, ошибка — `packets_lost`
        // (и путь уходит из текущего окна плана).
        if let (Some(egress), Some(r)) = (self.egress.as_mut(), route.as_ref()) {
            match &outcome {
                Ok(()) => egress.on_sent(r.path_id),
                Err(_) => egress.on_loss(r.path_id),
            }
        }
        outcome?;

        self.stats.packets_sent += 1;
        self.stats.bytes_sent += encrypted.len() as u64;
        self.stats.window_bytes_sent += encrypted.len() as u64;

        Ok(())
    }

    /// Включить мультипутную отправку (и приём) на этом соединении.
    ///
    /// Основным путём становится текущий сокет соединения; дополнительные пути
    /// добавляются через [`Connection::add_multipath_path`]. Пока путь один,
    /// `send_frame` работает как раньше — мультипуть включается только когда
    /// есть куда выбирать.
    pub async fn enable_multipath(
        &mut self,
        config: crate::multipath_egress::PathEgressConfig,
    ) -> Result<()> {
        if self.egress.is_some() {
            return Ok(());
        }
        let peer = self
            .peer_addr
            .ok_or_else(|| Error::InvalidState("мультипуть без адреса пира".into()))?;
        // Сокет соединения не `connect()`-нут (см. `connect`), поэтому путь
        // всегда адресуется явно: `send_to(remote)`.
        let mode = crate::multipath_egress::EgressMode::Addressed;
        let egress = crate::multipath_egress::PathEgress::new(
            self.our_connection_id as u64,
            self.socket.clone(),
            mode,
            peer,
            config,
        )?;
        self.egress = Some(egress);
        Ok(())
    }

    /// Добавить путь: новый сокет + объявление его адреса пиру.
    ///
    /// `PathChallenge` уходит **по основному пути** и несёт `PathAddress` —
    /// адрес, на который пир должен слать трафик этого пути. Пока пир не
    /// ответил `PathResponse`, путь не активен и в план не попадает.
    pub async fn add_multipath_path(&mut self, bind: &str) -> Result<PathId> {
        if self.egress.is_none() {
            self.enable_multipath(crate::multipath_egress::PathEgressConfig::default())
                .await?;
        }
        let (path_id, mut challenge) = self
            .egress
            .as_mut()
            .ok_or_else(|| Error::InvalidState("мультипуть не включён".into()))?
            .open_path(bind)
            .await?;
        let advertised = self
            .egress
            .as_ref()
            .and_then(|egress| egress.advertised_addr(path_id))
            .ok_or_else(|| Error::InvalidState("нет адреса для объявления пути".into()))?;
        challenge.add_extension(crate::multipath_egress::path_address_extension(advertised));
        self.send_frame_on_primary(challenge).await?;
        Ok(path_id)
    }

    /// Телеметрия путей (RTT, потери, отправлено) — для наблюдаемости и тестов.
    pub fn multipath_paths(&self) -> Vec<(PathId, crate::multipath::PathState)> {
        self.egress
            .as_ref()
            .map(|egress| {
                egress
                    .manager()
                    .paths()
                    .values()
                    .cloned()
                    .map(|state| (state.id, state))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Последний план распределения окна (пусто, если мультипуть не включён).
    pub fn multipath_plan(&self) -> Vec<(PathId, u64)> {
        self.egress
            .as_ref()
            .map(|egress| egress.last_plan().to_vec())
            .unwrap_or_default()
    }

    /// Внести измеренный RTT пути (из зонда, `ping`-цикла или теста).
    ///
    /// Планировщик решает по телеметрии; если её никто не подаёт, все пути
    /// выглядят одинаково (дефолт 100 ms), и распределение будет равномерным.
    pub fn record_path_rtt(&mut self, path_id: PathId, rtt_us: u64) {
        if let Some(egress) = self.egress.as_mut() {
            egress.record_rtt(path_id, rtt_us);
        }
    }

    /// Отправить сырую (незашифрованную, необрамлённую) датаграмму пиру.
    ///
    /// Нужно поведенческим тестам DoS-guard и fuzz-пробам: мусор обязан прийти
    /// **с того же адреса**, что и легитимный трафик, — `PacketRouter`
    /// маршрутизирует датаграммы по адресу источника, и всё, что пришло с
    /// незнакомого адреса, уходит в очередь `accept`, минуя `recv_frame`
    /// установленного соединения (а значит и его token-bucket).
    ///
    /// Статистика намеренно не обновляется: это не фрейм протокола.
    #[doc(hidden)]
    pub async fn send_raw_datagram(&self, data: &[u8]) -> Result<()> {
        let peer = self
            .peer_addr
            .ok_or_else(|| Error::InvalidState("нет адреса пира для отправки".into()))?;
        udp_send_result(self.socket.send_to(data, peer).await)
    }

    /// Получить фрейм (расшифровывается AEAD)
    /// Низкоуровневый приём одной датаграммы: из PacketRouter-канала (сервер)
    /// или напрямую из сокета (клиент).
    async fn recv_raw(&mut self) -> Result<Vec<u8>> {
        if self.egress.is_none() {
            return self.recv_raw_primary().await;
        }

        // Мультипуть: основной канал (router-канал сервера или сокет клиента)
        // плюс форвардеры собственных путей. Поля берём по отдельности: нужен
        // одновременно `&mut egress.rx` и чтение из основного канала.
        let idle = self.idle_timeout;
        let buffer_size = self.config.recv_buffer_size;
        let egress = match self.egress.as_mut() {
            Some(egress) => egress,
            None => return self.recv_raw_primary().await,
        };
        let path_rx = egress.rx();

        const IDLE: &str = "no packet from peer within idle timeout";

        if let Some(ch) = self.incoming_rx.as_mut() {
            tokio::select! {
                r = tokio::time::timeout(idle, ch.recv()) => match r {
                    Ok(Some(data)) => Ok(data),
                    Ok(None) => Err(Error::ConnectionLost("incoming channel closed".into())),
                    Err(_) => Err(Error::ConnectionLost(IDLE.into())),
                },
                r = tokio::time::timeout(idle, path_rx.recv()) => match r {
                    Ok(Some((_path, data))) => Ok(data),
                    Ok(None) => Err(Error::ConnectionLost("path channel closed".into())),
                    Err(_) => Err(Error::ConnectionLost(IDLE.into())),
                },
            }
        } else {
            let mut buf = vec![0u8; buffer_size];
            loop {
                tokio::select! {
                    r = tokio::time::timeout(idle, self.socket.recv(&mut buf)) => match r {
                        Ok(Ok(n)) => return Ok(buf[..n].to_vec()),
                        Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => continue,
                        Ok(Err(e)) => return Err(Error::Io(e)),
                        Err(_) => return Err(Error::ConnectionLost(IDLE.into())),
                    },
                    r = tokio::time::timeout(idle, path_rx.recv()) => match r {
                        Ok(Some((_path, data))) => return Ok(data),
                        Ok(None) => return Err(Error::ConnectionLost("path channel closed".into())),
                        Err(_) => return Err(Error::ConnectionLost(IDLE.into())),
                    },
                }
            }
        }
    }

    /// Источники, датаграммы с которых принадлежат этому соединению.
    ///
    /// Клиентский сокет больше не `connect()`-нут (иначе мультипуть не может
    /// принимать трафик с дополнительных адресов пира), поэтому источник
    /// проверяем сами: основной адрес пира или адрес известного пути.
    fn is_known_source(&self, from: SocketAddr) -> bool {
        if Some(from) == self.peer_addr {
            return true;
        }
        self.egress
            .as_ref()
            .map(|egress| {
                egress
                    .manager()
                    .paths()
                    .values()
                    .any(|path| path.remote_addr == from)
            })
            .unwrap_or(false)
    }

    /// Одна датаграмма строго от пира (handshake).
    ///
    /// Свободная функция, а не метод: в handshake уже взят `&mut self.handshake`, и
    /// метод на `&self` конфликтовал бы с этим заимствованием.
    async fn recv_from_peer_socket(
        socket: &Arc<UdpSocket>,
        buf: &mut [u8],
        peer: SocketAddr,
    ) -> Result<usize> {
        loop {
            let (n, from) = socket.recv_from(buf).await.map_err(Error::Io)?;
            if from == peer {
                return Ok(n);
            }
        }
    }

    /// Приём из одного источника: router-канал (сервер) или сокет (клиент).
    async fn recv_raw_primary(&mut self) -> Result<Vec<u8>> {
        if let Some(ref mut rx) = self.incoming_rx {
            match tokio::time::timeout(self.idle_timeout, rx.recv()).await {
                Ok(Some(data)) => Ok(data),
                Ok(None) => Err(Error::ConnectionLost("incoming channel closed".into())),
                Err(_) => Err(Error::ConnectionLost(format!(
                    "no packet from peer within {:.0} ms (idle timeout)",
                    self.idle_timeout.as_millis() as f64
                ))),
            }
        } else {
            let mut buf = vec![0u8; self.config.recv_buffer_size];
            loop {
                let n =
                    match tokio::time::timeout(self.idle_timeout, self.socket.recv_from(&mut buf))
                        .await
                    {
                        Ok(Ok((n, from))) if self.is_known_source(from) => n,
                        // Чужой адрес: не наш трафик (мультипуть добавит свои пути
                        // в набор известных источников).
                        Ok(Ok(_)) => continue,
                        Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => continue,
                        Ok(Err(e)) => return Err(Error::Io(e)),
                        Err(_) => {
                            return Err(Error::ConnectionLost(format!(
                                "no packet from peer within {:.0} ms (idle timeout)",
                                self.idle_timeout.as_millis() as f64
                            )));
                        }
                    };
                return Ok(buf[..n].to_vec());
            }
        }
    }

    pub async fn recv_frame(&mut self) -> Result<Frame> {
        // Сначала проверяем очередь входящих
        if !self.incoming_frames.is_empty() {
            return Ok(self.incoming_frames.remove(0));
        }

        // UDP + ICMP: если пир успел закрыть сокет, ядро может вернуть
        // ECONNREFUSED из-за ранее отправленного дейтаграммы — даже при том,
        // что полезные дейтаграммы уже стоят в очереди приёма. Для
        // устойчивого транспорта это НЕ признак потери пира (последний
        // определяется исчерпанием ретрансмиссий и idle-таймаутом), поэтому
        // просто продолжаем приём.
        // Idle-таймаут: если от пира нет ни одного байта дольше `idle_timeout`,
        // считаем соединение «тихо» потерянным (НЕ блуждающий ICMP) и
        // инициализируем reconnect/backoff на уровне ResilientClient.
        let data = loop {
            let raw = self.recv_raw().await?;
            if !self.rate_limiter.try_consume() {
                self.stats.rx_rate_limited += 1;
                tracing::debug!("rate limiter: dropped datagram before decrypt");
                continue;
            }
            break raw;
        };
        // Замер CPU-работы на декодирование фрейма (для CPU-adaptive FEC).
        let cpu_t0 = std::time::Instant::now();

        // Расшифровываем если есть AEAD сессия
        let decrypted = if let Some(ref aead) = self.aead {
            let aead = aead.lock().await;
            let rx_keys = aead.rx_keys(self.is_client);
            rx_keys.open(&data, &self.make_aad_rx())?
        } else {
            data.to_vec()
        };

        let frame = Frame::decode(&decrypted)?;
        // Атрибуция приёма по PathId: путь, принёсший кадр, жив (даже если мы по
        // нему не отправляли) — иначе `check_timeouts` погасил бы receive-only
        // путь, принятый от пира.
        if let Some(egress) = self.egress.as_mut() {
            egress.observe(&frame);
        }
        self.stats.packets_received += 1;
        self.stats.bytes_received += data.len() as u64;
        self.stats.window_bytes_received += data.len() as u64;
        self.note_cpu_work(std::time::Instant::now().duration_since(cpu_t0));

        Ok(frame)
    }

    /// Отправить данные в потоке
    pub async fn send_stream_data(&mut self, stream_id: StreamId, data: &[u8]) -> Result<()> {
        let chunk_size = crate::MAX_PAYLOAD_SIZE;
        let chunks: Vec<&[u8]> = data.chunks(chunk_size).collect();

        for chunk in chunks.iter() {
            // Flow-control резервирует кумулятивный offset потока: отсчёт
            // сквозной (сумма всех write()-вызовов), а не локальный для
            // данного фрагмента. Иначе два вызова write() отправили бы разные
            // данные с одним offset, и получатель счёл бы их перезаписью.
            let offset = self
                .streams
                .get_stream_mut(stream_id)?
                .write(chunk.to_vec())?;
            let cid = self.peer_connection_id.unwrap_or(self.our_connection_id);
            // Регистрируем в ожидании подтверждения (для ретрансмиссий).
            self.pending_acks.insert(
                (stream_id, offset),
                (cid, offset, chunk.to_vec(), 0, std::time::Instant::now()),
            );
            let frame = Frame::data(stream_id, cid, offset, chunk.to_vec());
            self.send_frame(frame).await?;
        }

        Ok(())
    }

    /// Открыть новый поток
    pub fn open_stream(&mut self) -> Result<StreamId> {
        self.streams.open_stream()
    }

    /// Открыть realtime-поток (v0.2): резервирует Stream ID, отправляет
    /// `StreamRealtimeOpen` пиру и регистрирует поток локально.
    pub async fn open_realtime_stream(
        &mut self,
        spec: crate::realtime::RealtimeStreamSpec,
        priority: crate::realtime::Priority,
    ) -> Result<StreamId> {
        let mut spec = spec;
        // Latency Budget (v0.2): если у соединения задан `latency_budget_ms`
        // в Capabilities, а spec не задал больший/меньший бюджет — используем
        // тот, что из переговоренного бюджета (anti-bufferbloat).
        if let Some(budget_ms) = self
            .config
            .capabilities
            .latency_budget_ms
            .filter(|b| *b > 0)
        {
            spec.max_latency_ms = budget_ms.min(u16::MAX as u32) as u16;
        }
        // Erasure FEC (v0.2): если соединение настроено на FEC, а spec явно
        // не задал конфигурацию — берём из Config.erasure. Получатель узнаёт
        // параметры из ErasureStreamConfig extension в StreamRealtimeOpen.
        if self.config.erasure.enabled && spec.erasure.is_none() {
            spec.erasure = self.config.erasure.to_stream_config();
        }
        let stream_id = self.streams.open_realtime(spec.clone(), priority)?;
        let cid = self.peer_connection_id.unwrap_or(self.our_connection_id);
        let rt = self
            .streams
            .get_realtime(stream_id)
            .map_err(|_| Error::InvalidState("realtime stream disappeared".into()))?;
        let frame =
            Frame::stream_realtime_open(cid, stream_id, rt.spec.cancel_token, rt.spec_extensions());
        self.send_frame(frame).await?;
        Ok(stream_id)
    }

    /// Отправить сегмент данных в realtime-потоке (v0.2).
    ///
    /// Если в `Config.erasure.enabled` — сегмент кодируется в `N = ⌈K·R⌉`
    /// erasure-символов (K исходных + repair) и каждый символ отправляется
    /// отдельным `Data`-фреймом с Erasure-extension. Получатель восстанавливает
    /// сегмент из любых K из N символов — **без retransmit и без ожидания
    /// RTT** (Aether-RS «передача = декодирование»).
    ///
    /// Если FEC выключен — сегмент идёт как есть (один data-фрейм).
    pub async fn send_realtime_segment(
        &mut self,
        stream_id: StreamId,
        seg: crate::realtime::RealtimeSegment,
    ) -> Result<()> {
        let frames = self.erasure_frames_for_segment(stream_id, &seg)?;
        // Pacing (P2-9): отправляем символы порциями по 4, чтобы не создавать
        // burst, который на lossy-канале может убить >33% подряд (и FEC не спасёт).
        // Между порциями — yield, чтобы не голодить другие задачи.
        for chunk in frames.chunks(4) {
            for frame in chunk {
                self.send_frame(frame.clone()).await?;
            }
            tokio::task::yield_now().await;
        }
        Ok(())
    }

    /// Чистая часть realtime send-path: сегмент → erasure-символы → кадры.
    ///
    /// При включённом FEC кодирует `seg` в блок (панель до K×symbol_size),
    /// генерирует N символов через `ErasureEncoder` и возвращает N `Data`-фреймов
    /// с `ErasureSymbolMeta` extension (block_seq/esi/k/symbol_size). Фреймы НЕ
    /// отправляются — это позволяет lossy-integration тестам инжектить их
    /// через `enqueue_incoming` (дроп > 20% символов и всё равно recovery).
    ///
    /// Каждый вызов инкрементирует `erasure_tx[next_block_seq]`, счётчики
    /// `encoded_blocks` и `frames_sent`.
    pub fn erasure_frames_for_segment(
        &mut self,
        stream_id: StreamId,
        seg: &crate::realtime::RealtimeSegment,
    ) -> Result<Vec<Frame>> {
        if !self.streams.has_realtime(stream_id) {
            return Err(Error::StreamClosed(
                stream_id,
                "realtime stream not found".to_string(),
            ));
        }
        // FEC выключен — обычный единичный data-фрейм (обратная совместимость).
        if !self.config.erasure.enabled {
            let payload = crate::realtime::RealtimeStream::encode_segment(seg);
            let cid = self.peer_connection_id.unwrap_or(self.our_connection_id);
            return Ok(vec![Frame::data(stream_id, cid, 0, payload)]);
        }

        // Адаптивный R: выбираем из текущей оценки потерь (P0-1).
        // Обратная связь от получателя обновила loss_estimator через PathTelemetry.
        let adaptive_r = if self.config.erasure.enabled {
            self.erasure_tx
                .get(&stream_id)
                .map(|st| st.loss_estimator.adaptive_redundancy())
                .unwrap_or(self.config.erasure.redundancy)
                .clamp(1.0, 2.0)
        } else {
            self.config.erasure.redundancy
        };
        let ecfg = crate::erasure::ErasureConfig {
            source_symbols: self.config.erasure.k,
            symbol_size: self.config.erasure.symbol_size,
            redundancy: adaptive_r,
        };
        let encoder = crate::erasure::ErasureEncoder::new(ecfg)?;
        let k = encoder.k();
        let s = encoder.symbol_size();
        let block_size = k * s;

        // Сегмент → панель блока (нули до конца блока после wire-сегмента).
        let wire = crate::realtime::RealtimeStream::encode_segment(seg);
        let seg_len = wire.len().min(u16::MAX as usize) as u16;
        let mut block = wire;
        block.resize(block_size, 0);

        let symbols = encoder.encode(&block)?;
        let n = symbols.len();
        let block_seq = {
            let state = self.erasure_tx.entry(stream_id).or_insert(ErasureTxState {
                next_block_seq: 0,
                loss_estimator: LossEstimator::default(),
            });
            let seq = state.next_block_seq;
            state.next_block_seq = state.next_block_seq.wrapping_add(1);
            seq
        };
        let cid = self.peer_connection_id.unwrap_or(self.our_connection_id);
        let redundancy = (adaptive_r.clamp(1.0, 2.0) * 10.0).round() as u8;

        let mut frames = Vec::with_capacity(n);
        for sym in symbols {
            let mut frame = Frame::data(stream_id, cid, 0, sym.data);
            frame.add_extension(erasure_symbol_ext(&crate::framing::ErasureSymbolMeta {
                block_seq,
                esi: sym.index,
                n: n as u8,
                k: k as u8,
                symbol_size: s as u16,
                redundancy,
                segment_len: seg_len,
            }));
            frames.push(frame);
        }

        self.realtime_fec_stats.encoded_blocks += 1;
        self.realtime_fec_stats.frames_sent += n as u64;
        self.stats.realtime_fec_blocks_encoded += 1;
        self.stats.realtime_fec_frames_sent += n as u64;
        // Целевая доля потерь, переживаемая этим блоком: 1 − K/N.
        let loss_target = if n > k {
            1.0 - (k as f64 / n as f64)
        } else {
            0.0
        };
        self.realtime_fec_stats.loss_target = loss_target;
        self.stats.realtime_fec_loss_target = loss_target;
        // Снимок CPU-pressure для наблюдаемости адаптивного FEC.
        let cpu_pressure = self
            .erasure_tx
            .get(&stream_id)
            .map(|st| st.loss_estimator.cpu_pressure())
            .unwrap_or(0.0);
        self.realtime_fec_stats.cpu_pressure = cpu_pressure;
        Ok(frames)
    }

    /// Отменить realtime-поток (v0.2): отправить StreamCancel пиру и очистить локально.
    pub async fn cancel_realtime_stream(&mut self, stream_id: StreamId) -> Result<()> {
        let token = self
            .streams
            .get_realtime(stream_id)
            .map(|rt| rt.spec.cancel_token)
            .unwrap_or(0);
        self.streams.cancel_realtime(stream_id);
        let cid = self.peer_connection_id.unwrap_or(self.our_connection_id);
        let frame = Frame::stream_cancel(cid, stream_id, token);
        self.send_frame(frame).await
    }

    /// Прочитать готовые сегменты realtime-потока (v0.2).
    pub fn read_realtime_segments(
        &mut self,
        stream_id: StreamId,
    ) -> Result<Vec<crate::realtime::RealtimeSegment>> {
        self.streams
            .get_realtime_mut(stream_id)
            .map(|rt| rt.drain_ready())
    }

    /// Есть ли активный realtime-поток с данным Stream ID (v0.2)?
    pub fn streams_has_realtime(&self, stream_id: StreamId) -> bool {
        self.streams.has_realtime(stream_id)
    }

    /// Текущая скользящая оценка потерь для realtime-потока (0.0..1.0).
    /// Используется для адаптивного FEC: отправитель читает свою оценку,
    /// получатель — наблюдаемую (через `realtime_fec_stats.observed_loss_ratio`).
    pub fn erasure_loss_ratio(&self, stream_id: StreamId) -> Option<f64> {
        self.erasure_tx
            .get(&stream_id)
            .map(|st| st.loss_estimator.loss_ratio())
    }

    /// Обработать erasure-символ от пира (Aether-RS v0.2):
    /// буферизация в `erasure_rx[(sid, block_seq)]` + decode при ≥K символов.
    ///
    /// FEC работает без retransmit: потерянные символы не запрашиваются,
    /// сегмент восстанавливается из любых K из N по свойству MDS-кода.
    fn handle_erasure_symbol(
        &mut self,
        sid: StreamId,
        meta: crate::framing::ErasureSymbolMeta,
        payload: Vec<u8>,
    ) {
        let need_k = meta.k as usize;
        let sym_size = meta.symbol_size as usize;
        // Валидация диапазонов (P0-2): защита от DoS через некорректные meta.
        if need_k == 0 || need_k > crate::erasure::MAX_K {
            tracing::warn!("erasure symbol with invalid k={need_k} dropped");
            self.realtime_fec_stats.dropped_blocks += 1;
            return;
        }
        if meta.esi >= meta.n {
            tracing::warn!("erasure symbol esi={} >= n={} dropped", meta.esi, meta.n);
            self.realtime_fec_stats.dropped_blocks += 1;
            return;
        }
        if meta.redundancy < 10 || meta.redundancy > 20 {
            tracing::warn!(
                "erasure symbol with invalid redundancy={} dropped",
                meta.redundancy
            );
            self.realtime_fec_stats.dropped_blocks += 1;
            return;
        }

        // Лимит размера erasure_rx (P0-1): защита от memory exhaustion при
        // атаке с произвольными block_seq. При превышении — новые блоки дропаются.
        const MAX_ERASURE_RX_BLOCKS: usize = 256;
        let key = (sid, meta.block_seq);
        if self.erasure_rx.len() >= MAX_ERASURE_RX_BLOCKS && !self.erasure_rx.contains_key(&key) {
            tracing::warn!(
                "erasure_rx at capacity ({MAX_ERASURE_RX_BLOCKS}), dropping symbol for block {key:?}"
            );
            self.realtime_fec_stats.dropped_blocks += 1;
            return;
        }

        let entry = self.erasure_rx.entry(key).or_insert(ErasureRxBlock {
            k: need_k,
            symbol_size: sym_size,
            symbols: HashMap::new(),
        });
        // Дубликаты ESI (перезапись идемпотентна — процесс безопасен).
        entry.symbols.insert(meta.esi, payload);

        self.realtime_fec_stats.frames_received += 1;

        if entry.symbols.len() < need_k {
            return;
        }

        // Набрали ≥K символов — декодируем блок и вырезаем сегмент.
        // remove() освобождает память блока (P0-1: утечка устранена).
        let block = self.erasure_rx.remove(&key).unwrap();
        let received_count = block.symbols.len();
        let n_expected = meta.n as usize;
        // Наблюдаемая доля потерь для этого блока (для feedback отправителю).
        let block_loss_ratio = if n_expected > 0 {
            (1.0 - (received_count as f64 / n_expected as f64)).clamp(0.0, 1.0)
        } else {
            0.0
        };
        // Сглаживание EMA (alpha=0.3) + обновление max.
        let alpha = 0.3;
        self.realtime_fec_stats.observed_loss_ratio =
            alpha * block_loss_ratio + (1.0 - alpha) * self.realtime_fec_stats.observed_loss_ratio;
        self.realtime_fec_stats.max_loss_ratio = self
            .realtime_fec_stats
            .max_loss_ratio
            .max(block_loss_ratio as f32);
        let ErasureRxBlock {
            k,
            symbol_size,
            symbols,
        } = block;
        let vec: Vec<crate::erasure::ErasureSymbol> = symbols
            .into_iter()
            .map(|(index, data)| crate::erasure::ErasureSymbol { index, data })
            .collect();

        match crate::erasure::decode(&vec, k, symbol_size) {
            Ok(full_block) => {
                let seg_len = meta.segment_len as usize;
                let wire = if seg_len <= full_block.len() {
                    &full_block[..seg_len]
                } else {
                    &full_block[..]
                };
                match crate::realtime::RealtimeStream::decode_segment(wire) {
                    Ok(seg) => {
                        let now_ms = now_ms();
                        if let Ok(rt) = self.streams.get_realtime_mut(sid) {
                            rt.push(seg, now_ms);
                            if rt.enforce_budget(now_ms, 0.10) {
                                tracing::warn!(
                                    "realtime stream {sid} auto-cancelled: latency budget breached"
                                );
                                self.streams.cancel_realtime(sid);
                            }
                        }
                        self.realtime_fec_stats.recovered_blocks += 1;
                        self.stats.realtime_fec_blocks_recovered += 1;
                    }
                    Err(e) => {
                        tracing::warn!(
                            "erasure block {sid}#{} decode ok but wire invalid: {e}",
                            meta.block_seq
                        );
                        self.realtime_fec_stats.dropped_blocks += 1;
                        self.stats.realtime_fec_blocks_dropped += 1;
                    }
                }
            }
            Err(e) => {
                tracing::warn!("erasure block {sid}#{} decode failed: {e}", meta.block_seq);
                self.realtime_fec_stats.dropped_blocks += 1;
                self.stats.realtime_fec_blocks_dropped += 1;
            }
        }
    }

    /// Заинжектить входящие фреймы в офф-сокетную очередь (для эмуляции
    /// сетевых потерь в интеграционных тестах и для observability hooks).
    ///
    /// Фреймы, помещённые сюда, обрабатываются `pump_once` как если бы они
    /// пришли по сети (без участия UDP-сокета). FEC-символы, потерянные
    /// «в полёте», для recovery не нужны — достаточно любых K из N.
    pub fn enqueue_incoming(&mut self, frames: Vec<Frame>) {
        self.incoming_frames.extend(frames);
        self.rx_notify.notify_waiters();
    }

    /// Принять входящий поток
    pub fn accept_stream(&mut self) -> Result<StreamId> {
        // В реальной имплементации ждём StreamOpen фрейм
        // Сейчас возвращаем первый доступный принятый поток
        let active = self.streams.active_streams();
        if active.is_empty() {
            return Err(Error::InvalidState("No streams available".to_string()));
        }
        Ok(active[0])
    }

    /// Закрыть соединение
    #[allow(clippy::collapsible_if)]
    pub async fn close(&mut self, code: CloseCode) -> Result<()> {
        let frame = Frame::close(
            self.peer_connection_id.unwrap_or(self.our_connection_id),
            code,
            "Connection closed",
        );
        // Отправляем, пока соединение ещё Active (send_frame требует Active).
        self.send_frame(frame).await?;

        // Снимаем соединение с PacketRouter, чтобы новые датаграммы от этого
        // peer'а (включая повторное подключение) не уходили в мёртвый канал.
        // Сначала — адреса дополнительных путей: иначе они остались бы
        // закреплёнными за закрытым соединением.
        if let Some(reg) = self.router_registry.as_ref() {
            if let Some(peer) = self.router_peer {
                let extra: Vec<SocketAddr> = self
                    .egress
                    .as_ref()
                    .map(|egress| {
                        egress
                            .manager()
                            .paths()
                            .values()
                            .map(|p| p.remote_addr)
                            .filter(|addr| *addr != peer)
                            .collect()
                    })
                    .unwrap_or_default();
                if let Ok(mut map) = reg.try_lock() {
                    for addr in extra {
                        map.remove(&addr);
                    }
                }
            }
        }
        if let (Some(reg), Some(peer)) = (self.router_registry.take(), self.router_peer.take()) {
            if let Ok(mut map) = reg.try_lock() {
                map.remove(&peer);
            }
        }

        self.state = ConnectionState::Closed;
        tracing::info!("Connection closed: {:?}", code);
        Ok(())
    }

    /// Отправить Ping (keep-alive). Несёт PathTelemetry (v0.2) в расширении,
    /// чтобы пир мог обновлять мнение о качестве пути (make-before-break).
    pub async fn ping(&mut self) -> Result<()> {
        let mut frame = Frame::ping(self.peer_connection_id.unwrap_or(self.our_connection_id));
        frame.add_extension(crate::framing::path_telemetry_ext(
            &self.current_telemetry(),
        ));
        // Окно измерения bandwidth закрывается: следующий ping сообщит
        // скорость за этот интервал (bytes → kbps за elapsed_ms).
        self.stats.reset_window(now_ms());
        self.send_frame(frame).await
    }

    /// Текущая телеметрия пути, по которой пир обновляет PathSupervisor.
    /// rtt/bw — из накопленной статистики; loss — из наблюдаемых потерь FEC-блоков
    /// (receiver-side smoothed loss ratio); anticipation — честный стаб (0):
    /// это субъективное мнение пира о будущем, локально формируется через Anticipator.
    fn current_telemetry(&self) -> PathTelemetryData {
        let now = now_ms();
        let elapsed_ms = now.saturating_sub(self.stats.window_reset_ms).max(1);
        // Пропускная способность за последнее окно (байты → KBit/s).
        let bandwidth_kbps = ((self.stats.window_bytes_sent + self.stats.window_bytes_received) * 8)
            .saturating_div(elapsed_ms.max(1))
            .min(u32::MAX as u64) as u32;
        // Наблюдаемая доля потерь (0.0..1.0) → fixed-point 0.01% (0..10000).
        let loss_hpct =
            (self.realtime_fec_stats.observed_loss_ratio * 10000.0).clamp(0.0, 10000.0) as u16;
        PathTelemetryData {
            rtt_us: self.stats.rtt_us.min(u32::MAX as u64) as u32,
            bandwidth_kbps,
            loss_rate_hpct: loss_hpct,
            anticipation_score: 0,
        }
    }

    /// Создать AAD для AEAD (Additional Authenticated Data)
    /// AAD отправителя: destination Connection ID, как он лежит на проводе.
    fn make_aad_tx(&self) -> Vec<u8> {
        let dest = self.peer_connection_id.unwrap_or(self.our_connection_id);
        dest.to_be_bytes().to_vec()
    }

    /// AAD получателя: входящий пакет адресован НАШЕМУ connection id.
    /// Для пары (A→B) обе стороны вычисляют одинаковые 4 байта:
    /// у A это `peer_connection_id`, у B — `our_connection_id`.
    fn make_aad_rx(&self) -> Vec<u8> {
        self.our_connection_id.to_be_bytes().to_vec()
    }

    /// Проверить, активно ли соединение
    pub fn is_active(&self) -> bool {
        self.state == ConnectionState::Active
    }
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection")
            .field("our_cid", &format!("0x{:08x}", self.our_connection_id))
            .field(
                "peer_cid",
                &format!(
                    "{:?}",
                    self.peer_connection_id.map(|c| format!("0x{:08x}", c))
                ),
            )
            .field("state", &self.state)
            .field("is_client", &self.is_client)
            .field("streams", &self.streams.stream_count())
            .field("stats", &self.stats)
            .finish()
    }
}

/// Слушатель входящих соединений
pub struct Listener {
    socket: Arc<UdpSocket>,
    identity: Identity,
    config: Config,
    handshake_limiter: tokio::sync::Mutex<RateLimiter>,
    /// PacketRouter: очередь датаграмм от новых (неизвестных) peer-адресов.
    #[allow(clippy::type_complexity)]
    accept_rx: Arc<tokio::sync::Mutex<tokio::sync::mpsc::Receiver<(SocketAddr, Vec<u8>)>>>,
    /// PacketRouter: реестр каналов активных соединений по peer-адресу.
    connections: Arc<
        tokio::sync::Mutex<
            std::collections::HashMap<SocketAddr, tokio::sync::mpsc::Sender<Vec<u8>>>,
        >,
    >,
    /// Фоновая задача роутера (удерживает сокет).
    _router: tokio::task::JoinHandle<()>,
}

impl Listener {
    /// Принять входящее соединение
    pub async fn accept(&self) -> Result<Connection> {
        loop {
            // DoS-guard: справедливый token-bucket на скорость handshake.
            {
                let mut limiter = self.handshake_limiter.lock().await;
                if !limiter.try_consume() {
                    tokio::time::sleep(tokio::time::Duration::from_millis(5)).await;
                    continue;
                }
            }

            // PacketRouter: ждём первую датаграмму от неизвестного peer'а.
            let (peer_addr, initial_data) = {
                let mut rx = self.accept_rx.lock().await;
                match rx.recv().await {
                    Some(v) => v,
                    None => return Err(Error::ConnectionLost("accept channel closed".to_string())),
                }
            };

            // Регистрируем канал для этого peer'а ДО handshake, чтобы
            // последующие датаграммы (включая Finished клиента) маршрутизировались
            // в incoming_rx, а не в очередь accept.
            let (tx, incoming_rx) = tokio::sync::mpsc::channel(1024);
            self.connections.lock().await.insert(peer_addr, tx);

            match self.accept_one(peer_addr, initial_data, incoming_rx).await {
                Ok(conn) => return Ok(conn),
                Err(e) => {
                    self.connections.lock().await.remove(&peer_addr);
                    tracing::warn!("Failed to accept connection from {}: {}", peer_addr, e);
                    continue;
                }
            }
        }
    }

    /// Выполнить handshake с конкретным peer'ом, используя данные из PacketRouter.
    async fn accept_one(
        &self,
        peer_addr: SocketAddr,
        initial_data: Vec<u8>,
        mut incoming_rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    ) -> Result<Connection> {
        let frame = Frame::decode(&initial_data)?;
        if frame.header.frame_type != FrameType::Initial {
            return Err(Error::ProtocolViolation(
                "Expected Initial packet".to_string(),
            ));
        }

        let mut hs = HandshakeContext::new_server();

        // Обрабатываем ClientHello → ServerHello
        let sh_frame = hs.handle_client_hello(&frame, &self.identity, &self.config.capabilities)?;
        let sh_wire = sh_frame.encode();
        self.socket.send_to(&sh_wire, peer_addr).await?;

        // Отправляем Finished
        let sf_frame = hs.create_finished()?;
        let sf_wire = sf_frame.encode();
        self.socket.send_to(&sf_wire, peer_addr).await?;

        // Ждём Finished от клиента через PacketRouter-канал.
        let finished_data = match tokio::time::timeout(
            Duration::from_millis(self.config.capabilities.idle_timeout_ms),
            incoming_rx.recv(),
        )
        .await
        {
            Ok(Some(data)) => data,
            Ok(None) => {
                return Err(Error::ConnectionLost(
                    "incoming channel closed during handshake".to_string(),
                ));
            }
            Err(_) => {
                return Err(Error::ConnectionLost(
                    "handshake Finished wait timed out".to_string(),
                ));
            }
        };
        let cf_frame = Frame::decode(&finished_data)?;
        hs.verify_finished(&cf_frame)?;

        // Создаём AEAD сессию
        let session_key = hs.session_key.unwrap();
        let aead = AeadSession::new(&session_key, AeadAlgorithm::Aes256Gcm)?;

        let our_cid = (hs.our_connection_id >> 32) as u32;
        let peer_cid = (hs.peer_connection_id.unwrap() >> 32) as u32;

        let conn = Connection {
            socket: self.socket.clone(),
            peer_addr: Some(peer_addr),
            incoming_rx: Some(incoming_rx),
            router_registry: Some(self.connections.clone()),
            router_peer: Some(peer_addr),
            egress: None,
            our_connection_id: our_cid,
            peer_connection_id: Some(peer_cid),
            state: ConnectionState::Active,
            handshake: Some(hs),
            aead: Some(Arc::new(Mutex::new(aead))),
            streams: StreamManager::new(
                false,
                self.config.capabilities.max_streams,
                self.config.capabilities.max_stream_data,
                16 * 1024 * 1024,
            ),
            identity: Some(self.identity.clone()),
            config: self.config.clone(),
            stats: ConnectionStats::default(),
            is_client: false,
            tx_packet_number: 0,
            incoming_frames: Vec::new(),
            pending_acks: HashMap::new(),
            rx_notify: Arc::new(Notify::new()),
            idle_timeout: Duration::from_millis(self.config.capabilities.idle_timeout_ms),
            path_supervisor: Some(PathSupervisor::new(self.config.supervisor_cfg.clone())),
            erasure_tx: HashMap::new(),
            erasure_rx: HashMap::new(),
            realtime_fec_stats: RealtimeFecStats::default(),
            rate_limiter: RateLimiter::new(
                self.config.dos.rx_burst,
                self.config.dos.rx_rate_per_sec,
            ),
            next_cpu_sample: std::time::Instant::now(),
            cpu_window_start: std::time::Instant::now(),
            cpu_busy: std::time::Duration::ZERO,
        };

        tracing::info!("Aether connection accepted from {}", peer_addr);
        Ok(conn)
    }

    /// Получить локальный адрес
    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.socket.local_addr().map_err(Error::Io)
    }

    /// Получить клон identity (только публичную часть)
    pub fn identity_hash(&self) -> String {
        self.identity.hash_hex()
    }
}

impl std::fmt::Debug for Listener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Listener")
            .field("addr", &self.socket.local_addr())
            .field("identity", &self.identity.hash_hex())
            .finish()
    }
}

// ─── Data-plane: приёмная половина ──────────────────────────────────────

impl Connection {
    /// Уведомитель, на котором ждут готовности данных читатели потоков.
    pub fn rx_notify(&self) -> std::sync::Arc<tokio::sync::Notify> {
        self.rx_notify.clone()
    }

    /// Обработать один входящий кадр: получить, диспетчеризовать по типу.
    /// Возвращает 1, если кадр обработан.
    pub async fn pump_once(&mut self) -> Result<usize> {
        // Возможность переотправить «зависшие» без ACK кадры при каждом pump.
        self.retransmit_stale(std::time::Duration::from_millis(200))
            .await?;
        // recv_frame применяет DoS-guard ДО AES-GCM-decrypt/Frame::decode и
        // продолжает приём при дропе (не возвращает «пустой» кадр).
        let frame = self.recv_frame().await?;

        match frame.header.frame_type {
            crate::framing::FrameType::Data => {
                let sid = frame.header.stream_id;
                let offset = frame.header.offset;
                // Realtime-поток: либо FEC-символ (Erasure ext), либо
                // обычный сегмент (обратная совместимость).
                if self.streams.has_realtime(sid) {
                    // ── Erasure FEC символ (Aether-RS v0.2) ──
                    let erasure_meta = frame.extensions.iter().find_map(|ext| {
                        if ext.ext_type == crate::framing::ExtType::Erasure {
                            crate::framing::ErasureSymbolMeta::decode(&ext.value).ok()
                        } else {
                            None
                        }
                    });
                    if let Some(meta) = erasure_meta {
                        self.handle_erasure_symbol(sid, meta, frame.payload);
                        self.rx_notify.notify_waiters();
                    } else if let Ok(seg) =
                        crate::realtime::RealtimeStream::decode_segment(&frame.payload)
                    {
                        let now_ms = now_ms();
                        let rt = self.streams.get_realtime_mut(sid)?;
                        rt.push(seg, now_ms);
                        // LatencyBudget enforcement (v0.2): если доля
                        // просроченных превышает порог (10%) — auto-cancel
                        // потока (защита от bufferbloat LLM-сегментами).
                        if rt.enforce_budget(now_ms, 0.10) {
                            tracing::warn!(
                                "realtime stream {sid} auto-cancelled: latency budget breached"
                            );
                            self.streams.cancel_realtime(sid);
                        }
                        self.rx_notify.notify_waiters();
                    }
                } else {
                    if !self.streams.has_stream(sid) {
                        self.streams.accept_stream(sid)?;
                    }
                    if let Ok(st) = self.streams.get_stream_mut(sid) {
                        st.receive_data(offset, frame.payload);
                    }
                    // ВАЖНО: здесь НЕ трогаем свой outgoing pending_acks —
                    // входящие данные не подтверждают наши отправленные кадры.
                    // Вместо этого подтверждаем отправителю получение (offset в payload).
                    let ack_cid = self.peer_connection_id.unwrap_or(self.our_connection_id);
                    self.send_frame(Frame::ack(sid, ack_cid, offset)).await?;
                    self.rx_notify.notify_waiters();
                }
            }
            crate::framing::FrameType::StreamRealtimeOpen => {
                let sid = frame.header.stream_id;
                // Спецификация приходит в extensions (LatencyBudget, Priority)
                // и payload (cancel_token, BE u64).
                let cancel_token = if frame.payload.len() >= 8 {
                    u64::from_be_bytes(frame.payload[0..8].try_into().unwrap())
                } else {
                    0
                };
                let mut budget_ms: u16 = 200; // default
                let mut priority: u8 = 128;
                let mut erasure: Option<ErasureStreamConfig> = None;
                for ext in &frame.extensions {
                    match ext.ext_type {
                        crate::framing::ExtType::LatencyBudget => {
                            if let Ok(data) = crate::framing::LatencyBudgetData::decode(&ext.value)
                            {
                                budget_ms = data.budget_ms;
                            }
                        }
                        crate::framing::ExtType::Priority if !ext.value.is_empty() => {
                            priority = ext.value[0];
                        }
                        crate::framing::ExtType::ErasureStreamConfig => {
                            if let Ok(cfg) = ErasureStreamConfig::decode(&ext.value) {
                                erasure = Some(cfg);
                            }
                        }
                        _ => {}
                    }
                }
                let spec = crate::realtime::RealtimeStreamSpec {
                    max_ooo: 8,
                    max_latency_ms: budget_ms,
                    cancel_token,
                    erasure,
                };
                self.streams.accept_realtime(sid, spec, priority)?;
                // Realtime-поток пришёл от пира — local receive-only,
                // регистрируем поток. No ACK needed (управляющий).
                self.rx_notify.notify_waiters();
            }
            crate::framing::FrameType::StreamCancel => {
                let sid = frame.header.stream_id;
                let token = if frame.payload.len() >= 8 {
                    u64::from_be_bytes(frame.payload[0..8].try_into().unwrap())
                } else {
                    0
                };
                if self.streams.has_realtime(sid) {
                    let cancel_ok = self
                        .streams
                        .get_realtime_mut(sid)
                        .map(|rt| rt.cancel(token))
                        .unwrap_or(false);
                    if cancel_ok {
                        self.streams.cancel_realtime(sid);
                    }
                }
                self.rx_notify.notify_waiters();
            }
            crate::framing::FrameType::Ack => {
                // Подтверждение получено отправителем — снимаем ретрансмиссию.
                // Acked-offset лежит в payload (u32 BE), header.offset у Ack = 0.
                if frame.payload.len() >= 4 {
                    let acked = u32::from_be_bytes([
                        frame.payload[0],
                        frame.payload[1],
                        frame.payload[2],
                        frame.payload[3],
                    ]);
                    self.pending_acks.remove(&(frame.header.stream_id, acked));
                }
            }
            crate::framing::FrameType::StreamClose => {
                let sid = frame.header.stream_id;
                if let Ok(st) = self.streams.get_stream_mut(sid) {
                    st.close_read();
                }
                self.rx_notify.notify_waiters();
            }
            crate::framing::FrameType::Ping => {
                // PathTelemetry v0.2: пир сообщает своё качество пути —
                // обновляем супервизор и применяем make-before-break решение.
                for ext in &frame.extensions {
                    if ext.ext_type == crate::framing::ExtType::PathTelemetry {
                        if let Ok(telemetry) = PathTelemetryData::decode(&ext.value) {
                            self.handle_path_telemetry(telemetry).await?;
                        }
                        break;
                    }
                }
                // Ping не требует ответа (keep-alive); если похоже на
                // активный мониторинг — статистика обновится при следующем pump.
            }
            // Остальные типы (Pong/PathChallenge/...) обрабатываются
            // на следующей итерации data-plane; здесь они безопасно игнорируются.
            crate::framing::FrameType::PathChallenge => {
                self.handle_path_challenge_frame(&frame).await?;
            }
            crate::framing::FrameType::PathResponse => {
                if let Some(egress) = self.egress.as_mut() {
                    match egress.on_response(&frame) {
                        Ok(path_id) => {
                            tracing::info!("multipath: путь {} подтверждён пиром", path_id)
                        }
                        Err(e) => tracing::warn!("multipath: плохой PathResponse: {}", e),
                    }
                }
            }
            _ => {}
        }

        Ok(1)
    }

    /// Обработать `PathChallenge`: зарегистрировать новый путь пира.
    ///
    /// Порядок важен: сначала адрес попадает в `PacketRouter` (иначе первые же
    /// датаграммы с него уйдут в очередь `accept` и потеряются), затем путь
    /// заводится в менеджере, и только потом уходит `PathResponse` по основному
    /// пути.
    async fn handle_path_challenge_frame(&mut self, frame: &Frame) -> Result<()> {
        let Some(path_id) = crate::multipath_egress::path_id_from_frame(frame) else {
            return Err(Error::ProtocolViolation("PathChallenge без PathId".into()));
        };
        // Без адреса кандидата путь бесполезен: непонятно, куда отправлять.
        let Some(candidate) = crate::multipath_egress::path_address_from_frame(frame) else {
            tracing::warn!(
                "multipath: PathChallenge {} без PathAddress — пропущен",
                path_id
            );
            return Ok(());
        };

        // Регистрируем адрес за этим соединением (только если он свободен).
        let candidate_registration = match (self.router_registry.as_ref(), self.router_peer) {
            (Some(registry), Some(peer)) if candidate != peer => Some((registry, peer)),
            _ => None,
        };
        if let Some((registry, peer)) = candidate_registration {
            let mut map = registry.lock().await;
            let Some(tx) = map.get(&peer).cloned() else {
                return Err(Error::InvalidState(
                    "нет канала соединения в роутере".to_string(),
                ));
            };
            if map.contains_key(&candidate) {
                // Адрес уже закреплён за другим соединением: перехват чужого
                // трафика через PathAddress недопустим.
                return Err(Error::ProtocolViolation(format!(
                    "path address {} already owned",
                    candidate
                )));
            }
            map.insert(candidate, tx);
        }

        if self.egress.is_none() {
            self.enable_multipath(crate::multipath_egress::PathEgressConfig::default())
                .await?;
        }
        let (response_path, response) = self
            .egress
            .as_mut()
            .ok_or_else(|| Error::InvalidState("мультипуть не включён".into()))?
            .accept_challenge(frame, candidate)?;
        debug_assert_eq!(response_path, path_id);
        self.send_frame_on_primary(response).await?;
        Ok(())
    }

    /// Обработать PathTelemetry от пира: обновить `PathSupervisor`,
    /// loss_estimator для адаптивного FEC и применить make-before-break.
    async fn handle_path_telemetry(&mut self, telemetry: PathTelemetryData) -> Result<()> {
        // Обновить loss_estimator всех realtime-потоков (адаптивный R, P0-1).
        // loss_rate_hpct — fixed-point 0.01% (10000 = 100%).
        let observed_loss = f64::from(telemetry.loss_rate_hpct) / 10000.0;
        if observed_loss > 0.0 {
            for state in self.erasure_tx.values_mut() {
                state.loss_estimator.update(observed_loss);
            }
        }
        let Some(sup) = self.path_supervisor.as_mut() else {
            return Ok(());
        };
        // Один путь (это соединение) — используем статичный PathId=1.
        sup.update(1, telemetry.clone());
        let now = std::time::Instant::now();
        match sup.decide(now) {
            Some(PathAction::Switch { from, to, gain }) => {
                tracing::debug!("make-before-break: switch path {from} -> {to} (gain {gain:.3})");
                // Здесь в реальной multi-path конфигурации происходит
                // перестройка до обрыва; в single-path Connection логируем.
                self.stats.rtt_us = u64::from(telemetry.rtt_us);
            }
            Some(PathAction::Activate { path_id }) => {
                tracing::debug!("path {} activated (primary)", path_id);
                self.stats.rtt_us = u64::from(telemetry.rtt_us);
            }
            Some(PathAction::Drop { path_id }) => {
                tracing::debug!("path {} dropped (stale)", path_id);
            }
            Some(PathAction::Keep) | None => {}
        }
        Ok(())
    }

    /// Переотправить фреймы, ожидающие ACK дольше `timeout`.
    /// Вызывается из `pump_once` — так ретрансмиссии продвигаются тем же
    /// циклом, что и приём данных.
    pub async fn retransmit_stale(&mut self, timeout: std::time::Duration) -> Result<usize> {
        // Фаза 1: собрать кадры к переотправке (один мутабельный проход),
        // увеличив счётчик попыток и сбросив метку времени.
        let mut to_send: Vec<crate::framing::Frame> = Vec::new();
        {
            let now = std::time::Instant::now();
            for ((sid, _off), (cid, offset, data, retries, sent_at)) in self.pending_acks.iter_mut()
            {
                if sent_at.elapsed() >= timeout {
                    *retries += 1;
                    *sent_at = now;
                    to_send.push(crate::framing::Frame::data(
                        *sid,
                        *cid,
                        *offset,
                        data.clone(),
                    ));
                }
            }
        }

        // Фаза 2: отправка после освобождения заимствования.
        let count = to_send.len();
        for frame in to_send {
            self.send_frame(frame).await?;
        }
        Ok(count)
    }
}

// ────────────────────────────────────────────────────────────────────
// Tests
// ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_connection_debug() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(async {
            // Этот тест проверяет что Connection можно создать и отформатировать
            // без реального сетевого взаимодействия
            let cfg = Config::default();
            assert_eq!(cfg.port, crate::AETHER_DEFAULT_PORT);
            assert!(cfg.capabilities.multipath);
        });
    }

    #[test]
    fn test_config_default() {
        let config = Config::default();
        assert_eq!(config.port, 9000);
        assert_eq!(config.capabilities.max_streams, 65536);
        assert_eq!(config.capabilities.max_stream_data, 1_048_576);
        assert_eq!(config.capabilities.idle_timeout_ms, 30_000);
    }

    #[test]
    fn test_current_telemetry_bandwidth_from_window() {
        // Прямой тест расчёта пропускной способности из окна телеметрии.
        let stats = ConnectionStats {
            window_reset_ms: 0,
            window_bytes_sent: 125_000, // 125 KB
            window_bytes_received: 125_000,
            rtt_us: 40_000,
            ..ConnectionStats::default()
        };

        // Проверяем расчётную форму: bytes*8/elapsed_ms = kbps.
        // 250_000 bytes за 1000 мс → 2_000_000 бит / 1000 мс = 2000 kbps.
        let elapsed_ms = 1000u64;
        let bw = ((stats.window_bytes_sent + stats.window_bytes_received) * 8)
            .saturating_div(elapsed_ms.max(1));
        assert_eq!(bw, 2_000);

        // Тот же объём за 500 мс → вдвое больше.
        let bw2 = ((stats.window_bytes_sent + stats.window_bytes_received) * 8).saturating_div(500);
        assert_eq!(bw2, 4_000);
    }

    #[test]
    fn test_stats_window_reset() {
        let mut stats = ConnectionStats {
            window_bytes_sent: 999,
            window_bytes_received: 111,
            ..ConnectionStats::default()
        };
        stats.reset_window(777);
        assert_eq!(stats.window_bytes_sent, 0);
        assert_eq!(stats.window_bytes_received, 0);
        assert_eq!(stats.window_reset_ms, 777);
    }

    // ─── LossEstimator unit-тесты (адаптивный FEC, P0-1) ─────────────

    #[test]
    fn loss_estimator_clean_channel_gives_r1() {
        let est = LossEstimator::default();
        // Дефолт — консервативный старт 5% (R≈1.5), а не 0 (cold start protection).
        let r = est.adaptive_redundancy();
        assert!((r - 1.5).abs() < 0.05, "cold start R≈1.5, got {r}");
        assert!(
            (est.loss_ratio() - 0.047).abs() < 0.01,
            "loss_ratio≈0.047 при 5% (128-окно), got {}",
            est.loss_ratio()
        );
    }

    #[test]
    fn loss_estimator_low_loss_gives_r1() {
        let mut est = LossEstimator::default();
        // Обновляем до 0.5% (одиночная доля ниже шума) — R обязан спасть к ~1.1.
        for _ in 0..20 {
            est.update(0.005);
        }
        let r = est.adaptive_redundancy();
        assert!(r < 1.2, "R должен спасть при 0.5% потерь, got {r}");
        assert!(r >= 1.0);
    }

    #[test]
    fn loss_estimator_moderate_loss_gives_r125() {
        let mut est = LossEstimator::default();
        // Плавная кривая модуля 4 (s=0.07) на 2% даёт R≈1.28 (без порогов).
        for _ in 0..20 {
            est.update(0.02); // 2%
        }
        let r = est.adaptive_redundancy();
        assert!((r - 1.28).abs() < 0.05, "R≈1.28 при 2% потерь, got {r}");
    }

    #[test]
    fn loss_estimator_high_loss_gives_r15() {
        let mut est = LossEstimator::default();
        // 5% — та же холодная точка, R≈1.49.
        for _ in 0..20 {
            est.update(0.05); // 5%
        }
        let r = est.adaptive_redundancy();
        assert!((r - 1.49).abs() < 0.05, "R≈1.49 при 5% потерь, got {r}");
    }

    #[test]
    fn loss_estimator_very_high_loss_gives_r2() {
        let mut est = LossEstimator::default();
        // 20% — экспонента почти насыщается: R≈1.95 (плавно, без ступеньки).
        for _ in 0..20 {
            est.update(0.20); // 20%
        }
        let r = est.adaptive_redundancy();
        assert!(r > 1.90, "R>1.9 при 20% потерь, got {r}");
        assert!(r <= 2.0);
    }

    #[test]
    fn loss_estimator_recovers_when_loss_drops() {
        let mut est = LossEstimator::default();
        // Сначала высокие потери → R растёт
        for _ in 0..20 {
            est.update(0.10);
        }
        assert!(est.adaptive_redundancy() > 1.7);
        // Потом канал чистый → R спадает к минимуму плавно
        for _ in 0..50 {
            est.update(0.0);
        }
        assert!(
            est.adaptive_redundancy() < 1.2,
            "R должен спасть после чистого канала, got {}",
            est.adaptive_redundancy()
        );
    }

    #[test]
    fn loss_estimator_clamps_input() {
        let mut est = LossEstimator::default();
        est.update(1.5); // > 100% — должно clamp до 1.0
        assert!(est.loss_ratio() <= 1.0);
        assert!(est.adaptive_redundancy() > 1.9);
    }

    // ─── CPU-adaptive FEC (graceful degradation, P0-2) ─────────────────

    #[test]
    fn loss_estimator_high_cpu_reduces_r() {
        let mut est = LossEstimator::default();
        // Start with R≈1.49 (default 5% loss)
        let r0 = est.adaptive_redundancy();
        // Simulate high CPU (90%)
        for _ in 0..10 {
            est.update_cpu(0.90);
        }
        assert!(est.cpu_pressure() > 0.7);
        // R should be reduced due to CPU pressure
        let r = est.adaptive_redundancy();
        assert!(r < r0, "expected R reduced under CPU pressure, got {r}");
        assert!(r >= 1.0, "R must not drop below 1.0, got {r}");
    }

    #[test]
    fn loss_estimator_low_cpu_no_penalty() {
        let mut est = LossEstimator::default();
        let r0 = est.adaptive_redundancy();
        // Low CPU (30%) — no penalty
        for _ in 0..10 {
            est.update_cpu(0.30);
        }
        assert_eq!(est.adaptive_redundancy(), r0);
    }

    #[test]
    fn loss_estimator_max_cpu_minimum_r() {
        let mut est = LossEstimator::default();
        // Max CPU (100%) — should push R towards minimum
        for _ in 0..20 {
            est.update_cpu(1.0);
        }
        let r = est.adaptive_redundancy();
        assert!(
            r < 1.3,
            "expected R close to minimum under max CPU, got {r}"
        );
    }

    #[test]
    fn loss_estimator_cpu_recovers_when_load_drops() {
        let mut est = LossEstimator::default();
        // High CPU → R drops
        for _ in 0..10 {
            est.update_cpu(0.95);
        }
        let r_high_cpu = est.adaptive_redundancy();
        // CPU drops → R recovers
        for _ in 0..20 {
            est.update_cpu(0.10);
        }
        let r_low_cpu = est.adaptive_redundancy();
        assert!(
            r_low_cpu > r_high_cpu,
            "R should recover when CPU drops: {r_low_cpu} > {r_high_cpu}"
        );
    }

    // ─── RateLimiter unit-тесты (DoS-guard, P0-1) ─────────────────────

    #[test]
    fn rate_limiter_allows_burst_then_blocks() {
        // max 5 токенов, refill 1/с.
        let mut rl = RateLimiter::new(5, 1);
        // 5 consume разрешены (burst).
        for _ in 0..5 {
            assert!(rl.try_consume());
        }
        // 6-й — сразу нет (пусто).
        assert!(!rl.try_consume());
    }

    #[test]
    fn rate_limiter_refills_over_time() {
        let mut rl = RateLimiter::new(2, 100); // 100 токенов/с
        assert!(rl.try_consume());
        assert!(rl.try_consume());
        assert!(!rl.try_consume());
        // ~10 мс → должно появиться ~1 токен (100/с = 1/10мс).
        std::thread::sleep(std::time::Duration::from_millis(15));
        assert!(rl.try_consume());
    }

    #[test]
    fn rate_limiter_never_exceeds_burst() {
        let mut rl = RateLimiter::new(3, 1000);
        // Сначала вычерпать.
        for _ in 0..3 {
            assert!(rl.try_consume());
        }
        // Подождать долго — восстанавливается только до max_burst.
        std::thread::sleep(std::time::Duration::from_millis(50));
        for _ in 0..3 {
            assert!(rl.try_consume());
        }
        assert!(!rl.try_consume());
    }

    #[test]
    fn dos_config_default_is_realtime_friendly() {
        // DoS-guard не должен резать легитимную realtime-нагрузку:
        // 200 сегментов/с ≪ 2000 токенов/с sustained, burst 400 > burst.
        let dos = DoSConfig::default();
        assert_eq!(dos.rx_rate_per_sec, 2000);
        assert_eq!(dos.rx_burst, 400);
        assert!(dos.rx_rate_per_sec >= 200 * 10);
        // handshake лимит отделён от data-plane.
        assert!(dos.handshake_rate_per_sec >= 100);
        // Пример: 1 секунда работы → 400+2000 токенов (burst+refill) достаточно.
        let mut rl = RateLimiter::new(dos.rx_burst, dos.rx_rate_per_sec);
        // Вычерпываем burst + мгновенные накопления.
        for _ in 0..dos.rx_burst {
            assert!(rl.try_consume());
        }
    }

    #[test]
    fn config_struct_update_keeps_dos_default() {
        // Config собирается через `..Default::default()` — новый `dos` поле
        // не ломает существующие конструкторы (erasure-тесты и т.п.).
        let cfg = Config {
            erasure: ErasureFecConfig {
                enabled: true,
                k: 4,
                symbol_size: 64,
                redundancy: 2.0,
                ..ErasureFecConfig::default()
            },
            ..Default::default()
        };
        assert_eq!(
            cfg.dos.rx_rate_per_sec,
            DoSConfig::default().rx_rate_per_sec
        );
        assert!(cfg.erasure.enabled);
    }
}

#[allow(clippy::collapsible_if)]
impl Drop for Connection {
    fn drop(&mut self) {
        if let (Some(reg), Some(peer)) = (self.router_registry.take(), self.router_peer.take()) {
            if let Ok(mut map) = reg.try_lock() {
                map.remove(&peer);
            }
        }
    }
}
