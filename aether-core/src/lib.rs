#![forbid(unsafe_code)]
//! # Aether Protocol — Core Library
//!
//! Aether — это транспортный протокол четвёртого уровня (L4), спроектированный
//! для замены TCP и UDP в сценариях, требующих мультиплексирования,
//! шифрования, multi-path соединений и self-sovereign identity.
//!
//! ## Основные модули
//!
//! - `framing` — wire format, encode/decode пакетов (16-байтовый заголовок)
//! - `handshake` — ClientHello, ServerHello, key derivation (Kyber + X25519)
//! - `stream` — управление потоками, flow control, мультиплексирование
//! - `connection` — управление соединением, таймеры, keep-alive
//! - `congestion` — Aether-CC (гибрид BBRv3 + NewReno для шумных каналов)
//! - `multipath` — multi-path логика, миграция соединения
//! - `identity` — Ed25519 self-sovereign identity
//! - `crypto` — AEAD шифрование, HKDF, key schedule
//! - `discovery` — mDNS/DHT обнаружение пиров
//!
//! ## Быстрый старт
//!
//! ```rust,no_run
//! use aether_core::{Connection, Config, Identity};
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let identity = Identity::generate();
//! let config = Config::default();
//!
//! // Сервер
//! let mut listener = Connection::bind("0.0.0.0:9000", identity, config.clone()).await?;
//!
//! // Клиент
//! let mut conn = Connection::connect("127.0.0.1:9000", config).await?;
//! let stream_id = conn.open_stream()?;
//! // Передача данных: StreamHandle ↔ Connection (в разработке).
//! # Ok(())
//! # }
//! ```

pub mod adaptive_fec;
pub mod anticipator;
pub mod attestation;
pub mod bayesian;
pub mod conformance;
pub mod congestion;
pub mod connection;
pub mod crypto;
pub mod discovery;
pub mod erasure;
pub mod error;
pub mod fabric;
pub mod formals;
pub mod framing;
pub mod handshake;
pub mod identity;
pub mod multipath;
pub mod multipath_egress;
pub mod optimal_transport;
pub mod path_supervisor;
pub mod pgc;
#[path = "portable-id.rs"]
pub mod portable_id;
pub mod queueing;
pub mod realtime;
pub mod reputation;
pub mod stream;

// Реэкспорт основных типов для удобного API
pub use adaptive_fec::{AdaptiveFec, FecLevel};
pub use attestation::{AttestedResponse, TeeKind, TeeMeasurement};
pub use bayesian::{BetaDistribution, NormalDistribution, PathBelief, ucb_score};
pub use conformance::V0_1;
pub use congestion::{CongestionController, CongestionState, PidGains};
pub use connection::{
    Config, Connection, ConnectionStats, DoSConfig, ErasureFecConfig, Listener, RealtimeFecStats,
};
pub use erasure::{ErasureConfig, ErasureEncoder, ErasureSymbol};
pub use error::{CloseCode, Error, Result};
pub use formals::{
    CoSClass, ErasureDeadlineModel, Guarantee, HopParams, MigrationChain, MigrationVerdict,
    ObligationSpec, PathParams, SybilModel, SybilVerdict, Threshold, canonical_chain,
    end_to_end_loss, executable, identity_stable, migration_preserves, min_redundancy, r_min_bound,
    r_min_exact, recommended_overhead, success_probability,
};
pub use framing::{
    ExtType, Extension, Frame, FrameType, LatencyBudgetData, LongHeader, MAX_PACKET_SIZE, Packet,
    PathTelemetryData, ShortHeader, latency_budget_ext, path_telemetry_ext,
};
pub use identity::Identity;
pub use multipath::{PathId, PathManager, PathState};
pub use multipath_egress::{EgressMode, PathEgress, PathEgressConfig, Route};
pub use optimal_transport::{
    OptimalPathManager, OptimalTransportConfig, OtCostWeights, optimal_transport_allocate,
};
pub use portable_id::{
    MIGRATION_FLOOR, MIGRATION_TTL_SECS, MigrationCertificate, MigrationRequest, accept_and_seed,
    accept_migration,
};
pub use queueing::{
    QueueParams, buffer_size_packets, expected_queue_length, queue_wait,
    target_utilization_for_budget, utilization,
};
pub use realtime::{InstantMs, Priority, RealtimeSegment, RealtimeStream, RealtimeStreamSpec};
pub use reputation::{
    AnticipationScore, DeliveryReceipt, NodeStat, ReputationLedger, route_preference,
};
pub use stream::{Stream, StreamHandle, StreamId, StreamState};

/// Версия протокола Aether
pub const AETHER_VERSION: u8 = 0;

/// Порт по умолчанию для Aether
pub const AETHER_DEFAULT_PORT: u16 = 9000;

/// Максимальный размер пакета (payload + заголовки)
/// 1400 байт — с запасом под Ethernet MTU (1500 - IP header - UDP header)
pub const MAX_PAYLOAD_SIZE: usize = 1376; // 1400 - 24 (long header max)

/// Начальное congestion window (10 * MSS)
pub const INITIAL_CWND: u64 = 10 * MAX_PACKET_SIZE as u64;

/// Таймаут бездействия соединения по умолчанию (миллисекунды)
pub const IDLE_TIMEOUT_MS: u64 = 30_000;

/// Базовый Probe Timeout (миллисекунды)
pub const PTO_BASE_MS: u64 = 100;
