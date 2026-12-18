#![forbid(unsafe_code)]
//! # Aether Stream — realtime LLM-стриминг поверх Aether v0.2
//!
//! SDK и демон `aether-streamd` для передачи LLM-токенов в реальном
//! времени с гарантией:
//!
//! - **PathTelemetry (make-before-break)** — мониторинг путей через
//!   `PathId=1`, сигналы переключения пути до потери текущего.
//! - **CoS/SLA canon v0.2** — `delivery_class` + `budget_ms` в подписанном
//!   обязательстве (`SlaObligation`), проверяемая любой стороной по Ed25519.
//! - **Latency budget** — жёсткий дедлайн на сегмент: просроченные
//!   выбрасываются (anti-HOL), при переустановленном бюджете — поток
//!   автоматически отменяется (anti-bufferbloat).
//!
//! ## Краткий пример
//!
//! ```no_run
//! use aether_stream::{StreamPipeline, StreamingProfile};
//! use aether_stream::profile::CoS;
//!
//! // Профиль: интерактивный LLM-чат, CoS гарантированный, бюджет 200 мс.
//! let profile = StreamingProfile::chat_default();
//! assert_eq!(profile.cos, CoS::Interactive);
//!
//! // Конвейер: LLM-чанки → realtime-сегменты с дедлайном.
//! let now_ms = 1_700_000_000_000u64;
//! let mut pipe = StreamPipeline::new(profile.budget_ms, profile.max_ooo, profile.cos.priority());
//! let out = pipe.chunk(b"token-slice", now_ms);
//! assert!(out.segments.len() >= 1);
//! assert!(out.segments[0].deadline_ms > now_ms);
//! ```

pub mod client;
pub mod daemon;
pub mod pipeline;
pub mod profile;
pub mod provider;
pub mod reconnect;
pub mod telemetry;
pub mod transport;
#[cfg(feature = "ws")]
pub mod ws;

#[cfg(feature = "ws")]
pub use client::LiveClient;
pub use client::{AetherClient, AetherError};
pub use daemon::StreamdConfig;
pub use pipeline::StreamPipeline;
pub use profile::{CoS, StreamingProfile};
pub use provider::{LlmClient, LlmConfig, LlmError, LlmStream};
pub use reconnect::{
    BreakerState, ResilienceConfig, ResilienceStats, ResilientClient, TransportKind,
};
pub use telemetry::TelemetrySnapshot;
pub use transport::{StreamTransport, TransportListener};
#[cfg(feature = "ws")]
pub use ws::{WsClient, WsError, WsServer, WsSession};
