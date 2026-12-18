#![forbid(unsafe_code)]
//! # Aether Transfer — защищённая доставка файлов под SLA
//!
//! Первый прикладной клиент Aether: передача содержимого под гарантией SLA.
//! Отправитель задаёт `(deadline, loss_pct)`, релей подписывает обязательство
//! `SlaObligation`. Подпись Ed25519 верифицируется любой стороной — протокол
//! фиксирует обязательство доставки.
//!
//! Транспорт — модульный: сокотный duct (`aether_relay::duct`) эмулирует
//! потери/reorder; сверх него erasure-кодирование (`aether_core::erasure`),
//! а уже поверх ciphertext-чанков (`TransferCode`).
//!
//! ## Что здесь живёт
//! - `sla` — обязательство: `Sla`, `SlaObligation` (sign/verify).
//! - `code` — одноразовый приватный `TransferCode` на файл.
//! - `wire` — конверт поверх `aether_core::framing::Extension` (ExtType::Transfer=0x07).
//! - `crypto` — E2E-ключ отправителя/получателя (X25519) + AES-256-GCM
//!   шифрование чанков (zeroize).
//! - `client` — клиент передачи/получения (erasure + duct + сверка с SLA).
//! - `api` — REST-заглушки демо-API.
//! - `config` — типичная конфигурация передающего узла.
//! - `cli` — `aether-transferd` (bin в `main.rs`).

pub mod api;
pub mod cli;
pub mod client;
pub mod code;
pub mod config;
pub mod crypto;
pub mod sla;
pub mod wire;

pub use code::{TransferCode, TransferCodeError};
pub use config::TransferConfig;
pub use sla::{CanonVersion, DeliveryClass, Sla, SlaError, SlaObligation, SlaStatus};
