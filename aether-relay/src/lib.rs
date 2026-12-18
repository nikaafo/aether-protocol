//! # Aether Relay — infrastructure for lossy channels
//!
//! Aether Relay provides two reusable building blocks:
//!
//! - `duct` — a `LossyUdpDuct` that models an unreliable channel
//!   (loss / delay / reorder / duplicate) with a *deterministic* RNG.
//!   This is the test + benchmark harness for noise-resilient transports:
//!   `aether-relay` itself does not do P2P — it emulates the bad network.
//! - `store` — a store & forward repository for Aether Transfer chunks
//!   (ciphertext only), with TTL-based auto-expiry.
//!
//! `store` lives here (not in `aether-transfer`) so the relay operator role is
//! cleanly separated from the L7 app that consumes it.

pub mod duct;
pub mod netduc;
pub mod reputation_engine;
pub mod store;

pub use duct::{LossyUdpDuct, LossyUdpDuctConfig};
pub use netduc::{NetDuct, NetDuctConfig, NetDuctTelemetry};
pub use reputation_engine::{
    HealthSnapshot, PathDecision, ProbeOutcome, ReputationEngine, ReputationEngineConfig,
};
pub use store::{ShardRef, Store};
