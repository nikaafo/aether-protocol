//! Per-IP DoS-guard для edge (P4).
//!
//! `PerIpRateLimiter` — обёртка над `aether_core::connection::PerIpRateLimiter`,
//! чтобы edge мог легко подменять стратегию rate-limiting.

pub use aether_core::connection::PerIpRateLimiter;
