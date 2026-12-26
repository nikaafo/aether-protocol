//! # Aether Control — policy decisions, journal, evidence and receipts.
//!
//! The service sits between an AI agent and a system of record:
//! intent → policy decision → execution → journal → receipt.
//! The decision is deterministic; the journal is append-only; the receipt is
//! verifiable offline with `spec/action-receipt-v0.1.md`.
#![forbid(unsafe_code)]

pub mod acceptance;
pub mod auth;
pub mod authzen;
pub mod email;
pub mod engine;
pub mod http;
pub mod keyring;
pub mod keys;
pub mod model;
#[cfg(feature = "postgres")]
pub mod pg;
pub mod plans;
pub mod policy_bundle;
pub mod worm;
pub mod ratelimit;
pub mod receipt;
pub mod retention;
pub mod seed;
pub mod store;

pub use model::*;
pub use store::{ActionStore, ControlError, ControlStore, InMemoryStore};

pub const SERVICE: &str = "aether-control";
