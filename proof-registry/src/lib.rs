//! Internet Evidence Layer: proof profiles, artifacts, attestations and registry.
#![forbid(unsafe_code)]

pub mod anchor;
pub mod billing;
pub mod checkpoint;
pub mod checkpoint_service;
pub mod domain;
pub mod http;
pub mod identity;
pub mod merkle;
pub mod rekor;
pub mod store;
pub mod timestamp;
pub mod transparency;
pub mod worm;

pub use checkpoint::Checkpoint;
pub use domain::*;
pub use http::{router, router_with, router_with_identity};
pub use identity::{IdentityConfig, IdentityVerifier};
pub use merkle::{hash_leaf, hash_node, Inclusion, MerkleLog};
pub use store::{profiles, Store, StoreError};

#[cfg(feature = "postgres")]
pub mod pg;
