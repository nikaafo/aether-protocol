//! # evidence-core
//!
//! One primitive, two products: canonical JSON → SHA-256 → Ed25519 → offline
//! verification.
//!
//! The crate deliberately does not know what a receipt or a dispute packet is.
//! It only knows how to make bytes comparable and how to prove who wrote them;
//! schema rules live in the products.
#![forbid(unsafe_code)]

pub mod canonical;
pub mod check;
pub mod cose;
pub mod error;
pub mod hash;
pub mod profile;
pub mod sign;
pub mod verify;

pub use canonical::{
    canonical_bytes, canonical_bytes_without, canonical_jcs, canonical_string, validate,
    CanonicalError, JcsError,
};
pub use check::{
    check_json, check_value, digest_scope, find_duplicate_key, CheckOptions, CheckReport, Limits,
    KNOWN_SPECS, MAX_BYTES, MAX_DEPTH, MAX_SAFE_INTEGER,
};
pub use error::{all_codes, Problem, ProblemCode};
pub use hash::{digest, digest_without, matches, sha256_hex};
pub use profile::{detect_profile, Profile};
pub use sign::{decode_signature, Signature, Signer};
pub use verify::{parse_public_key, problems, verify_bytes, verify_raw, VerifyInput};

/// Version of the canonicalisation rules implemented here.
pub const CANONICAL_VERSION: &str = "evidence-core/1";
