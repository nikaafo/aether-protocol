//! Signed log checkpoints — the "tree head" a transparency service publishes.
//!
//! A Merkle root proves nothing until it is **published and signed**: a log can
//! recompute any root it likes for a past day. A signed checkpoint — tree size,
//! root, time, key id — is the thing a verifier pins, and the thing an external
//! anchor (a TSA or a public transparency log) timestamps.
//!
//! The signature covers the canonical JSON of the checkpoint **without**
//! `signature`, so a verifier can recompute the bytes from the fields alone.
//! `digest()` is what gets anchored: sha256 over those same bytes.

use evidence_core::canonical_bytes;
use evidence_core::hash::sha256_hex;
use evidence_core::sign::Signer;
use evidence_core::verify::{parse_public_key, verify_bytes};
use serde::{Deserialize, Serialize};
use serde_json::json;

/// A signed Merkle tree head.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    /// Number of leaves covered by `root_hex`.
    pub tree_size: usize,
    /// Hex-encoded Merkle root over the leaves.
    pub root_hex: String,
    /// UTC timestamp, seconds since the epoch.
    pub issued_at: i64,
    /// Issuer key label (the public key is published separately).
    pub key_id: String,
    /// Base64 Ed25519 over `body_bytes()`.
    pub signature: String,
}

impl Checkpoint {
    /// The bytes the signature covers: canonical JSON, minus `signature`.
    pub fn body_bytes(&self) -> Vec<u8> {
        canonical_bytes(&json!({
            "tree_size": self.tree_size,
            "root_hex": self.root_hex,
            "issued_at": self.issued_at,
            "key_id": self.key_id,
        }))
    }

    /// What gets anchored externally: sha256 of the canonical body.
    pub fn digest(&self) -> String {
        sha256_hex(&self.body_bytes())
    }
}

/// Sign a Merkle root as a checkpoint.
pub fn sign(tree_size: usize, root: [u8; 32], issued_at: i64, signer: &Signer) -> Checkpoint {
    let mut checkpoint = Checkpoint {
        tree_size,
        root_hex: hex::encode(root),
        issued_at,
        key_id: signer.key_id().to_string(),
        signature: String::new(),
    };
    checkpoint.signature = signer.sign_bytes(&checkpoint.body_bytes());
    checkpoint
}

/// Verify a checkpoint against a public key (64 hex chars).
///
/// A malformed key, a foreign key or an edited field is an error, never a pass.
pub fn verify(checkpoint: &Checkpoint, public_key_hex: &str) -> Result<(), String> {
    let key = parse_public_key(public_key_hex)?;
    verify_bytes(&key, &checkpoint.body_bytes(), &checkpoint.signature)
}
