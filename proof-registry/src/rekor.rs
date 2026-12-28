//! Rekor adapter: a `hashedrekord` entry for a signed checkpoint.
//!
//! Rekor (the Sigstore transparency log) accepts a `hashedrekord` entry: the
//! sha256 of an artifact, a signature over that artifact, and the public key.
//! For a checkpoint the artifact is the canonical checkpoint body, so
//! `data.hash.value` is exactly `checkpoint.digest()` and the signature is
//! `checkpoint.signature`.
//!
//! The body is deterministic (no clock, no random) so two calls for the same
//! checkpoint produce the same entry — Rekor deduplicates on the leaf hash.
//! Submitting to a live Rekor is a network call; this module only builds the
//! entry and parses the response shape.

use base64::Engine;
use serde_json::{json, Value};

use crate::anchor::AnchorAck;
use crate::checkpoint::Checkpoint;

/// DER prefix of an Ed25519 SubjectPublicKeyInfo (RFC 8410): 12 bytes, then the
/// 32-byte public key.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// A PEM-encoded Ed25519 public key (`-----BEGIN PUBLIC KEY-----`).
pub fn ed25519_pem(public_key_hex: &str) -> Result<String, String> {
    let raw =
        hex::decode(public_key_hex.trim()).map_err(|_| "public key is not hex".to_string())?;
    let key: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| format!("public key must be 32 bytes, got {}", raw.len()))?;
    let mut der = Vec::with_capacity(44);
    der.extend_from_slice(&ED25519_SPKI_PREFIX);
    der.extend_from_slice(&key);
    let b64 = base64::engine::general_purpose::STANDARD.encode(&der);
    Ok(format!(
        "-----BEGIN PUBLIC KEY-----\n{b64}\n-----END PUBLIC KEY-----\n"
    ))
}

/// The Rekor `hashedrekord` entry for a checkpoint.
pub fn hashedrekord_body(checkpoint: &Checkpoint, public_key_hex: &str) -> Result<Value, String> {
    let pem = ed25519_pem(public_key_hex)?;
    let pem_b64 = base64::engine::general_purpose::STANDARD.encode(pem.as_bytes());
    Ok(json!({
        "apiVersion": "0.0.1",
        "kind": "hashedrekord",
        "spec": {
            "data": {
                "hash": { "algorithm": "sha256", "value": checkpoint.digest() }
            },
            "signature": {
                "content": checkpoint.signature,
                "publicKey": { "content": pem_b64 }
            }
        }
    }))
}

/// Submit the checkpoint to a Rekor-compatible endpoint and parse its answer.
///
/// Rekor answers with a map keyed by the entry UUID; the entry carries
/// `integratedTime`. An empty map or a missing id is an error, never a pass.
pub fn anchor(
    checkpoint: &Checkpoint,
    public_key_hex: &str,
    url: &str,
) -> Result<AnchorAck, String> {
    let body = hashedrekord_body(checkpoint, public_key_hex)?;
    let response = ureq::post(url)
        .set("content-type", "application/json")
        .send_string(&body.to_string())
        .map_err(|error| format!("rekor request failed: {error}"))?;
    let value: Value = response
        .into_json()
        .map_err(|error| format!("rekor response is not JSON: {error}"))?;
    let (id, entry) = value
        .as_object()
        .and_then(|map| map.iter().next())
        .ok_or_else(|| "rekor returned no entry".to_string())?;
    if id.trim().is_empty() {
        return Err("rekor returned an empty entry id".to_string());
    }
    Ok(AnchorAck {
        id: id.clone(),
        logged_at: entry
            .get("integratedTime")
            .and_then(|t| t.as_i64())
            .map(|t| t.to_string()),
    })
}
