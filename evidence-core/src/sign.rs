//! Ed25519 signing and the three signature encodings the two products use:
//! base64 (Aether), `ed25519:<hex>` (DeductionDesk) and bare hex.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ed25519_dalek::{Signature as DalekSignature, Signer as DalekSigner, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

/// A published signature. `key_id` is a label, never a secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    pub alg: String,
    pub key_id: String,
    pub value: String,
}

impl Signature {
    pub fn decode(&self) -> Result<[u8; 64], String> {
        decode_signature(&self.value)
    }

    pub fn is_ed25519(&self) -> bool {
        self.alg == "ed25519"
    }
}

/// Issuer key holder.
#[derive(Clone)]
pub struct Signer {
    key_id: String,
    key: SigningKey,
}

impl Signer {
    /// `hex_seed`: 64 hex chars (32 bytes) — `openssl rand -hex 32`.
    pub fn from_hex_seed(key_id: impl Into<String>, hex_seed: &str) -> Result<Self, String> {
        let bytes = hex::decode(hex_seed.trim()).map_err(|_| {
            "signing key must be 64 hex characters (`openssl rand -hex 32`)".to_string()
        })?;
        let seed: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| format!("signing key must be 32 bytes, got {}", bytes.len()))?;
        Ok(Self {
            key_id: key_id.into(),
            key: SigningKey::from_bytes(&seed),
        })
    }

    pub fn from_signing_key(key_id: impl Into<String>, key: SigningKey) -> Self {
        Self {
            key_id: key_id.into(),
            key,
        }
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn key(&self) -> &SigningKey {
        &self.key
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    /// Public key as 64 lowercase hex chars — publish this for auditors.
    pub fn public_hex(&self) -> String {
        hex::encode(self.verifying_key().to_bytes())
    }

    /// Base64 of the raw 64-byte signature (Aether wire format).
    pub fn sign_bytes(&self, msg: &[u8]) -> String {
        BASE64.encode(self.key.sign(msg).to_bytes())
    }

    /// `ed25519:<hex>` (DeductionDesk wire format).
    pub fn sign_bytes_hex_prefixed(&self, msg: &[u8]) -> String {
        format!("ed25519:{}", hex::encode(self.key.sign(msg).to_bytes()))
    }
}

impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the private key into logs.
        f.debug_struct("Signer")
            .field("key_id", &self.key_id)
            .field("public_hex", &self.public_hex())
            .finish()
    }
}

/// Decode a signature in base64, `ed25519:<hex>` or bare `[0x]<hex>` form.
pub fn decode_signature(value: &str) -> Result<[u8; 64], String> {
    let trimmed = value.trim();
    if let Some(hex_part) = trimmed
        .strip_prefix("ed25519:")
        .or_else(|| trimmed.strip_prefix("ED25519:"))
    {
        return decode_hex(hex_part);
    }
    if let Some(hex_part) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        return decode_hex(hex_part);
    }
    if trimmed.len() == 128 && trimmed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return decode_hex(trimmed);
    }
    let raw = BASE64
        .decode(trimmed.as_bytes())
        .map_err(|_| "signature is not base64, ed25519:<hex> or hex".to_string())?;
    to_64(&raw)
}

fn decode_hex(value: &str) -> Result<[u8; 64], String> {
    let cleaned = value
        .trim()
        .strip_prefix("0x")
        .or_else(|| value.trim().strip_prefix("0X"))
        .unwrap_or(value.trim());
    let bytes = hex::decode(cleaned).map_err(|_| "signature hex is invalid".to_string())?;
    to_64(&bytes)
}

fn to_64(bytes: &[u8]) -> Result<[u8; 64], String> {
    bytes
        .try_into()
        .map_err(|_| format!("signature must decode to 64 bytes, got {}", bytes.len()))
}

/// Turn raw bytes into the dalek type (kept here so callers never alias it).
pub fn signature_from_bytes(raw: &[u8; 64]) -> DalekSignature {
    DalekSignature::from_bytes(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signer() -> Signer {
        Signer::from_hex_seed("test-key-1", &"11".repeat(32)).unwrap()
    }

    #[test]
    fn all_three_encodings_decode_to_the_same_bytes() {
        let signer = signer();
        let message = b"canonical bytes";
        let base64 = signer.sign_bytes(message);
        let prefixed = signer.sign_bytes_hex_prefixed(message);
        let bare_hex = prefixed.trim_start_matches("ed25519:");

        let from_base64 = decode_signature(&base64).unwrap();
        let from_prefixed = decode_signature(&prefixed).unwrap();
        let from_hex = decode_signature(bare_hex).unwrap();
        assert_eq!(from_base64, from_prefixed);
        assert_eq!(from_base64, from_hex);
    }

    #[test]
    fn public_key_is_stable_and_hex() {
        let signer = signer();
        assert_eq!(signer.public_hex().len(), 64);
        assert_eq!(signer.public_hex(), signer.public_hex());
    }

    #[test]
    fn rejects_short_and_malformed_signatures() {
        assert!(decode_signature("not-a-signature").is_err());
        assert!(decode_signature(&BASE64.encode([0u8; 32]))
            .unwrap_err()
            .contains("64 bytes"));
        assert!(decode_signature("ed25519:zz").is_err());
    }

    #[test]
    fn debug_never_prints_the_private_key() {
        let debug = format!("{:?}", signer());
        assert!(debug.contains("test-key-1"));
        assert!(!debug.contains(&"11".repeat(32)));
    }
}
