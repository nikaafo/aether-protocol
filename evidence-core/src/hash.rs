//! SHA-256 over canonical bytes.

use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::canonical::{canonical_bytes, canonical_bytes_without};

/// Lowercase hex SHA-256.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Digest of the canonical form of `value`.
pub fn digest(value: &Value) -> String {
    sha256_hex(&canonical_bytes(value))
}

/// Digest of the canonical form without the named top-level members.
pub fn digest_without(value: &Value, skip: &[&str]) -> String {
    sha256_hex(&canonical_bytes_without(value, skip))
}

/// Compare a stored proof with a computed digest, ignoring `0x` and case.
pub fn matches(proof: &str, computed: &str) -> bool {
    normalize(proof) == normalize(computed)
}

fn normalize(value: &str) -> String {
    let trimmed = value.trim();
    let without_prefix = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    without_prefix.to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn hashes_the_canonical_form_not_the_input_order() {
        let a = json!({"b": 1, "a": 2});
        let b = json!({"a": 2, "b": 1});
        assert_eq!(digest(&a), digest(&b));
        assert_eq!(digest(&a).len(), 64);
    }

    #[test]
    fn matches_ignores_prefix_and_case() {
        let hash = "ab".repeat(32);
        assert!(matches(&format!("0x{}", hash.to_uppercase()), &hash));
        assert!(!matches(&"ac".repeat(32), &hash));
    }

    #[test]
    fn digest_without_drops_members() {
        let value = json!({"a": 1, "issued_at": "now"});
        assert_eq!(
            digest_without(&value, &["issued_at"]),
            digest(&json!({"a": 1}))
        );
    }
}
