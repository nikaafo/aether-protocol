//! API key generation and HMAC-SHA256 hashing.
//!
//! The secret is shown once; only `HMAC-SHA256(pepper, secret)` is stored. The
//! pepper lives in `CONTROL_API_KEY_PEPPER` (a dev default is allowed so the
//! in-memory cabinet works offline).

use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub const SECRET_PREFIX: &str = "sk_live_";
pub const DEV_PEPPER: &str = "aether-control-dev-pepper";

/// `sk_live_` + 32 random bytes, hex.
pub fn generate_secret() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("{SECRET_PREFIX}{}", hex::encode(bytes))
}

/// First 16 characters — enough to recognise a key in a list, useless to guess.
pub fn key_prefix(secret: &str) -> String {
    secret.chars().take(16).collect()
}

/// HMAC-SHA256(pepper, secret) as lowercase hex.
pub fn hash_secret(pepper: &str, secret: &str) -> String {
    let mut mac =
        HmacSha256::new_from_slice(pepper.as_bytes()).expect("HMAC accepts keys of any length");
    mac.update(secret.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Constant-time string equality (XOR accumulator, no early exit).
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for (x, y) in a.as_bytes().iter().zip(b.as_bytes()) {
        acc |= x ^ y;
    }
    acc == 0
}

/// Pepper from the environment, falling back to the documented dev value.
pub fn pepper_from_env() -> String {
    std::env::var("CONTROL_API_KEY_PEPPER")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| DEV_PEPPER.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_are_unique_and_prefixed() {
        let a = generate_secret();
        let b = generate_secret();
        assert!(a.starts_with(SECRET_PREFIX));
        assert_ne!(a, b);
        assert_eq!(key_prefix(&a).len(), 16);
    }

    #[test]
    fn hashes_are_pepper_and_secret_dependent() {
        let secret = "sk_live_test";
        let a = hash_secret("pepper-a", secret);
        let b = hash_secret("pepper-b", secret);
        assert_eq!(a.len(), 64);
        assert_ne!(a, b);
        assert_eq!(a, hash_secret("pepper-a", secret));
    }

    #[test]
    fn constant_time_equality() {
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("abc", "ab"));
    }
}
