//! Signing keyring: several issuer keys loaded from the environment, one of
//! them active. Rotation switches the active key without dropping old public
//! keys: receipts already issued must keep verifying.
//!
//! Wiring:
//! * `CONTROL_SIGNING_KEYS` — JSON array `[{"key_id":"…","seed_hex":"…"}]`;
//! * `CONTROL_ACTIVE_KEY_ID` — which key signs new receipts (default: first);
//! * legacy `CONTROL_RECEIPT_SIGNING_KEY` + `CONTROL_RECEIPT_SIGNING_KEY_ID`
//!   still work and produce a one-key keyring.

use std::sync::Arc;

use serde::Deserialize;

use crate::model::PublicKeyInfo;
use crate::receipt::ReceiptSigner;

#[derive(Debug, Deserialize)]
struct KeySpec {
    key_id: String,
    seed_hex: String,
}

#[derive(Clone)]
pub struct Keyring {
    keys: Vec<ReceiptSigner>,
    active_id: String,
}

impl Keyring {
    /// Parse the JSON keyring. Returns an error with the key index, never the
    /// seed, so a bad config cannot leak a secret into logs.
    pub fn from_json(raw: &str, active: Option<&str>) -> Result<Self, String> {
        let specs: Vec<KeySpec> = serde_json::from_str(raw)
            .map_err(|error| format!("CONTROL_SIGNING_KEYS is not valid JSON: {error}"))?;
        if specs.is_empty() {
            return Err("CONTROL_SIGNING_KEYS must contain at least one key".into());
        }
        let mut keys = Vec::with_capacity(specs.len());
        for (index, spec) in specs.into_iter().enumerate() {
            if spec.key_id.trim().is_empty() {
                return Err(format!("CONTROL_SIGNING_KEYS[{index}]: empty key_id"));
            }
            let signer = ReceiptSigner::from_hex(spec.key_id.clone(), &spec.seed_hex)
                .map_err(|error| format!("CONTROL_SIGNING_KEYS[{index}]: {error}"))?;
            keys.push(signer);
        }
        let active_id = active
            .filter(|id| keys.iter().any(|key| key.key_id == *id))
            .map(str::to_string)
            .unwrap_or_else(|| keys[0].key_id.clone());
        Ok(Self { keys, active_id })
    }

    pub fn from_single(signer: ReceiptSigner) -> Self {
        Self {
            active_id: signer.key_id.clone(),
            keys: vec![signer],
        }
    }

    /// From the environment: the JSON keyring first, then the legacy single key.
    /// `Ok(None)` means receipt signing is disabled.
    pub fn from_env() -> Result<Option<Arc<Self>>, String> {
        let active = std::env::var("CONTROL_ACTIVE_KEY_ID").ok();
        if let Ok(raw) = std::env::var("CONTROL_SIGNING_KEYS") {
            return Self::from_json(&raw, active.as_deref()).map(|ring| Some(Arc::new(ring)));
        }
        match std::env::var("CONTROL_RECEIPT_SIGNING_KEY") {
            Ok(seed) => {
                let key_id = std::env::var("CONTROL_RECEIPT_SIGNING_KEY_ID")
                    .unwrap_or_else(|_| "aether-control".into());
                let signer = ReceiptSigner::from_hex(key_id, &seed)?;
                Ok(Some(Arc::new(Self::from_single(signer))))
            }
            Err(_) => Ok(None),
        }
    }

    pub fn keys(&self) -> &[ReceiptSigner] {
        &self.keys
    }

    pub fn active(&self) -> &ReceiptSigner {
        self.keys
            .iter()
            .find(|key| key.key_id == self.active_id)
            .unwrap_or(&self.keys[0])
    }

    pub fn active_id(&self) -> &str {
        &self.active().key_id
    }

    pub fn get(&self, key_id: &str) -> Option<&ReceiptSigner> {
        self.keys.iter().find(|key| key.key_id == key_id)
    }

    /// The key after `current`, wrapping around. Used when rotate has no body.
    pub fn next_after(&self, current: &str) -> Option<&ReceiptSigner> {
        if self.keys.len() < 2 {
            return None;
        }
        let index = self.keys.iter().position(|key| key.key_id == current)?;
        Some(&self.keys[(index + 1) % self.keys.len()])
    }

    pub fn public_keys(&self) -> Vec<PublicKeyInfo> {
        self.keys
            .iter()
            .map(|key| PublicKeyInfo {
                key_id: key.key_id.clone(),
                public_hex: key.public_hex(),
            })
            .collect()
    }
}

impl std::fmt::Debug for Keyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keyring")
            .field("active_id", &self.active_id)
            .field(
                "key_ids",
                &self
                    .keys
                    .iter()
                    .map(|key| key.key_id.as_str())
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json() -> String {
        format!(
            r#"[{{"key_id":"a","seed_hex":"{a}"}},{{"key_id":"b","seed_hex":"{b}"}}]"#,
            a = "11".repeat(32),
            b = "22".repeat(32)
        )
    }

    #[test]
    fn parses_and_selects_active_key() {
        let ring = Keyring::from_json(&json(), Some("b")).unwrap();
        assert_eq!(ring.keys().len(), 2);
        assert_eq!(ring.active_id(), "b");
        assert!(ring.get("a").is_some());
        assert!(ring.get("missing").is_none());
    }

    #[test]
    fn unknown_active_falls_back_to_the_first_key() {
        let ring = Keyring::from_json(&json(), Some("nope")).unwrap();
        assert_eq!(ring.active_id(), "a");
    }

    #[test]
    fn next_after_wraps_and_single_key_has_no_next() {
        let ring = Keyring::from_json(&json(), None).unwrap();
        assert_eq!(ring.next_after("a").unwrap().key_id, "b");
        assert_eq!(ring.next_after("b").unwrap().key_id, "a");

        let single =
            Keyring::from_single(ReceiptSigner::from_hex("only", &"33".repeat(32)).unwrap());
        assert!(single.next_after("only").is_none());
    }

    #[test]
    fn public_keys_never_contain_seeds() {
        let ring = Keyring::from_json(&json(), None).unwrap();
        let keys = ring.public_keys();
        assert_eq!(keys.len(), 2);
        assert!(keys.iter().all(|key| key.public_hex.len() == 64));
        assert!(keys
            .iter()
            .all(|key| !key.public_hex.contains(&"11".repeat(32))));
    }

    #[test]
    fn invalid_keyring_is_an_error_without_the_seed() {
        let error = Keyring::from_json(r#"[{"key_id":"a","seed_hex":"zz"}]"#, None).unwrap_err();
        assert!(error.contains("signing key"), "{error}");
        assert!(!error.contains(&"zz".repeat(32)));
    }
}
