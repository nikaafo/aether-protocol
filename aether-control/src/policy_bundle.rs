//! # Signed policy bundles.
//!
//! Политика — главный объект атаки: подменил bundle, и агент действует без
//! ограничений, а журнал остаётся «зелёным». Поэтому bundle, загруженный из
//! файла, **обязан** быть подписан: неподписанный или кривой — отказ старта.
//!
//! Формат:
//!
//! ```json
//! {
//!   "org_id": "org_acme",
//!   "version": "2026-11-09",
//!   "policies": [ { ...Policy... } ],
//!   "signature": { "alg": "ed25519", "key_id": "acme-policy-2026", "value": "<base64 64 байта>" }
//! }
//! ```
//!
//! Подпись покрывает канонический JSON всего bundle **без** `signature`
//! (sorted keys, без пробелов) — тот же приём, что у receipt (spec §4 шаг 4),
//! поэтому проверять может любая реализация с Ed25519.
//!
//! `alg` пока один: `ed25519`.

use std::path::Path;

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::model::{Policy, ReceiptSignature};
use crate::receipt::ReceiptSigner;

#[derive(Debug, Error, PartialEq)]
pub enum BundleError {
    #[error("cannot read bundle: {0}")]
    Io(String),
    #[error("bundle is not valid JSON: {0}")]
    Json(String),
    #[error("bundle has no signature: an unsigned policy bundle is not accepted")]
    MissingSignature,
    #[error("bundle signature.alg MUST be 'ed25519', got {0}")]
    UnsupportedAlg(String),
    #[error("bundle signature.value is not base64 or not 64 bytes")]
    BadSignatureValue,
    #[error("bundle signature does not verify against the issuer public key")]
    BadSignature,
    #[error("bundle is signed by {got}, expected {expected}")]
    UnexpectedKeyId { expected: String, got: String },
    #[error("bundle has no policies")]
    NoPolicies,
    #[error("bundle org_id MUST be non-empty")]
    NoOrg,
    #[error("bundle version MUST be non-empty")]
    NoVersion,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyBundle {
    pub org_id: String,
    pub version: String,
    pub policies: Vec<Policy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<ReceiptSignature>,
}

impl PolicyBundle {
    pub fn from_slice(bytes: &[u8]) -> Result<Self, BundleError> {
        let bundle: PolicyBundle =
            serde_json::from_slice(bytes).map_err(|e| BundleError::Json(e.to_string()))?;
        if bundle.org_id.trim().is_empty() {
            return Err(BundleError::NoOrg);
        }
        if bundle.version.trim().is_empty() {
            return Err(BundleError::NoVersion);
        }
        if bundle.policies.is_empty() {
            return Err(BundleError::NoPolicies);
        }
        Ok(bundle)
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self, BundleError> {
        let bytes = std::fs::read(path).map_err(|e| BundleError::Io(e.to_string()))?;
        Self::from_slice(&bytes)
    }

    /// Канонический JSON без `signature` — ровно то, что подписывается.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut value = serde_json::to_value(self).expect("bundle serializes");
        if let serde_json::Value::Object(map) = &mut value {
            map.remove("signature");
        }
        serde_json::to_vec(&value).expect("canonical json")
    }

    /// Подписать bundle (Ed25519) и вернуть его с `signature`.
    pub fn sign(mut self, signer: &ReceiptSigner) -> Self {
        use ed25519_dalek::Signer;
        let signature = signer.key().sign(&self.canonical_bytes());
        self.signature = Some(ReceiptSignature {
            alg: "ed25519".into(),
            key_id: signer.key_id.clone(),
            value: base64_encode(&signature.to_bytes()),
        });
        self
    }

    /// Проверить подпись. Без подписи — ошибка, а не «ну ладно».
    pub fn verify(&self, key: &VerifyingKey) -> Result<(), BundleError> {
        let signature = self
            .signature
            .as_ref()
            .ok_or(BundleError::MissingSignature)?;
        if signature.alg != "ed25519" {
            return Err(BundleError::UnsupportedAlg(signature.alg.clone()));
        }
        let raw = base64_decode(&signature.value).ok_or(BundleError::BadSignatureValue)?;
        let bytes: [u8; 64] = raw
            .as_slice()
            .try_into()
            .map_err(|_| BundleError::BadSignatureValue)?;
        key.verify_strict(&self.canonical_bytes(), &Signature::from_bytes(&bytes))
            .map_err(|_| BundleError::BadSignature)
    }

    pub fn key_id(&self) -> Option<&str> {
        self.signature.as_ref().map(|s| s.key_id.as_str())
    }

    /// Проверить подпись **и** что подписал ожидаемый издатель.
    ///
    /// `key_id` — метка, она не входит в подписанные байты (подпись исключает
    /// весь объект `signature`). Если вы выбираете ключ по `key_id`, сверяйте
    /// его этим методом, а не доверяйте метке.
    pub fn verify_for(&self, key: &VerifyingKey, expected_key_id: &str) -> Result<(), BundleError> {
        let signature = self
            .signature
            .as_ref()
            .ok_or(BundleError::MissingSignature)?;
        if signature.key_id != expected_key_id {
            return Err(BundleError::UnexpectedKeyId {
                expected: expected_key_id.to_string(),
                got: signature.key_id.clone(),
            });
        }
        self.verify(key)
    }
}

fn base64_encode(bytes: &[u8]) -> String {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    STANDARD.encode(bytes)
}

fn base64_decode(text: &str) -> Option<Vec<u8>> {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    STANDARD.decode(text.as_bytes()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signer() -> ReceiptSigner {
        ReceiptSigner::from_hex("acme-policy-2026", &"5a".repeat(32)).unwrap()
    }

    fn bundle() -> PolicyBundle {
        PolicyBundle {
            org_id: "org_acme".into(),
            version: "2026-11-09".into(),
            policies: vec![Policy::refunds(), Policy::ap()],
            signature: None,
        }
    }

    fn json(bundle: &PolicyBundle) -> Vec<u8> {
        serde_json::to_vec_pretty(bundle).unwrap()
    }

    #[test]
    fn signed_bundle_verifies_and_tampering_is_detected() {
        let signer = signer();
        let signed = bundle().sign(&signer);
        assert_eq!(signed.key_id(), Some("acme-policy-2026"));
        assert_eq!(signed.verify(&signer.verifying_key()), Ok(()));

        // Смена лимита в policy — подпись ломается (это и есть S1).
        let mut tampered = signed.clone();
        tampered.policies[0].auto_approve_limit_cents = 100_000_000;
        assert_eq!(
            tampered.verify(&signer.verifying_key()),
            Err(BundleError::BadSignature)
        );

        // Чужой ключ не подходит.
        let other = ReceiptSigner::from_hex("other", &"6b".repeat(32)).unwrap();
        assert_eq!(
            signed.verify(&other.verifying_key()),
            Err(BundleError::BadSignature)
        );

        // Bundle, подписанный одним key_id, не выдаёт себя за другой: `key_id`
        // не входит в подписанные байты, поэтому его сверяет `verify_for`.
        assert_eq!(
            signed.verify_for(&signer.verifying_key(), "acme-policy-2026"),
            Ok(())
        );
        let mut renamed = signed.clone();
        renamed.signature.as_mut().unwrap().key_id = "someone-else".into();
        assert_eq!(
            renamed.verify_for(&signer.verifying_key(), "acme-policy-2026"),
            Err(BundleError::UnexpectedKeyId {
                expected: "acme-policy-2026".into(),
                got: "someone-else".into(),
            })
        );
    }

    #[test]
    fn unsigned_bundle_is_rejected() {
        let unsigned = bundle();
        assert_eq!(
            unsigned.verify(&signer().verifying_key()),
            Err(BundleError::MissingSignature)
        );
    }

    #[test]
    fn malformed_inputs_are_rejected_with_reasons() {
        assert!(matches!(
            PolicyBundle::from_slice(b"not json"),
            Err(BundleError::Json(_))
        ));
        let mut no_policies = bundle();
        no_policies.policies.clear();
        assert!(matches!(
            PolicyBundle::from_slice(&json(&no_policies)),
            Err(BundleError::NoPolicies)
        ));
        let mut no_org = bundle();
        no_org.org_id = " ".into();
        assert!(matches!(
            PolicyBundle::from_slice(&json(&no_org)),
            Err(BundleError::NoOrg)
        ));
        let mut bad_alg = bundle().sign(&signer());
        bad_alg.signature.as_mut().unwrap().alg = "rsa".into();
        assert!(matches!(
            bad_alg.verify(&signer().verifying_key()),
            Err(BundleError::UnsupportedAlg(_))
        ));
        let mut bad_value = bundle().sign(&signer());
        bad_value.signature.as_mut().unwrap().value = "nope!".into();
        assert_eq!(
            bad_value.verify(&signer().verifying_key()),
            Err(BundleError::BadSignatureValue)
        );
    }

    #[test]
    fn canonical_bytes_exclude_the_signature() {
        let signed = bundle().sign(&signer());
        let canonical = String::from_utf8(signed.canonical_bytes()).unwrap();
        assert!(!canonical.contains("signature"));
        assert!(canonical.contains("org_acme"));
    }
}
