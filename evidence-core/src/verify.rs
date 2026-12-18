//! Public-key parsing and verification, including the honest "no key" case.

use ed25519_dalek::VerifyingKey;

use crate::profile::Profile;
use crate::sign::{decode_signature, signature_from_bytes, Signature};

/// Parse a published Ed25519 public key (64 hex chars, `0x` allowed).
pub fn parse_public_key(hex_key: &str) -> Result<VerifyingKey, String> {
    let trimmed = hex_key.trim();
    let trimmed = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let bytes =
        hex::decode(trimmed).map_err(|_| "public key must be 64 hex characters".to_string())?;
    let raw: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| format!("public key must be 32 bytes, got {}", bytes.len()))?;
    VerifyingKey::from_bytes(&raw)
        .map_err(|_| "public key is not a valid Ed25519 point".to_string())
}

pub fn verify_raw(key: &VerifyingKey, msg: &[u8], sig: &[u8; 64]) -> Result<(), String> {
    key.verify_strict(msg, &signature_from_bytes(sig))
        .map_err(|_| "signature does not verify against the issuer key".to_string())
}

pub fn verify_bytes(key: &VerifyingKey, msg: &[u8], sig: &str) -> Result<(), String> {
    let raw = decode_signature(sig)?;
    verify_raw(key, msg, &raw)
}

/// Everything a verifier knows when deciding which problems to report.
pub struct VerifyInput<'a> {
    pub digest_ok: bool,
    pub signature: Option<&'a Signature>,
    pub key: Option<&'a VerifyingKey>,
    pub signed: &'a [u8],
    pub profile: Profile,
    /// When set, a signature from a different issuer is a problem.
    pub expected_key_id: Option<&'a str>,
}

/// Every reason a document is not authentic.
///
/// A signature with no configured key is a problem, not a pass: a verifier that
/// cannot check the signature must not claim the document is authentic.
pub fn problems(input: &VerifyInput<'_>) -> Vec<String> {
    let _ = input.profile;
    let mut problems = Vec::new();
    if !input.digest_ok {
        problems.push("digest mismatch: proof.hash does not match the canonical form".to_string());
    }
    match (input.signature, input.key) {
        (Some(signature), Some(key)) => {
            if !signature.is_ed25519() {
                problems.push(format!(
                    "unsupported signature alg '{}' (only ed25519)",
                    signature.alg
                ));
            } else {
                if let Some(expected) = input.expected_key_id {
                    if signature.key_id != expected {
                        problems.push(format!(
                            "signature key_id '{}' is not the expected issuer '{}'",
                            signature.key_id, expected
                        ));
                    }
                }
                if let Err(error) = verify_bytes(key, input.signed, &signature.value) {
                    problems.push(error);
                }
            }
        }
        (Some(signature), None) => problems.push(format!(
            "signature present (alg {}, key_id {}) but no issuer public key is configured",
            signature.alg, signature.key_id
        )),
        (None, _) => {}
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign::Signer;

    fn signer() -> Signer {
        Signer::from_hex_seed("test-key-1", &"11".repeat(32)).unwrap()
    }

    #[test]
    fn verifies_a_signature_and_rejects_another_key() {
        let signer = signer();
        let message = b"payload";
        let signature = signer.sign_bytes(message);
        assert_eq!(
            verify_bytes(&signer.verifying_key(), message, &signature),
            Ok(())
        );

        let other = Signer::from_hex_seed("other", &"22".repeat(32)).unwrap();
        assert!(verify_bytes(&other.verifying_key(), message, &signature).is_err());
        assert!(verify_bytes(&signer.verifying_key(), b"tampered", &signature).is_err());
    }

    #[test]
    fn parses_public_keys_with_and_without_prefix() {
        let hex = signer().public_hex();
        assert!(parse_public_key(&hex).is_ok());
        assert!(parse_public_key(&format!("0x{hex}")).is_ok());
        assert!(parse_public_key("zz").is_err());
    }

    #[test]
    fn a_signature_without_a_key_is_reported_not_ignored() {
        let signature = Signature {
            alg: "ed25519".into(),
            key_id: "k1".into(),
            value: "ed25519:".to_string() + &"00".repeat(64),
        };
        let problems = problems(&VerifyInput {
            digest_ok: true,
            signature: Some(&signature),
            key: None,
            signed: b"signed",
            profile: Profile::JcsGeneric,
            expected_key_id: None,
        });
        assert_eq!(problems.len(), 1);
        assert!(problems[0].contains("no issuer public key is configured"));
        assert!(problems[0].contains("key_id k1"));
    }

    #[test]
    fn digest_mismatch_is_reported_even_when_signed_correctly() {
        let signer = signer();
        let signed = b"canonical";
        let signature = Signature {
            alg: "ed25519".into(),
            key_id: "test-key-1".into(),
            value: signer.sign_bytes(signed),
        };
        let problems = problems(&VerifyInput {
            digest_ok: false,
            signature: Some(&signature),
            key: Some(&signer.verifying_key()),
            signed,
            profile: Profile::JcsGeneric,
            expected_key_id: None,
        });
        assert_eq!(problems.len(), 1);
        assert!(problems[0].contains("digest mismatch"));
    }
}
