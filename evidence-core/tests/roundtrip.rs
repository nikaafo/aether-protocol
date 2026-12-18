//! Sign → verify, tamper → fail, base64 ≡ hex, and canonical validation.

use evidence_core::{
    canonical_string, decode_signature, digest, digest_without, matches, parse_public_key,
    problems, validate, verify_bytes, verify_raw, CanonicalError, Profile, Signature, Signer,
    VerifyInput,
};
use serde_json::json;

fn signer() -> Signer {
    Signer::from_hex_seed("roundtrip-key", &"11".repeat(32)).expect("signer")
}

#[test]
fn sign_then_verify_succeeds() {
    let signer = signer();
    let document = json!({"action": "issue_credit", "amount_cents": 42_000});
    let bytes = canonical_string(&document).into_bytes();
    let signature = signer.sign_bytes(&bytes);
    assert_eq!(
        verify_bytes(&signer.verifying_key(), &bytes, &signature),
        Ok(())
    );

    let public = parse_public_key(&signer.public_hex()).expect("public key");
    assert_eq!(verify_bytes(&public, &bytes, &signature), Ok(()));
}

#[test]
fn tampering_with_the_document_fails() {
    let signer = signer();
    let document = json!({"action": "issue_credit", "amount_cents": 42_000});
    let bytes = canonical_string(&document).into_bytes();
    let signature = signer.sign_bytes(&bytes);

    let tampered =
        canonical_string(&json!({"action": "issue_credit", "amount_cents": 1})).into_bytes();
    assert!(verify_bytes(&signer.verifying_key(), &tampered, &signature).is_err());
}

#[test]
fn base64_and_hex_encodings_are_equivalent() {
    let signer = signer();
    let message = b"same bytes, three envelopes";
    let base64 = signer.sign_bytes(message);
    let prefixed = signer.sign_bytes_hex_prefixed(message);
    let bare = prefixed.trim_start_matches("ed25519:");

    let raw = decode_signature(&base64).expect("base64");
    assert_eq!(raw, decode_signature(&prefixed).expect("prefixed"));
    assert_eq!(raw, decode_signature(bare).expect("bare hex"));
    assert_eq!(verify_raw(&signer.verifying_key(), message, &raw), Ok(()));
    assert_eq!(
        verify_bytes(&signer.verifying_key(), message, &prefixed),
        Ok(())
    );
    assert_eq!(verify_bytes(&signer.verifying_key(), message, bare), Ok(()));
}

#[test]
fn a_foreign_key_never_verifies() {
    let signature = signer().sign_bytes(b"document");
    let other = Signer::from_hex_seed("other", &"22".repeat(32)).expect("signer");
    assert!(verify_bytes(&other.verifying_key(), b"document", &signature).is_err());
}

#[test]
fn validate_catches_floats_and_non_ascii_keys() {
    let error = validate(&json!({"amount": 42.5})).unwrap_err();
    assert!(matches!(error, CanonicalError::FloatingPoint(_)));
    assert!(error.to_string().contains("$.amount"));

    let error = validate(&json!({"сумма": 42})).unwrap_err();
    assert!(matches!(error, CanonicalError::NonAsciiKey(_)));
}

#[test]
fn digest_ignores_issued_at_and_matches_stored_proof() {
    let receipt = json!({"a": 1, "issued_at": "2026-11-15T00:00:00Z"});
    let stored = digest_without(&receipt, &["issued_at"]);
    assert_eq!(stored, digest(&json!({"a": 1})));
    assert!(matches(&format!("0x{}", stored.to_uppercase()), &stored));
}

#[test]
fn problems_covers_digest_and_missing_key() {
    let signature = Signature {
        alg: "ed25519".into(),
        key_id: "k1".into(),
        value: signer().sign_bytes(b"signed"),
    };
    let missing = problems(&VerifyInput {
        digest_ok: false,
        signature: Some(&signature),
        key: None,
        signed: b"signed",
        profile: Profile::DisputePacketV11,
        expected_key_id: None,
    });
    assert_eq!(missing.len(), 2, "{missing:?}");
    assert!(missing.iter().any(|p| p.contains("digest mismatch")));
    assert!(missing.iter().any(|p| p.contains("no issuer public key")));

    let ok = problems(&VerifyInput {
        digest_ok: true,
        signature: Some(&signature),
        key: Some(&signer().verifying_key()),
        signed: b"signed",
        profile: Profile::DisputePacketV11,
        expected_key_id: None,
    });
    assert!(ok.is_empty(), "{ok:?}");
}
