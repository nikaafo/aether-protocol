//! Conformance tests for the `COSE_Sign1` (SCITT Signed Statement) envelope.
//!
//! Run: `cargo test -p evidence-core --test cose`

use evidence_core::canonical_bytes;
use evidence_core::cose::{decode, sign_statement, verify_statement, Cbor};
use evidence_core::sign::Signer;
use serde_json::json;

const CT: &str = "application/aether-action-receipt+json";
const IAT: i64 = 1_767_225_600;

fn signer(id: &str) -> Signer {
    // A distinct, deterministic seed per id, so "a foreign key" really is another
    // key and not the same seed under a different label.
    let mut acc: u64 = 0x9E37_79B9;
    for byte in id.bytes() {
        acc = acc.wrapping_mul(31).wrapping_add(byte as u64);
    }
    let seed = format!("{acc:016x}").repeat(4); // 64 hex chars = 32 bytes
    Signer::from_hex_seed(id, &seed).unwrap()
}

fn payload() -> Vec<u8> {
    canonical_bytes(&json!({
        "spec": "aether-action-receipt/1.0",
        "task_id": 42,
        "action_id": "act-cose-1",
        "actor": { "agent": "refund-agent", "org": "acme" },
        "intent": {
            "action": "issue_credit", "target": "order-1", "amount_cents": 12000,
            "effect": "irreversible", "basis": ["ticket:TCK-1"],
            "idempotency_key_sha256": "eb4624e4a68a0510fd3327d08f5707f8100da35875afa4d2a69dc44389a87ab5"
        },
        "policy": { "id": "refunds-limit-v3", "version": "v3", "verdict": "allow",
                    "rule": "within auto-approve limit $500.00" },
        "journal": [{ "agent": 2, "attempt": 2, "status": "Executed", "reason": "credit issued" }]
    }))
}

#[test]
fn statement_round_trips_and_preserves_the_payload_bytes() {
    let key = signer("cose-test-2026");
    let bytes = payload();
    let stamp = sign_statement(&key, &bytes, "acme", "act-cose-1", CT, IAT);

    // The envelope is a COSE_Sign1: a 4-element array.
    match decode(&stamp).unwrap().0 {
        Cbor::Array(items) => assert_eq!(items.len(), 4, "COSE_Sign1 must have four fields"),
        other => panic!("expected an array, got {other:?}"),
    }

    let st = verify_statement(&stamp, &key.verifying_key()).unwrap();
    assert_eq!(st.payload, bytes, "the payload must stay byte-identical");
    assert_eq!(st.issuer.as_deref(), Some("acme"));
    assert_eq!(st.subject.as_deref(), Some("act-cose-1"));
    assert_eq!(st.content_type.as_deref(), Some(CT));
    assert_eq!(st.issued_at, Some(IAT));
    assert_eq!(st.key_id.as_deref(), Some("cose-test-2026"));
}

#[test]
fn a_tampered_envelope_is_refused() {
    let key = signer("cose-test-2026");
    let mut stamp = sign_statement(&key, &payload(), "acme", "act-cose-1", CT, IAT);
    // Flip a byte late in the message (inside the payload / signature region).
    let last = stamp.len() - 1;
    stamp[last] ^= 0x01;

    let result = verify_statement(&stamp, &key.verifying_key());
    assert!(result.is_err(), "a tampered envelope must not verify");
}

#[test]
fn a_foreign_key_is_refused() {
    let signer_key = signer("cose-test-2026");
    let other_key = signer("cose-other-2026");
    let stamp = sign_statement(&signer_key, &payload(), "acme", "act-cose-1", CT, IAT);

    assert!(
        verify_statement(&stamp, &other_key.verifying_key()).is_err(),
        "another key must not verify this statement"
    );
}

#[test]
fn trailing_bytes_are_refused() {
    let key = signer("cose-test-2026");
    let mut stamp = sign_statement(&key, &payload(), "acme", "act-cose-1", CT, IAT);
    stamp.push(0x00);
    assert!(verify_statement(&stamp, &key.verifying_key()).is_err());
}

#[test]
fn the_payload_is_opaque_to_the_envelope() {
    // Any bytes sign and verify; the envelope does not parse the receipt.
    let key = signer("cose-test-2026");
    let arbitrary = b"not a receipt at all".to_vec();
    let stamp = sign_statement(&key, &arbitrary, "acme", "opaque", CT, IAT);
    let st = verify_statement(&stamp, &key.verifying_key()).unwrap();
    assert_eq!(st.payload, arbitrary);
}

#[test]
fn the_envelope_is_deterministic() {
    // Same payload, same issuer, same iat, same key: the same bytes.
    let key = signer("cose-test-2026");
    let bytes = payload();
    let a = sign_statement(&key, &bytes, "acme", "act-cose-1", CT, IAT);
    let b = sign_statement(&key, &bytes, "acme", "act-cose-1", CT, IAT);
    assert_eq!(a, b, "the envelope must be reproducible byte for byte");
}
