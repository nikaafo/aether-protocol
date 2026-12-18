//! The four conformance vectors from `spec/vectors/action-receipt/` must match
//! byte for byte: canonical form first, then SHA-256 over those bytes.

use evidence_core::{canonical_bytes_without, sha256_hex};
use serde_json::Value;

const VECTORS: &[(&str, &str)] = &[
    ("v0_1", include_str!("../vectors/action-receipt/v0_1.json")),
    (
        "v0_1_dispatch",
        include_str!("../vectors/action-receipt/v0_1_dispatch.json"),
    ),
    (
        "v0_1_routing",
        include_str!("../vectors/action-receipt/v0_1_routing.json"),
    ),
    (
        "v0_1_edge_recovery",
        include_str!("../vectors/action-receipt/v0_1_edge_recovery.json"),
    ),
];

const EXCLUDED: &[&str] = &["issued_at", "proof", "signature"];

#[test]
fn every_vector_matches_canonical_bytes_and_sha256() {
    for (name, raw) in VECTORS {
        let document: Value = serde_json::from_str(raw).expect("vector json");
        let receipt = document.get("receipt").expect("receipt member");
        let canonical = canonical_bytes_without(receipt, EXCLUDED);
        let expected = document
            .get("canonical")
            .and_then(Value::as_str)
            .expect("canonical member");
        assert_eq!(
            String::from_utf8(canonical.clone()).expect("utf-8"),
            expected,
            "canonical form drifted for {name}"
        );
        let expected_hash = document
            .get("sha256")
            .and_then(Value::as_str)
            .expect("sha256 member");
        assert_eq!(
            sha256_hex(&canonical),
            expected_hash,
            "digest drifted for {name}"
        );
    }
}

#[test]
fn all_four_vectors_are_present() {
    assert_eq!(VECTORS.len(), 4);
}
