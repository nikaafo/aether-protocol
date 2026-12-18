//! v0.3 conformance vectors: `ext.cost` and `ext.outcome` are inside the digest.
//!
//! Same rules as v0.1/v0.2 — drop top-level `issued_at`, `proof`, `signature`,
//! canonicalise (sorted keys, no whitespace), then SHA-256. If any of that
//! drifts, these vectors fail, which is the point.

use evidence_core::{canonical_bytes_without, detect_profile, sha256_hex, Profile};
use serde_json::Value;

const VECTORS: &[(&str, &str)] = &[
    (
        "v0_3_cost",
        include_str!("../vectors/action-receipt/v0_3_cost.json"),
    ),
    (
        "v0_3_outcome",
        include_str!("../vectors/action-receipt/v0_3_outcome.json"),
    ),
];

const EXCLUDED: &[&str] = &["issued_at", "proof", "signature"];

#[test]
fn v03_vectors_match_canonical_bytes_and_sha256() {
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
fn v03_vectors_select_the_v03_profile() {
    for (name, raw) in VECTORS {
        let document: Value = serde_json::from_str(raw).expect("vector json");
        let receipt = document.get("receipt").expect("receipt member");
        let spec = receipt
            .get("spec")
            .and_then(Value::as_str)
            .expect("spec member");
        assert_eq!(
            spec, "aether-action-receipt/0.3",
            "unexpected spec in {name}"
        );
        assert_eq!(
            detect_profile(receipt),
            Profile::ActionReceiptV03,
            "profile not detected for {name}"
        );
    }
}

#[test]
fn cost_and_outcome_are_covered_by_the_digest() {
    for (name, raw) in VECTORS {
        let document: Value = serde_json::from_str(raw).expect("vector json");
        let receipt = document.get("receipt").expect("receipt member").clone();
        let expected = document
            .get("sha256")
            .and_then(Value::as_str)
            .expect("sha256 member");

        let mut tampered = receipt;
        let ext = tampered
            .get_mut("ext")
            .and_then(Value::as_object_mut)
            .expect("ext object");
        if let Some(cost) = ext.get_mut("cost").and_then(Value::as_object_mut) {
            cost.insert("computed_cents".into(), Value::from(6));
        }
        if let Some(outcome) = ext.get_mut("outcome").and_then(Value::as_object_mut) {
            outcome.insert("value_cents".into(), Value::from(1));
        }

        let digest = sha256_hex(&canonical_bytes_without(&tampered, EXCLUDED));
        assert_ne!(digest, expected, "tampering went undetected for {name}");
    }
}
