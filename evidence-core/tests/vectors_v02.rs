//! v0.2 receipt vectors: additive profile, same canonical bytes and digest
//! rules as v0.1. Old vectors stay untouched.

use evidence_core::{canonical_bytes_without, sha256_hex};
use serde_json::Value;

const VECTORS: &[(&str, &str)] = &[
    ("v0_2", include_str!("../vectors/action-receipt/v0_2.json")),
    (
        "v0_2_approval",
        include_str!("../vectors/action-receipt/v0_2_approval.json"),
    ),
];

#[test]
fn v0_2_vectors_match_canonical_and_digest() {
    for (name, raw) in VECTORS {
        let document: Value = serde_json::from_str(raw).expect("vector json");
        let receipt = document.get("receipt").expect("receipt");
        assert_eq!(
            receipt.get("spec").and_then(Value::as_str),
            Some("aether-action-receipt/0.2")
        );
        let canonical = canonical_bytes_without(receipt, &["issued_at", "proof", "signature"]);
        assert_eq!(
            String::from_utf8(canonical.clone()).unwrap(),
            document["canonical"].as_str().unwrap(),
            "canonical drifted for {name}"
        );
        assert_eq!(
            sha256_hex(&canonical),
            document["sha256"].as_str().unwrap(),
            "digest drifted for {name}"
        );
    }
}
