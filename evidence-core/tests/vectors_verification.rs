//! Verification receipt v0.1 vectors: the counterparty's act of checking is a
//! signed fact, and the verdict must agree with what was actually checked.
//!
//! Rules locked here:
//!   * drop only `proof` and `signature` for the digest; `verified_at` is covered;
//!   * `verdict = "valid"` requires `digest_ok`, `signature_ok` and `rule_checked`;
//!   * any flipped member (verdict, digest of the packet, time) breaks the digest.

use evidence_core::{canonical_bytes_without, detect_profile, sha256_hex, Profile};
use serde_json::Value;

const VECTORS: &[(&str, &str)] = &[
    (
        "v0_1_accepted",
        include_str!("../vectors/verification-receipt/v0_1_accepted.json"),
    ),
    (
        "v0_1_rejected",
        include_str!("../vectors/verification-receipt/v0_1_rejected.json"),
    ),
];

const EXCLUDED: &[&str] = &["proof", "signature"];

fn receipt_of(raw: &str) -> Value {
    let document: Value = serde_json::from_str(raw).expect("vector json");
    document.get("receipt").expect("receipt member").clone()
}

#[test]
fn verification_vectors_match_canonical_bytes_and_sha256() {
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
        assert_eq!(
            sha256_hex(&canonical),
            document
                .get("sha256")
                .and_then(Value::as_str)
                .expect("sha256 member"),
            "digest drifted for {name}"
        );
    }
}

#[test]
fn verification_vectors_select_the_verification_profile() {
    for (name, raw) in VECTORS {
        let receipt = receipt_of(raw);
        assert_eq!(
            receipt.get("spec").and_then(Value::as_str),
            Some("aether-verification-receipt/0.1"),
            "unexpected spec in {name}"
        );
        assert_eq!(
            detect_profile(&receipt),
            Profile::VerificationReceiptV01,
            "profile not detected for {name}"
        );
    }
}

/// The verdict must be exactly what the checks support — no optimistic labels.
fn verdict_problems(receipt: &Value) -> Vec<String> {
    let result = &receipt["result"];
    let checked = ["digest_ok", "signature_ok", "rule_checked"]
        .iter()
        .all(|key| result.get(key).and_then(Value::as_bool).unwrap_or(false));
    let verdict = result
        .get("verdict")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let mut problems = Vec::new();
    if verdict == "valid" && !checked {
        problems.push("verdict 'valid' but not every check passed".to_string());
    }
    if verdict == "invalid" && checked {
        problems.push("verdict 'invalid' although every check passed".to_string());
    }
    if !matches!(verdict, "valid" | "invalid") {
        problems.push(format!("unknown verdict {verdict:?}"));
    }
    problems
}

#[test]
fn verdict_agrees_with_the_checks() {
    for (name, raw) in VECTORS {
        assert!(
            verdict_problems(&receipt_of(raw)).is_empty(),
            "verdict/checks mismatch in {name}"
        );
    }

    let mut optimistic = receipt_of(VECTORS[1].1);
    optimistic["result"]["verdict"] = Value::from("valid");
    assert_eq!(
        verdict_problems(&optimistic),
        vec!["verdict 'valid' but not every check passed".to_string()]
    );
}

#[test]
fn any_flipped_member_breaks_the_digest() {
    for (name, raw) in VECTORS {
        let document: Value = serde_json::from_str(raw).expect("vector json");
        let expected = document
            .get("sha256")
            .and_then(Value::as_str)
            .expect("sha256 member");

        let mut verdict = receipt_of(raw);
        let flipped = if verdict["result"]["verdict"] == "valid" {
            "invalid"
        } else {
            "valid"
        };
        verdict["result"]["verdict"] = Value::from(flipped);
        assert_ne!(
            sha256_hex(&canonical_bytes_without(&verdict, EXCLUDED)),
            expected,
            "verdict tampering went undetected for {name}"
        );

        let mut packet = receipt_of(raw);
        packet["packet"]["digest"] = Value::from("00".repeat(32));
        assert_ne!(
            sha256_hex(&canonical_bytes_without(&packet, EXCLUDED)),
            expected,
            "packet digest tampering went undetected for {name}"
        );

        let mut time = receipt_of(raw);
        time["verified_at"] = Value::from("2026-11-26T00:00:00Z");
        assert_ne!(
            sha256_hex(&canonical_bytes_without(&time, EXCLUDED)),
            expected,
            "verified_at tampering went undetected for {name}"
        );
    }
}
