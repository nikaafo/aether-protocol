//! Usage receipt v0.1 conformance vectors: tokens, prices and money are facts
//! inside the digest, and the binary `UsageV0.1` canon is committed, not replaced.
//!
//! Rules locked here:
//!   * drop only `proof` and `signature`; `issued_at` **is** covered (a cost fact
//!     without time is meaningless);
//!   * canonicalise (sorted keys, no whitespace), then SHA-256;
//!   * `legacy.sha256` is inside the digest — swapping the committed binary
//!     payload is detectable;
//!   * `computed_cents` follows the ceiling rule in `spec/usage-receipt-v0.1.md`;
//!   * `invoice` is required exactly when `source == "provider_invoice"`.

use evidence_core::{canonical_bytes_without, detect_profile, sha256_hex, Profile};
use serde_json::Value;

const VECTORS: &[(&str, &str)] = &[
    (
        "v0_1_gateway",
        include_str!("../vectors/usage-receipt/v0_1_gateway.json"),
    ),
    (
        "v0_1_invoice",
        include_str!("../vectors/usage-receipt/v0_1_invoice.json"),
    ),
];

/// `proof` and `signature` are the only volatile members: `issued_at` is signed.
const EXCLUDED: &[&str] = &["proof", "signature"];

fn receipt_of(raw: &str) -> Value {
    let document: Value = serde_json::from_str(raw).expect("vector json");
    document.get("receipt").expect("receipt member").clone()
}

#[test]
fn usage_vectors_match_canonical_bytes_and_sha256() {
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
fn usage_vectors_select_the_usage_profile() {
    for (name, raw) in VECTORS {
        let receipt = receipt_of(raw);
        assert_eq!(
            receipt.get("spec").and_then(Value::as_str),
            Some("aether-usage-receipt/0.1"),
            "unexpected spec in {name}"
        );
        assert_eq!(
            detect_profile(&receipt),
            Profile::UsageReceiptV01,
            "profile not detected for {name}"
        );
    }
}

#[test]
fn usage_profile_is_not_confused_with_action_receipts() {
    let receipt = receipt_of(VECTORS[0].1);
    assert_ne!(detect_profile(&receipt), Profile::ActionReceiptV03);
    assert_ne!(detect_profile(&receipt), Profile::JcsGeneric);
}

#[test]
fn issued_at_is_covered_by_the_digest() {
    let document: Value = serde_json::from_str(VECTORS[0].1).expect("vector json");
    let expected = document
        .get("sha256")
        .and_then(Value::as_str)
        .expect("sha256 member");

    let mut tampered = receipt_of(VECTORS[0].1);
    tampered["issued_at"] = Value::from("2026-11-25T23:59:59Z");
    let digest = sha256_hex(&canonical_bytes_without(&tampered, EXCLUDED));
    assert_ne!(digest, expected, "issued_at tampering went undetected");
}

#[test]
fn tokens_and_legacy_commitment_are_covered_by_the_digest() {
    for (name, raw) in VECTORS {
        let document: Value = serde_json::from_str(raw).expect("vector json");
        let expected = document
            .get("sha256")
            .and_then(Value::as_str)
            .expect("sha256 member");

        let mut tokens_tampered = receipt_of(raw);
        tokens_tampered["tokens"]["output"] = Value::from(1);
        assert_ne!(
            sha256_hex(&canonical_bytes_without(&tokens_tampered, EXCLUDED)),
            expected,
            "token tampering went undetected for {name}"
        );

        let mut legacy_tampered = receipt_of(raw);
        legacy_tampered["legacy"]["sha256"] = Value::from("00".repeat(32));
        assert_ne!(
            sha256_hex(&canonical_bytes_without(&legacy_tampered, EXCLUDED)),
            expected,
            "legacy commitment tampering went undetected for {name}"
        );
    }
}

/// The ceiling rule from the spec, in integer arithmetic (no floats anywhere).
fn computed_cents(receipt: &Value) -> u128 {
    let tokens = &receipt["tokens"];
    let prices = &receipt["prices"];
    let unit = |value: &Value, key: &str| -> u128 {
        value
            .get(key)
            .and_then(Value::as_u64)
            .unwrap_or_else(|| panic!("missing integer {key}")) as u128
    };
    let input = unit(tokens, "input") * unit(prices, "in_1m_cents");
    let output = unit(tokens, "output") * unit(prices, "out_1m_cents");
    let cached = unit(tokens, "cached_input") * unit(prices, "cached_1m_cents");
    // Reasoning tokens are billed at the output price.
    let reasoning = unit(tokens, "reasoning") * unit(prices, "out_1m_cents");
    (input + output + cached + reasoning).div_ceil(1_000_000)
}

#[test]
fn computed_cents_follows_the_ceiling_rule() {
    for (name, raw) in VECTORS {
        let receipt = receipt_of(raw);
        let declared = receipt
            .get("computed_cents")
            .and_then(Value::as_u64)
            .expect("computed_cents member") as u128;
        assert_eq!(
            declared,
            computed_cents(&receipt),
            "rule mismatch in {name}"
        );
    }
}

/// Every reason the invoice block is inconsistent with `source`.
fn invoice_problems(receipt: &Value) -> Vec<String> {
    let source = receipt
        .get("source")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let invoice = receipt.get("invoice");
    let mut problems = Vec::new();
    match (source, invoice) {
        ("provider_invoice", None) => problems.push("provider_invoice without invoice".to_string()),
        ("provider_invoice", Some(block)) => {
            if block.get("ref").and_then(Value::as_str).is_none() {
                problems.push("invoice.ref is required".to_string());
            }
            if block.get("cents").and_then(Value::as_u64).is_none() {
                problems.push("invoice.cents is required".to_string());
            }
            if !block
                .get("variance_cents")
                .map(Value::is_i64)
                .unwrap_or(false)
            {
                problems.push("invoice.variance_cents must be a signed integer".to_string());
            }
        }
        (_, Some(_)) => problems.push(format!(
            "invoice is only valid with provider_invoice, got {source}"
        )),
        (_, None) => {}
    }
    problems
}

#[test]
fn invoice_block_is_required_exactly_for_provider_invoice() {
    let gateway = receipt_of(VECTORS[0].1);
    let invoice = receipt_of(VECTORS[1].1);
    assert!(invoice_problems(&gateway).is_empty());
    assert!(invoice_problems(&invoice).is_empty());

    let mut missing = invoice.clone();
    missing.as_object_mut().expect("object").remove("invoice");
    assert_eq!(
        invoice_problems(&missing),
        vec!["provider_invoice without invoice".to_string()]
    );

    let mut unexpected = gateway.clone();
    unexpected["invoice"] = serde_json::json!({"ref": "x", "cents": 1, "variance_cents": 0});
    assert_eq!(
        invoice_problems(&unexpected),
        vec!["invoice is only valid with provider_invoice, got gateway_metered".to_string()]
    );
}
