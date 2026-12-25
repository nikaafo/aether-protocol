//! Property tests over the canonical form and the digest.
//!
//! The vectors prove that *these* documents hash to *these* bytes. These tests
//! prove the rules hold for **any** document: canonicalisation is idempotent, the
//! digest is a pure function of the canonical bytes, and the two rules the
//! serializer cannot enforce (no floats, ASCII keys) are enforced by `validate`.
//!
//! Run: `cargo test -p evidence-core --test proptest`

use evidence_core::canonical::{canonical_bytes, canonical_string, validate, CanonicalError};
use evidence_core::hash::{digest, sha256_hex};
use proptest::prelude::*;
use serde_json::{json, Map, Value};

/// A JSON string with no whitespace, so "canonical output has no whitespace"
/// is a statement about the serializer, not about the data.
fn json_string() -> impl Strategy<Value = String> {
    "[!-~]{0,24}"
}

/// An arbitrary document that is already canonical *by content*: ASCII keys,
/// integers only, no whitespace in strings.
fn json_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        (-(1i64 << 53) + 1..=(1i64 << 53) - 1).prop_map(|n| Value::Number(n.into())),
        json_string().prop_map(Value::String),
    ];
    leaf.prop_recursive(3, 48, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..5).prop_map(Value::Array),
            prop::collection::vec(("[a-z][a-z0-9_]{0,7}", inner), 0..5)
                .prop_map(|entries| Value::Object(entries.into_iter().collect())),
        ]
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Canonicalising twice changes nothing: the output is a fixed point.
    #[test]
    fn canonical_form_is_idempotent(v in json_value()) {
        let once = canonical_string(&v);
        let parsed: Value = serde_json::from_str(&once).expect("canonical form is valid JSON");
        prop_assert_eq!(canonical_string(&parsed), once);
    }

    /// No insignificant whitespace: keys, values and separators only.
    #[test]
    fn canonical_form_has_no_whitespace(v in json_value()) {
        let s = canonical_string(&v);
        prop_assert!(
            !s.chars().any(|c| c.is_ascii_whitespace()),
            "whitespace in canonical form: {s}"
        );
    }

    /// The digest is exactly SHA-256 over the canonical bytes, lowercase hex.
    #[test]
    fn digest_is_sha256_of_the_canonical_bytes(v in json_value()) {
        let d = digest(&v);
        let expected = sha256_hex(&canonical_bytes(&v));
        prop_assert_eq!(d.as_str(), expected.as_str());
        prop_assert_eq!(d.len(), 64);
        prop_assert!(
            d.chars().all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
            "digest must be lowercase hex: {d}"
        );
    }

    /// Two objects with the same members built in opposite orders hash the same.
    #[test]
    fn digest_ignores_member_order(x in 0i64..1000, y in 0i64..1000) {
        // Fixed, distinct keys: inserting the same key twice would leave one member
        // and make the two objects genuinely different, not reordered.
        let mut first = Map::new();
        first.insert("alpha".to_string(), json!(x));
        first.insert("beta".to_string(), json!(y));
        let mut second = Map::new();
        second.insert("beta".to_string(), json!(y));
        second.insert("alpha".to_string(), json!(x));
        prop_assert_eq!(
            digest(&Value::Object(first)),
            digest(&Value::Object(second))
        );
    }

    /// Every integer in the safe range survives canonicalisation unchanged.
    #[test]
    fn integers_are_preserved_exactly(n in -(1i64 << 53) + 1..=(1i64 << 53) - 1) {
        let v = json!({ "n": n });
        prop_assert!(canonical_string(&v).contains(&n.to_string()));
    }

    /// A string value round-trips through canonicalisation unchanged.
    #[test]
    fn string_values_round_trip(s in json_string()) {
        let v = json!({ "s": s });
        let parsed: Value = serde_json::from_str(&canonical_string(&v)).unwrap();
        prop_assert_eq!(parsed["s"].as_str().unwrap(), s.as_str());
    }

    /// Arrays keep their order: canonicalisation sorts keys, never elements.
    #[test]
    fn array_order_is_preserved(items in prop::collection::vec(json_string(), 0..6)) {
        let v = Value::Array(items.iter().cloned().map(Value::String).collect());
        let parsed: Value = serde_json::from_str(&canonical_string(&v)).unwrap();
        prop_assert_eq!(parsed, v);
    }

    /// Canonical-by-content documents pass `validate` (no floats, ASCII keys).
    #[test]
    fn canonical_documents_pass_validation(v in json_value()) {
        prop_assert!(validate(&v).is_ok(), "unexpected: {:?}", validate(&v));
    }

    /// A float is rejected — money is integer cents, and a float has no canonical form.
    #[test]
    fn floats_are_rejected(f in proptest::num::f64::NORMAL) {
        let v = json!({ "confidence": f });
        prop_assert!(matches!(
            validate(&v),
            Err(CanonicalError::FloatingPoint(_))
        ));
    }

    /// A non-ASCII object key is rejected: keys must be portable.
    #[test]
    fn non_ascii_keys_are_rejected(prefix in "[a-z]{0,4}") {
        let key = format!("{prefix}\u{4e2d}"); // ends in a CJK character
        let mut map = Map::new();
        map.insert(key, json!(1));
        prop_assert!(matches!(
            validate(&Value::Object(map)),
            Err(CanonicalError::NonAsciiKey(_))
        ));
    }
}
