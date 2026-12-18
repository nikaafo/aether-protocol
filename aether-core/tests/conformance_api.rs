//! Тесты conformance API (aether_core::conformance).
//!
//! Проверяем, что эталонный реестр `V0_1` согласован:
//! - с golden файлом `spec/vectors/v0_1.txt`;
//! - с фактической генерацией векторов через `interop_vectors` (см. там);
//! - query API (`verify_vector`) работает и отклоняет подмену.

use aether_core::conformance::{V0_1, verify_vector};

/// Все имена векторов в реестре уникальны.
#[test]
fn vector_names_are_unique() {
    let mut seen = Vec::new();
    for (name, _) in V0_1 {
        assert!(!seen.contains(name), "duplicate vector name: {name}");
        seen.push(name);
    }
}

/// Каждая запись — пара «имя, hex» корректной длины.
#[test]
fn vector_entries_are_valid_hex() {
    for (name, hex_str) in V0_1 {
        assert!(hex_str.len() % 2 == 0, "{name}: hex length must be even");
        assert!(
            hex_str.chars().all(|c| c.is_ascii_hexdigit()),
            "{name}: non-hex character"
        );
        assert!(hex_str.len() >= 32, "{name}: suspiciously short vector");
    }
}

/// `verify_vector` принимает правильное значение.
#[test]
fn verify_vector_accepts_correct_value() {
    let (name, expected) = V0_1[0];
    assert!(verify_vector(name, expected).is_ok());
}

/// `verify_vector` отклоняет подмену (изменён последний байт).
#[test]
fn verify_vector_rejects_tampered_value() {
    // Правильный V1_SHORT_DATA оканчивается на "6f" (payload "hello"),
    // подмена последнего байта "f" -> "e" даёт валидный hex, но не тот вектор.
    let r = verify_vector(
        "V1_SHORT_DATA",
        "008000010000000000000005deadbeef68656c6c6e",
    );
    assert!(r.is_err(), "tampered vector must be rejected");
}

/// `verify_vector` отклоняет неизвестное имя.
#[test]
fn verify_vector_rejects_unknown_name() {
    assert!(verify_vector("V99_FAKE_VECTOR", "deadbeef").is_err());
}

/// Реестр содержит все 5 обязательных векторов (V1–V4, V8).
#[test]
fn registry_has_all_required_vectors() {
    let names = V0_1.iter().map(|(n, _)| *n).collect::<Vec<&str>>();
    for required in [
        &"V1_SHORT_DATA",
        &"V2_LONG_INITIAL",
        &"V3_SHORT_WITH_EXT",
        &"V4_ERASURE_K2_SYM64_R20",
        &"V8_PQC_HYBRID_SESSION_KEY",
    ] {
        assert!(
            names.contains(required),
            "missing required vector: {required}"
        );
    }
}
