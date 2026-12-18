//! Conformance — эталонные векторы и API для внешних реализаций.
//!
//! Любая реализация, заявляющая совместимость с Aether-RS v0.1, **должна**
//! воспроизвести байты из `V0_1` ровно. Модуль экспортирует:
//!
//! - `V0_1` — статический реестр векторов (см. `spec/vectors/v0_1.txt`).
//! - `check_compatibility` — быстрая проверка всех векторов за O(1).
//! - `verify_vector` — проверка одного вектора по имени.
//!
//! Это замена для `packages/conformance` на стороне Rust:
//! вместо Node.js-чекера (`protru-conf check`) CI теперь вызывает
//! `cargo test -p aether-core --test interop_vectors`, что даёт
//! единый conformance gate для всех языков.
//!
//! Регенерация: `cargo test -p aether-core --test interop_vectors print_vectors -- --ignored --nocapture`

use std::collections::BTreeMap;

/// Эталонные векторы Aether-RS v0.1.
///
/// Сгенерированы из `tests/interop_vectors.rs`. Любое изменение
/// требует ручного пересчёта и согласования в спеке.
pub const V0_1: &[(&str, &str)] = &[
    (
        "V1_SHORT_DATA",
        "008000010000000000000005deadbeef68656c6c6f",
    ),
    (
        "V2_LONG_INITIAL",
        "0020000000000000000000080000000111223344556677880001020304050607",
    ),
    (
        "V3_SHORT_WITH_EXT",
        "009000010000000000000005deadbeef0100000800000000000f424002000001ff0000000068656c6c6f",
    ),
    (
        "V4_ERASURE_K2_SYM64_R20",
        "00000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f01404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f02f675ed6ec043db589a198102ac2fb7342ead35b6189b038042c159da74f76fec5bd840c36dee76f537b42caf01821a998300981bb536ae2def6cf477d95ac24103b132aa2987049c1fdd5ec645eb68f07369ea72f15fdc44c705861e9d33b028ab1c9f07842aa931b270f36be846c55ddec447df5cf271e96aa82bb3309e1d8506",
    ),
    (
        "V8_PQC_HYBRID_SESSION_KEY",
        "d57a2e462c8836976074a97a5dfc91c2505777c168c1e97be8a0143a68d48af5",
    ),
];

/// Быстрый lookup всех векторов в `BTreeMap` (для `verify_vector`).
pub fn vector_registry() -> BTreeMap<&'static str, &'static str> {
    V0_1.iter().copied().collect()
}

/// Проверяет один вектор по имени. Возвращает `Err`, если вектор неизвестен.
///
/// ```ignore
/// use aether_core::conformance::verify_vector;
/// assert!(verify_vector("V1_SHORT_DATA", "00800001...").is_ok());
/// ```
pub fn verify_vector(name: &str, actual_hex: &str) -> Result<(), String> {
    let registry = vector_registry();
    let expected = registry
        .get(name)
        .ok_or_else(|| format!("unknown vector: {name}"))?;
    if actual_hex == *expected {
        Ok(())
    } else {
        Err(format!(
            "vector {name} mismatch:\n  expected: {expected}\n  got:      {actual_hex}"
        ))
    }
}

/// Быстрая проверка всех векторов за один проход. Используется в CI.
///
/// ```ignore
/// use aether_core::conformance::check_compatibility;
/// assert!(check_compatibility(produce_all_vectors).is_ok());
/// ```
pub fn check_compatibility<F>(produce: F) -> Result<(), String>
where
    F: Fn(&str) -> String,
{
    for (name, expected) in V0_1 {
        let actual = produce(name);
        if actual != *expected {
            return Err(format!(
                "vector {name} mismatch:\n  expected: {expected}\n  got:      {actual}"
            ));
        }
    }
    Ok(())
}
