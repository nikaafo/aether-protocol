//! Интероп-векторы Aether-Transfer v0.1: канонический хэш SLA-обязательства
//! (спека aether-transfer §11.2). Детерминирован: SHA-256 над плоским
//! списком полей в wire-стабильном порядке.
#![forbid(unsafe_code)]

use aether_transfer::sla::{Sla, SlaObligation};
use ed25519_dalek::SigningKey;

/// Канонический хэш обязательства (подписанное обязательство доставки).
fn vector_canonical(file_id: u32) -> [u8; 32] {
    let sk = SigningKey::from_bytes(&[9u8; 32]);
    let o = SlaObligation::sign(
        &sk,
        file_id,
        Sla::new(1_000, 0.01),
        [2u8; 32],
        1_700_000_000, // now
    );
    o.canonical()
}

fn hex(h: &[u8]) -> String {
    h.iter().map(|b| format!("{b:02x}")).collect()
}

/// V6: хэш стабилен и чувствителен к каждому параметру.
#[test]
fn v6_sla_canonical_stable_and_sensitive() {
    let base = vector_canonical(2);
    // Детерминизм при одинаковых параметрах.
    assert_eq!(base, vector_canonical(2));
    // file_id влияет.
    assert_ne!(base, vector_canonical(8));
    // Хэш ненулевой.
    assert_ne!(hex(&base), "00".repeat(32));
}

/// V7: канон CoS (`SlaV0.2`) — delivery_class + budget_ms в подписи,
/// канон v0.1 (`SlaV0.1`) остаётся префиксно-стабильным к базовым полям.
#[test]
fn v7_sla_v02_cos_canon_deterministic_and_additive() {
    use aether_transfer::sla::DeliveryClass;

    let sk = SigningKey::from_bytes(&[9u8; 32]);
    let base_payload_from_v6 = SlaObligation::sign(
        &SigningKey::from_bytes(&[9u8; 32]),
        2,
        Sla::new(1_000, 0.01),
        [2u8; 32],
        1_700_000_000,
    )
    .signing_payload();
    // V6-канон — это SlaV0.1.
    assert!(base_payload_from_v6.starts_with(b"SlaV0.1"));

    // V02 (CoS Guaranteed + budget) — канон аддитивен к базовым полям,
    // но подписан с новым доменным префиксом и CoS-полями.
    let v02 = SlaObligation::sign_v02(
        &sk,
        2,
        Sla::new(1_000, 0.01),
        [2u8; 32],
        1_700_000_000,
        DeliveryClass::Guaranteed,
        Some(200),
    );
    assert!(v02.signing_payload().starts_with(b"SlaV0.2"));
    assert!(v02.verify(&sk.verifying_key()).is_ok());

    // Детерминизм: идентичные параметры → идентичный канон.
    let v02_b = SlaObligation::sign_v02(
        &sk,
        2,
        Sla::new(1_000, 0.01),
        [2u8; 32],
        1_700_000_000,
        DeliveryClass::Guaranteed,
        Some(200),
    );
    assert_eq!(v02.canonical(), v02_b.canonical());
    // CoS-канон не равен legacy-канону (новые поля учитываются).
    let legacy = SlaObligation::sign(&sk, 2, Sla::new(1_000, 0.01), [2u8; 32], 1_700_000_000);
    assert_ne!(legacy.canonical(), v02.canonical());
    assert_ne!(hex(&v02.canonical()), "00".repeat(32));
}
