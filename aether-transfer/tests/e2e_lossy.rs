//! E2E-геометрия и потерянный канал: erasure (K=64, symbol=1024, R=1.5 -> N=96)
//! -> LossyUdpDuct(loss, seed) -> декодер -> побайтовое совпадение. Параллельно
//! проверяем «доставку под гарантией»: исправный канал -> Delivered, мёртвый -> Breached.

use aether_transfer::client::{BLOCK_K, SYMBOL_SIZE, SlaOutcome, deliver_under_sla, run_duct};
use aether_transfer::sla::Sla;
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;

fn relay_key() -> SigningKey {
    SigningKey::generate(&mut OsRng)
}

/// Геометрия блока соответствует спеке: блок = 64 КиБ.
#[test]
fn block_geometry_is_64kib() {
    assert_eq!(BLOCK_K, 64);
    assert_eq!(SYMBOL_SIZE, 1024);
    assert_eq!(BLOCK_K * SYMBOL_SIZE, 64 * 1024);
}

/// 256 КиБ при 30% потерь восстанавливаются байт-в-байт.
#[test]
fn e2e_256kib_through_lossy_30_is_byte_identical() {
    let payload: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 251) as u8).collect();
    let (stats, recovered) = run_duct(&payload, 0.30, 42);
    assert_eq!(stats.blocks, 4);
    assert_eq!(stats.symbols_sent, 4 * 96);
    assert!(stats.symbols_lost > 0);
    let observed = stats.observed_loss();
    assert!(
        (observed - 0.30).abs() <= 0.05,
        "expected ~30% loss, got {:.3}",
        observed
    );
    assert!(stats.bytes_recovered);
    assert_eq!(recovered, payload);
}

/// Хвостовой блок короче 64 КиБ паддируется и обрезается обратно.
#[test]
fn tail_block_shorter_than_64kib_roundtrips() {
    let payload: Vec<u8> = (0..(128 * 1024 + 1234)).map(|i| (i % 199) as u8).collect();
    let (stats, recovered) = run_duct(&payload, 0.20, 42);
    assert_eq!(stats.blocks, 3);
    assert_eq!(recovered.len(), payload.len());
    assert_eq!(recovered, payload);
}

/// SLA соблюдено (case loss 5% <= 30% допущ) -> Delivered.
#[test]
fn healthy_channel_delivers() {
    let payload = vec![7u8; 128 * 1024];
    let sk = relay_key();
    let (_st, outcome, obligation) =
        deliver_under_sla(&payload, [0xA1; 32], &sk, Sla::new(3600, 0.30), 0.05);
    assert_eq!(outcome, SlaOutcome::Delivered, "SLA sustained");
    assert!(obligation.verify(&sk.verifying_key()).is_ok());
}

/// Канал мёртв (95% потерь >> erasure-запас) -> Breached (SLA нарушено).
#[test]
fn dead_channel_breaches() {
    let payload = vec![9u8; 128 * 1024];
    let sk = relay_key();
    let (_st, outcome, _obligation) =
        deliver_under_sla(&payload, [0xB2; 32], &sk, Sla::new(3600, 0.30), 0.95);
    match outcome {
        SlaOutcome::Breached => {}
        other => panic!("expected Breached, got {:?}", other),
    }
}
