#![forbid(unsafe_code)]
//! # Aether Relay Socket — сервис-бинарник "aether-relayd"
//!
//! Соединяет модули в единую сеть:
//! - поднимает `NetDuct` поверх `aether_core::connection` (реальный UDP +
//!   handshake X25519 + AEAD), принимая Aether-соединения;
//! - гоняет `ReputationEngine` — живой control loop здоровья канала
//!   (probe → score → decide → rebuild → continue);
//! - держит `Store` прикладного уровня (store & forward).
//!
//! Модули больше не живут сами по себе: relayd становится активным узлом сети.

use aether_relay::netduc::{NetDuct, NetDuctConfig};
use aether_relay::reputation_engine::{
    PathDecision, ProbeOutcome, ReputationEngine, ReputationEngineConfig,
};
use aether_relay::store::Store;
use std::time::Duration;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(60); // TTL 60 с — демо
    let cfg = NetDuctConfig::default();
    let mut duct = NetDuct::bind(cfg).await?;
    let addr = duct.local_addr()?;

    println!(
        "aether-relayd v0.1.0: NetDuct live on UDP {addr} (store {} transfers)",
        store.count()
    );
    println!("  Control loop: probe → score → decide → rebuild → continue");

    // Живой движок репутации с runtime-порогами (не хардкод).
    let mut engine = ReputationEngine::new(ReputationEngineConfig::default());

    // Обслуживаем несколько входящих соединений, параллельно замеряя канал.
    for _ in 0..6 {
        match duct.accept_and_serve().await {
            Ok(()) => {}
            Err(e) => {
                // Error-path: loss/timeout на живом канале → движок видит Lost.
                println!("   [relayd] канал показывал потерю: {e}");
                let decision = engine.observe(ProbeOutcome::Lost);
                report(&engine, decision);
            }
        }
        // Успешные сервисы повышают score канала.
        let decision = engine.observe(ProbeOutcome::Ok);
        report(&engine, decision);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    println!("\naether-relayd: цикл завершён, станция уходит в background.");
    Ok(())
}

fn report(e: &ReputationEngine, decision: PathDecision) {
    let snap = e.snapshot(decision);
    println!(
        "   [relayd] score={:.3} streak={} probes={} decision={:?}",
        snap.score, snap.bad_streak, snap.probes_seen, snap.decision
    );
}
