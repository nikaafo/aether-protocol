//! # Client — сквозная защищённая доставка файла под SLA
//!
//! Революция — в сочетании транспорта и обязательства:
//!
//! ```text
//! отправитель ─ SLA {deadline, loss} ─► релей подписывает SlaObligation
//!      │                                   │
//!      └─► erasure(блок 64КиБ, K=64) ─► duct(loss 30%) ─► декодер
//!                                                        │
//!   результат сверяется с SLA:                           │
//!     соблюдено → Delivered (обязательство выполнено)
//!     нарушено  → Breached (обязательство нарушено)
//! ```
//!
//! Это «доставка под гарантией»: обязательство — подписанный Ed25519
//! контракт, верифицируемый любой стороной.
//!
//! ## Цифры по умолчанию
//! - блок 64 КиБ = `BLOCK_K=64` × `SYMBOL_SIZE=1024`;
//! - избыточность 1.5 → N=96 символов (переживает потери ~1/3).

use crate::sla::{Sla, SlaObligation, now_secs};
use aether_core::erasure::{ErasureConfig, ErasureEncoder, decode as erasure_decode};
use aether_relay::duct::{LossyUdpDuct, LossyUdpDuctConfig};

/// Число исходных символов в блоке (K).
pub const BLOCK_K: usize = 64;
/// Размер символа (байт) — блок 64 КиБ.
pub const SYMBOL_SIZE: usize = 1024;
/// Избыточность: N = ⌈K·R⌉ = 96.
pub const REDUNDANCY: f64 = 1.5;
/// Блок до кодирования (байт).
pub const BLOCK_BYTES: usize = BLOCK_K * SYMBOL_SIZE;

/// Публичная erasure-конфигурация.
pub fn erasure_cfg() -> aether_core::erasure::ErasureConfig {
    ErasureConfig {
        source_symbols: BLOCK_K,
        symbol_size: SYMBOL_SIZE,
        redundancy: REDUNDANCY,
    }
}

/// Итоги прохождения канала.
#[derive(Debug, Clone)]
pub struct DuctStats {
    /// кодировано блоков файла
    pub blocks: usize,
    /// все отправленные символы
    pub symbols_sent: usize,
    /// уцелевшие символы
    pub symbols_received: usize,
    /// потерянные при пересылке
    pub symbols_lost: usize,
    /// восстановлен ли байт-в-байт весь файл
    pub bytes_recovered: bool,
}

impl DuctStats {
    /// Наблюдаемая доля потерь канала (0..=1).
    pub fn observed_loss(&self) -> f64 {
        if self.symbols_sent == 0 {
            0.0
        } else {
            self.symbols_lost as f64 / self.symbols_sent as f64
        }
    }
}

/// Прогнать файл через потерь-трубу с erasure; вернуть статистику и восстановленные байты.
pub fn run_duct(payload: &[u8], loss: f64, seed: u64) -> (DuctStats, Vec<u8>) {
    let cfg = erasure_cfg();
    let enc = ErasureEncoder::new(cfg).expect("erasure config");
    let mut duct = LossyUdpDuct::new(LossyUdpDuctConfig {
        loss,
        reorder: 0.05,
        delay_ms: 20,
        seed,
    });

    let mut stats = DuctStats {
        blocks: 0,
        symbols_sent: 0,
        symbols_received: 0,
        symbols_lost: 0,
        bytes_recovered: payload.is_empty(),
    };
    let mut out = Vec::with_capacity(payload.len());

    // Полные блоки.
    for block in payload.chunks_exact(BLOCK_BYTES) {
        stats.blocks += 1;
        let symbols = enc.encode(block).expect("encode block");
        stats.symbols_sent += symbols.len();
        let mut survivors: Vec<_> = Vec::new();
        for sym in symbols {
            if duct.passes() {
                stats.symbols_received += 1;
                survivors.push(sym);
            } else {
                stats.symbols_lost += 1;
            }
        }
        if survivors.len() >= enc.k() {
            let decoded =
                erasure_decode(&survivors, enc.k(), enc.symbol_size()).expect("recover block");
            out.extend_from_slice(&decoded);
        }
    }
    // Хвост: паддинг до BLOCK_BYTES, декодирование, снятие хвоста.
    let rem = payload.len() % BLOCK_BYTES;
    if rem > 0 {
        stats.blocks += 1;
        let mut padded = payload[payload.len() - rem..].to_vec();
        padded.resize(BLOCK_BYTES, 0);
        let symbols = enc.encode(&padded).expect("encode tail");
        stats.symbols_sent += symbols.len();
        let mut survivors: Vec<_> = Vec::new();
        for sym in symbols {
            if duct.passes() {
                stats.symbols_received += 1;
                survivors.push(sym);
            } else {
                stats.symbols_lost += 1;
            }
        }
        if survivors.len() >= enc.k() {
            let decoded =
                erasure_decode(&survivors, enc.k(), enc.symbol_size()).expect("recover tail");
            out.extend_from_slice(&decoded[..rem]);
        }
    }

    stats.bytes_recovered = out.len() == payload.len();
    (stats, out)
}

/// Решение, вынесенное после сверки с SLA.
#[derive(Debug, Clone, PartialEq)]
pub enum SlaOutcome {
    /// Обязательство выполнено: данные доставлены в рамках SLA.
    Delivered,
    /// Обязательство нарушено: данные не доставлены в срок/допустимых потерь.
    Breached,
}

/// Сквозная «доставка под гарантией» для одного файла.
///
/// Поток:
/// 1. релей подписывает `SlaObligation` (deadline, loss);
/// 2. `run_duct` — эмулируем канал с `loss` (erasure + duct);
/// 3. сверка с SLA: если `observed_loss <= sla.loss_pct` и файл восстановлен →
///    `Delivered`; иначе → `Breached`.
///
/// Возвращает транспортную статистику, итог и обязательство.
pub fn deliver_under_sla(
    payload: &[u8],
    sender: [u8; 32],
    relay_signing: &ed25519_dalek::SigningKey,
    sla: Sla,
    loss: f64,
) -> (DuctStats, SlaOutcome, SlaObligation) {
    let now = now_secs();

    // Подписанное обязательство.
    let obligation = SlaObligation::sign(relay_signing, 1, sla, sender, now);

    // Транспорт: erasure-кодирование + duct с потерей `loss`, восстановление.
    let (st, recovered) = run_duct(payload, loss, 42);
    let within_loss = (st.symbols_sent == 0) || st.observed_loss() <= sla.loss_pct + 1e-9;
    let delivered = st.bytes_recovered && within_loss && recovered.len() == payload.len();

    let outcome = if delivered {
        SlaOutcome::Delivered
    } else {
        // Нарушение SLA: доставка не выполнена в рамках обязательства.
        SlaOutcome::Breached
    };

    (st, outcome, obligation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sla::Sla;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;

    fn relay_key() -> SigningKey {
        SigningKey::generate(&mut OsRng)
    }

    #[test]
    fn e2e_256kib_lossy_30_recovers() {
        // 256 КиБ = 4 блока по 64 КиБ; duct с потерей 30% (seed 42) — детерминировано.
        let payload: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 251) as u8).collect();
        let (st, out) = run_duct(&payload, 0.30, 42);
        assert_eq!(st.blocks, 4);
        assert_eq!(st.symbols_sent, 4 * 96);
        assert!(st.symbols_lost > 0);
        assert!(
            (st.observed_loss() - 0.30).abs() <= 0.05,
            "ожидаем ~30% потерь, есть {:.3}",
            st.observed_loss()
        );
        assert!(st.bytes_recovered, "все 4 блока должны восстановиться");
        assert_eq!(out, payload, "байт-в-байт совпадение");
    }

    #[test]
    fn e2e_small_message() {
        let (st, out) = run_duct(b"hello aether", 0.3, 42);
        assert!(st.blocks >= 1);
        assert!(st.bytes_recovered);
        assert_eq!(out, b"hello aether");
    }

    #[test]
    fn deliver_releases_when_sla_ok() {
        let payload: Vec<u8> = (0..(128 * 1024)).map(|i| (i % 251) as u8).collect();
        let sk = relay_key();
        let sla = Sla::new(3600, 0.1); // допускаем 10% потерь
        let (st, outcome, obligation) = deliver_under_sla(&payload, [0xAA; 32], &sk, sla, 0.05);
        assert_eq!(outcome, SlaOutcome::Delivered, "SLA соблюдено");
        assert!(st.bytes_recovered);
        assert!(obligation.verify(&sk.verifying_key()).is_ok());
    }

    #[test]
    fn deliver_breaches_when_channel_dead() {
        let payload: Vec<u8> = vec![0x5A; 128 * 1024];
        let sk = relay_key();
        let sla = Sla::new(3600, 0.3);
        let (st, outcome, obligation) = deliver_under_sla(&payload, [0xAA; 32], &sk, sla, 0.90);
        assert!(st.symbols_lost > 0);
        match outcome {
            SlaOutcome::Breached => {}
            other => panic!("ожидали Breached, получили {:?}", other),
        }
        assert!(obligation.verify(&sk.verifying_key()).is_ok());
    }

    #[test]
    fn obligation_is_counterpart_to_delivery() {
        let sk = relay_key();
        let sla = Sla::new(100_000, 0.30);
        let sender = [0x11; 32];
        let payload = vec![0x42; 64 * 1024];
        let (_st, _out, obligation) = deliver_under_sla(&payload, sender, &sk, sla, 0.05);
        assert!(obligation.verify(&sk.verifying_key()).is_ok());
        assert_eq!(obligation.sender, sender);
        // Канон детерминирован для одного обязательства и не зависит от duct-loss.
        assert_ne!(obligation.canonical(), [0u8; 32]);
    }
}
