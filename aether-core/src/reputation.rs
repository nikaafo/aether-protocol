//! # Proof-of-Delivery Reputation (Aether-RS, модуль 4)
//!
//! Криптографическая репутация узлов через подписанные receipts:
//!
//! ```text
//! Узел при успешной передаче блока подписывает (Ed25519, уже есть в Aether):
//!     "я доставил блок X дальше Y в момент Z"  →  BlotProof
//! Репутация узла = история подписанных подтверждений.
//! Хорошие узлы получают предпочтение в маршрутах,
//! плохие — статистически доказуемо выпадают.
//! ```
//!
//! Отличие от PSHMP (K-Factor): репутация — **через подпись**, а не через
//! внутрипротокольную эвристику. Это устойчивость через *динамику сети*,
//! а не только через математику кодов.
//!
//! Анти-fraud (см. `spec/aether-rsli-00.md`):
//! - поддельные receipts отбрасываются (проверка Ed25519);
//! - replay атаки — timestamp + nonce в receipt;
//! - повторная подача — ловится по хешу receipt.

use crate::error::{Error, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

/// «Полураспад» репутации (сек) — EWMA-затухание, 24 часа.
pub const REPUTATION_HALFLIFE_SECS: u64 = 24 * 3600;
/// Максимальный возраст receipt (сек).
pub const RECEIPT_MAX_AGE_SECS: u64 = 300;

pub(crate) fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Подписанное подтверждение доставки блока.
#[derive(Debug, Clone)]
pub struct DeliveryReceipt {
    /// Кто доставил (public key узла, 32 байта).
    pub node: [u8; 32],
    /// Идентификатор блока (16 байт, детерминированный из erasure-контекста).
    pub block_id: [u8; 16],
    /// Куда доставлено (public key получателя).
    pub to_node: [u8; 32],
    /// Момент доставки (Unix secs).
    pub timestamp: u64,
    /// Случайный nonce (анти-replay).
    pub nonce: u64,
    /// Статус: успешно или частично.
    pub ok: bool,
    /// Подпись Ed25519 (64 байта).
    pub signature: [u8; 64],
}

impl DeliveryReceipt {
    /// Каноническая полезная нагрузка для подписи.
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(96);
        buf.extend_from_slice(&self.node);
        buf.extend_from_slice(&self.block_id);
        buf.extend_from_slice(&self.to_node);
        buf.extend_from_slice(&self.timestamp.to_be_bytes());
        buf.extend_from_slice(&self.nonce.to_be_bytes());
        buf.push(self.ok as u8);
        buf
    }

    /// Создать и подписать receipt ключом узла.
    pub fn sign(
        signing: &SigningKey,
        node: [u8; 32],
        block_id: [u8; 16],
        to_node: [u8; 32],
        nonce: u64,
        ok: bool,
    ) -> Self {
        let mut r = Self {
            node,
            block_id,
            to_node,
            timestamp: now_unix_secs(),
            nonce,
            ok,
            signature: [0u8; 64],
        };
        let sig = signing.sign(&r.signing_payload());
        r.signature = sig.to_bytes();
        r
    }

    /// Проверить подпись публичным ключом узла.
    pub fn verify(&self, public: &VerifyingKey) -> Result<()> {
        let sig = Signature::from_bytes(&self.signature);
        public
            .verify(&self.signing_payload(), &sig)
            .map_err(|_| Error::Crypto("DeliveryReceipt: невалидная подпись".into()))
    }

    /// Проверить актуальность (анти-replay: не слишком старая и не из будущего).
    pub fn is_fresh(&self) -> bool {
        let now = now_unix_secs();
        now.saturating_sub(self.timestamp) <= RECEIPT_MAX_AGE_SECS
            && self.timestamp <= now.saturating_add(60)
    }
}

/// Хеш receipt для детекции повторной подачи (двойная подпись/один nonce).
fn receipt_hash(r: &DeliveryReceipt) -> [u8; 32] {
    let mut buf = r.signing_payload();
    buf.extend_from_slice(&r.signature);
    Sha256::digest(&buf).into()
}

/// Статистика одного узла.
#[derive(Debug, Clone, Copy, Default)]
pub struct NodeStat {
    /// Идентификатор узла (public key).
    pub node: [u8; 32],
    /// Успешных подтверждений.
    pub successes: u64,
    /// Провалов.
    pub failures: u64,
    /// Доверие [0..1].
    /// Доверие [0..1].
    pub trust: f64,
}

/// Anticipation score — прогнозируемый gain от использования узла
/// (0–255). Используется Aether-RS Path Supervisor для make-before-break.
pub type AnticipationScore = u8;

/// Перевести trust [0..1] в `AnticipationScore`.
pub fn anticipation_from_trust(trust: f64) -> AnticipationScore {
    let clamped = trust.clamp(0.0, 1.0);
    (clamped * 255.0).round() as AnticipationScore
}

/// Реестр репутации сети.
#[derive(Debug, Clone, Default)]
pub struct ReputationLedger {
    stats: HashMap<[u8; 32], NodeStat>,
    /// Хеши уже принятых receipts (анти-replay).
    seen_receipts: HashMap<[u8; 32], ()>,
}

impl ReputationLedger {
    /// Создать реестр.
    pub fn new() -> Self {
        Self::default()
    }

    /// Зарегистрировать receipt: проверить подпись, свежесть, отсутствие повтора;
    /// затем обновить EWMA-репутацию узла.
    pub fn record(&mut self, receipt: &DeliveryReceipt, verifying: &VerifyingKey) -> Result<()> {
        receipt.verify(verifying)?;
        if !receipt.is_fresh() {
            return Err(Error::ProtocolViolation(
                "DeliveryReceipt: просрочен или из будущего".into(),
            ));
        }
        // Анти-replay: один и тот же receipt принимается один раз.
        let key = receipt_hash(receipt);
        if self.seen_receipts.insert(key, ()).is_some() {
            return Err(Error::ProtocolViolation("DeliveryReceipt: replay".into()));
        }

        let default = NodeStat {
            node: receipt.node,
            ..Default::default()
        };
        let stat = self.stats.entry(receipt.node).or_insert(default);

        if receipt.ok {
            stat.successes += 1;
            // EWMA: доверие двигается к 1.0.
            stat.trust = f64::min(1.0, stat.trust * 0.95 + 0.05);
        } else {
            stat.failures += 1;
            // Провал сильно бьёт по доверию.
            stat.trust = (stat.trust * 0.8).max(0.0);
        }
        Ok(())
    }

    /// Текущее доверие узла (0.5 — нейтральное, если данных нет).
    pub fn trust_of(&self, node: &[u8; 32]) -> f64 {
        self.stats.get(node).map(|s| s.trust).unwrap_or(0.5)
    }

    /// Установить стартовое доверие узла (портативная идентичность: миграция).
    ///
    /// Не понижает уже накопленное доверие — берёт максимум. Используется
    /// `portable_id::accept_and_seed` при переносе identity между операторами.
    pub fn seed(&mut self, node: [u8; 32], trust: f64) {
        let clamped = trust.clamp(0.0, 1.0);
        let stat = self.stats.entry(node).or_insert(NodeStat {
            node,
            ..Default::default()
        });
        if clamped > stat.trust {
            stat.trust = clamped;
        }
    }

    /// Статистика узла, если есть.
    pub fn stats_of(&self, node: &[u8; 32]) -> Option<&NodeStat> {
        self.stats.get(node)
    }

    /// Упорядочить узлы по убыванию доверия (для выбора маршрутов).
    pub fn best_nodes(&self, limit: usize) -> Vec<NodeStat> {
        let mut v: Vec<NodeStat> = self.stats.values().copied().collect();
        v.sort_by(|a, b| b.trust.total_cmp(&a.trust));
        v.truncate(limit);
        v
    }

    /// Число отслеживаемых узлов.
    pub fn node_count(&self) -> usize {
        self.stats.len()
    }
}

/// Выбор следующего хопа с учётом репутации (reputation routing).
pub fn route_preference(ledger: &ReputationLedger, candidates: &[[u8; 32]]) -> Option<[u8; 32]> {
    if candidates.is_empty() {
        return None;
    }
    candidates
        .iter()
        .max_by(|a, b| ledger.trust_of(a).total_cmp(&ledger.trust_of(b)))
        .copied()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    fn keys() -> (SigningKey, VerifyingKey, [u8; 32], [u8; 16]) {
        let sk = SigningKey::generate(&mut OsRng);
        let vk = sk.verifying_key();
        let node = vk.to_bytes();
        let block = [0x11u8; 16];
        (sk, vk, node, block)
    }

    #[test]
    fn test_sign_and_verify() {
        let (sk, vk, node, block) = keys();
        let r = DeliveryReceipt::sign(&sk, node, block, [0x22; 32], 1, true);
        assert!(r.verify(&vk).is_ok());
    }

    #[test]
    fn test_tampered_signature_rejected() {
        let (sk, vk, node, block) = keys();
        let mut r = DeliveryReceipt::sign(&sk, node, block, [0x22; 32], 1, true);
        r.signature[0] ^= 0xFF;
        assert!(r.verify(&vk).is_err());
    }

    #[test]
    fn test_ledger_replays_rejected() {
        let (sk, vk, node, block) = keys();
        let rec = DeliveryReceipt::sign(&sk, node, block, [0x22; 32], 1, true);
        let mut ledger = ReputationLedger::new();
        assert!(ledger.record(&rec, &vk).is_ok());
        // Тот же receipt снова — replay.
        assert!(ledger.record(&rec, &vk).is_err());
        assert_eq!(ledger.stats_of(&node).unwrap().successes, 1);
    }

    #[test]
    fn test_good_node_rises_bad_falls() {
        let mut ledger = ReputationLedger::new();
        let (sk_a, vk_a, a, b1) = keys();
        let (sk_b, vk_b, b, b2) = keys();

        for i in 0..10u64 {
            let ra = DeliveryReceipt::sign(&sk_a, a, b1, [0; 32], i, true);
            ledger.record(&ra, &vk_a).unwrap();
            let rb = DeliveryReceipt::sign(&sk_b, b, b2, [0; 32], i, false);
            ledger.record(&rb, &vk_b).unwrap();
        }

        let trust_a = ledger.trust_of(&a);
        let trust_b = ledger.trust_of(&b);
        assert!(trust_a > trust_b, "trust_a={trust_a} trust_b={trust_b}");
        assert_eq!(ledger.stats_of(&a).unwrap().successes, 10);
        assert_eq!(ledger.stats_of(&b).unwrap().failures, 10);
    }

    #[test]
    fn test_route_preference_picks_best() {
        let mut ledger = ReputationLedger::new();
        let (sk_bad, vk_bad, bad, blk) = keys();
        let (sk_good, vk_good, good, blk2) = keys();

        let rb = DeliveryReceipt::sign(&sk_bad, bad, blk, [0u8; 32], 1, false);
        ledger.record(&rb, &vk_bad).unwrap();
        for i in 2..8u64 {
            let rg = DeliveryReceipt::sign(&sk_good, good, blk2, [0u8; 32], i, true);
            ledger.record(&rg, &vk_good).unwrap();
        }

        let chosen = route_preference(&ledger, &[bad, good]).unwrap();
        assert_eq!(chosen, good);
    }

    #[test]
    fn test_best_nodes_sorted() {
        let mut ledger = ReputationLedger::new();
        let (sk, vk, node_a, blk) = keys();
        let (sk2, vk2, node_b, blk2) = keys();
        ledger
            .record(
                &DeliveryReceipt::sign(&sk, node_a, blk, [0u8; 32], 1, true),
                &vk,
            )
            .unwrap();
        ledger
            .record(
                &DeliveryReceipt::sign(&sk2, node_b, blk2, [0u8; 32], 1, false),
                &vk2,
            )
            .unwrap();
        let top = ledger.best_nodes(2);
        assert_eq!(top[0].trust, ledger.trust_of(&node_a));
        assert_eq!(top[1].trust, ledger.trust_of(&node_b));
    }
}
