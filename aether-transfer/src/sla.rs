//! # SLA — подписанное обязательство доставки
//!
//! Отправитель фиксирует гарантию: `Sla { deadline, loss_pct }`. Релей
//! подписывает обязательство `SlaObligation` своим ключом — это
//! доказуемое обязательство (Ed25519) доставки, верифицируемое любой
//! стороной.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

/// Какая потеря считается «допустимой» и какой дедлайн гарантирован.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Sla {
    /// Unix-время (сек), до которого получатель обязан получить все данные.
    pub deadline_secs: u64,
    /// Допустимая доля потерь пакетов (0.0..=1.0).
    pub loss_pct: f64,
}

impl Sla {
    /// SLA-обязательство: дедлайн в абсолютном Unix-сек,
    /// допустимые потери — доля в [0.0..=1.0].
    pub fn new(deadline_secs: u64, loss_pct: f64) -> Self {
        Self {
            deadline_secs,
            loss_pct: loss_pct.clamp(0.0, 1.0),
        }
    }

    /// Истёк ли дедлайн сейчас (в переданный момент `now`).
    pub fn expired_at(&self, now: u64) -> bool {
        now >= self.deadline_secs
    }

    /// Разрешены ли `observed_loss` события? (потери ≤ допустимых)
    pub fn loss_allowed(&self, observed_loss: f64) -> bool {
        observed_loss <= self.loss_pct + 1e-9
    }
}

/// Подписанное обязательство релея доставить файл в рамках `Sla`.
///
/// Это подписанный Ed25519 контракт, верифицируемый любой стороной,
/// он подтверждает гарантию доставки. Протокол не предполагает платежей
/// и компенсаций: только доказуемое обязательство над фактом доставки.
///
/// ## Версионирование канона (v0.2)
///
/// Канон подписи версионируется доменным префиксом:
/// - `SlaV0.1` — исходный канон (v0.1), без CoS-полей.
/// - `SlaV0.2` — канон с полями CoS: `delivery_class` (1 байт) и
///   `budget_ms` (2 байта, -1 если не задан), дописанными ПОСЛЕ старых
///   полей. Векторы V1–V7 (SlaV0.1) остаются байт-в-байт валидными.
#[derive(Debug, Clone, PartialEq)]
pub struct SlaObligation {
    /// Идентификатор передаваемого файла.
    pub file_id: u32,
    /// SLA, под которое взялся релей.
    pub sla: Sla,
    /// Ed25519 public key релея (подписант).
    pub relay: [u8; 32],
    /// Отправитель/инициатор.
    pub sender: [u8; 32],
    /// Unix-момент (сек) создания обязательства.
    pub created_at: u64,
    /// Подпись релея над каноном.
    pub signature: [u8; 64],
    /// Версия канона подписи.
    pub canon: CanonVersion,
    /// Delivery Class (CoS, v0.2): 0=best-effort, 1=guaranteed, 2=realtime.
    /// Учитывается в каноне только для `CanonVersion::V02`.
    pub delivery_class: u8,
    /// Бюджет задержки в мс (v0.2, опционально). Учитывается только для V02.
    pub budget_ms: Option<u16>,
}

/// Версия канона подписи SLA.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CanonVersion {
    /// Канон v0.1 — исходный, без CoS-полей.
    #[default]
    V01,
    /// Канон v0.2 — CoS-поля после базовых.
    V02,
}

/// Delivery Class (CoS, v0.2) — «гарантия на проводе».
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DeliveryClass {
    /// Best-effort — максимум усилий, без гарантий.
    BestEffort = 0,
    /// Guaranteed — договорная гарантия доставки (в рамках `Sla`).
    Guaranteed = 1,
    /// Realtime — частичный порядок, deadline, drop-stale.
    Realtime = 2,
}

/// Ошибки SLA-обязательства.
#[derive(Debug)]
pub enum SlaError {
    /// Неверный формат (хэш/канонические поля).
    InvalidFormat(&'static str),
    /// Подпись релея не верифицируется.
    BadSignature,
    /// Дедлайн наступил — нарушено обязательство.
    Expired,
}

/// Текущее Unix-время в сек.
pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl SlaObligation {
    /// Каноническая полезная нагрузка для подписи (wire-стабильный порядок).
    ///
    /// Канон версионируется доменным префиксом (`SlaV0.1` / `SlaV0.2`).
    /// Для `CanonVersion::V02` поля CoS (`delivery_class` 1 байт, `budget_ms`
    /// 2 байта; -1 = не задан) дописываются ПОСЛЕ базовых полей.
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(7 + 4 + 8 + 8 + 32 + 32 + 8 + 3);
        match self.canon {
            CanonVersion::V01 => buf.extend_from_slice(b"SlaV0.1"),
            CanonVersion::V02 => buf.extend_from_slice(b"SlaV0.2"),
        }
        buf.extend_from_slice(&self.file_id.to_be_bytes());
        buf.extend_from_slice(&self.sla.deadline_secs.to_be_bytes());
        buf.extend_from_slice(&self.sla.loss_pct.to_bits().to_be_bytes());
        buf.extend_from_slice(&self.relay);
        buf.extend_from_slice(&self.sender);
        buf.extend_from_slice(&self.created_at.to_be_bytes());
        if self.canon == CanonVersion::V02 {
            buf.push(self.delivery_class);
            buf.extend_from_slice(&self.budget_ms.unwrap_or(u16::MAX).to_be_bytes());
        }
        buf
    }

    /// Канонический хэш обязательства (SHA-256).
    pub fn canonical(&self) -> [u8; 32] {
        Sha256::digest(self.signing_payload()).into()
    }

    /// Подписать обязательство релеем (SigningKey).
    /// Канон — `CanonVersion::V01` (обратная совместимость с v0.1).
    pub fn sign(sk: &SigningKey, file_id: u32, sla: Sla, sender: [u8; 32], now: u64) -> Self {
        let relay = sk.verifying_key().to_bytes();
        let mut o = Self {
            file_id,
            sla,
            relay,
            sender,
            created_at: now,
            signature: [0u8; 64],
            canon: CanonVersion::V01,
            delivery_class: DeliveryClass::Guaranteed as u8,
            budget_ms: None,
        };
        let sig: Signature = sk.sign(&o.signing_payload());
        o.signature = sig.to_bytes();
        o
    }

    /// Подписать обязательство с CoS-полями (канон `SlaV0.2`).
    pub fn sign_v02(
        sk: &SigningKey,
        file_id: u32,
        sla: Sla,
        sender: [u8; 32],
        now: u64,
        delivery_class: DeliveryClass,
        budget_ms: Option<u16>,
    ) -> Self {
        let relay = sk.verifying_key().to_bytes();
        let mut o = Self {
            file_id,
            sla,
            relay,
            sender,
            created_at: now,
            signature: [0u8; 64],
            canon: CanonVersion::V02,
            delivery_class: delivery_class as u8,
            budget_ms,
        };
        let sig: Signature = sk.sign(&o.signing_payload());
        o.signature = sig.to_bytes();
        o
    }

    /// Проверить подпись релея по его VerifyingKey.
    pub fn verify(&self, vk: &VerifyingKey) -> Result<(), SlaError> {
        let sig = Signature::from_bytes(&self.signature);
        vk.verify(&self.signing_payload(), &sig)
            .map_err(|_| SlaError::BadSignature)
    }

    /// Жизненный статус относительно текущего времени.
    pub fn status(&self, now: u64) -> SlaStatus {
        if self.sla.expired_at(now) {
            SlaStatus::Expired
        } else {
            SlaStatus::Live
        }
    }
}

/// Жизненный цикл SLA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlaStatus {
    /// Обязательство действует.
    Live,
    /// Дедлайн истёк — обязательство завершено.
    Expired,
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    fn key_pair() -> (SigningKey, VerifyingKey) {
        let sk = SigningKey::generate(&mut OsRng);
        let vk = sk.verifying_key();
        (sk, vk)
    }

    #[test]
    fn sla_sign_verify_roundtrip() {
        let (sk, vk) = key_pair();
        let o = SlaObligation::sign(&sk, 1, Sla::new(60, 0.05), [0x10; 32], 1);
        assert!(o.verify(&vk).is_ok());
        assert_eq!(o.status(50), SlaStatus::Live);
        assert_eq!(o.status(200), SlaStatus::Expired);
    }

    #[test]
    fn sla_rejects_wrong_key() {
        let (sk, _vk) = key_pair();
        let (_, other) = key_pair();
        let o = SlaObligation::sign(&sk, 2, Sla::new(100, 0.0), [0x00; 32], 50);
        assert!(o.verify(&other).is_err());
    }

    #[test]
    fn loss_allowed_and_expiry() {
        let sla = Sla::new(100, 0.30);
        assert!(sla.loss_allowed(0.3));
        assert!(!sla.loss_allowed(0.31));
        assert!(!sla.expired_at(50));
        assert!(sla.expired_at(100));
    }

    #[test]
    fn same_params_canonical_deterministic() {
        let (sk, _vk) = key_pair();
        let a = SlaObligation::sign(&sk, 5, Sla::new(10_000, 0.30), [0xAA; 32], 1_700_000_000);
        let b = SlaObligation::sign(&sk, 5, Sla::new(10_000, 0.30), [0xAA; 32], 1_700_000_000);
        assert_eq!(a.canonical(), b.canonical());
        assert_ne!(a.canonical(), [0u8; 32]);
    }

    #[test]
    fn v02_cos_canon_differs_from_v01_and_verifies() {
        let (sk, vk) = key_pair();
        // V01 (legacy) — без CoS.
        let v01 = SlaObligation::sign(&sk, 7, Sla::new(5000, 0.05), [0xAB; 32], 1_700_000_000);
        assert_eq!(v01.canon, CanonVersion::V01);
        assert!(v01.verify(&vk).is_ok());

        // V02 (CoS Guaranteed + budget).
        let v02 = SlaObligation::sign_v02(
            &sk,
            7,
            Sla::new(5000, 0.05),
            [0xAB; 32],
            1_700_000_000,
            DeliveryClass::Guaranteed,
            Some(200),
        );
        assert_eq!(v02.canon, CanonVersion::V02);
        assert_eq!(v02.delivery_class, DeliveryClass::Guaranteed as u8);
        assert_eq!(v02.budget_ms, Some(200));
        assert!(v02.verify(&vk).is_ok());

        // Канон V02 отличается от V01 при тех же базовых параметрах —
        // новые поля CoS учитываются в подписи.
        assert_ne!(v01.canonical(), v02.canonical());
        // Но оба остаются валидными для своего канона.
        assert!(!v01.signing_payload().starts_with(b"SlaV0.2"));
        assert!(v02.signing_payload().starts_with(b"SlaV0.2"));
    }

    #[test]
    fn v02_cos_realtime_same_params_deterministic() {
        let (sk, _vk) = key_pair();
        let a = SlaObligation::sign_v02(
            &sk,
            9,
            Sla::new(1000, 0.01),
            [0x01; 32],
            1_700_000_000,
            DeliveryClass::Realtime,
            Some(150),
        );
        let b = SlaObligation::sign_v02(
            &sk,
            9,
            Sla::new(1000, 0.01),
            [0x01; 32],
            1_700_000_000,
            DeliveryClass::Realtime,
            Some(150),
        );
        assert_eq!(a.canonical(), b.canonical());
        assert!(a.verify(&sk.verifying_key()).is_ok());
    }
}
