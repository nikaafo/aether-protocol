//! # Attestation — привязка подписи ответа к аттестации среды выполнения
//!
//! Цель (Product / ИИ-трек): клиент получает **подписанный ответ от доверенной
//! модели**, а не просто «подписанный ответ вообще». Для этого подпись создаётся
//! над связкой:
//!
//! ```text
//! attested_payload = "AETHER-ATTEST-v1"
//!                    || tee_measurement.ndet
//!                    || response_hash
//!                    || sequence
//! ```
//!
//! где `tee_measurement` — детерминированный идентификатор измеренной среды
//! (SEV-SNP measurement / TDX MR) в каноническом виде. Модуль **не** реализует
//! конкретный TEE-драйвер (это внешний слой), но фиксирует:
//!
//! - структуру аттестационного отчёта (`TeeMeasurement`, `AttestedResponse`);
//! - канонический способ хеширования и подписи (Ed25519, как везде в Aether);
//! - проверку «свежести» (`sequence` только растёт);
//! - поверхностный формат `TeeKind` (SEV-SNP, TDX) с размером измерения.
//!
//! Это превращает Aether из «доказуемо доставил ответ» в
//! «доказуемо доставил ответ из аттестованной среды».

use crate::error::{Error, Result};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

/// Домен-префикс для аттестованных подписей (анти-domain-confusion).
const ATTEST_DOMAIN: &[u8] = b"AETHER-ATTEST-v1";

/// Тип TEE-среды, для которой выставляется attestation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum TeeKind {
    /// AMD SEV-SNP: measurement 48 байт (SHA-384).
    SevSnp = 0x01,
    /// Intel TDX: RTMR 48 байт (SHA-384).
    Tdx = 0x02,
    /// Open container (no TEE) — для тестов и dev-режима, measurement 32 байта.
    Plain = 0xFF,
}

impl TeeKind {
    /// Ожидаемый размер канонического измерения (байт).
    pub fn measurement_len(self) -> usize {
        match self {
            Self::SevSnp => 48,
            Self::Tdx => 48,
            Self::Plain => 32,
        }
    }
}

/// Каноническое измерение среды выполнения.
///
/// Для SEV-SNP это `measurement` (SHA-384) из attestation report;
/// для TDX — `rtmr0` (MR). Для `Plain` — 32 байта, детерминированный
/// для dev/test (например, хеш версии runtime).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TeeMeasurement {
    pub kind: TeeKind,
    /// Ровно `kind.measurement_len()` байт.
    pub bytes: Vec<u8>,
}

/// Аттестованный ответ: подпись покрывает и payload-хеш, и измерение среды.
///
/// Клиентская проверка: `verify_attested` убеждается, что
/// (а) подпись действительна;
/// (б) `measurement` соответствует доверенной среде;
/// (в) `sequence` больше или равен последнего виденного (анти-replay).
#[derive(Debug)]
pub struct AttestedResponse {
    /// 32-байтный public key подписанта (Ed25519).
    pub signer: [u8; 32],
    /// Идентификатор TEE-среды.
    pub measurement: TeeMeasurement,
    /// SHA-256 ответа модели (payload).
    pub response_hash: [u8; 32],
    /// Монотонный счётчик (анти-replay).
    pub sequence: u64,
    /// Подпись Ed25519 (64 байта) над объединением домена и полей.
    pub signature: [u8; 64],
}

impl AttestedResponse {
    /// Хеш ответа: `SHA-256(payload)` — единая точка для `response_hash`.
    pub fn hash_response(payload: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(payload);
        let d = h.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&d[..32]);
        out
    }

    /// Канонический blob для подписи.
    pub fn signing_payload(
        measurement: &TeeMeasurement,
        response_hash: &[u8; 32],
        sequence: u64,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(ATTEST_DOMAIN.len() + measurement.bytes.len() + 32 + 8);
        buf.extend_from_slice(ATTEST_DOMAIN);
        buf.push(measurement.kind as u8);
        buf.extend_from_slice(&measurement.bytes);
        buf.extend_from_slice(response_hash);
        buf.extend_from_slice(&sequence.to_be_bytes());
        buf
    }

    /// Создать аттестованный ответ. `sign` — замыкание над приватным ключом:
    /// позволяет использовать секрет, не покидая коллбэк (HSM/Keychain).
    pub fn create(
        signer: [u8; 32],
        measurement: &TeeMeasurement,
        response_hash: &[u8; 32],
        sequence: u64,
        sign: impl Fn(&[u8]) -> Signature,
    ) -> Self {
        let payload = Self::signing_payload(measurement, response_hash, sequence);
        let sig = sign(&payload);
        Self {
            signer,
            measurement: measurement.clone(),
            response_hash: *response_hash,
            sequence,
            signature: sig.to_bytes(),
        }
    }

    /// Проверить подпись и длину измерения открытым ключом.
    pub fn verify_signature(&self, public: &VerifyingKey) -> Result<()> {
        if self.measurement.bytes.len() != self.measurement.kind.measurement_len() {
            return Err(Error::Crypto(format!(
                "Attestation: длина измерения {} != ожидаемой {}",
                self.measurement.bytes.len(),
                self.measurement.kind.measurement_len(),
            )));
        }
        let payload = Self::signing_payload(&self.measurement, &self.response_hash, self.sequence);
        let sig = Signature::from_bytes(&self.signature);
        public
            .verify(&payload, &sig)
            .map_err(|_| Error::Crypto("Attestation: невалидная подпись".into()))
    }

    /// Полная клиентская проверка: подпись + измерение = доверенное.
    ///
    /// `trusted_measurements` — набор измерений, которые клиент считает
    /// доверенными (например, канонические замеры релиза модели в TEE).
    pub fn verify_attested(
        &self,
        public: &VerifyingKey,
        trusted: &[&TeeMeasurement],
        min_sequence: u64,
    ) -> Result<()> {
        self.verify_signature(public)?;
        // (б) измерение в доверенном наборе?
        let ok = trusted
            .iter()
            .any(|t| t.kind == self.measurement.kind && t.bytes == self.measurement.bytes);
        if !ok {
            return Err(Error::Crypto(
                "Attestation: среда не входит в доверенный набор".into(),
            ));
        }
        // (в) анти-replay.
        if self.sequence < min_sequence {
            return Err(Error::Crypto(format!(
                "Attestation: sequence {} < min {}",
                self.sequence, min_sequence
            )));
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use rand::rngs::OsRng;

    fn test_measurement(kind: TeeKind) -> TeeMeasurement {
        let n = kind.measurement_len();
        let bytes = (0..n)
            .map(|i| ((i as u8).wrapping_mul(7)).wrapping_add(3))
            .collect::<Vec<u8>>();
        TeeMeasurement { kind, bytes }
    }

    #[test]
    fn test_measurement_len_matches_kind() {
        assert_eq!(TeeKind::SevSnp.measurement_len(), 48);
        assert_eq!(TeeKind::Tdx.measurement_len(), 48);
        assert_eq!(TeeKind::Plain.measurement_len(), 32);
    }

    #[test]
    fn test_create_and_verify_success() {
        let sk = SigningKey::generate(&mut OsRng);
        let vk = sk.verifying_key();
        let meas = test_measurement(TeeKind::SevSnp);
        let hash = [0xABu8; 32];
        let r =
            AttestedResponse::create(vk.to_bytes(), &meas, &hash, 7, |payload| sk.sign(payload));
        assert!(r.verify_signature(&vk).is_ok());
        assert!(r.verify_attested(&vk, &[&meas], 5).is_ok());
    }

    #[test]
    fn test_reject_unknown_measurement() {
        let sk = SigningKey::generate(&mut OsRng);
        let vk = sk.verifying_key();
        let good = test_measurement(TeeKind::SevSnp);
        let other = test_measurement(TeeKind::SevSnp);
        // Меняем один байт «доверенного» набора: измерение другое.
        let mut trusted = other.clone();
        trusted.bytes[0] ^= 0xFF;
        let r = AttestedResponse::create(vk.to_bytes(), &good, &[0xABu8; 32], 1, |payload| {
            sk.sign(payload)
        });
        assert!(r.verify_attested(&vk, &[&trusted], 0).is_err());
    }

    #[test]
    fn test_reject_replayed_sequence() {
        let sk = SigningKey::generate(&mut OsRng);
        let vk = sk.verifying_key();
        let meas = test_measurement(TeeKind::Plain);
        let r = AttestedResponse::create(vk.to_bytes(), &meas, &[0u8; 32], 3, |payload| {
            sk.sign(payload)
        });
        // Клиент уже видел sequence=4: ответ с sequence=3 — replay.
        assert!(r.verify_attested(&vk, &[&meas], 4).is_err());
    }

    #[test]
    fn test_tampered_payload_detected() {
        let sk = SigningKey::generate(&mut OsRng);
        let vk = sk.verifying_key();
        let meas = test_measurement(TeeKind::Plain);
        let mut r = AttestedResponse::create(vk.to_bytes(), &meas, &[0x11u8; 32], 1, |payload| {
            sk.sign(payload)
        });
        // Подмена хеша ответа после подписи.
        r.response_hash = [0x22; 32];
        assert!(r.verify_signature(&vk).is_err());
    }

    #[test]
    fn test_hash_response_is_sha256() {
        let h = AttestedResponse::hash_response(b"");
        assert_eq!(
            h,
            [
                0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
                0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
                0x78, 0x52, 0xb8, 0x55,
            ]
        );
    }
}
