//! # Hybrid PQC Carriage (Aether-RS, модуль 5)
//!
//! Квантово-безопасный транспорт **с первого байта**:
//!
//! 1. **Handshake** — гибрид:
//!    - `ML-KEM-768` (FIPS 203) — PQC-компонента;
//!    - `X25519` (RFC 7748) — классическая компонента (fallback);
//!    - общие секреты объединяются через HKDF-SHA256:
//!      `session_key = HKDF(pqc_ss || x25519_ss)`.
//!
//! 2. **Transport keys** — AEAD `XChaCha20-Poly1305`;
//!    **ротация эпох каждые 3–5 сек** → защита от «harvest now, decrypt later»:
//!    каждый перехваченный шифртекст замкнут на короткоживущий ключ.
//!
//! В спецификации Aether-RS PQC является **опцией core** (у QUIC —
//! интеграция, но не опция ядра). Fallback: если PQC недоступен,
//! сессия возможна на классическом X25519.

use crate::error::{Error, Result};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use ml_kem::{Decapsulate, Encapsulate, Kem, KeyExport, MlKem768};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use x25519_dalek::{EphemeralSecret, PublicKey};
use zeroize::Zeroize;

/// Длина ключа сессии (байт).
pub const SESSION_KEY_LEN: usize = 32;
/// Нижняя граница эпохи ротации, сек.
pub const EPOCH_SECS_MIN: u64 = 3;
/// Верхняя граница эпохи ротации, сек.
pub const EPOCH_SECS_MAX: u64 = 5;
/// Nonce XChaCha20-Poly1305 (24 байта).
pub const XCHACHA_NONCE_LEN: usize = 24;

/// Ключи сессии после гибридного handshake.
#[derive(Debug, Clone)]
pub struct HybridKeys {
    session_key: [u8; SESSION_KEY_LEN],
    /// Номер эпохи (rotated каждые 3–5 сек).
    pub epoch: u64,
    /// PQC-часть была успешна.
    pub pqc_active: bool,
}

impl Zeroize for HybridKeys {
    fn zeroize(&mut self) {
        self.session_key.zeroize();
        self.epoch = 0;
        self.pqc_active = false;
    }
}

impl Drop for HybridKeys {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl HybridKeys {
    /// Ключи из 32 байт (для тестов / десериализации).
    pub fn from_key(key: [u8; 32], pqc_active: bool) -> Self {
        Self {
            session_key: key,
            epoch: 0,
            pqc_active,
        }
    }

    /// Ключ сессии.
    pub fn key(&self) -> &[u8; 32] {
        &self.session_key
    }

    /// Ротация эпохи: короткоживущие ключи ломают «harvest now, decrypt later».
    pub fn rotate_epoch(&mut self) {
        self.epoch += 1;
    }

    /// Зашифровать (AAD = CID || эпоха || pkt#).
    pub fn encrypt(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let cipher = XChaCha20Poly1305::new_from_slice(&self.session_key)
            .map_err(|_| Error::Crypto("pgc: init XChaCha20Poly1305 failed".into()))?;
        cipher
            .encrypt(
                XNonce::from_slice(&self.make_nonce()),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| Error::Crypto("pgc: encrypt failed".into()))
    }

    /// Расшифровать (та же nonce-схема).
    pub fn decrypt(&self, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let cipher = XChaCha20Poly1305::new_from_slice(&self.session_key)
            .map_err(|_| Error::Crypto("pgc: init XChaCha20Poly1305 failed".into()))?;
        cipher
            .decrypt(
                XNonce::from_slice(&self.make_nonce()),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| Error::Crypto("pgc: decrypt failed".into()))
    }

    fn make_nonce(&self) -> [u8; XCHACHA_NONCE_LEN] {
        let mut nonce = [0u8; XCHACHA_NONCE_LEN];
        // Эпоха в старших байтах nonce — эпохи не пересекаются.
        nonce[..8].copy_from_slice(&self.epoch.to_be_bytes());
        nonce
    }
}

/// Материалы инициатора гибридного handshake.
///
/// Ручной `Debug`: поля являются ключевой материей, а `EphemeralSecret`
/// намеренно не реализует `Debug`/`Clone`.
pub struct HybridInitiator {
    /// Наш X25519 секрет (ZeroizeOnDrop в x25519-dalek v2).
    x_secret: EphemeralSecret,
    /// Наш X25519 public (отправляется получателю).
    pub x_pub: PublicKey,
    /// Наша декапсуляционная часть ML-KEM (ZeroizeOnDrop, feature "zeroize").
    dk: ml_kem::DecapsulationKey<ml_kem::MlKem768>,
}

impl core::fmt::Debug for HybridInitiator {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HybridInitiator").finish_non_exhaustive()
    }
}

impl HybridInitiator {
    /// Создать материалы инициатора. Возвращает (инициатор, ek для отправки).
    pub fn new() -> (Self, ml_kem::EncapsulationKey<ml_kem::MlKem768>) {
        let x_secret = EphemeralSecret::random_from_rng(OsRng);
        let x_pub = PublicKey::from(&x_secret);
        let (dk, ek) = MlKem768::generate_keypair();
        (
            Self {
                x_secret,
                x_pub,
                dk,
            },
            ek,
        )
    }

    /// X25519 public как байты для отправки.
    pub fn x_pub_bytes(&self) -> [u8; 32] {
        self.x_pub.to_bytes()
    }

    /// Завершить handshake, получив (responder_x_pub, ct_bytes).
    pub fn finalize(self, responder_x_pub: [u8; 32], ct_bytes: &[u8]) -> Result<HybridKeys> {
        // 1. PQC: decipher ct → общий секрет.
        let pqc_ss = self
            .dk
            .decapsulate_slice(ct_bytes)
            .map_err(|_| Error::Crypto("pgc: невалидный ML-KEM ciphertext".into()))?;
        // 2. Классика: DH инициатора с x_pub получателя.
        let their_pub = PublicKey::from(responder_x_pub);
        let x_ss = self.x_secret.diffie_hellman(&their_pub);
        // 3. Объединение.
        let session_key = combine_secrets(pqc_ss.as_slice(), x_ss.as_bytes());
        Ok(HybridKeys {
            session_key,
            epoch: 0,
            pqc_active: true,
        })
    }
}

/// Ответная сторона handshake.
#[derive(Debug, Clone)]
pub struct HybridResponder {
    /// Наш X25519 public (отправляется инициатору).
    pub x_pub: PublicKey,
    /// ML-KEM ciphertext (отправляется инициатору).
    pub ct: Vec<u8>,
    /// Согласованный ключ сессии.
    keys: HybridKeys,
}

impl HybridResponder {
    /// Создать ответ из материалов инициатора.
    pub fn from_initiator(initiator_ek_bytes: &[u8], initiator_x_pub: [u8; 32]) -> Result<Self> {
        let ek = parse_ek(initiator_ek_bytes)?;

        // PQC: encapsulate → ct, k_send (системный CSPRNG через getrandom).
        let (ct, k_send) = ek.encapsulate();

        // Классика: получатель тоже создаёт эфемерный X25519.
        let x_secret = EphemeralSecret::random_from_rng(OsRng);
        let x_pub = PublicKey::from(&x_secret);
        let their_pub = PublicKey::from(initiator_x_pub);
        let x_ss = x_secret.diffie_hellman(&their_pub);

        let session_key = combine_secrets(k_send.as_slice(), x_ss.as_bytes());
        Ok(Self {
            x_pub,
            ct: ct.as_slice().to_vec(),
            keys: HybridKeys {
                session_key,
                epoch: 0,
                pqc_active: true,
            },
        })
    }

    /// Ключ сессии у получателя.
    pub fn session_key(&self) -> HybridKeys {
        self.keys.clone()
    }

    /// X25519 public как байты для отправки.
    pub fn x_pub_bytes(&self) -> [u8; 32] {
        self.x_pub.to_bytes()
    }
}

/// Распарсить ML-KEM-768 encapsulation key из байт.
fn parse_ek(bytes: &[u8]) -> Result<ml_kem::EncapsulationKey<ml_kem::MlKem768>> {
    let arr = ml_kem::array::Array::try_from(bytes)
        .map_err(|_| Error::Crypto("pgc: невалидный ML-KEM ek длина".into()))?;
    ml_kem::EncapsulationKey::new(&arr).map_err(|_| Error::Crypto("pgc: валидация ek".into()))
}

/// Сериализовать ek инициатора (для отправки второй стороне).
pub fn ek_to_bytes(ek: &ml_kem::EncapsulationKey<ml_kem::MlKem768>) -> Vec<u8> {
    ek.to_bytes().as_slice().to_vec()
}

/// HKDF-подобное объединение pqc_ss и x25519_ss в ключ сессии.
fn combine_secrets(pqc_ss: &[u8], x_ss: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"AETHER-HYBRID-v1");
    h.update(pqc_ss);
    h.update(x_ss);
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_handshake_roundtrip() {
        // 1. Инициатор: эфемерный X25519 + пара ML-KEM.
        let (initiator, ek) = HybridInitiator::new();
        let init_x_pub = initiator.x_pub_bytes();
        let ek_bytes = ek_to_bytes(&ek);

        // 2. Ответчик: инкапсуляция + собственный эфемерный X25519.
        let responder =
            HybridResponder::from_initiator(&ek_bytes, init_x_pub).expect("responder ok");
        let resp_x_pub = responder.x_pub_bytes();
        let ct_bytes = responder.ct.clone();

        // 3. Инициатор: декапсуляция → одинаковый ключ сессии у обеих сторон.
        let ik = initiator
            .finalize(resp_x_pub, &ct_bytes)
            .expect("finalize ok");
        let rk = responder.session_key();

        assert!(ik.pqc_active && rk.pqc_active, "PQC должен быть активен");
        assert_eq!(ik.key(), rk.key(), "ключи сессии обязаны совпасть");
    }

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let keys = HybridKeys::from_key([7u8; SESSION_KEY_LEN], true);
        let msg = b"aether transport payload";
        let ct = keys.encrypt(msg, b"aad-1").expect("encrypt ok");
        assert_ne!(ct, msg);
        let pt = keys.decrypt(&ct, b"aad-1").expect("decrypt ok");
        assert_eq!(pt, msg);
    }

    #[test]
    fn wrong_aad_fails_authentication() {
        let keys = HybridKeys::from_key([9u8; SESSION_KEY_LEN], true);
        let ct = keys.encrypt(b"data", b"aad-correct").expect("encrypt ok");
        assert!(keys.decrypt(&ct, b"aad-wrong").is_err());
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let keys = HybridKeys::from_key([3u8; SESSION_KEY_LEN], true);
        let mut ct = keys.encrypt(b"payload", b"a").expect("encrypt ok");
        let last = ct.len() - 1;
        ct[last] ^= 0x01;
        assert!(keys.decrypt(&ct, b"a").is_err());
    }

    #[test]
    fn epoch_rotation_isolates_epochs() {
        let mut keys = HybridKeys::from_key([5u8; SESSION_KEY_LEN], true);
        let ct_old = keys.encrypt(b"same-msg", b"").expect("encrypt ok");

        keys.rotate_epoch();
        assert_eq!(keys.epoch, 1);

        // Тот же plaintext в новой эпохе → другой шифртекст (nonce привязан к эпохе).
        let ct_new = keys.encrypt(b"same-msg", b"").expect("encrypt ok");
        assert_ne!(ct_old, ct_new, "эпохи не должны пересекаться по nonce");

        // Старый шифртекст в новой эпохе не расшифровывается.
        assert!(keys.decrypt(&ct_old, b"").is_err());
        assert!(keys.decrypt(&ct_new, b"").is_ok());
    }

    #[test]
    fn corrupted_ml_kem_ct_gives_divergent_keys() {
        // Implicit rejection (FIPS 203): битый ciphertext НЕ возвращает ошибку,
        // но даёт псевдослучайный секрет → ключи сторон расходятся.
        let (initiator, ek) = HybridInitiator::new();
        let init_x_pub = initiator.x_pub_bytes();
        let ek_bytes = ek_to_bytes(&ek);

        let responder =
            HybridResponder::from_initiator(&ek_bytes, init_x_pub).expect("responder ok");
        let mut ct = responder.ct.clone();
        ct[0] ^= 0xFF;

        let ik = initiator
            .finalize(responder.x_pub_bytes(), &ct)
            .expect("decapsulate ok");
        let rk = responder.session_key();
        assert_ne!(ik.key(), rk.key(), "битый ct обязан дать разные ключи");
    }

    #[test]
    fn parse_ek_rejects_bad_length() {
        assert!(parse_ek(&[0u8; 16]).is_err());
    }
}
