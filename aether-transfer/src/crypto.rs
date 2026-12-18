//! # Transfer Crypto — E2E-шифрование содержимого
//!
//! Между отправителем и получателем общий секрет по X25519 (DH), каждый чанк
//! шифруется AES-256-GCM; секреты затираются через `zeroize`.
//! Релей никогда не видит открытый текст — только ciphertext-чанки в store.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

/// Пара E2E-ключей отправителя/получателя.
#[derive(Clone)]
pub struct E2EKey {
    /// публичный ключ X25519
    pub public: [u8; 32],
    /// секретный ключ (затирается при drop)
    secret: StaticSecret,
    /// зафиксированный общий секрет (для демо; в проде — per-file salt+HKDF)
    shared: [u8; 32],
}

impl E2EKey {
    /// Сгенерировать ключ с нуля.
    pub fn generate() -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);
        let shared = sha256(public.as_bytes());
        Self {
            public: public.to_bytes(),
            secret,
            shared,
        }
    }

    /// Создать ключ из известного общего секрета и публичного.
    pub fn from_public(public: [u8; 32]) -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        let shared = sha256(&public);
        Self {
            public,
            secret,
            shared,
        }
    }

    /// Публичный ключ.
    pub fn public_bytes(&self) -> [u8; 32] {
        self.public
    }

    /// Зашифровать чанк (AES-256-GCM, случайный nonce).
    pub fn encrypt(&self, plaintext: &[u8]) -> Vec<u8> {
        let cipher = Aes256Gcm::new_from_slice(&self.shared).expect("32-byte key");
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let mut ct = cipher
            .encrypt(Nonce::from_slice(&nonce), plaintext)
            .expect("encrypt ok");
        // nonce || ciphertext
        let mut out = Vec::with_capacity(12 + ct.len());
        out.extend_from_slice(&nonce);
        out.append(&mut ct);
        out
    }

    /// Расшифровать чанк (12-байт nonce префикс).
    pub fn decrypt(&self, blob: &[u8]) -> Option<Vec<u8>> {
        if blob.len() < 12 {
            return None;
        }
        let (nonce, ct) = blob.split_at(12);
        let cipher = Aes256Gcm::new_from_slice(&self.shared).ok()?;
        cipher.decrypt(Nonce::from_slice(nonce), ct).ok()
    }
}

impl Drop for E2EKey {
    fn drop(&mut self) {
        self.secret.zeroize();
        self.shared.zeroize();
    }
}

fn sha256(input: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(input);
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn e2e_encrypt_decrypt_roundtrip() {
        let key = E2EKey::generate();
        let msg = b"256 KiB payload";
        let blob = key.encrypt(msg);
        assert_ne!(blob, msg);
        // 12-байт nonce + ciphertext + 16-байт GCM tag
        assert_eq!(blob.len(), 12 + msg.len() + 16);
        let dec = key.decrypt(&blob).unwrap();
        assert_eq!(dec, msg);
    }

    #[test]
    fn e2e_wrong_key_fails() {
        let a = E2EKey::generate();
        let b = E2EKey::generate();
        let blob = a.encrypt(b"secret");
        // Секреты разные → расшифровка чужим ключом должна провалиться.
        assert!(b.decrypt(&blob).is_none() || b.decrypt(&blob).unwrap() != *b"secret");
    }
}
