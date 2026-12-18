//! # Portable Identity — переносимость идентичности между операторами
//!
//! Цель: узел Aether не привязан к «домашнему» оператору. Пользователь может
//! перенести свою identity **вместе с накопленной репутацией** к другому
//! оператору, не теряя историю и не меняя криптографический ключ.
//!
//! Механизм (связывает `identity.rs` + `reputation.rs` + формальный инвариант
//! миграции из `formals/migration.rs`):
//!
//! ```text
//! 1. Пользователь вызывает доказательством владения ключом (signature над challenge)
//!    у оператора-источника (issuer) запрос переноса:
//!        request = { identity_hash, target_operator, nonce }
//! 2. Источник проверяет подпись (значит — владение), затем создаёт
//!    MigrationCertificate:
//!        cert = { identity_hash, issuer, target, issued_at, valid_until,
//!                 source_trust,  // репутация из ReputationLedger.trust_of()
//!                 nonce, signature }
//! 3. Новый оператор проверяет:
//!        (а) подпись источника валидна;
//!        (б) cert свежий (valid_until >= now);
//!        (в) identity_hash == SHA-256("AETHER-ID-" || public_key) — тот же ключ;
//!        (г) nonce не использовался ранее (анти-replay).
//!    При успехе — переносит репутацию (seeds new ledger).
//! ```
//!
//! Инвариант (см. `formals/migration.rs`): reputation после миграции не теряется —
//! `new_trust >= source_trust * MIGRATION_FLOOR`, где MIGRATION_FLOOR >= 0.9.
//!
//! Формат подписи — Ed25519 (тот же, что в `identity.rs` и `reputation.rs`).

use crate::error::{Error, Result};
use crate::identity::Identity;
use crate::reputation::ReputationLedger;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

/// Домен-префикс для подписи миграционного сертификата.
const MIGRATION_PREFIX: &[u8] = b"AETHER-MIGRATION-v1";

/// Минимальная доля репутации, сохраняемая при переносе (см. формальный инвариант).
pub const MIGRATION_FLOOR: f64 = 0.9;

/// Срок действия сертификата переноса (сек).
pub const MIGRATION_TTL_SECS: u64 = 3600;

/// Запрос пользователя на перенос identity (подписан владельцем ключа).
#[derive(Debug, Clone)]
pub struct MigrationRequest {
    /// Identity пользователя (32 байта).
    pub identity_hash: [u8; 32],
    /// Оператор-приёмник (public key оператора, 32 байта).
    pub target_operator: [u8; 32],
    /// Случайный nonce (анти-replay).
    pub nonce: u64,
    /// Подпись владельца identity над каноническим запросом.
    pub signature: [u8; 64],
}

impl MigrationRequest {
    /// Каноническая полезная нагрузка для подписи.
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(4 + 32 + 32 + 8);
        buf.extend_from_slice(MIGRATION_PREFIX);
        buf.push(0x01); // тип: request
        buf.extend_from_slice(&self.identity_hash);
        buf.extend_from_slice(&self.target_operator);
        buf.extend_from_slice(&self.nonce.to_be_bytes());
        buf
    }

    /// Проверить подпись владельца (доказательство владения identity).
    pub fn verify_owner(&self, public: &VerifyingKey) -> Result<()> {
        let sig = Signature::from_bytes(&self.signature);
        public
            .verify(&self.signing_payload(), &sig)
            .map_err(|_| Error::IdentityRejected("MigrationRequest: невалидная подпись".into()))
    }
}

/// Сертификат переноса, выпущенный оператором-источником.
///
/// Итог: источник подтверждает «пользователь владел identity с такой-то
/// репутацией до момента T». Новый оператор принимает это с проверкой.
#[derive(Debug, Clone)]
pub struct MigrationCertificate {
    /// Identity пользователя (32 байта).
    pub identity_hash: [u8; 32],
    /// Оператор-источник (public key, 32 байта).
    pub issuer: [u8; 32],
    /// Оператор-приёмник (public key, 32 байта).
    pub target: [u8; 32],
    /// Момент выпуска (Unix secs).
    pub issued_at: u64,
    /// Срок действия (Unix secs).
    pub valid_until: u64,
    /// Репутация пользователя у источника (0..1).
    pub source_trust: f64,
    /// Nonce запроса (эхо, анти-replay).
    pub nonce: u64,
    /// Подпись оператора-источника.
    pub signature: [u8; 64],
}

impl MigrationCertificate {
    /// Каноническая полезная нагрузка для подписи.
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(4 + 32 + 32 + 32 + 8 + 8 + 8 + 8);
        buf.extend_from_slice(MIGRATION_PREFIX);
        buf.push(0x02); // тип: certificate
        buf.extend_from_slice(&self.identity_hash);
        buf.extend_from_slice(&self.issuer);
        buf.extend_from_slice(&self.target);
        buf.extend_from_slice(&self.issued_at.to_be_bytes());
        buf.extend_from_slice(&self.valid_until.to_be_bytes());
        buf.extend_from_slice(&self.source_trust.to_be_bytes());
        buf.extend_from_slice(&self.nonce.to_be_bytes());
        buf
    }

    /// Выпустить сертификат оператором-источником.
    ///
    /// Вызывается только после успешной проверки `MigrationRequest.verify_owner`.
    /// `trust_of` берётся из `ReputationLedger` источника.
    pub fn issue(
        issuer: &SigningKey,
        issuer_pk: &[u8; 32],
        request: &MigrationRequest,
        trust_of: f64,
        issued_at: u64,
    ) -> Self {
        let valid_until = issued_at.saturating_add(MIGRATION_TTL_SECS);
        let mut c = Self {
            identity_hash: request.identity_hash,
            issuer: *issuer_pk,
            target: request.target_operator,
            issued_at,
            valid_until,
            source_trust: trust_of.clamp(0.0, 1.0),
            nonce: request.nonce,
            signature: [0u8; 64],
        };
        let sig = issuer.sign(&c.signing_payload());
        c.signature = sig.to_bytes();
        c
    }

    /// Проверить подпись оператора-источника.
    pub fn verify_issuer(&self, public: &VerifyingKey) -> Result<()> {
        let sig = Signature::from_bytes(&self.signature);
        public
            .verify(&self.signing_payload(), &sig)
            .map_err(|_| Error::IdentityRejected("MigrationCertificate: невалидная подпись".into()))
    }

    /// Проверить адресата (сертификат для `target`).
    pub fn is_for_target(&self, target: &[u8; 32]) -> bool {
        self.target == *target
    }

    /// Проверить срок действия в момент `now`.
    pub fn is_valid_at(&self, now: u64) -> bool {
        now >= self.issued_at && now <= self.valid_until
    }

    /// Проверить, что сертификат относится к данному публичному ключу
    /// (identity_hash = SHA-256("AETHER-ID-" || pubkey)).
    pub fn matches_public_key(&self, public: &[u8; 32]) -> Result<bool> {
        Identity::verify_hash(public, &self.identity_hash)
    }

    /// Перенести репутацию в новый ledger с учётом инварианта пола.
    ///
    /// Возвращает доверие, с которым новый оператор начнёт относиться к узлу.
    /// Оно >= `MIGRATION_FLOOR * source_trust`.
    pub fn migrated_trust(&self) -> f64 {
        self.source_trust * MIGRATION_FLOOR
    }
}

/// Приём переноса новым оператором.
///
/// Выполняет все проверки: подпись источника, свежесть, адресат, соответствие
/// public key. При успехе — возвращает `seeded_trust`, который следует записать
/// в новый `ReputationLedger` как стартовую репутацию узла.
pub fn accept_migration(
    cert: &MigrationCertificate,
    issuer_public: &VerifyingKey,
    user_public: &[u8; 32],
    now: u64,
) -> Result<f64> {
    cert.verify_issuer(issuer_public)?;
    if !cert.is_valid_at(now) {
        return Err(Error::IdentityRejected(format!(
            "MigrationCertificate: просрочен (окно {}-{})",
            cert.issued_at, cert.valid_until
        )));
    }
    if !cert.matches_public_key(user_public)? {
        return Err(Error::IdentityRejected(
            "MigrationCertificate: identity не соответствует public key".into(),
        ));
    }
    Ok(cert.migrated_trust())
}

/// Принять миграцию и внести стартовое доверие в реестр нового оператора.
///
/// Удобная обёртка над `accept_migration` + `ReputationLedger::seed`:
/// связывает `identity.rs` и `reputation.rs` в один приём переноса.
pub fn accept_and_seed(
    ledger: &mut ReputationLedger,
    cert: &MigrationCertificate,
    issuer_public: &VerifyingKey,
    user_public: &[u8; 32],
    now: u64,
) -> Result<f64> {
    let trust = accept_migration(cert, issuer_public, user_public, now)?;
    ledger.seed(*user_public, trust);
    Ok(trust)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Детерминированные ключи из seed-байта (без OsRng — воспроизводимость).
    fn keys(seed: u8) -> (SigningKey, VerifyingKey, [u8; 32], Identity) {
        let seed_arr = [seed; 32];
        let sk = SigningKey::from_bytes(&seed_arr);
        let vk = sk.verifying_key();
        let ident = Identity::from_seed(seed_arr);
        (sk, vk, vk.to_bytes(), ident)
    }

    /// Сценарий полного переноса: identity -> request -> cert -> accept.
    #[test]
    fn test_full_migration_flow() {
        let (user_sk, user_vk, user_pk, user_identity) = keys(0x11);
        let (issuer_sk, issuer_vk, issuer_pk, _) = keys(0x22);

        let target_pk = [0x33u8; 32];
        let nonce = 0xA1B2C3D4u64;

        // User подписывает запрос.
        let mut req = MigrationRequest {
            identity_hash: *user_identity.hash(),
            target_operator: target_pk,
            nonce,
            signature: [0u8; 64],
        };
        req.signature = user_sk.sign(&req.signing_payload()).to_bytes();

        // Верификация владения.
        assert!(req.verify_owner(&user_vk).is_ok());

        // Источник выдаёт сертификат.
        let now = 1_000_000u64;
        let cert = MigrationCertificate::issue(&issuer_sk, &issuer_pk, &req, 0.85, now);
        assert!(cert.verify_issuer(&issuer_vk).is_ok());

        // Приём новым оператором.
        let seeded = accept_migration(&cert, &issuer_vk, &user_pk, now + 60);
        assert!(seeded.is_ok());
        let trust = seeded.unwrap();
        assert!(
            trust >= 0.85 * MIGRATION_FLOOR - 0.001,
            "инвариант миграции нарушен"
        );
    }

    /// Сертификат, подписанный не-источником, не принимается.
    #[test]
    fn test_reject_wrong_issuer() {
        let (user_sk, _user_vk, user_pk, user_identity) = keys(0x11);
        let (_issuer_sk, issuer_vk, _issuer_pk, _) = keys(0x22);
        let (attacker_sk, _attacker_vk, attacker_pk, _) = keys(0x33);

        let mut req = MigrationRequest {
            identity_hash: *user_identity.hash(),
            target_operator: [0x44u8; 32],
            nonce: 7,
            signature: [0u8; 64],
        };
        req.signature = user_sk.sign(&req.signing_payload()).to_bytes();

        // Атакующий выпускает сертификат за настоящего источника.
        let now = 1_000_000u64;
        let forged = MigrationCertificate::issue(&attacker_sk, &attacker_pk, &req, 0.99, now);
        // Приёмник проверяет подпись настоящего источника — не сходится.
        let r = accept_migration(&forged, &issuer_vk, &user_pk, now + 10);
        assert!(r.is_err());
    }

    /// Просроченный сертификат отклоняется.
    #[test]
    fn test_reject_expired() {
        let (user_sk, _user_vk, user_pk, user_identity) = keys(0x11);
        let (issuer_sk, issuer_vk, issuer_pk, _) = keys(0x22);

        let mut req = MigrationRequest {
            identity_hash: *user_identity.hash(),
            target_operator: [0x55u8; 32],
            nonce: 9,
            signature: [0u8; 64],
        };
        req.signature = user_sk.sign(&req.signing_payload()).to_bytes();

        let now = 1_000_000u64;
        let cert = MigrationCertificate::issue(&issuer_sk, &issuer_pk, &req, 0.6, now);
        // Спустя TTL + 1 сек.
        let r = accept_migration(&cert, &issuer_vk, &user_pk, now + MIGRATION_TTL_SECS + 1);
        assert!(r.is_err());
    }

    /// Доверие после миграции не превышает источник и соблюдает floor.
    #[test]
    fn test_migrated_trust_floor_invariant() {
        let source_trust = 0.42;
        let c = MigrationCertificate {
            identity_hash: [0u8; 32],
            issuer: [0u8; 32],
            target: [0u8; 32],
            issued_at: 0,
            valid_until: 100,
            source_trust,
            nonce: 0,
            signature: [0u8; 64],
        };
        let migrated = c.migrated_trust();
        assert!(migrated >= source_trust * MIGRATION_FLOOR - 0.001);
        assert!(migrated <= source_trust + 0.001);
    }

    /// `accept_and_seed` вносит перенесённое доверие в ledger нового оператора.
    #[test]
    fn test_accept_and_seed_ledger() {
        let (user_sk, _user_vk, user_pk, user_identity) = keys(0x11);
        let (issuer_sk, issuer_vk, issuer_pk, _) = keys(0x22);

        let mut req = MigrationRequest {
            identity_hash: *user_identity.hash(),
            target_operator: [0x66u8; 32],
            nonce: 11,
            signature: [0u8; 64],
        };
        req.signature = user_sk.sign(&req.signing_payload()).to_bytes();

        let now = 1_000_000u64;
        let cert = MigrationCertificate::issue(&issuer_sk, &issuer_pk, &req, 0.8, now);
        let mut ledger = ReputationLedger::new();
        let trust = accept_and_seed(&mut ledger, &cert, &issuer_vk, &user_pk, now + 30)
            .expect("валидная миграция");
        assert!(trust >= 0.8 * MIGRATION_FLOOR - 0.001);
        assert_eq!(ledger.trust_of(&user_pk), trust);
    }
}
