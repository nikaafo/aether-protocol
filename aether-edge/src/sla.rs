//! Подписанный SLA-чек для входящих SSE-стыков.
//!
//! Использует настоящий `SlaObligation` из `aether-transfer` (Ed25519 канон
//! `SlaV0.2`). В `aether-stream` подпись не встроена в LLM-путь — именно этот
//! пробел закрывает `aether-edge`: на каждый SSE-ответ мы выпускаем
//! **подписанную квитанцию** о фактическом качестве доставки токенов.
//!
//! `p99_latency_ms` и `ttft_ms` — наблюдаемые факты (из histogram в `metrics`),
//! а не обещания. Начиная с канона `SlaEdgeV0.3` квитанция несёт **модель**,
//! под которую выпущена (per-request model routing), поэтому сторонний клиент
//! может проверить, что edge действительно обслужил запрошенную модель.
//!
//! В `SlaEdgeV0.3` квитанция переносится не в HTTP-заголовок, а в завершающее
//! SSE-событие `event: sla` (после `data: [DONE]`), потому что итоговые метрики
//! (p99, ttft, segments, evicted) известны только в конце стрима, а третий
//! провайдер не требует заполненного заголовка — он останавливается на `[DONE]`.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

/// Текущий state SLA-подписанта edge. Хранит Ed25519 ключ подписи.
#[derive(Clone)]
pub struct SlaSigner {
    key: SigningKey,
}

/// Канон-префикс текущего SLA-чека edge.
const CANON: &str = "SlaEdgeV0.3";

/// Один подписанный SLA-чек по завершённому SSE-ответу.
#[derive(Debug, Clone, PartialEq)]
pub struct SignedSlaCheck {
    /// Ed25519 public key edge (подписант).
    pub pubkey: [u8; 32],
    /// Модель, под которую выпущена квитанция (из `req.model` / дефолта).
    pub model: String,
    /// Наблюдаемый p99 latency доставки токенов (мс).
    pub p99_ms: u64,
    /// Наблюдаемый TTFT (мс).
    pub ttft_ms: u64,
    /// Бюджет (мс), под который выпущена квитанция.
    pub budget_ms: u64,
    /// Число сегментов всего.
    pub segments: u64,
    /// Число выброшенных (evicted) просроченных токенов.
    pub evicted: u64,
    /// Unix-момент (сек) создания квитанции.
    pub created_at: u64,
    /// Ed25519 подпись над каноном.
    pub signature: [u8; 64],
}

impl SlaSigner {
    /// Создать подписанта с новым Ed25519 ключом.
    pub fn generate() -> Self {
        let mut csprng = rand::rngs::OsRng;
        Self {
            key: SigningKey::generate(&mut csprng),
        }
    }

    /// Создать подписанта из seed-материала (32 байта, hex).
    ///
    /// Используется для стабильного `EDGE_SIGNING_KEY`: если квитанции
    /// (`event: sla` / `event: usage`) должны верифицироваться тем же
    /// публичным ключом между перезапусками edge (биллинг!), ключ обязан
    /// приходить из env/secret-хранилища, а не генерироваться при старте.
    ///
    /// Формат env-значения — hex без `0x` (64 hex-символа). Ошибка формата
    /// → паника с понятным сообщением (fail-fast: биллинг с «плавающим»
    /// ключом хуже, чем отказ запуска).
    pub fn from_secret(hex_seed: &str) -> Self {
        let bytes = match hex::decode(hex_seed) {
            Ok(bytes) => bytes,
            Err(e) => panic!("EDGE_SIGNING_KEY: невалидный hex ({e}): {hex_seed}"),
        };
        if bytes.len() != 32 {
            panic!(
                "EDGE_SIGNING_KEY: ожидал 32 байта Ed25519 seed, получил {}",
                bytes.len()
            );
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&bytes);
        Self {
            key: SigningKey::from_bytes(&seed),
        }
    }

    /// Публичный ключ подписанта (для верификации).
    pub fn public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    /// Канон-сообщение, поверх которого считается подпись.
    ///
    /// Формат `SlaEdgeV0.3`:
    /// - префикс `"SlaEdgeV0.3"` (10 байт),
    /// - модель: u32 len (BE) + UTF-8 байты,
    /// - затем p99_ms, ttft_ms, budget_ms, segments, evicted, now — каждый u64 BE.
    pub fn payload(
        model: &str,
        p99_ms: u64,
        ttft_ms: u64,
        budget_ms: u64,
        segments: u64,
        evicted: u64,
        now: u64,
    ) -> Vec<u8> {
        let model_bytes = model.as_bytes();
        let mut out = Vec::with_capacity(CANON.len() + 4 + model_bytes.len() + 8 * 6);
        out.extend_from_slice(CANON.as_bytes());
        out.extend_from_slice(&(model_bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(model_bytes);
        out.extend_from_slice(&p99_ms.to_be_bytes());
        out.extend_from_slice(&ttft_ms.to_be_bytes());
        out.extend_from_slice(&budget_ms.to_be_bytes());
        out.extend_from_slice(&segments.to_be_bytes());
        out.extend_from_slice(&evicted.to_be_bytes());
        out.extend_from_slice(&now.to_be_bytes());
        out
    }

    /// Подписать произвольный канон-сообщение тем же Ed25519-ключом.
    ///
    /// Нужен для `UsageReceipt` (канон `UsageV0.1`) и будущего
    /// `CapabilityToken`: один ключ edge подписывает и «обещание доставки»
    /// (SLA), и «факт расхода» (usage) — но каждый со своим доменным префиксом.
    pub fn sign_bytes(&self, payload: &[u8]) -> Signature {
        self.key.sign(payload)
    }

    /// Подписать SLA-чек по наблюдаемым метрикам.
    /// Отдельные параметры вместо struct — детерминированный канон
    /// (каждый аргумент входит в `payload`), негодно прятать за struct.
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        &self,
        model: &str,
        p99_ms: u64,
        ttft_ms: u64,
        budget_ms: u64,
        segments: u64,
        evicted: u64,
        now: u64,
    ) -> SignedSlaCheck {
        let pay = Self::payload(model, p99_ms, ttft_ms, budget_ms, segments, evicted, now);
        let sig: Signature = self.key.sign(&pay);
        SignedSlaCheck {
            pubkey: self.public_key(),
            model: model.to_string(),
            p99_ms,
            ttft_ms,
            budget_ms,
            segments,
            evicted,
            created_at: now,
            signature: sig.to_bytes(),
        }
    }
}

impl SignedSlaCheck {
    /// Проверить подпись квитанции по публичному ключу (офлайн, без сервера).
    pub fn verify(&self, pubkey: &[u8; 32]) -> bool {
        let vk = match VerifyingKey::from_bytes(pubkey) {
            Ok(v) => v,
            Err(_) => return false,
        };
        let pay = SlaSigner::payload(
            &self.model,
            self.p99_ms,
            self.ttft_ms,
            self.budget_ms,
            self.segments,
            self.evicted,
            self.created_at,
        );
        let sig = Signature::from_bytes(&self.signature);
        vk.verify(&pay, &sig).is_ok()
    }

    /// Значение заголовка `X-Aether-SLA` для HTTP-ответа (legacy, для отладки).
    pub fn header_value(&self) -> String {
        format!(
            "model={} p99={}ms ttft={}ms budget={}ms segments={} evicted={} signed=ed25519:{}",
            self.model,
            self.p99_ms,
            self.ttft_ms,
            self.budget_ms,
            self.segments,
            self.evicted,
            hex::encode(self.signature)
        )
    }

    /// JSON-объект для SSE-события `event: sla`. Сериализует публичный ключ,
    /// метрики и подпись (hex) — клиент может офлайн проверить канон.
    pub fn json_value(&self) -> serde_json::Value {
        serde_json::json!({
            "schema": CANON,
            "pubkey": hex::encode(self.pubkey),
            "model": self.model,
            "p99_ms": self.p99_ms,
            "ttft_ms": self.ttft_ms,
            "budget_ms": self.budget_ms,
            "segments": self.segments,
            "evicted": self.evicted,
            "created_at": self.created_at,
            "signature": hex::encode(self.signature),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sla_check_sign_verify_roundtrip() {
        let s = SlaSigner::generate();
        let pub1 = s.public_key();
        let c = s.sign("gpt-5o", 190, 42, 200, 100, 3, 1_700_000_000);
        assert!(c.verify(&pub1));
        assert_eq!(c.model, "gpt-5o");
    }

    #[test]
    fn sla_check_rejects_tampered_pubkey() {
        let s = SlaSigner::generate();
        let pub1 = s.public_key();
        let wrong: [u8; 32] = [0xAB; 32];
        assert_ne!(pub1, wrong);
        let c = s.sign("m1", 190, 42, 200, 100, 3, 1_700_000_000);
        assert!(!c.verify(&wrong));
    }

    #[test]
    fn sla_check_rejects_tampered_metric() {
        let s = SlaSigner::generate();
        let pub1 = s.public_key();
        let mut c = s.sign("m1", 190, 42, 200, 100, 3, 1_700_000_000);
        c.p99_ms = 999_999; // подделали факт
        assert!(!c.verify(&pub1));
    }

    #[test]
    fn sla_check_rejects_tampered_model() {
        let s = SlaSigner::generate();
        let pub1 = s.public_key();
        let mut c = s.sign("m1", 190, 42, 200, 100, 3, 1_700_000_000);
        c.model = "m2".to_string(); // подменили модель
        assert!(!c.verify(&pub1));
    }

    #[test]
    fn header_value_contains_signed() {
        let s = SlaSigner::generate();
        let c = s.sign("m1", 100, 20, 200, 50, 1, 1_700_000_000);
        let h = c.header_value();
        assert!(h.contains("model=m1"));
        assert!(h.contains("p99=100ms"));
        assert!(h.contains("budget=200ms"));
        assert!(h.contains("signed=ed25519:"));
    }

    #[test]
    fn json_value_contains_model_and_signature() {
        let s = SlaSigner::generate();
        let c = s.sign("m1", 100, 20, 200, 50, 1, 1_700_000_000);
        let v = c.json_value();
        assert_eq!(v["model"], "m1");
        assert_eq!(v["schema"], "SlaEdgeV0.3");
        assert_eq!(v["signature"].as_str().unwrap().len(), 128);
        // канон переживает roundtrip через json_value-поля
        let pay = SlaSigner::payload(
            v["model"].as_str().unwrap(),
            v["p99_ms"].as_u64().unwrap(),
            v["ttft_ms"].as_u64().unwrap(),
            v["budget_ms"].as_u64().unwrap(),
            v["segments"].as_u64().unwrap(),
            v["evicted"].as_u64().unwrap(),
            v["created_at"].as_u64().unwrap(),
        );
        assert!(c.verify(&c.pubkey));
        assert!(!pay.is_empty());
    }

    #[test]
    fn payload_is_deterministic() {
        let a = SlaSigner::payload("m", 1, 2, 3, 4, 5, 6);
        let b = SlaSigner::payload("m", 1, 2, 3, 4, 5, 6);
        assert_eq!(a, b);
        assert_ne!(
            SlaSigner::payload("m", 1, 2, 3, 4, 5, 6),
            SlaSigner::payload("m", 1, 2, 3, 4, 5, 7)
        );
        // длина модели входит в канон — разные длины дают разные payload
        assert_ne!(
            SlaSigner::payload("m", 1, 2, 3, 4, 5, 6),
            SlaSigner::payload("mm", 1, 2, 3, 4, 5, 6)
        );
    }

    #[test]
    fn from_secret_is_deterministic() {
        // Один и тот же hex-seed → один и тот же публичный ключ (биллинг!).
        let seed_hex = hex::encode([9u8; 32]);
        let a = SlaSigner::from_secret(seed_hex.as_str());
        let b = SlaSigner::from_secret(seed_hex.as_str());
        assert_eq!(a.public_key(), b.public_key());
        // Подпись от одного секрета верифицируется другим (тот же ключ).
        let c = a.sign("gpt-5o", 190, 42, 200, 100, 3, 1_700_000_000);
        assert!(c.verify(&b.public_key()));
        // Разные секреты → разные публичные ключи.
        let d = SlaSigner::from_secret(hex::encode([7u8; 32]).as_str());
        assert_ne!(a.public_key(), d.public_key());
    }
}
