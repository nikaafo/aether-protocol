//! Метринг потребления LLM-запросов: `UsageReceipt` — подписанный факт расхода.
//!
//! Закрывает дыру 3 из `spec/aether-edge-v0.1.md` (§6): `SlaObligation` — это
//! подписанное **обещание доставки**, а `ModelSpec.price_per_1m_tokens_usd` —
//! цена модели. Но нет подписанного **факта потребления** (input/output токенов,
//! сэкономленных кэшем) — того, на чём строится инвойс.
//!
//! Ключевое проектное решение (см. план «Сводная поправка»):
//! - **Один крипто-ключ, разные каноны.** `UsageReceipt` подписывается тем же
//!   `SlaSigner` (Ed25519-ключ edge), но отдельным доменным префиксом
//!   `UsageV0.1`. Так «обещание» (SLA) и «факт» (usage) не смешиваются в одном
//!   каноне, но верифицируются одной экосистемой ключей.
//! - Клиент может проверить канон расхода без доверия к edge
//!   (`verify(pubkey)`).
//!
//! Метрики из `run_sse` уже есть (`n_tokens`, `text.len()`), но это качество
//! пути, а не счёт. Здесь мы вводим **счёт как открытый формат**.

use ed25519_dalek::{Signature, Verifier, VerifyingKey};

use crate::sla::SlaSigner;

/// Канон-префикс подписи факта расхода.
const CANON: &str = "UsageV0.1";

/// Канонический блок расхода одного запроса.
///
/// Считается на edge по канону токенизации (§6.2 спеку). Поля — «факты»:
/// они входят в `payload()` и защищены подписью от подмены.
#[derive(Debug, Clone, PartialEq)]
pub struct Usage {
    /// Открытый ключ клиента (Ed25519) или пустой, если клиент анонимен.
    pub client: [u8; 32],
    /// Модель, под которую отработал запрос (из `req.model` / дефолта).
    pub model: String,
    /// Провайдер, обслуживший запрос (id из таблицы маршрутов).
    pub provider: String,
    /// Входные токены (по канону токенизации edge; заглушка — оценка по промпту).
    pub input_tokens: u64,
    /// Выходные токены (число `data:`-чанков в SSE-ответе).
    pub output_tokens: u64,
    /// Токены, сэкономленные кэшем контекста (дельта, §5.5).
    pub cache_saved_tokens: u64,
    /// Идентификатор запроса (клиентский / edge-generated).
    pub request_id: String,
    /// Unix-момент (сек) расхода.
    pub created_at: u64,
}

/// Подписанный факт расхода (`Usage` + Ed25519 подпись edge).
#[derive(Debug, Clone, PartialEq)]
pub struct UsageReceipt {
    /// Поля расхода.
    pub usage: Usage,
    /// Ed25519 public key edge (подписант).
    pub pubkey: [u8; 32],
    /// Подпись над каноном `UsageV0.1`.
    pub signature: [u8; 64],
}

impl Usage {
    /// Канон-сообщение, поверх которого считается подпись.
    ///
    /// Формат `UsageV0.1`:
    /// - префикс `"UsageV0.1"` (9 байт),
    /// - client: 32 байта (raw Ed25519 pubkey),
    /// - model: u32 len (BE) + UTF-8 байты,
    /// - provider: u32 len (BE) + UTF-8 байты,
    /// - input_tokens, output_tokens, cache_saved_tokens, created_at — u64 BE,
    /// - request_id: u32 len (BE) + UTF-8 байты.
    pub fn payload(&self) -> Vec<u8> {
        let model_b = self.model.as_bytes();
        let provider_b = self.provider.as_bytes();
        let rid_b = self.request_id.as_bytes();
        let mut out = Vec::with_capacity(
            CANON.len()
                + self.client.len()
                + 4
                + model_b.len()
                + 4
                + provider_b.len()
                + 8 * 4
                + 4
                + rid_b.len(),
        );
        out.extend_from_slice(CANON.as_bytes());
        out.extend_from_slice(&self.client);
        out.extend_from_slice(&(model_b.len() as u32).to_be_bytes());
        out.extend_from_slice(model_b);
        out.extend_from_slice(&(provider_b.len() as u32).to_be_bytes());
        out.extend_from_slice(provider_b);
        out.extend_from_slice(&self.input_tokens.to_be_bytes());
        out.extend_from_slice(&self.output_tokens.to_be_bytes());
        out.extend_from_slice(&self.cache_saved_tokens.to_be_bytes());
        out.extend_from_slice(&self.created_at.to_be_bytes());
        out.extend_from_slice(&(rid_b.len() as u32).to_be_bytes());
        out.extend_from_slice(rid_b);
        out
    }
}

impl UsageReceipt {
    /// Подписать факт расхода тем же `SlaSigner`, что и SLA.
    ///
    /// Один ключ — одна экосистема верификации; разные каноны — чистота
    /// смыслов («обещание» vs «факт»).
    pub fn sign(signer: &SlaSigner, usage: &Usage) -> Self {
        let pay = usage.payload();
        let sig: Signature = signer.sign_bytes(&pay);
        Self {
            usage: usage.clone(),
            pubkey: signer.public_key(),
            signature: sig.to_bytes(),
        }
    }

    /// JSON-объект для SSE-события `event: usage`.
    /// Сериализует факт расхода, публичный ключ edge и подпись (hex).
    pub fn json_value(&self) -> serde_json::Value {
        serde_json::json!({
            "schema": CANON,
            "pubkey": hex::encode(self.pubkey),
            "usage": {
                "client": hex::encode(self.usage.client),
                "model": self.usage.model,
                "provider": self.usage.provider,
                "input_tokens": self.usage.input_tokens,
                "output_tokens": self.usage.output_tokens,
                "cache_saved_tokens": self.usage.cache_saved_tokens,
                "request_id": self.usage.request_id,
                "created_at": self.usage.created_at,
            },
            "signature": hex::encode(self.signature),
        })
    }

    /// Офлайн-проверка подписи по публичному ключу edge.
    pub fn verify(&self, pubkey: &[u8; 32]) -> bool {
        let vk = match VerifyingKey::from_bytes(pubkey) {
            Ok(v) => v,
            Err(_) => return false,
        };
        let sig = Signature::from_bytes(&self.signature);
        vk.verify(&self.usage.payload(), &sig).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_usage() -> Usage {
        Usage {
            client: [0xAA; 32],
            model: "m1".to_string(),
            provider: "p1".to_string(),
            input_tokens: 512,
            output_tokens: 128,
            cache_saved_tokens: 480,
            request_id: "req-001".to_string(),
            created_at: 1_700_000_000,
        }
    }

    #[test]
    fn receipt_sign_verify_roundtrip() {
        let s = SlaSigner::generate();
        let pk = s.public_key();
        let r = UsageReceipt::sign(&s, &sample_usage());
        assert!(r.verify(&pk));
        assert_eq!(r.usage.model, "m1");
        assert!(r.usage.input_tokens > 0);
    }

    #[test]
    fn receipt_rejects_tampered_tokens() {
        let s = SlaSigner::generate();
        let pk = s.public_key();
        let mut r = UsageReceipt::sign(&s, &sample_usage());
        r.usage.output_tokens = 999_999; // подделали счёт
        assert!(!r.verify(&pk));
    }

    #[test]
    fn receipt_rejects_tampered_model() {
        let s = SlaSigner::generate();
        let pk = s.public_key();
        let mut r = UsageReceipt::sign(&s, &sample_usage());
        r.usage.model = "m2".to_string();
        assert!(!r.verify(&pk));
    }

    #[test]
    fn receipt_rejects_wrong_pubkey() {
        let s = SlaSigner::generate();
        let r = UsageReceipt::sign(&s, &sample_usage());
        let wrong: [u8; 32] = [0xAB; 32];
        assert!(!r.verify(&wrong));
    }

    #[test]
    fn payload_is_deterministic() {
        let a = sample_usage().payload();
        let b = sample_usage().payload();
        assert_eq!(a, b);
        // Разные токены → разные каноны.
        let mut u = sample_usage();
        u.cache_saved_tokens = 0;
        assert_ne!(a, u.payload());
    }
}
