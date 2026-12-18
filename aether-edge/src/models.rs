//! Реестр моделей LLM для edge-гейтвея (per-request model routing).
//!
//! В боевых setup «один API-ключ, несколько моделей» (`deepseek/deepseek-v4-flash`,
//! `gpt-4o`, ...) модель в `POST /v1/chat/completions` больше не игнорируется:
//! она выбирает запись в `ModelRegistry`, а запись определяет CoS, latency-бюджет
//! и цену за 1M токенов (для будущего биллинга). `LLM_MODEL` остаётся лишь
//! дефолтной моделью, когда клиент не указал `model`.
//!
//! Конфигурация из env:
//! - `EDGE_MODELS` — JSON-массив `ModelSpec` (опционально):
//!   `[{"id":"gpt-5o","price_per_1m_tokens_usd":5,"cos":"interactive","budget_ms":200}]`
//! - `LLM_MODEL` — модель по умолчанию (если нет в `EDGE_MODELS`, добавляется
//!   как spec с ценой 0 и дефолтным budget).

use serde::{Deserialize, Serialize};

/// Класс обслуживания модели (маппится в `aether_stream::CoS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ModelCos {
    /// Дефолт для `#[serde(default)]` — интерактивный LLM-чат.
    #[default]
    Interactive,
    Agentic,
    Bulk,
}

impl ModelCos {
    /// CoS для `aether_stream::StreamPipeline` (приоритет + дефолт-бюджет).
    pub fn to_cos(self) -> aether_stream::CoS {
        match self {
            ModelCos::Interactive => aether_stream::CoS::Interactive,
            ModelCos::Agentic => aether_stream::CoS::Agentic,
            ModelCos::Bulk => aether_stream::CoS::Bulk,
        }
    }

    /// Обратный маппинг (для `UsageReceipt.provider_id`/отладки).
    pub fn from_cos(cos: aether_stream::CoS) -> Self {
        match cos {
            aether_stream::CoS::Interactive => ModelCos::Interactive,
            aether_stream::CoS::Agentic => ModelCos::Agentic,
            aether_stream::CoS::Bulk => ModelCos::Bulk,
        }
    }
}

/// Запись модели в реестре edge.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelSpec {
    /// Модель как её называют клиенты (в `model` запроса).
    pub id: String,
    /// Цена за 1M входных токенов, USD (для future-биллинга).
    #[serde(default)]
    pub price_per_1m_tokens_usd: f64,
    /// Класс обслуживания.
    #[serde(default)]
    pub cos: ModelCos,
    /// Latency-бюджет на токен (мс). `None` = bulk (без дедлайна).
    #[serde(default)]
    pub budget_ms: Option<u16>,
    /// Идентификатор провайдера (роут-таблица `EDGE_PROVIDERS`).
    /// Пустая строка → провайдер по умолчанию (`LLM_BASE_URL`).
    #[serde(default)]
    pub provider: String,
    /// Ссылка на API-ключ провайдера в `EDGE_MODEL_API_KEYS`.
    /// Пустая строка → `LLM_API_KEY` (дефолт).
    #[serde(default)]
    pub api_key_ref: String,
}

impl ModelSpec {
    /// Дефолт для модели из `LLM_MODEL`: Interactive, без явного бюджета
    /// (используем `EdgeConfig::budget_ms`), цена 0, провайдер по умолчанию.
    pub fn default_for(id: &str) -> Self {
        Self {
            id: id.to_string(),
            price_per_1m_tokens_usd: 0.0,
            cos: ModelCos::Interactive,
            budget_ms: None,
            provider: String::new(),
            api_key_ref: String::new(),
        }
    }

    /// CoS как `aether_stream::CoS`.
    pub fn cos(&self) -> aether_stream::CoS {
        self.cos.to_cos()
    }
}

/// Реестр моделей запроса.
#[derive(Debug, Clone, Default)]
pub struct ModelRegistry {
    /// Все записи, индексируемые по `id`.
    specs: Vec<ModelSpec>,
    /// Модель по умолчанию (из `LLM_MODEL` / `EDGE_MODEL_DEFAULT`).
    default_id: String,
}

impl ModelRegistry {
    /// Реестр из готового списка spec + id по умолчанию. Гарантирует, что
    /// дефолт присутствует (иначе добавляет пустой spec).
    pub fn from_specs(specs: Vec<ModelSpec>, default_id: String) -> Self {
        let mut specs = specs;
        if !specs.iter().any(|s| s.id == default_id) {
            specs.push(ModelSpec::default_for(&default_id));
        }
        Self { specs, default_id }
    }

    /// Реестр из env: `EDGE_MODELS` (JSON) + дефолт из `EDGE_MODEL_DEFAULT`
    /// (или `LLM_MODEL`). Если дефолта нет — `"default"`.
    pub fn from_env() -> Self {
        let mut specs = Vec::new();
        if let Ok(json) = std::env::var("EDGE_MODELS") {
            if let Ok(v) = serde_json::from_str::<Vec<ModelSpec>>(&json) {
                specs = v;
            }
        }
        let default_id = std::env::var("EDGE_MODEL_DEFAULT")
            .ok()
            .or_else(|| std::env::var("LLM_MODEL").ok())
            .unwrap_or_else(|| "default".to_string());
        Self::from_specs(specs, default_id)
    }

    /// Резолв модели запроса: если `Some(id)` и модель есть — она, иначе дефолт.
    pub fn resolve(&self, id: Option<&str>) -> &ModelSpec {
        if let Some(id) = id {
            if let Some(spec) = self.specs.iter().find(|s| s.id == id) {
                return spec;
            }
        }
        self.specs
            .iter()
            .find(|s| s.id == self.default_id)
            .unwrap_or(&self.specs[0])
    }

    /// Список моделей (для `GET /v1/models`).
    pub fn list(&self) -> &[ModelSpec] {
        &self.specs
    }

    /// id модели по умолчанию.
    pub fn default_id(&self) -> &str {
        &self.default_id
    }
}

/// Одна запись роут-таблицы провайдеров (`EDGE_PROVIDERS`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderRoute {
    /// Базы URL для `LlmConfig` (например `https://api.openai.com/v1`).
    pub base_url: String,
    /// HTTP-метод upstream (по умолчанию `chat/completions`).
    #[serde(default)]
    pub api: String,
}

/// Роут-таблица «провайдер → upstream» (P3: per-request model routing).
///
/// `aether-edge` обязан уметь направлять разные модели на разные upstream
/// (`EDGE_PROVIDERS`) и подставлять для каждой свой ключ
/// (`EDGE_MODEL_API_KEYS`). Храним config как `serde_json::Value` (объект) —
/// `std::collections::HashMap` не покрыт serde-derive, а `Value::as_object()`
/// даёт lookup без зависимости от имплементации Map.
///
/// Пока роут-таблица пуста — edge остаётся «одна модель, один upstream»
/// (дефолтные `LLM_BASE_URL`/`LLM_API_KEY`).
#[derive(Debug, Clone, Default)]
pub struct ProviderRoutes {
    /// Объект `{provider: {base_url, api}}` из `EDGE_PROVIDERS` (JSON).
    routes: serde_json::Value,
    /// Объект `{ref: "<key>"}` из `EDGE_MODEL_API_KEYS` (JSON).
    api_keys: serde_json::Value,
}

impl ProviderRoutes {
    /// Роут-таблица из env:
    /// - `EDGE_PROVIDERS` — JSON-объект `{provider: {base_url, api}}`.
    /// - `EDGE_MODEL_API_KEYS` — JSON-объект `{ref: "<ключ>"}`.
    pub fn from_env() -> Self {
        let mut routes = Self::default();
        if let Ok(json) = std::env::var("EDGE_PROVIDERS") {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&json) {
                routes.routes = v;
            }
        }
        if let Ok(json) = std::env::var("EDGE_MODEL_API_KEYS") {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&json) {
                routes.api_keys = v;
            }
        }
        routes
    }

    /// Маршрут провайдера (или None, если нет явного → дефолтный upstream).
    pub fn get(&self, provider: &str) -> Option<ProviderRoute> {
        if provider.is_empty() {
            return None;
        }
        let obj = self.routes.as_object();
        if let Some(map) = obj {
            if let Some(v) = map.get(provider) {
                // Объект `{base_url, api}`. `api` не обязателен.
                let base_url = v
                    .get("base_url")
                    .and_then(|b| b.as_str())
                    .unwrap_or("")
                    .to_string();
                let api = v
                    .get("api")
                    .and_then(|a| a.as_str())
                    .unwrap_or("")
                    .to_string();
                return Some(ProviderRoute { base_url, api });
            }
        }
        None
    }

    /// Ключ по рефу (или None → `LLM_API_KEY`).
    pub fn api_key(&self, api_key_ref: &str) -> Option<&str> {
        if api_key_ref.is_empty() {
            return None;
        }
        self.api_keys
            .as_object()
            .and_then(|map| map.get(api_key_ref))
            .and_then(|v| v.as_str())
    }

    /// Есть ли вообще роуты (эксперимент per-request routing включён).
    pub fn is_empty(&self) -> bool {
        self.routes
            .as_object()
            .map(|m| m.is_empty())
            .unwrap_or(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reg() -> ModelRegistry {
        ModelRegistry {
            specs: vec![
                ModelSpec {
                    id: "a".into(),
                    price_per_1m_tokens_usd: 1.5,
                    cos: ModelCos::Interactive,
                    budget_ms: Some(120),
                    provider: String::new(),
                    api_key_ref: String::new(),
                },
                ModelSpec {
                    id: "b".into(),
                    price_per_1m_tokens_usd: 0.2,
                    cos: ModelCos::Bulk,
                    budget_ms: None,
                    provider: String::new(),
                    api_key_ref: String::new(),
                },
            ],
            default_id: "a".into(),
        }
    }

    #[test]
    fn resolve_explicit_model_uses_spec() {
        let r = reg();
        let s = r.resolve(Some("b"));
        assert_eq!(s.id, "b");
        assert_eq!(s.cos, ModelCos::Bulk);
    }

    #[test]
    fn resolve_unknown_falls_back_to_default() {
        let r = reg();
        let s = r.resolve(Some("nope"));
        assert_eq!(s.id, "a");
    }

    #[test]
    fn resolve_none_falls_back_to_default() {
        let r = reg();
        let s = r.resolve(None);
        assert_eq!(s.id, "a");
    }

    #[test]
    fn from_env_reads_edgemodels_json() {
        std::env::set_var(
            "EDGE_MODELS",
            r#"[{"id":"m1","price_per_1m_tokens_usd":7.25,"cos":"interactive","budget_ms":150}]"#,
        );
        std::env::set_var("EDGE_MODEL_DEFAULT", "m2");
        let r = ModelRegistry::from_env();
        assert_eq!(r.resolve(None).id, "m2"); // дефолт недоступен → добавлен
        assert_eq!(r.resolve(Some("m1")).price_per_1m_tokens_usd, 7.25);
    }

    #[test]
    fn cos_mapping() {
        assert_eq!(ModelCos::Bulk.to_cos(), aether_stream::CoS::Bulk);
    }

    #[test]
    fn provider_routes_from_env_and_lookup() {
        std::env::set_var(
            "EDGE_PROVIDERS",
            r#"{"p1":{"base_url":"https://up1.example/v1","api":"chat/completions"},"p2":{"base_url":"http://localhost:9081/v1"}}"#,
        );
        std::env::set_var(
            "EDGE_MODEL_API_KEYS",
            r#"{"k1":"sk-p1-secret","k2":"sk-p2-secret"}"#,
        );
        let r = ProviderRoutes::from_env();
        assert!(!r.is_empty());
        let p1 = r.get("p1");
        assert!(p1.is_some());
        assert_eq!(p1.unwrap().base_url, "https://up1.example/v1");
        // p2 без api → дефолтная пустая строка (допустимо для http-мока).
        let p2 = r.get("p2");
        assert!(p2.is_some());
        assert_eq!(p2.unwrap().api, "");
        // api_key по рефу.
        assert_eq!(r.api_key("k1").unwrap(), "sk-p1-secret");
        // Неизвестный провайдер → None.
        assert!(r.get("nope").is_none());
        // Пустой провайдер → None (дефолтный upstream).
        assert!(r.get("").is_none());
        // Пустой реф → None (дефолтный LLM_API_KEY).
        assert!(r.api_key("").is_none());
    }

    #[test]
    fn provider_routes_empty_by_default() {
        std::env::remove_var("EDGE_PROVIDERS");
        std::env::remove_var("EDGE_MODEL_API_KEYS");
        let r = ProviderRoutes::from_env();
        // Без env-переменных — маршрутов нет (edge = одна модель/один upstream).
        assert!(r.is_empty());
        assert!(r.get("p1").is_none());
        assert!(r.api_key("k").is_none());
    }
}
