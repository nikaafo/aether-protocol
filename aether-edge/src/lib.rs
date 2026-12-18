#![forbid(unsafe_code)]
//! # Aether Edge — HTTP/SSE LLM edge gateway with realtime SLA.
//!
//! `aether-edge` — это «purpose-built» граница: открытый HTTP-вход
//! `POST /v1/chat/completions` (OpenAI-совместимый SSE), который за
//! кулисами гонит токены через **realtime-конвейер Aether** (`StreamPipeline`):
//! latency budget 200 мс, partial-order, eviction просроченных (anti-HOL),
//! auto-cancel при переустановленном бюджете.
//!
//! ## Три кирпича этого крейта
//!
//! 1. **Измеримость (с первого шага)** — `/metrics` (Prometheus) и `/health`.
//!    Без p99/TPOT/первого-токена ничего нельзя «продать как SLA».
//! 2. **Подписанный SLA-чек** — `SlaObligation` (Ed25519) из `aether-transfer`,
//!    выходящий наружу как HTTP-заголовок `X-Aether-SLA` на SSE-ответе.
//! 3. **Детекция «тихого обрыва»** — таймаут на первый байт upstream и между
//!    токенами (нельзя бесконечно «висеть»), `max_silence` конфигурируется.
//!
//! ## Почему дедлайн-эвикция, а не «ещё один retry-шлюз»
//!
//! Индустриальные шлюзы (Cloudflare AI Gateway и т.п.) делают «cargo-cult
//! retry»: при потере соединения они воскрешают запрос с нуля. Мы делаем то,
//! что WebRTC сделал для голоса (RFC 3550): **лучше пропустить просроченный
//! токен, чем держать очередь**. Внутри это `StreamPipeline` + deadline-eviction
//! из `aether-core::realtime` — уже проверенный тестами (`erasure_realtime_lossy`).
//!
//! Это и есть наш ответ на вопрос «транспортный стандарт для реального
//! времени агентов»: не «ещё один VPN», а **доказуемая доставка LLM-токенов**
//! поверх любого транспорта. (WebTransport-получатель для браузеров — цель
//! 12–18 мес, зафиксирована в ROADMAP; в этом крейте не реализуется.)

pub mod auth;
pub mod http;
pub mod metrics;
pub mod models;
pub mod per_ip;
pub mod sla;
pub mod tls;
pub mod usage;
