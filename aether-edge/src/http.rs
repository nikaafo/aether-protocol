//! Мини HTTP/1.1 сервер + SSE-вход для `aether-edge`.
//!
//! Стиль — как `aether-sdk/src/metrics_server.rs`: только `tokio` + `std`,
//! без тяжёлого фреймворка. Обрабатывает:
//!
//! - `POST /v1/chat/completions` — OpenAI-совместимый SSE-стрим. Каждый токен
//!   upstream прогоняется через `StreamPipeline` (deadline-budget 200 мс,
//!   partial-order, eviction просроченных), и в конце на SSE-ответ вешается
//!   `X-Aether-SLA` — подписанная (Ed25519) квитанция о фактическом качестве.
//! - `GET /metrics` — Prometheus-выгрузка (p99/TPOT/TTFT, violations).
//! - `GET /health` — живость.
//!
//! «Тихий обрыв» обрабатывается двумя таймаутами (`max_silence_first`,
//! `max_silence_between`): запрос не может бесконечно висеть без данных.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;

use crate::metrics::EdgeMetrics;
use crate::models::{ModelRegistry, ModelSpec, ProviderRoutes};
use crate::sla::{SignedSlaCheck, SlaSigner};
use crate::usage::{Usage, UsageReceipt};

/// Токен-бакет для rate-limit входящих запросов.
/// Обёрнут в `Mutex` для конкурентного доступа из accept-задач (ноль unsafe).
type EdgeRateLimiter = Mutex<aether_core::connection::RateLimiter>;

/// Максимальный размер HTTP-заголовка (защита от переполнения).
const MAX_HEADER_BYTES: usize = 16 * 1024;
/// Максимальный размер тела запроса (контекст промпта).
const MAX_BODY_BYTES: usize = 64 * 1024;

/// Прод-режим включён (`EDGE_ENV=production|prod`, регистр не важен).
///
/// В проде edge обязан стартовать только с TLS, API-ключами, rate-limit и
/// стабильными секретами — см. `EdgeConfig::validate_prod` (F0-2, fail-fast).
pub fn prod_mode() -> bool {
    is_prod_env(std::env::var("EDGE_ENV").ok().as_deref())
}

/// Разбор значения `EDGE_ENV` (выделено из `prod_mode` для тестов без мутации env).
fn is_prod_env(value: Option<&str>) -> bool {
    matches!(
        value.map(str::to_ascii_lowercase).as_deref(),
        Some("production") | Some("prod")
    )
}

/// Конфигурация edge-сервера.
#[derive(Debug, Clone)]
pub struct EdgeConfig {
    /// Бюджет latency на токен (мс) — ядро CE.
    pub budget_ms: u16,
    /// Максимальное OOO окно (partial-order).
    pub max_ooo: usize,
    /// Порог просроченных токенов для авто-отмены стрима (Б4).
    /// Значение 0 отключает auto-cancel.
    pub cancel_threshold: usize,
    /// Таймаут на первый SSE-байт от upstream (мс). Anti «тихий обрыв».
    pub max_silence_first_ms: u64,
    /// Таймаут между токенами (мс).
    pub max_silence_between_ms: u64,
    /// Bearer API-ключи клиентов (P4: auth на входящем edge).
    /// Из `EDGE_API_KEYS` — JSON-массив строк; если задан один ключ — тот же
    /// формат `["key"]`, или просто строка. Пусто → auth отключён (dev).
    pub api_keys: Vec<String>,
    /// Rate-limit: макс. запросов/сек на один ключ (P4). 0 = без лимита.
    pub rate_limit_per_sec: u64,
    /// Per-IP limit (P4: DoS-guard на уровне IP, не только API-key).
    /// 0 = выключен (dev). Burst == per_ip.
    pub rate_limit_per_ip: u64,
}

impl Default for EdgeConfig {
    fn default() -> Self {
        Self {
            budget_ms: 200,
            max_ooo: 8,
            // Anti-bufferbloat: авто-отмена после 8 просроченных токенов.
            cancel_threshold: 8,
            // Anti-HOL core: не ждём упущенного токена дольше первого байта.
            max_silence_first_ms: 10_000,
            max_silence_between_ms: 30_000,
            // Auth отключён по умолчанию (dev); включается `EDGE_API_KEYS`.
            api_keys: Vec::new(),
            // Rate-limit отключён в dev.
            rate_limit_per_sec: 0,
            // Per-IP DoS-guard выключен в dev (0).
            rate_limit_per_ip: 0,
        }
    }
}

impl EdgeConfig {
    /// Конфигурация из env (`EDGE_BUDGET_MS`, `EDGE_MAX_OOO`,
    /// `EDGE_CANCEL_THRESHOLD`, `EDGE_MAX_SILENCE_FIRST_MS`,
    /// `EDGE_MAX_SILENCE_BETWEEN_MS`, `EDGE_API_KEYS`, `EDGE_RATE_LIMIT_PER_SEC`).
    pub fn from_env() -> Self {
        let mut c = Self::default();
        if let Ok(v) = std::env::var("EDGE_BUDGET_MS") {
            if let Ok(n) = v.parse::<u16>() {
                c.budget_ms = n;
            }
        }
        if let Ok(v) = std::env::var("EDGE_MAX_OOO") {
            if let Ok(n) = v.parse::<usize>() {
                c.max_ooo = n;
            }
        }
        if let Ok(v) = std::env::var("EDGE_CANCEL_THRESHOLD") {
            if let Ok(n) = v.parse::<usize>() {
                c.cancel_threshold = n;
            }
        }
        if let Ok(v) = std::env::var("EDGE_MAX_SILENCE_FIRST_MS") {
            if let Ok(n) = v.parse::<u64>() {
                c.max_silence_first_ms = n;
            }
        }
        if let Ok(v) = std::env::var("EDGE_MAX_SILENCE_BETWEEN_MS") {
            if let Ok(n) = v.parse::<u64>() {
                c.max_silence_between_ms = n;
            }
        }
        if let Ok(v) = std::env::var("EDGE_API_KEYS") {
            // Принимаем JSON-массив `["k1","k2"]` или один ключ строкой.
            if let Ok(arr) = serde_json::from_str::<Vec<String>>(&v) {
                c.api_keys = arr;
            } else if !v.trim().is_empty() {
                c.api_keys = vec![v.trim().to_string()];
            }
        }
        if let Ok(v) = std::env::var("EDGE_RATE_LIMIT_PER_SEC") {
            if let Ok(n) = v.parse::<u64>() {
                c.rate_limit_per_sec = n;
            }
        }
        if let Ok(v) = std::env::var("EDGE_RATE_LIMIT_PER_IP") {
            if let Ok(n) = v.parse::<u64>() {
                c.rate_limit_per_ip = n;
            }
        }
        c
    }

    /// Прод-режим (`EDGE_ENV=production`) — строгие требования к конфигу.
    pub fn is_prod(&self) -> bool {
        prod_mode()
    }

    /// Проверка прод-конфигурации (fail-fast, F0-2). Возвращает **все** найденные
    /// проблемы сразу (оператор чинит их одним рестартом); пустой вектор —
    /// конфигурация безопасна. Вызывается на старте, если `prod_mode()`.
    ///
    /// `tls_present` — заданы `EDGE_TLS_CERT`/`EDGE_TLS_KEY`;
    /// `signing_key_present` — задан `EDGE_SIGNING_KEY` (стабильные квитанции);
    /// `auth_secret_present` — задан `EDGE_AUTH_SECRET` (секрет токенов).
    pub fn validate_prod(
        &self,
        tls_present: bool,
        signing_key_present: bool,
        auth_secret_present: bool,
    ) -> Vec<String> {
        let mut problems = Vec::new();
        if !tls_present {
            problems.push(
                "EDGE_TLS_CERT/EDGE_TLS_KEY обязательны: иначе трафик идёт в plaintext".to_string(),
            );
        }
        if self.api_keys.is_empty() {
            problems.push("EDGE_API_KEYS обязателен: иначе входящий auth отключён".to_string());
        }
        if self.rate_limit_per_sec == 0 {
            problems.push("EDGE_RATE_LIMIT_PER_SEC обязателен: защита от abuse".to_string());
        }
        if self.rate_limit_per_ip == 0 {
            problems.push("EDGE_RATE_LIMIT_PER_IP обязателен: DoS-guard на уровне IP".to_string());
        }
        if !signing_key_present {
            problems.push(
                "EDGE_SIGNING_KEY обязателен: иначе SLA/Usage подписаны эфемерным ключом"
                    .to_string(),
            );
        }
        if !auth_secret_present {
            problems.push(
                "EDGE_AUTH_SECRET обязателен: иначе токены подписаны dev-секретом".to_string(),
            );
        }
        problems
    }
}

/// Тело входящего `POST /v1/chat/completions` (подмножество OpenAI).
#[derive(Debug, Deserialize)]
pub struct ChatRequest {
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub messages: Vec<ChatMessage>,
    #[serde(default)]
    pub stream: Option<bool>,
}

/// Одно сообщение чата.
#[derive(Debug, Deserialize)]
pub struct ChatMessage {
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub content: String,
}

impl ChatRequest {
    /// Последнее user-сообщение как промпт.
    pub fn prompt(&self) -> String {
        self.messages
            .iter()
            .rev()
            .find(|m| m.role == "user")
            .map(|m| m.content.clone())
            .unwrap_or_default()
    }
}

/// Результат обработки одного SSE-запроса.
#[derive(Debug, Clone)]
pub struct SseResult {
    /// Модель, под которую отработал запрос (из реестра / дефолта).
    pub model: String,
    /// Собранный текст (для отладки/теста).
    pub text: String,
    /// Наблюдаемый TTFT (мс).
    pub ttft_ms: u64,
    /// Наблюдаемый p99 (мс).
    pub p99_ms: u64,
    /// Число токенов.
    pub segments: u64,
    /// Число выброшенных просроченных.
    pub evicted: u64,
    /// Флаг: был ли «тихий обрыв».
    pub silent_timeout: bool,
    /// Подписанная SLA-квитанция.
    pub sla: SignedSlaCheck,
}
/// HTTP-вход edge: `ChatRequest → upstream → SSE + SLA` (per-request model routing).
pub struct EdgeHttp {
    pub config: EdgeConfig,
    pub metrics: EdgeMetrics,
    pub signer: Arc<SlaSigner>,
    pub registry: ModelRegistry,
    /// Маршруты «провайдер → upstream/key» (P3).
    pub routes: ProviderRoutes,
    /// Rate-limit входящих POST (P4) — общий токен-бакет на весь edge.
    pub rate_limiter: Option<Arc<EdgeRateLimiter>>,
    /// Per-IP DoS-guard (P4) — отдельный токен-бакет на клиентский IP.
    pub per_ip_limiter: Option<Arc<Mutex<crate::per_ip::PerIpRateLimiter>>>,
    /// Auth-хранилище (login/register/logout/me + демо-пользователи).
    pub auth: crate::auth::AuthStore,
}

impl EdgeHttp {
    pub fn new(
        config: EdgeConfig,
        metrics: EdgeMetrics,
        signer: SlaSigner,
        registry: ModelRegistry,
    ) -> Self {
        // Rate-limit строится из config, но config сам затем мувается в Self.
        let rate_per_sec = config.rate_limit_per_sec;
        let rate_per_ip = config.rate_limit_per_ip;
        Self {
            config,
            metrics,
            signer: Arc::new(signer),
            registry,
            routes: ProviderRoutes::from_env(),
            rate_limiter: if rate_per_sec > 0 {
                // Лимит — общий на весь edge (все ключи): простой токен-бакет
                // с burst == rate (всплеск в один квант, затем устойчивый rate).
                Some(Arc::new(Mutex::new(
                    aether_core::connection::RateLimiter::new(rate_per_sec, rate_per_sec),
                )))
            } else {
                None
            },
            per_ip_limiter: if rate_per_ip > 0 {
                Some(Arc::new(Mutex::new(crate::per_ip::PerIpRateLimiter::new(
                    rate_per_ip,
                    std::time::Duration::from_secs(60),
                    std::time::Duration::from_secs(300),
                ))))
            } else {
                None
            },
            auth: {
                // Демо-пользователи (free/pro/enterprise) — только вне прода и
                // только при `EDGE_AUTH_DEMO != 0`. В проде всегда
                // `AuthStore::empty()` (F0-3): дефолтный демо-логин недопустим.
                let demo = !prod_mode()
                    && std::env::var("EDGE_AUTH_DEMO")
                        .map(|v| v != "0")
                        .unwrap_or(true);
                if demo {
                    crate::auth::AuthStore::demo()
                } else {
                    crate::auth::AuthStore::empty()
                }
            },
        }
    }

    /// Основной диспетчер: один принятый коннект, один HTTP-обмен.
    ///
    ///     /// Generic `IO` — работает и с plain `TcpStream`, и с `TlsStream` (P1).
    pub async fn handle_conn<IO>(&self, stream: &mut IO, peer: SocketAddr)
    where
        IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        // request_id для корреляции логов (structured tracing span).
        let request_id = format!("req-{:016x}", unix_now_ms());
        let span = tracing::info_span!(
            "http_request",
            %request_id,
            peer = %peer,
        );
        let _guard = span.enter();

        // P4: per-IP DoS-guard (отдельный токен-бакет на клиентский IP).
        let (method, path, headers, body) = match read_http_request(stream).await {
            Ok(v) => v,
            Err(()) => {
                let _ = write_simple(stream, "400 Bad Request", "bad request").await;
                return;
            }
        };

        // P4: per-IP DoS-guard (отдельный токен-бакет на клиентский IP).
        // Защищает даже неаутентифицированные запросы — мониторинг/health не режем.
        if let Some(limiter) = &self.per_ip_limiter {
            let allowed = {
                let mut guard = limiter.lock().await;
                guard.try_consume(peer)
            };
            if !allowed {
                self.metrics.record_silent_timeout();
                tracing::warn!(method = %method, path = %path, "per-IP rate limit exceeded");
                let _ = write_simple(
                    stream,
                    "429 Too Many Requests",
                    "rate limit exceeded (per-IP)",
                )
                .await;
                return;
            }
        }
        // P4: auth на входящем edge (если ключи заданы).
        // Health/metrics и auth-эндпоинты (/auth/*) остаются открытыми:
        // иначе фронтенд не может залогиниться/зарегистрироваться в prod,
        // а compose-healthcheck не проходит.
        if !self.config.api_keys.is_empty()
            && path != "/health"
            && path != "/metrics"
            && !path.starts_with("/auth/")
        {
            let auth_ok = headers
                .iter()
                .find(|(k, v)| {
                    k.eq_ignore_ascii_case("authorization") && {
                        let bare = v.trim();
                        bare.starts_with("Bearer ") && {
                            let key = bare.strip_prefix("Bearer ").unwrap().trim();
                            self.config.api_keys.contains(&key.to_string())
                        }
                    }
                })
                .is_some();
            if !auth_ok {
                let _ = write_simple(
                    stream,
                    "401 Unauthorized",
                    "missing or invalid bearer token",
                )
                .await;
                return;
            }
        }

        match (method.as_str(), path.as_str()) {
            ("GET", "/metrics") => {
                let body = metrics_body(&self.metrics);
                let _ = write_simple(stream, "200 OK", &body).await;
            }
            ("GET", "/health") => {
                let _ = write_simple(stream, "200 OK", "ok").await;
            }
            ("POST", "/auth/login") => {
                // Тело: {"email": "...", "password": "..."}
                let body_str = String::from_utf8_lossy(&body);
                let parsed: Option<(String, String)> =
                    serde_json::from_str::<serde_json::Value>(&body_str)
                        .ok()
                        .and_then(|v| {
                            let email = v.get("email").and_then(|x| x.as_str())?.to_string();
                            let password = v.get("password").and_then(|x| x.as_str())?.to_string();
                            Some((email, password))
                        });
                let Some((email, password)) = parsed else {
                    let _ =
                        write_json(stream, "400 Bad Request", r#"{"error":"bad request"}"#).await;
                    return;
                };
                let user = self.auth.verify(&email, &password);
                match user {
                    Ok(u) => {
                        let token = crate::auth::issue_token(&u, 86_400).unwrap_or_default(); // 24h
                        let body = serde_json::json!({
                            "token": token,
                            "user": {
                                "email": u.email,
                                "name": u.name,
                                "plan": u.plan,
                                "role": u.role,
                            }
                        });
                        let _ = write_json(stream, "200 OK", &body.to_string()).await;
                    }
                    Err(_) => {
                        let _ = write_json(
                            stream,
                            "401 Unauthorized",
                            r#"{"error":"invalid credentials"}"#,
                        )
                        .await;
                    }
                }
            }
            ("POST", "/auth/register") => {
                // Тело: {"email": ..., "password": ..., "name": ..., "plan": ...}
                let body_str = String::from_utf8_lossy(&body);
                let parsed: Option<serde_json::Value> = serde_json::from_str(&body_str).ok();
                if let Some(v) = parsed {
                    let email = v
                        .get("email")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string();
                    let password = v
                        .get("password")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string();
                    let name = v
                        .get("name")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string();
                    let plan = v
                        .get("plan")
                        .and_then(|x| x.as_str())
                        .unwrap_or("free")
                        .to_string();
                    match self.auth.register(&email, &password, &name, &plan, "user") {
                        Ok(u) => {
                            let token = crate::auth::issue_token(&u, 86_400).unwrap_or_default();
                            let body = serde_json::json!({
                                "token": token,
                                "user": {
                                    "email": u.email,
                                    "name": u.name,
                                    "plan": u.plan,
                                    "role": u.role,
                                }
                            });
                            let _ = write_json(stream, "200 OK", &body.to_string()).await;
                        }
                        Err(_) => {
                            let _ = write_json(
                                stream,
                                "409 Conflict",
                                r#"{"error":"user exists or invalid"}"#,
                            )
                            .await;
                        }
                    }
                } else {
                    let _ =
                        write_json(stream, "400 Bad Request", r#"{"error":"bad request"}"#).await;
                }
            }
            ("GET", "/auth/me") => {
                if let Some(token) = crate::auth::bearer_token(&headers) {
                    match self.auth.validate(&token) {
                        Ok(claims) => {
                            let plan = claims.plan.clone();
                            let role = claims.role.clone();
                            let body = serde_json::json!({
                                "email": claims.sub,
                                "plan": plan,
                                "role": role,
                                "authenticated": true,
                            });
                            let _ = write_json(stream, "200 OK", &body.to_string()).await;
                        }
                        Err(e) => {
                            let _ = write_json(
                                stream,
                                "401 Unauthorized",
                                &format!(r#"{{"error":"{}"}}"#, e),
                            )
                            .await;
                        }
                    }
                } else {
                    let _ = write_json(stream, "401 Unauthorized", r#"{"error":"missing token"}"#)
                        .await;
                }
            }
            ("POST", "/auth/logout") => {
                if let Some(token) = crate::auth::bearer_token(&headers) {
                    self.auth.revoke_token(&token);
                }
                let _ = write_json(stream, "200 OK", r#"{"ok":true}"#).await;
            }
            ("GET", "/v1/models") => {
                let body = models_body(&self.registry);
                let _ = write_simple(stream, "200 OK", &body).await;
            }
            ("POST", "/v1/chat/completions") => {
                // P4: rate-limit платных запросов (если задан). Метрики/health
                // не режем — мониторинг не должен ронять self-serve.
                if let Some(limiter) = &self.rate_limiter {
                    let mut guard = limiter.lock().await;
                    if !guard.try_consume() {
                        drop(guard);
                        let _ =
                            write_simple(stream, "429 Too Many Requests", "rate limit exceeded")
                                .await;
                        return;
                    }
                }
                // Разбираем тело.
                let req: ChatRequest = match serde_json::from_slice(&body) {
                    Ok(r) => r,
                    Err(e) => {
                        let _ =
                            write_simple(stream, "400 Bad Request", &format!("invalid json: {e}"))
                                .await;
                        return;
                    }
                };
                // Промпт из последнего user-сообщения.
                let prompt = req.prompt();
                if prompt.is_empty() {
                    let _ = write_simple(stream, "400 Bad Request", "no user message").await;
                    return;
                }
                // Per-request model routing: `req.model` выбирает spec; если
                // модели нет в реестре — дефолт (LLM_MODEL / EDGE_MODEL_DEFAULT).
                let spec = self.registry.resolve(req.model.as_deref());
                self.metrics.session_open();
                let result = self.run_sse(stream, &req, spec, &headers).await;
                self.metrics.session_close();
                // Записываем метрики (SSE уже отправлен наружу по-токенно).
                self.metrics.record_request_completed();
                let _ = result;
            }
            _ => {
                let _ = write_simple(stream, "404 Not Found", "not found").await;
            }
        }
        // Graceful shutdown после обработки: для TLS-стрима отправляет
        // close_notify (иначе клиент-verifier считает обрыв ошибкой), для raw
        // TCP — FIN. Ошибки игнорируем: клиент мог уже закрыть коннект.
        let _ = tokio::io::AsyncWriteExt::shutdown(stream).await;
    }

    /// Выполнить SSE-поток от upstream и прогнать через `StreamPipeline`.
    ///
    /// Пишет HTTP-заголовки сразу, затем **каждый токен наружу по мере
    /// поступления** (`data: {chunk}\n\n` + flush — Б3, без буферизации),
    /// `data: [DONE]\n\n`, и в конце `event: sla` — подписанную квитанцию
    /// `SlaEdgeV0.3` с моделью (итоговые метрики известны только в конце).
    ///
    /// Модель берётся из `req.model` (per-request routing): `spec` определяет
    /// latency-бюджет и CoS. Между токенами действует `max_silence_between_ms`
    /// — если upstream «замолчал», поток обрывается (anti «тихий обрыв»).
    /// Если pipeline накопил `cancel_threshold` просроченных — авто-отмена
    /// (Б4, anti-bufferbloat).
    pub async fn run_sse<IO>(
        &self,
        out: &mut IO,
        req: &ChatRequest,
        spec: &ModelSpec,
        headers: &[(String, String)],
    ) -> SseResult
    where
        IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let started = Instant::now();
        // Модель, под которую отработал запрос (из реестра).
        let model = spec.id.as_str();
        // Per-request budget: spec → fallback `config.budget_ms`.
        let budget_ms = spec.budget_ms.unwrap_or(self.config.budget_ms);

        // Пишем HTTP-заголовки сразу — SLA-квитанция идёт только в конце
        // SSE-стрима (сторонние клиенты останавливаются на [DONE]).
        let sse_headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\
                       Cache-Control: no-cache\r\nConnection: close\r\n\r\n"
            .to_string();
        if out.write_all(sse_headers.as_bytes()).await.is_err() {
            return self.fail_result(model, started);
        }

        let mut text = String::new();
        let mut ttft_ms: u64 = 0;
        let mut latencies: Vec<f64> = Vec::new();
        let mut n_tokens: u64 = 0;
        let mut n_evicted: u64 = 0;
        let mut silent = false;

        let mut pipe = aether_stream::StreamPipeline::new(
            Some(budget_ms),
            self.config.max_ooo,
            spec.cos().priority(),
        );
        // Б4: порог авто-отмены из конфига.
        pipe.cancel_threshold = self.config.cancel_threshold;

        // Конфигурация upstream читается один раз; `client` живёт весь
        // `run_sse`, поэтому `TokenStream` остаётся валидным на протяжении
        // по-токенного цикла ниже.
        //
        // P3: per-request model routing — если spec модели указывает явного
        // провайдера (`EDGE_PROVIDERS`) и ключ (`EDGE_MODEL_API_KEYS`), этот
        // запрос идёт к конкретному upstream; иначе — дефолтный `LLM_*`.
        let cfg = match (spec.provider.is_empty(), self.routes.get(&spec.provider)) {
            (false, Some(route)) => {
                // Явный upstream из роут-таблицы.
                let api_key: String = match self.routes.api_key(&spec.api_key_ref) {
                    Some(key) => key.to_string(),
                    None => aether_stream::LlmConfig::from_env()
                        .map(|c| c.api_key_secret.clone())
                        .unwrap_or_default(),
                };
                let default_tokens = aether_stream::LlmConfig::from_env()
                    .map(|c| c.max_tokens)
                    .unwrap_or(1024);
                let default_temp = aether_stream::LlmConfig::from_env()
                    .map(|c| c.temperature)
                    .unwrap_or(0.2);
                aether_stream::LlmConfig {
                    provider: spec.provider.clone(),
                    model: model.to_string(),
                    api_key_secret: api_key,
                    base_url: route.base_url.clone(),
                    max_tokens: default_tokens,
                    temperature: default_temp,
                }
            }
            _ => match aether_stream::LlmConfig::from_env() {
                Ok(c) => c,
                Err(_) => {
                    // Нет env-конфигурации upstream — считаем «тихим обрывом».
                    // Всё равно эмитим SLA + Usage (нулевой расход).
                    silent = true;
                    self.metrics.record_silent_timeout();
                    let sla =
                        self.signer
                            .sign(model, 0, 0, budget_ms as u64, 0, 0, unix_now_ms() / 1000);
                    let usage = Usage {
                        client: client_from_headers(headers),
                        model: model.to_string(),
                        provider: spec.provider.clone(),
                        input_tokens: 0,
                        output_tokens: 0,
                        cache_saved_tokens: 0,
                        request_id: format!("req-{:x}", unix_now_ms()),
                        created_at: unix_now_ms() / 1000,
                    };
                    let receipt = UsageReceipt::sign(&self.signer, &usage);
                    self.write_done_sla_usage(out, &sla, &receipt).await;
                    return SseResult {
                        model: model.to_string(),
                        text,
                        ttft_ms,
                        p99_ms: 0,
                        segments: 0,
                        evicted: 0,
                        silent_timeout: silent,
                        sla,
                    };
                }
            },
        };
        // Per-request model passthrough: `req.model` уже в конфиге.
        let client = aether_stream::LlmClient::new(cfg);

        // Таймаут на первый байт от upstream (anti «тихий обрыв»).
        let first = tokio::time::timeout(
            Duration::from_millis(self.config.max_silence_first_ms),
            client.open_token_stream(&req.prompt()),
        )
        .await;

        // Первый токен.
        let stream = match first {
            Err(_) => {
                silent = true;
                self.metrics.record_silent_timeout();
                None
            }
            Ok(Ok(stream)) => Some(stream),
            Ok(Err(_)) => {
                // Ошибка подключения к upstream — «тихий обрыв»: не роняем
                // клиента, эмитим нулевой SLA/Usage (см. `silent=true`).
                silent = true;
                self.metrics.record_silent_timeout();
                None
            }
        };

        // По-токенный цикл: читаем токены до конца стрима, «тихого обрыва»
        // между токенами или авто-отмены по бюджету.
        if let Some(mut stream) = stream {
            loop {
                let now = unix_now_ms();
                // Таймаут между токенами: upstream обязан прислать следующий
                // токен раньше, чем `max_silence_between_ms`.
                let next = match tokio::time::timeout(
                    Duration::from_millis(self.config.max_silence_between_ms),
                    stream.next_token(),
                )
                .await
                {
                    Ok(Ok(Some(tok))) => tok,
                    Ok(Ok(None)) => break, // [DONE] / EOF
                    Ok(Err(_)) => {
                        silent = true;
                        self.metrics.record_silent_timeout();
                        break;
                    }
                    Err(_) => {
                        // «Тихий обрыв» между токенами.
                        silent = true;
                        self.metrics.record_silent_timeout();
                        break;
                    }
                };

                // Прогнать токен через pipeline (deadline-budget).
                let out_res = pipe.chunk(next.as_bytes(), now);
                n_evicted += out_res.stale_dropped as u64;
                for seg in out_res.segments {
                    let lat = seg_deadline_latency(&seg, now);
                    self.metrics.record_token(lat, false);
                    latencies.push(lat);
                    let chunk = String::from_utf8_lossy(&seg.data).into_owned();
                    text.push_str(&chunk);

                    // Б3: каждый токен наружу сразу, без буферизации.
                    let sse = sse_data_chunk(&chunk);
                    if out.write_all(sse.as_bytes()).await.is_err() {
                        return self.fail_result(model, started);
                    }
                    let _ = out.flush().await;

                    n_tokens += 1;
                    // TTFT — момент первого токена.
                    if n_tokens == 1 {
                        ttft_ms = started.elapsed().as_millis() as u64;
                        self.metrics.record_ttft(ttft_ms as f64);
                    }
                }

                // Anti-bufferbloat: авто-отмена, если бюджет хронически
                // нарушается.
                if pipe.should_cancel() {
                    break;
                }
            }
        }

        // Б6: настоящий p99 — nearest-rank 99-я перцентиль задержек токенов.
        let p99_ms = percentile_99(&mut latencies);

        let sla = self.signer.sign(
            model,
            p99_ms,
            ttft_ms,
            budget_ms as u64,
            n_tokens,
            n_evicted,
            unix_now_ms() / 1000,
        );
        // P5: подписанный факт расхода (`event: usage`). client — 32 байта
        // из заголовка `X-Aether-Client` (или пустой для анонимного).
        let usage = Usage {
            client: client_from_headers(headers),
            model: model.to_string(),
            provider: spec.provider.clone(),
            input_tokens: (req.prompt().len() / 4) as u64, // грубая оценка
            output_tokens: n_tokens,
            cache_saved_tokens: 0,
            request_id: format!("req-{:x}", unix_now_ms()),
            created_at: unix_now_ms() / 1000,
        };
        let receipt = UsageReceipt::sign(&self.signer, &usage);
        self.write_done_sla_usage(out, &sla, &receipt).await;

        SseResult {
            model: model.to_string(),
            text,
            ttft_ms,
            p99_ms,
            segments: n_tokens,
            evicted: n_evicted,
            silent_timeout: silent,
            sla,
        }
    }

    /// SLA-квитанция для случая «всё сломалось до первого токена».
    fn fail_result(&self, model: &str, started: Instant) -> SseResult {
        let ttft_ms = started.elapsed().as_millis() as u64;
        let sla = self.signer.sign(
            model,
            0,
            ttft_ms,
            self.config.budget_ms as u64,
            0,
            0,
            unix_now_ms() / 1000,
        );
        SseResult {
            model: model.to_string(),
            text: String::new(),
            ttft_ms,
            p99_ms: 0,
            segments: 0,
            evicted: 0,
            silent_timeout: true,
            sla,
        }
    }

    /// Написать `data: [DONE]` + `event: sla` + `event: usage` с квитанциями.
    async fn write_done_sla_usage<IO>(
        &self,
        out: &mut IO,
        sla: &SignedSlaCheck,
        receipt: &UsageReceipt,
    ) where
        IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let _ = out.write_all(b"data: [DONE]\n\n").await;
        let sla_body = serde_json::to_string(&sla.json_value()).unwrap_or_default();
        let _ = out
            .write_all(format!("event: sla\ndata: {sla_body}\n\n").as_bytes())
            .await;
        let usage_body = serde_json::to_string(&receipt.json_value()).unwrap_or_default();
        let _ = out
            .write_all(format!("event: usage\ndata: {usage_body}\n\n").as_bytes())
            .await;
        let _ = out.flush().await;
    }
}
/// client-идентификатор (32 байта) из заголовка `X-Aether-Client`.
/// Если заголовок задан — SHA-256 префикс (или просто первые 32 байта);
/// иначе — нули (аноним).
fn client_from_headers(headers: &[(String, String)]) -> [u8; 32] {
    let val = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-aether-client"))
        .map(|(_, v)| v.trim())
        .unwrap_or("");
    if val.is_empty() {
        return [0u8; 32];
    }
    // Детерминированный 32-байтовый id из строки (не подпись, просто тег).
    let mut out = [0u8; 32];
    let bytes = val.as_bytes();
    for (i, b) in bytes.iter().enumerate() {
        out[i % 32] ^= *b;
    }
    out
}
/// Секунды/мс сейчас (UNIX epoch).
fn unix_now_ms() -> u64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_millis() as u64,
        Err(_) => 0,
    }
}

/// Latency доставки сегмента относительно дедлайна (мс).
/// Чем меньше осталось до дедлайна, тем «позже» доставлен токен.
fn seg_deadline_latency(seg: &aether_core::RealtimeSegment, now_ms: u64) -> f64 {
    seg.deadline_ms.saturating_sub(now_ms) as f64
}

/// Разобрать один HTTP-запрос: заголовок + тело (Content-Length).
/// Возвращает (method, path, headers, body).
async fn read_http_request<IO>(
    stream: &mut IO,
) -> Result<(String, String, Vec<(String, String)>, Vec<u8>), ()>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await.map_err(|_| ())?;
        if n == 0 {
            return Err(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(());
        }
    }
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.split("\r\n").map(|l| l.to_string());
    let request_line = lines.next().ok_or(())?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or(())?.to_string();
    let path = parts.next().ok_or(())?.to_string();
    let content_length: usize = lines
        .clone()
        .filter_map(|l| {
            let l = l.trim();
            l.strip_prefix("Content-Length:")
                .or_else(|| l.strip_prefix("content-length:"))
                .map(|v| v.trim().parse().ok())
        })
        .next()
        .flatten()
        .unwrap_or(0);
    // Заголовки как список (для Authorization / X-Aether-Client и т.п.).
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| {
            let idx = l.find(':');
            if let Some(idx) = idx {
                let k = l[..idx].trim();
                let v = l[idx + 1..].trim();
                if !k.is_empty() {
                    return Some((k.to_string(), v.to_string()));
                }
            }
            None
        })
        .collect();
    let mut body = buf[header_end..].to_vec();
    if content_length > 0 {
        while body.len() < content_length {
            let n = stream.read(&mut tmp).await.map_err(|_| ())?;
            if n == 0 {
                return Err(());
            }
            body.extend_from_slice(&tmp[..n]);
        }
        if body.len() > MAX_BODY_BYTES {
            return Err(());
        }
    }
    Ok((method, path, headers, body))
}

/// Записать простой HTTP-ответ (не-SSE).
async fn write_simple<IO>(stream: &mut IO, status: &str, body: &str) -> std::io::Result<()>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\
           X-Content-Type-Options: nosniff\r\n\
           X-Frame-Options: DENY\r\n\
           X-XSS-Protection: 1; mode=block\r\n\
           Referrer-Policy: strict-origin-when-cross-origin\r\n\
           Permissions-Policy: camera=(), microphone=(), geolocation=()\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}
/// Записать простой JSON-ответ (для /auth/*).
async fn write_json<IO>(stream: &mut IO, status: &str, body: &str) -> std::io::Result<()>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\
           X-Content-Type-Options: nosniff\r\n\
           X-Frame-Options: DENY\r\n\
           X-XSS-Protection: 1; mode=block\r\n\
           Referrer-Policy: strict-origin-when-cross-origin\r\n\
           Permissions-Policy: camera=(), microphone=(), geolocation=()\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

/// Один SSE `data:`-чанк с токеном (OpenAI-совместимое `delta.content`).
fn sse_data_chunk(chunk: &str) -> String {
    // JSON-экранирование `chunk` внутри строки через serde_json.
    let delta = serde_json::json!({
        "choices": [{
            "index": 0,
            "delta": { "content": chunk },
            "finish_reason": Option::<String>::None,
        }]
    });
    format!("data: {delta}\n\n")
}

/// Nearest-rank 99-я перцентиль вектора задержек (мс). Пустой вход → 0.
fn percentile_99(latencies: &mut [f64]) -> u64 {
    if latencies.is_empty() {
        return 0;
    }
    latencies.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let idx = ((latencies.len() as f64).ceil() * 0.99) as usize;
    let idx = idx.max(1) - 1; // nearest-rank, 1-based → 0-based
    (latencies[idx]).round() as u64
}

/// Тело `GET /v1/models` — OpenAI-совместимый список зарегистрированных моделей.
fn models_body(registry: &ModelRegistry) -> String {
    let specs = registry.list();
    let data: Vec<serde_json::Value> = specs
        .iter()
        .map(|s| {
            serde_json::json!({
                "id": s.id,
                "object": "model",
                "created": 0,
                "owned_by": "aether-edge",
            })
        })
        .collect();
    serde_json::to_string(&serde_json::json!({ "object": "list", "data": data }))
        .unwrap_or_default()
}

/// Prometheus-тело `/metrics` (текстовый формат).
pub fn metrics_body(metrics: &EdgeMetrics) -> String {
    let s = metrics.snapshot();
    let mut out = format!(
        "# HELP aether_edge_tokens_total Total tokens delivered.\n\
         # TYPE aether_edge_tokens_total counter\n\
         aether_edge_tokens_total {}\n\
         # HELP aether_edge_tokens_evicted_total Tokens evicted as stale (deadline breach).\n\
         # TYPE aether_edge_tokens_evicted_total counter\n\
         aether_edge_tokens_evicted_total {}\n\
         # HELP aether_edge_requests_total SSE requests completed.\n\
         # TYPE aether_edge_requests_total counter\n\
         aether_edge_requests_total {}\n\
         # HELP aether_edge_silent_timeouts_total Count of silent upstream timeouts.\n\
         # TYPE aether_edge_silent_timeouts_total counter\n\
         aether_edge_silent_timeouts_total {}\n\
         # HELP aether_edge_active_sessions Active SSE sessions.\n\
         # TYPE aether_edge_active_sessions gauge\n\
         aether_edge_active_sessions {}\n\
         # HELP aether_edge_uptime_seconds Process uptime.\n\
         # TYPE aether_edge_uptime_seconds gauge\n\
         aether_edge_uptime_seconds {}\n",
        s.total_tokens,
        s.total_evicted,
        s.total_requests,
        s.total_silent_timeouts,
        s.active_sessions,
        metrics.uptime_secs(),
    );

    // TTFT histogram (для histogram_quantile в алёртах).
    out.push_str("# HELP aether_edge_ttft_milliseconds Time to first token (ms).\n");
    out.push_str("# TYPE aether_edge_ttft_milliseconds histogram\n");
    for (i, &b) in s.ttft_bucket_bounds.iter().enumerate() {
        out.push_str(&format!(
            "aether_edge_ttft_milliseconds_bucket{{le=\"{b}\"}} {}\n",
            s.ttft_bucket_counts.get(i).copied().unwrap_or(0),
        ));
    }
    out.push_str(&format!(
        "aether_edge_ttft_milliseconds_bucket{{le=\"+Inf\"}} {}\n",
        s.ttft_count,
    ));
    out.push_str(&format!(
        "aether_edge_ttft_milliseconds_sum {}\n",
        s.ttft_sum,
    ));
    out.push_str(&format!(
        "aether_edge_ttft_milliseconds_count {}\n",
        s.ttft_count
    ));

    // Token latency histogram.
    out.push_str("# HELP aether_edge_token_latency_milliseconds Token delivery latency (ms).\n");
    out.push_str("# TYPE aether_edge_token_latency_milliseconds histogram\n");
    for (i, &b) in s.latency_bucket_bounds.iter().enumerate() {
        out.push_str(&format!(
            "aether_edge_token_latency_milliseconds_bucket{{le=\"{b}\"}} {}\n",
            s.latency_bucket_counts.get(i).copied().unwrap_or(0),
        ));
    }
    out.push_str(&format!(
        "aether_edge_token_latency_milliseconds_bucket{{le=\"+Inf\"}} {}\n",
        s.latency_count,
    ));
    out.push_str(&format!(
        "aether_edge_token_latency_milliseconds_sum {}\n",
        s.latency_sum,
    ));
    out.push_str(&format!(
        "aether_edge_token_latency_milliseconds_count {}\n",
        s.latency_count,
    ));

    out
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chat_request_prompt_from_last_user() {
        let req: ChatRequest = serde_json::from_str(
            r#"{
                "model": "mock",
                "messages": [
                    {"role":"system","content":"sys"},
                    {"role":"user","content":"second"}
                ]
            }"#,
        )
        .unwrap();
        assert_eq!(req.prompt(), "second");
    }

    #[test]
    fn chat_request_empty_prompt_when_no_user() {
        let req: ChatRequest =
            serde_json::from_str(r#"{"messages":[{"role":"system","content":"sys"}]}"#).unwrap();
        assert_eq!(req.prompt(), "");
    }

    #[test]
    fn config_from_env_overrides() {
        std::env::set_var("EDGE_BUDGET_MS", "150");
        let c = EdgeConfig::from_env();
        assert_eq!(c.budget_ms, 150);
        std::env::remove_var("EDGE_BUDGET_MS");
    }

    #[test]
    fn sla_signs_and_verifies_with_metrics() {
        let metrics = EdgeMetrics::new();
        let signer = SlaSigner::generate();
        let sla = signer.sign("m1", 0, 0, 200, 0, 0, 1_700_000_000);
        let pubkey = sla.pubkey;
        assert!(sla.verify(&pubkey));
        assert_eq!(sla.segments, 0);
        assert_eq!(sla.model, "m1");
        assert!(metrics.uptime_secs() < u64::MAX);
    }

    #[test]
    fn config_from_env_overrides_cancel_threshold() {
        std::env::set_var("EDGE_CANCEL_THRESHOLD", "3");
        let c = EdgeConfig::from_env();
        assert_eq!(c.cancel_threshold, 3);
        std::env::remove_var("EDGE_CANCEL_THRESHOLD");
    }

    #[test]
    fn percentile_99_nearest_rank() {
        // 100 значений 1..=100 → 99-я перцентиль = 99.
        let mut v: Vec<f64> = (1..=100).map(|x| x as f64).collect();
        assert_eq!(percentile_99(&mut v), 99);
        assert_eq!(percentile_99(&mut []), 0);
        let mut single = vec![42.0];
        assert_eq!(percentile_99(&mut single), 42);
    }

    #[test]
    fn models_body_lists_registry() {
        let specs = vec![ModelSpec {
            id: "m1".into(),
            price_per_1m_tokens_usd: 1.0,
            cos: crate::models::ModelCos::Interactive,
            budget_ms: Some(100),
            provider: String::new(),
            api_key_ref: String::new(),
        }];
        // `from_specs` сам добавит дефолт "m2" в реестр.
        let r = crate::models::ModelRegistry::from_specs(specs, "m2".into());
        let body = models_body(&r);
        assert!(body.contains("\"m1\""));
        assert!(body.contains("\"m2\""));
    }

    #[test]
    fn metrics_body_contains_key_metrics() {
        let m = EdgeMetrics::new();
        m.record_ttft(50.0);
        m.record_token(150.0, false);
        let body = metrics_body(&m);
        assert!(body.contains("aether_edge_tokens_total"));
        assert!(body.contains("aether_edge_silent_timeouts_total"));
        // histogram метрики для p99/p90 алертов.
        assert!(body.contains("aether_edge_ttft_milliseconds_bucket{le=\"50\"}"));
        assert!(body.contains("aether_edge_ttft_milliseconds_bucket{le=\"100\"}"));
        assert!(body.contains("aether_edge_token_latency_milliseconds_bucket{le=\"200\"}"));
        assert!(body.contains("aether_edge_ttft_milliseconds_sum"));
        assert!(body.contains("aether_edge_token_latency_milliseconds_count"));
    }

    #[test]
    fn prod_env_recognized() {
        assert!(is_prod_env(Some("production")));
        assert!(is_prod_env(Some("PROD")));
        assert!(!is_prod_env(Some("dev")));
        assert!(!is_prod_env(None));
    }

    #[test]
    fn prod_config_requires_tls_keys_and_limits() {
        // F0-2: dev-дефолты в проде запрещены; отдаём все проблемы сразу.
        let problems = EdgeConfig::default().validate_prod(false, false, false);
        assert_eq!(problems.len(), 6, "проблемы: {problems:?}");

        let secure = EdgeConfig {
            api_keys: vec!["sk-edge".into()],
            rate_limit_per_sec: 10,
            rate_limit_per_ip: 20,
            ..EdgeConfig::default()
        };
        assert!(
            secure.validate_prod(true, true, true).is_empty(),
            "безопасный конфиг не даёт проблем"
        );
    }
}
