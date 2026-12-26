//! HTTP API for the control plane (Axum 0.7).
//!
//! Слои (снаружи внутрь): CORS → лимит тела → auth (API-ключ, tenant-scope) →
//! rate limit → хендлер. `router()` (без auth) — только для loopback: это
//! проверяет `AuthConfig::ensure_bindable` в `main`.
//!
//! Все хендлеры получают организацию из `AuthContext` (или из
//! `ActionStore::default_org_id` в loopback-демо) и передают её в store.
//! Тело запроса никогда не выбирает tenant.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, Request as AxumRequest, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware;
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::Deserialize;
use serde_json::{json, Value};
use tower_http::cors::{AllowOrigin, Any, CorsLayer};

use crate::auth::{self, AuthConfig, AuthContext, AuthMode};
use crate::model::*;
use crate::plans::{self, Capability};
use crate::receipt;
use crate::store::{ActionStore, ControlError, ControlStore};
use saas_core::notifications;
use saas_core::{self, Product};

pub struct App {
    pub store: Arc<dyn ActionStore>,
}

pub type Shared = Arc<App>;

/// Роутер без auth (dev/demo, loopback-only).
pub fn router(store: ControlStore) -> Router {
    router_with(store, AuthConfig::disabled())
}

/// Роутер с явной конфигурацией auth — этот вариант использует `main` для
/// in-memory store.
pub fn router_with(store: ControlStore, auth: AuthConfig) -> Router {
    let store = Arc::new(store);
    router_shared(store, auth)
}

/// Роутер над любым `ActionStore` (например, `PgStore`).
pub fn router_shared(store: Arc<dyn ActionStore>, auth: AuthConfig) -> Router {
    // Database-backed keys: the middleware can resolve keys created at runtime.
    let auth = auth.with_store(store.clone());
    let state: Shared = Arc::new(App { store });
    let cors = cors_layer(&auth);
    let body_limit = DefaultBodyLimit::max(auth.max_body_bytes());
    let middleware_state = auth.clone();
    Router::new()
        .route("/health", get(health))
        .route("/metrics", get(metrics))
        .route("/.well-known/jwks.json", get(jwks))
        .route("/v1/spec", get(spec))
        .route("/v1/actions", get(list_actions).post(create_action))
        .route("/v1/actions/:id", get(get_action))
        .route("/v1/actions/:id/bundle", get(action_bundle))
        .route("/v1/evidence/export", get(evidence_export))
        .route("/v1/actions/:id/journal", post(add_journal))
        .route("/v1/actions/:id/execute", post(execute))
        .route("/v1/actions/:id/human-decision", post(human_decision))
        .route("/v1/actions/:id/receipt", get(get_receipt))
        // Короткий контракт для no-code конструкторов (Zapier / Make / n8n):
        // то же решение и исполнение, но ответ — только поля для фильтра.
        .route("/v1/guard", post(guard))
        .route("/v1/guard/:id/execute", post(guard_execute))
        .route(
            "/v1/actions/:id/acceptance",
            get(list_acceptance).post(record_acceptance),
        )
        .route(
            "/v1/counterparties/:id/acceptance",
            get(counterparty_acceptance),
        )
        .route("/verify/:id", get(public_verify))
        .route("/v1/receipts/verify", post(verify_receipt))
        .route("/v1/receipts/verify/batch", post(verify_batch))
        .route("/v1/policies", get(policies).post(upsert_policy))
        .route("/v1/policies/:id", get(policy_detail))
        .route("/v1/plans", get(plans))
        .route("/v1/entitlements", get(entitlements))
        .route("/v1/billing/subscription", get(billing_subscription))
        .route("/v1/billing/invoices", get(billing_invoices))
        .route("/v1/billing/checkout", post(billing_checkout))
        .route("/v1/billing/portal", post(billing_portal))
        .route("/v1/billing/stripe/webhook", post(billing_webhook))
        .route("/v1/billing/mor/webhook", post(mor_webhook))
        .route("/v1/agents", get(agents))
        .route("/v1/incidents", get(incidents))
        .route("/v1/channels", get(channels))
        .route("/v1/usage", get(usage))
        .route("/v1/api-keys", get(list_api_keys).post(create_api_key))
        .route("/v1/api-keys/:id", delete(revoke_api_key))
        .route("/v1/keys/rotate", post(rotate_signing_key))
        .route("/v1/audit", get(list_audit))
        .route("/v1/auth/oidc/config", get(oidc_config))
        .route("/v1/auth/oidc/start", get(oidc_start))
        .route("/v1/auth/oidc/callback", get(oidc_callback))
        .route("/v1/auth/me", get(auth_me))
        .merge(crate::authzen::router())
        .with_state(state)
        .layer(middleware::from_fn_with_state(
            middleware_state,
            auth::require_api_key,
        ))
        // Настройки auth доступны хендлерам браузерного OIDC-входа.
        .layer(Extension(auth.clone()))
        .layer(cors)
        .layer(body_limit)
        // Outermost: shapes every response on the AuthZEN paths, including
        // 401/429/413 and router-level 404/405 produced before a handler runs.
        .layer(middleware::from_fn(crate::authzen::shape_response))
        .layer(middleware::from_fn(request_id))
}

/// Echo `X-Request-Id` when the client sends one, otherwise issue `req_...`.
/// Error envelopes carry their own matching id (see `ApiError`).
async fn request_id(req: AxumRequest, next: Next) -> Response {
    let incoming = req
        .headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let id = incoming.unwrap_or_else(new_request_id);
    let mut response = next.run(req).await;
    if let Ok(value) = HeaderValue::from_str(&id) {
        response
            .headers_mut()
            .entry("x-request-id")
            .or_insert(value);
    }
    response
}

/// CORS: `Any` допустим только в dev-режиме (он же loopback-only). В apikey-
/// режиме перечисляем origin явно; пустой список = CORS закрыт.
fn cors_layer(auth: &AuthConfig) -> CorsLayer {
    if auth.mode() == AuthMode::None {
        return CorsLayer::new()
            .allow_origin(Any)
            .allow_methods(Any)
            .allow_headers(Any);
    }
    let layer = CorsLayer::new()
        .allow_methods([Method::GET, Method::POST])
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE]);
    if auth.origins().is_empty() {
        layer
    } else {
        layer.allow_origin(AllowOrigin::list(auth.origins().to_vec()))
    }
}

/// Principal for a handler: organisation and role, never from the body.
#[derive(Debug, Clone)]
struct RequestContext {
    org_id: String,
    role: String,
    key_id: Option<String>,
}

impl RequestContext {
    fn resolve(auth: &Option<Extension<AuthContext>>, app: &App) -> Result<Self, ApiError> {
        if let Some(Extension(ctx)) = auth {
            return Ok(Self {
                org_id: ctx.org_id.clone(),
                role: ctx.role.clone(),
                key_id: ctx.key_id.clone(),
            });
        }
        match app.store.default_org_id() {
            Some(org_id) => Ok(Self {
                org_id,
                role: "owner".into(),
                key_id: None,
            }),
            None => Err(ControlError::Unauthorized(
                "authentication is required for this store".into(),
            )
            .into()),
        }
    }

    /// Who to blame in the audit log.
    fn actor(&self) -> String {
        match &self.key_id {
            Some(id) => format!("api_key:{id}"),
            None => format!("api_key_role:{}", self.role),
        }
    }

    fn require(&self, minimum: &str) -> Result<(), ApiError> {
        if role_rank(&self.role) >= role_rank(minimum) {
            Ok(())
        } else {
            Err(ControlError::Forbidden(format!(
                "role '{}' cannot perform an action that requires '{minimum}'",
                self.role
            ))
            .into())
        }
    }
}

/// Owner > admin > developer > viewer.
fn role_rank(role: &str) -> u8 {
    match role {
        "owner" => 4,
        "admin" => 3,
        "developer" => 2,
        "viewer" => 1,
        _ => 0,
    }
}

async fn health() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "service": "aether-control",
        "version": env!("CARGO_PKG_VERSION"),
        "spec": receipt::SPEC,
    }))
}

/// Plan capability gate. Role checks stay separate: a Free admin is still an
/// admin, but a paid capability needs a paid plan.
async fn require_capability(
    app: &Shared,
    org_id: &str,
    capability: Capability,
) -> Result<(), ApiError> {
    let plan = app.store.plan(org_id).await?;
    plans::require_capability(&plan, capability)?;
    Ok(())
}

/// Audit is best-effort: a failed audit write must not turn a successful
/// execution into a 500 after the fact. The store logs its own warning.
async fn audit(
    app: &Shared,
    ctx: &RequestContext,
    entity_type: &str,
    entity_id: &str,
    action: &str,
    payload: Value,
) {
    let entry = AuditEntry {
        org_id: ctx.org_id.clone(),
        actor: ctx.actor(),
        entity_type: entity_type.to_string(),
        entity_id: entity_id.to_string(),
        action: action.to_string(),
        payload,
    };
    if let Err(error) = app.store.record_audit(entry).await {
        tracing::warn!(%error, "audit write failed");
    }
}

async fn metrics(State(app): State<Shared>, auth: Option<Extension<AuthContext>>) -> String {
    let ctx = match RequestContext::resolve(&auth, &app) {
        Ok(ctx) => ctx,
        // Anonymous scrape: report liveness only, never another tenant's numbers.
        Err(_) => {
            return "# HELP aether_control_up Control plane liveness\n\
                    # TYPE aether_control_up gauge\n\
                    aether_control_up 1\n"
                .to_string()
        }
    };
    let usage = match app.store.usage(&ctx.org_id).await {
        Ok(usage) => usage,
        Err(_) => return String::new(),
    };
    let mut body = String::new();
    body.push_str(
        "# HELP aether_actions_total Governed actions by outcome in the current period\n",
    );
    body.push_str("# TYPE aether_actions_total counter\n");
    for (outcome, value) in [
        ("executed", usage.executed),
        ("blocked", usage.blocked),
        ("duplicated", usage.duplicated),
        ("escalated", usage.escalated),
    ] {
        body.push_str(&format!(
            "aether_actions_total{{outcome=\"{outcome}\"}} {value}\n"
        ));
    }
    body.push_str("# HELP aether_quota_limit Monthly action quota for the plan\n");
    body.push_str("# TYPE aether_quota_limit gauge\n");
    body.push_str(&format!("aether_quota_limit {}\n", usage.quota.limit));
    body.push_str("# TYPE aether_quota_used gauge\n");
    body.push_str(&format!("aether_quota_used {}\n", usage.quota.used));

    if let Ok(rows) = app.store.acceptances(&ctx.org_id).await {
        let mut opened = 0u64;
        let mut accepted = 0u64;
        let mut rejected = 0u64;
        for row in &rows {
            match row.status {
                crate::acceptance::AcceptanceStatus::Opened => opened += 1,
                crate::acceptance::AcceptanceStatus::Accepted => accepted += 1,
                crate::acceptance::AcceptanceStatus::Rejected => rejected += 1,
            }
        }
        body.push_str("# HELP aether_acceptance_total Counterparty acceptances by outcome\n");
        body.push_str("# TYPE aether_acceptance_total counter\n");
        for (status, value) in [
            ("opened", opened),
            ("accepted", accepted),
            ("rejected", rejected),
        ] {
            body.push_str(&format!(
                "aether_acceptance_total{{status=\"{status}\"}} {value}\n"
            ));
        }
        let decisions = accepted + rejected;
        let rate = if decisions > 0 {
            accepted as f64 / decisions as f64
        } else {
            0.0
        };
        body.push_str("# HELP aether_acceptance_rate Share of decisions that were accepted\n");
        body.push_str("# TYPE aether_acceptance_rate gauge\n");
        body.push_str(&format!("aether_acceptance_rate {rate}\n"));
    }
    body
}

async fn list_actions(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
    Query(filter): Query<ActionFilter>,
) -> Result<Json<Vec<GovernedAction>>, ApiError> {
    let ctx = RequestContext::resolve(&auth, &app)?;
    ctx.require("viewer")?;
    Ok(Json(app.store.list_actions(&ctx.org_id, &filter).await?))
}

async fn create_action(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
    headers: HeaderMap,
    Json(mut req): Json<CreateActionRequest>,
) -> Result<(StatusCode, Json<GovernedAction>), ApiError> {
    if req.idempotency_key.trim().is_empty() {
        return Err(ControlError::Invalid("idempotencyKey is required".into()).into());
    }
    // The header is optional, but when present it must agree with the body.
    // Two different keys for one intent is how double execution starts.
    if let Some(header_key) = headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
    {
        if header_key != req.idempotency_key {
            return Err(ControlError::Invalid(
                "Idempotency-Key header does not match idempotencyKey in the body".into(),
            )
            .into());
        }
    }
    let ctx = RequestContext::resolve(&auth, &app)?;
    ctx.require("developer")?;
    // Организация берётся из ключа. `orgId` в теле — только заявление клиента:
    // либо совпадает с ключом, либо запрос отклоняется (подделка тенанта).
    if let Some(requested) = req.org_id.as_deref() {
        if requested != ctx.org_id {
            return Err(ControlError::Forbidden(
                "orgId в теле не совпадает с организацией ключа".into(),
            )
            .into());
        }
    }
    req.org_id = Some(ctx.org_id.clone());
    let outcome = app.store.create_action(&ctx.org_id, req).await?;
    let status = if outcome.was_created() {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    let action = outcome.into_action();
    audit(
        &app,
        &ctx,
        "action",
        &action.id,
        "created",
        json!({
            "verdict": action.verdict.as_str(),
            "status": action.status.as_str(),
            "rule": action.rule.clone(),
            "replayed": status == StatusCode::OK,
        }),
    )
    .await;
    Ok((status, Json(action)))
}

async fn get_action(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
    Path(id): Path<String>,
) -> Result<Json<GovernedAction>, ApiError> {
    let ctx = RequestContext::resolve(&auth, &app)?;
    ctx.require("viewer")?;
    Ok(Json(app.store.get_action(&ctx.org_id, &id).await?))
}

async fn add_journal(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
    Path(id): Path<String>,
    Json(req): Json<JournalRequest>,
) -> Result<Json<GovernedAction>, ApiError> {
    let ctx = RequestContext::resolve(&auth, &app)?;
    ctx.require("developer")?;
    Ok(Json(app.store.append_journal(&ctx.org_id, &id, req).await?))
}

/// Короткий контракт для no-code: `POST /v1/guard` принимает то же тело, что
/// `POST /v1/actions`, но отвечает только тем, что нужно шагу-фильтру:
/// `{actionId, verdict, rule, policyVersion, status, receiptUrl}`.
async fn guard(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
    Json(req): Json<CreateActionRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let ctx = RequestContext::resolve(&auth, &app)?;
    ctx.require("developer")?;
    if req.idempotency_key.trim().is_empty() {
        return Err(ControlError::Invalid("idempotencyKey is required".into()).into());
    }
    if let Some(requested) = req.org_id.as_deref() {
        if requested != ctx.org_id {
            return Err(ControlError::Forbidden(
                "orgId в теле не совпадает с организацией ключа".into(),
            )
            .into());
        }
    }
    let mut req = req;
    req.org_id = Some(ctx.org_id.clone());
    let outcome = app.store.create_action(&ctx.org_id, req).await?;
    let status = if outcome.was_created() {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    let action = outcome.action().clone();
    let receipt_url = format!("{}/verify/{}", app_url(), action.id);
    Ok((
        status,
        Json(json!({
            "actionId": action.id,
            "verdict": action.verdict,
            "rule": action.rule,
            "policyVersion": action.policy_version,
            "status": action.status,
            "receiptUrl": receipt_url,
        })),
    ))
}

/// Короткий ответ исполнения: `{actionId, status, receiptId, digest, receiptUrl}`.
/// Внутри вызывает тот же `execute`, что и `/v1/actions/:id/execute` (аудит,
/// коннектор, чек, 409 на повтор) — второго пути исполнения нет.
async fn guard_execute(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let executed = execute(State(app), auth, Path(id)).await?;
    let action = executed.0.action.clone();
    let receipt_url = format!("{}/verify/{}", app_url(), action.id);
    Ok(Json(json!({
        "actionId": action.id,
        "status": action.status,
        "receiptId": executed.0.receipt_id,
        "digest": executed.0.digest,
        "receiptUrl": receipt_url,
    })))
}

/// `GET /v1/auth/oidc/config` — публично: включён ли браузерный вход.
async fn oidc_config(Extension(auth): Extension<AuthConfig>) -> Json<Value> {
    let enabled = auth.oidc().is_some_and(|oidc| oidc.browser_ready());
    // Путь относительно control plane: браузер склеит его со своим префиксом
    // прокси (`/control`), SSR — с прямым адресом.
    Json(json!({
        "enabled": enabled,
        "startUrl": "/v1/auth/oidc/start",
    }))
}

/// `GET /v1/auth/oidc/start` — начать authorization-code поток (PKCE S256).
async fn oidc_start(Extension(auth): Extension<AuthConfig>) -> Response {
    let Some(oidc) = auth.oidc().cloned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "OIDC is not configured" })),
        )
            .into_response();
    };
    match oidc.begin_flow().await {
        Ok(url) => Redirect::to(&url).into_response(),
        Err(error) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": error })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct OidcCallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

/// `GET /v1/auth/oidc/callback` — обмен кода, проверка id_token, редирект в кабинет.
async fn oidc_callback(
    Extension(auth): Extension<AuthConfig>,
    Query(query): Query<OidcCallbackQuery>,
) -> Response {
    if let Some(error) = query.error {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": format!("identity provider error: {error}") })),
        )
            .into_response();
    }
    let (Some(code), Some(state)) = (query.code, query.state) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "code and state are required" })),
        )
            .into_response();
    };
    let Some(oidc) = auth.oidc().cloned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "OIDC is not configured" })),
        )
            .into_response();
    };
    match oidc.finish_flow(&code, &state).await {
        Ok(token) => {
            // JWT — base64url + точки, все символы unreserved; кодировать не нужно.
            let target = format!("{}/login?token={token}", app_url());
            Redirect::to(&target).into_response()
        }
        Err(error) => (StatusCode::UNAUTHORIZED, Json(json!({ "error": error }))).into_response(),
    }
}

/// `GET /v1/auth/me` — профиль для кабинета: email/name из OIDC `id_token`
/// (если токен — id_token), роль из `AuthContext`, план из стора.
async fn auth_me(
    State(app): State<Shared>,
    auth_ctx: Option<Extension<AuthContext>>,
    Extension(auth): Extension<AuthConfig>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let ctx = RequestContext::resolve(&auth_ctx, &app)?;
    ctx.require("viewer")?;
    let token = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or("")
        .trim()
        .to_string();
    let claims = auth.oidc_profile(&token).await;
    let email = claims
        .as_ref()
        .and_then(|claims| claims.get("email"))
        .and_then(|value| value.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| format!("{}@api", ctx.org_id));
    let name = claims
        .as_ref()
        .and_then(|claims| claims.get("name"))
        .and_then(|value| value.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| format!("Aether {}", ctx.role));
    let plan = app
        .store
        .plan(&ctx.org_id)
        .await
        .unwrap_or_else(|_| "free".into());
    Ok(Json(json!({
        "email": email,
        "name": name,
        "role": ctx.role,
        "plan": plan,
    })))
}

async fn execute(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
    Path(id): Path<String>,
) -> Result<Json<ExecutedAction>, ApiError> {
    let ctx = RequestContext::resolve(&auth, &app)?;
    ctx.require("developer")?;
    let executed = app.store.execute(&ctx.org_id, &id).await?;
    audit(
        &app,
        &ctx,
        "action",
        &id,
        "executed",
        json!({
            "receiptId": executed.receipt_id.clone(),
            "digest": executed.digest.clone(),
        }),
    )
    .await;
    // Generic-webhook коннектор: только после реального исполнения. Deny и
    // duplicate сюда не доходят (`execute` вернул ошибку), shadow пропускается.
    if let Some((url, code)) = run_connector(&app, &ctx.org_id, &executed.action).await {
        let entry = JournalRequest {
            agent: "connector".into(),
            agent_index: 3,
            attempt: executed.action.journal.len() as u32 + 1,
            status: JournalStatus::Connector,
            reason: format!("POST {url} -> {code}"),
        };
        if let Err(error) = app.store.append_journal(&ctx.org_id, &id, entry).await {
            tracing::warn!(%error, "connector journal append failed");
        }
        audit(
            &app,
            &ctx,
            "action",
            &id,
            "connector",
            json!({ "url": url, "status": code }),
        )
        .await;
    }
    Ok(Json(executed))
}

/// POST действия на `policy.connector_url`. Возвращает `(url, http_status)`
/// только если коннектор настроен и вызов состоялся (сетевая ошибка = `-1`).
async fn run_connector(
    app: &Shared,
    org_id: &str,
    action: &GovernedAction,
) -> Option<(String, i64)> {
    let policy = app
        .store
        .policy_detail(org_id, &action.policy_id)
        .await
        .ok()?
        .policy;
    if policy.mode == PolicyMode::Shadow {
        return None;
    }
    let url = policy.connector_url.trim().to_string();
    if url.is_empty() {
        return None;
    }
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        tracing::warn!(%url, "connector_url must be http(s) — skipped");
        return None;
    }
    let payload = json!({
        "actionId": action.id,
        "action": action.action,
        "target": action.target,
        "amountCents": action.amount_cents,
        "orgId": org_id,
    });
    let code = post_webhook(&url, &payload).await;
    Some((url, code))
}

/// POST JSON на вебхук (блокирующий ureq внутри `spawn_blocking`). Если задан
/// `CONTROL_WEBHOOK_SECRET`, добавляет `x-aether-timestamp` и подпись
/// `x-aether-signature` = hex(HMAC-SHA256(secret, "{timestamp}.{payload}")).
async fn post_webhook(url: &str, body: &Value) -> i64 {
    let payload = serde_json::to_string(body).unwrap_or_default();
    let timestamp = chrono::Utc::now().timestamp();
    let secret = std::env::var("CONTROL_WEBHOOK_SECRET").unwrap_or_default();
    let signature = if secret.is_empty() {
        String::new()
    } else {
        webhook_signature(&secret, timestamp, &payload)
    };
    let url = url.to_string();
    tokio::task::spawn_blocking(move || {
        let mut request = ureq::post(&url)
            .set("content-type", "application/json")
            .set("x-aether-timestamp", &timestamp.to_string())
            .timeout(std::time::Duration::from_secs(10));
        if !signature.is_empty() {
            request = request.set("x-aether-signature", &signature);
        }
        match request.send_string(&payload) {
            Ok(response) => response.status() as i64,
            Err(ureq::Error::Status(code, _)) => code as i64,
            Err(_) => -1,
        }
    })
    .await
    .unwrap_or(-1)
}

fn webhook_signature(secret: &str, timestamp: i64, payload: &str) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes())
        .expect("HMAC accepts keys of any size");
    mac.update(format!("{timestamp}.{payload}").as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

async fn human_decision(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
    Path(id): Path<String>,
    Json(req): Json<HumanDecisionRequest>,
) -> Result<Json<GovernedAction>, ApiError> {
    let ctx = RequestContext::resolve(&auth, &app)?;
    ctx.require("admin")?;
    require_capability(&app, &ctx.org_id, Capability::HumanDecision).await?;
    let decision = req.decision.clone();
    let by = req.by.clone();
    let action = app.store.human_decision(&ctx.org_id, &id, req).await?;
    audit(
        &app,
        &ctx,
        "action",
        &id,
        "human_decision",
        json!({ "decision": decision, "by": by, "status": action.status.as_str() }),
    )
    .await;
    Ok(Json(action))
}

async fn get_receipt(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
    Path(id): Path<String>,
) -> Result<Json<ActionReceipt>, ApiError> {
    let ctx = RequestContext::resolve(&auth, &app)?;
    ctx.require("viewer")?;
    Ok(Json(app.store.receipt(&ctx.org_id, &id).await?))
}

// ─── Acceptance ledger + public verification ─────────────────────────────────

/// Public, unauthenticated check of an executed action: the counterparty opens
/// `/verify/:id` without an account and sees exactly what a verifier would see.
async fn public_verify(
    State(app): State<Shared>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let org = public_verify_org(app.store.default_org_id()).ok_or_else(|| {
        ControlError::Unauthorized(
            "public verification needs an organisation: set CONTROL_PUBLIC_ORG for a              single-tenant deployment, or POST the receipt to /v1/receipts/verify"
                .into(),
        )
    })?;
    let receipt = app.store.receipt(&org, &id).await?;
    let key = app.store.verifying_key();
    let verification = verification_json(&app, &receipt, key.as_ref(), true);
    let acceptance = app
        .store
        .acceptances(&org)
        .await?
        .into_iter()
        .rev()
        .find(|row| row.action_id == id);
    Ok(Json(json!({
        "actionId": id,
        "profile": receipt.spec,
        "receipt": receipt,
        "verification": verification,
        "acceptance": acceptance,
    })))
}

/// Record that a counterparty checked a packet and produced a signed
/// verification receipt (`aether-verification-receipt/0.1`).
async fn record_acceptance(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
    Path(id): Path<String>,
    Json(req): Json<crate::acceptance::RecordAcceptanceRequest>,
) -> Result<Json<Value>, ApiError> {
    let ctx = RequestContext::resolve(&auth, &app)?;
    ctx.require("developer")?;
    let receipt = app.store.receipt(&ctx.org_id, &id).await?;
    let action = app.store.get_action(&ctx.org_id, &id).await?;
    if action.status != ActionStatus::Executed {
        return Err(ControlError::NotExecutable(action.status).into());
    }

    let digest_ok = app.store.digest_ok(&receipt);
    let signature_ok = app.store.verify_receipt(&receipt).is_empty();
    let channel = req.channel.clone().unwrap_or_else(|| "web".to_string());
    let mut document = crate::acceptance::unsigned_verification_receipt(
        &receipt,
        &req.counterparty_id,
        &channel,
        digest_ok,
        signature_ok,
    );
    let signed_bytes = evidence_core::canonical_bytes_without(&document, &["signature"]);
    let (key_id, signature) = app.store.sign_bytes(&signed_bytes).ok_or_else(|| {
        ControlError::Unavailable(
            "receipt signing is disabled: cannot attest a verification".into(),
        )
    })?;
    document["signature"] = json!({
        "alg": "ed25519",
        "key_id": key_id,
        "value": signature,
    });

    let acceptance = crate::acceptance::Acceptance {
        org_id: ctx.org_id.clone(),
        action_id: id.clone(),
        counterparty_id: req.counterparty_id.clone(),
        status: req.status,
        channel,
        recorded_at: crate::receipt::now_rfc3339(),
        packet_digest: document["packet"]["digest"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        verification_receipt: document.clone(),
    };
    let saved = app.store.record_acceptance(&ctx.org_id, acceptance).await?;
    audit(
        &app,
        &ctx,
        "action",
        &id,
        "acceptance",
        json!({
            "counterpartyId": saved.counterparty_id,
            "status": saved.status.as_str(),
            "channel": saved.channel,
        }),
    )
    .await;
    Ok(Json(json!({
        "acceptance": saved,
        "verificationReceipt": document,
    })))
}

async fn list_acceptance(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let ctx = RequestContext::resolve(&auth, &app)?;
    ctx.require("viewer")?;
    let rows: Vec<_> = app
        .store
        .acceptances(&ctx.org_id)
        .await?
        .into_iter()
        .filter(|row| row.action_id == id)
        .collect();
    Ok(Json(json!({"actionId": id, "acceptances": rows})))
}

async fn counterparty_acceptance(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let ctx = RequestContext::resolve(&auth, &app)?;
    ctx.require("viewer")?;
    let rows = app.store.acceptances(&ctx.org_id).await?;
    Ok(Json(json!(crate::acceptance::stats(&id, &rows))))
}

/// Query для `/v1/receipts/verify`: `?require_signature=true`
/// (`requireSignature` тоже принимается).
#[derive(Debug, Deserialize)]
struct VerifyQuery {
    #[serde(default, alias = "requireSignature")]
    require_signature: bool,
}

/// Pick the issuer key named by the receipt's `key_id`, falling back to the
/// current signer. This is what keeps receipts from before a rotation valid.
fn key_for_receipt(app: &App, receipt: &ActionReceipt) -> Option<ed25519_dalek::VerifyingKey> {
    if let Some(key_id) = receipt
        .signature
        .as_ref()
        .map(|signature| &signature.key_id)
    {
        if let Some(info) = app
            .store
            .public_keys()
            .into_iter()
            .find(|key| &key.key_id == key_id)
        {
            if let Ok(key) = receipt::parse_public_key(&info.public_hex) {
                return Some(key);
            }
        }
    }
    app.store.verifying_key()
}

fn verification_json(
    app: &App,
    receipt: &ActionReceipt,
    key: Option<&ed25519_dalek::VerifyingKey>,
    require_signature: bool,
) -> Value {
    let mut problems = receipt::verify_with_key(receipt, key);
    if require_signature && receipt.signature.is_none() {
        problems.push("signature is required (require_signature=true)".into());
    }

    let digest_ok = app.store.digest_ok(receipt);
    let signature_ok = match (receipt.signature.as_ref(), key) {
        (None, _) => None,
        (Some(_), None) => Some(false),
        (Some(_), Some(key)) => Some(receipt::verify_signature(receipt, key).is_ok()),
    };
    let spec_ok = matches!(receipt.spec.as_str(), receipt::SPEC | receipt::SPEC_V02);

    json!({
        "specOk": spec_ok,
        "profile": receipt.spec.clone(),
        "digestOk": digest_ok,
        "signatureOk": signature_ok,
        "problems": problems,
        "valid": problems.is_empty(),
        // Совместимость с прежней формой ответа.
        "digest": digest_ok,
        "signature": {
            "present": receipt.signature.is_some(),
            "alg": receipt.signature.as_ref().map(|s| s.alg.clone()),
            "key_id": receipt.signature.as_ref().map(|s| s.key_id.clone()),
        },
        "alg": receipt.proof.as_ref().map(|p| p.alg.clone()),
        "hash": receipt.proof.as_ref().map(|p| p.hash.clone()),
    })
}

async fn verify_receipt(
    State(app): State<Shared>,
    Query(query): Query<VerifyQuery>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    let (receipt, public_key_hex) = match body.get("receipt") {
        Some(value) => {
            let receipt: ActionReceipt = serde_json::from_value(value.clone())
                .map_err(|e| ControlError::Invalid(format!("invalid receipt: {e}")))?;
            let key = body
                .get("publicKeyHex")
                .and_then(Value::as_str)
                .map(str::to_string);
            (receipt, key)
        }
        None => {
            let receipt: ActionReceipt = serde_json::from_value(body)
                .map_err(|e| ControlError::Invalid(format!("invalid receipt: {e}")))?;
            (receipt, None)
        }
    };

    let explicit = match public_key_hex.as_deref() {
        Some(hex) => Some(
            receipt::parse_public_key(hex)
                .map_err(|e| ControlError::Invalid(format!("publicKeyHex: {e}")))?,
        ),
        None => None,
    };
    let key = explicit.or_else(|| key_for_receipt(&app, &receipt));
    Ok(Json(verification_json(
        &app,
        &receipt,
        key.as_ref(),
        query.require_signature,
    )))
}

#[derive(Debug, Deserialize)]
struct VerifyBatchBody {
    receipts: Vec<ActionReceipt>,
    #[serde(default, alias = "publicKeyHex")]
    public_key_hex: Option<String>,
}

/// Public batch verification: up to 100 receipts without a key, more only for
/// a paid plan (the ``plan_required`` gate from the tariff table).
async fn verify_batch(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
    Json(body): Json<VerifyBatchBody>,
) -> Result<Json<Value>, ApiError> {
    if body.receipts.is_empty() {
        return Err(ControlError::Invalid("receipts must not be empty".into()).into());
    }
    if body.receipts.len() > 100 {
        let Some(Extension(ctx)) = &auth else {
            return Err(ControlError::Unauthorized(
                "plan_required: more than 100 receipts needs an API key and a paid plan".into(),
            )
            .into());
        };
        require_capability(&app, &ctx.org_id, Capability::BatchOver100).await?;
    }

    let explicit = match body.public_key_hex.as_deref() {
        Some(hex) => Some(
            receipt::parse_public_key(hex)
                .map_err(|e| ControlError::Invalid(format!("publicKeyHex: {e}")))?,
        ),
        None => None,
    };
    let results: Vec<Value> = body
        .receipts
        .iter()
        .map(|receipt| {
            let key = explicit.or_else(|| key_for_receipt(&app, receipt));
            verification_json(&app, receipt, key.as_ref(), false)
        })
        .collect();
    let valid = results
        .iter()
        .filter(|value| value["valid"].as_bool() == Some(true))
        .count();
    Ok(Json(json!({
        "total": results.len(),
        "valid": valid,
        "invalid": results.len() - valid,
        "results": results,
    })))
}

async fn jwks(State(app): State<Shared>) -> Json<Value> {
    let keys: Vec<Value> = app
        .store
        .public_keys()
        .into_iter()
        .filter_map(|key| {
            let raw = hex::decode(&key.public_hex).ok()?;
            Some(json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": key.key_id,
                "use": "sig",
                "alg": "EdDSA",
                "x": URL_SAFE_NO_PAD.encode(raw),
            }))
        })
        .collect();
    Json(json!({ "keys": keys }))
}

async fn spec() -> Json<Value> {
    Json(json!({
        "service": "aether-control",
        "receipt_profiles": [receipt::SPEC, receipt::SPEC_V02],
        "canonicalization": "sorted keys, no whitespace, integer numbers; digest excludes issued_at, proof, signature",
        "signature": "ed25519 over the canonical receipt minus signature; base64 wire value",
        "vectors": "spec/vectors/action-receipt (4 vectors)",
        "verification": "free forever: POST /v1/receipts/verify needs no key and no account",
        "jwks": "/.well-known/jwks.json",
    }))
}

/// Starter+ bundle: action, policy snapshot, receipt and its verification.
async fn action_bundle(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let ctx = RequestContext::resolve(&auth, &app)?;
    ctx.require("viewer")?;
    require_capability(&app, &ctx.org_id, Capability::Bundle).await?;

    let action = app.store.get_action(&ctx.org_id, &id).await?;
    let policy = app
        .store
        .policy_detail(&ctx.org_id, &action.policy_id)
        .await?;
    let receipt = if matches!(
        action.status,
        ActionStatus::Executed | ActionStatus::Recovered
    ) {
        Some(app.store.receipt(&ctx.org_id, &id).await?)
    } else {
        None
    };
    let verification = receipt.as_ref().map(|receipt| {
        let key = key_for_receipt(&app, receipt);
        verification_json(&app, receipt, key.as_ref(), false)
    });

    let mut payload = json!({
        "bundle_version": "1.0",
        "action": action,
        "policy": policy,
        "receipt": receipt,
        "verification": verification,
    });
    let canonical = evidence_core::canonical_bytes_without(&payload, &["bundle_hash"]);
    payload["bundle_hash"] = json!(format!("sha256:{}", evidence_core::sha256_hex(&canonical)));
    Ok(Json(payload))
}

/// Starter+ org-level evidence export: every action in the organisation with its
/// receipt digest, bound by one manifest hash an auditor recomputes offline.
///
/// The per-action `bundle` answers "prove this one action"; an auditor asks for the
/// whole period. The answer is this manifest: a list of actions, each with its
/// receipt digest, and one `manifest_hash` over the canonical form of the document
/// minus that hash — so a third party can recompute it without us.
async fn evidence_export(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
) -> Result<Json<Value>, ApiError> {
    let ctx = RequestContext::resolve(&auth, &app)?;
    ctx.require("viewer")?;
    require_capability(&app, &ctx.org_id, Capability::Bundle).await?;

    let actions = app
        .store
        .list_actions(&ctx.org_id, &crate::model::ActionFilter::default())
        .await?;

    let rows: Vec<Value> = actions
        .iter()
        .map(|action| {
            json!({
                "action_id": action.id,
                "status": action.status,
                "verdict": action.verdict,
                "policy_id": action.policy_id,
                "policy_version": action.policy_version,
                "receipt_sha256": action.proof,
            })
        })
        .collect();

    // An append-only chain over the listed actions: the same evidence an auditor
    // sees, chained so a rewrite is detectable. `verify_chain` recomputes it.
    let mut chain = crate::worm::WormLedger::new();
    for action in &actions {
        chain.append(
            &action.org_id,
            &action.id,
            action.proof.as_deref(),
            &action.created_at,
        );
    }
    let chain_ok = chain.verify().is_ok();

    let mut payload = json!({
        "spec": "aether-evidence-export/1",
        "org_id": ctx.org_id,
        "generated_at": chrono::Utc::now().to_rfc3339(),
        "actions": rows,
        "chain": chain.entries(),
        "chain_ok": chain_ok,
    });
    let canonical = evidence_core::canonical_bytes_without(&payload, &["manifest_hash"]);
    payload["manifest_hash"] = json!(format!("sha256:{}", evidence_core::sha256_hex(&canonical)));
    Ok(Json(payload))
}

async fn policies(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
) -> Result<Json<Vec<Policy>>, ApiError> {
    let ctx = RequestContext::resolve(&auth, &app)?;
    ctx.require("viewer")?;
    Ok(Json(app.store.policies(&ctx.org_id).await?))
}

async fn policy_detail(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
    Path(id): Path<String>,
) -> Result<Json<PolicyDetail>, ApiError> {
    let ctx = RequestContext::resolve(&auth, &app)?;
    ctx.require("viewer")?;
    Ok(Json(app.store.policy_detail(&ctx.org_id, &id).await?))
}

async fn upsert_policy(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
    Json(policy): Json<Policy>,
) -> Result<(StatusCode, Json<Policy>), ApiError> {
    let ctx = RequestContext::resolve(&auth, &app)?;
    ctx.require("admin")?;
    let existing = app.store.policies(&ctx.org_id).await?;
    let is_new = !existing.iter().any(|item| item.id == policy.id);
    let plan = app.store.plan(&ctx.org_id).await?;
    plans::require_policy_slot(&plan, existing.len() as u64, is_new)?;
    let policy = app.store.upsert_policy(&ctx.org_id, policy).await?;
    audit(
        &app,
        &ctx,
        "policy",
        &policy.id,
        "updated",
        json!({ "version": policy.version.clone(), "mode": policy.mode.as_str() }),
    )
    .await;
    Ok((StatusCode::CREATED, Json(policy)))
}

async fn agents(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
) -> Result<Json<Vec<AgentRecord>>, ApiError> {
    let ctx = RequestContext::resolve(&auth, &app)?;
    ctx.require("viewer")?;
    Ok(Json(app.store.agents(&ctx.org_id).await?))
}

async fn incidents(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
) -> Result<Json<Vec<IncidentRecord>>, ApiError> {
    let ctx = RequestContext::resolve(&auth, &app)?;
    ctx.require("viewer")?;
    Ok(Json(app.store.incidents(&ctx.org_id).await?))
}

async fn channels(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
) -> Result<Json<Vec<ChannelRecord>>, ApiError> {
    let ctx = RequestContext::resolve(&auth, &app)?;
    ctx.require("viewer")?;
    Ok(Json(app.store.channels(&ctx.org_id).await?))
}

async fn usage(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
) -> Result<Json<UsageReport>, ApiError> {
    let ctx = RequestContext::resolve(&auth, &app)?;
    ctx.require("viewer")?;
    Ok(Json(app.store.usage(&ctx.org_id).await?))
}

/// Public plan catalogue for the pricing page and signup flow.
async fn plans() -> Json<Vec<serde_json::Value>> {
    let plans = saas_core::catalog_for(Product::Aether)
        .into_iter()
        .map(|plan| {
            json!({
                "code": plan.code,
                "product": plan.product,
                "name": plan.name,
                "priceMonthlyCents": plan.price_monthly_cents,
                "includedActions": plan.included_actions,
                "maxPolicies": plan.max_policies,
                "retentionDays": plan.retention_days,
                "overageCentsPer1000Actions": plan.overage_cents_per_1000_actions,
                "features": plan.features,
                "billingModel": plan.billing_model,
                "selfServe": plan.self_serve,
                "trialDays": plan.trial_days,
            })
        })
        .collect();
    Json(plans)
}

/// What this organisation can use right now, including quota arithmetic.
async fn entitlements(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let ctx = RequestContext::resolve(&auth, &app)?;
    ctx.require("viewer")?;
    let plan = app.store.plan(&ctx.org_id).await?;
    let values = saas_core::entitlements(Product::Aether, &plan, &ctx.org_id);
    let usage = app.store.usage(&ctx.org_id).await?;
    let quota = saas_core::quota(values.limits.actions_per_month, usage.executed);
    Ok(Json(json!({
        "orgId": values.org_id,
        "product": values.product,
        "planCode": values.plan_code,
        "planName": values.plan_name,
        "billingModel": values.billing_model,
        "selfServe": values.self_serve,
        "trialDays": values.trial_days,
        "features": values.features,
        "limits": {
            "actionsPerMonth": values.limits.actions_per_month,
            "policies": values.limits.policies,
            "retentionDays": values.limits.retention_days,
            "overageCentsPer1000Actions": values.limits.overage_cents_per_1000_actions
        },
        "usage": {
            "executed": usage.executed,
            "quota": {
                "limit": quota.limit,
                "used": quota.used,
                "remaining": quota.remaining,
                "exceeded": quota.exceeded,
                "overageUnits": quota.overage_units
            }
        }
    })))
}

fn subscription_json(value: &saas_core::Subscription) -> serde_json::Value {
    json!({
        "orgId": value.org_id,
        "product": value.product,
        "planCode": value.plan_code,
        "status": value.status,
        "stripeCustomerId": value.stripe_customer_id,
        "currentPeriodEnd": value.current_period_end,
        "trialEndsAt": value.trial_ends_at,
        "updatedAt": value.updated_at
    })
}

async fn billing_subscription(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let ctx = RequestContext::resolve(&auth, &app)?;
    ctx.require("viewer")?;
    let value = app.store.subscription(&ctx.org_id).await?;
    Ok(Json(subscription_json(&value)))
}

async fn billing_invoices(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
) -> Result<Json<Vec<BillingInvoice>>, ApiError> {
    let ctx = RequestContext::resolve(&auth, &app)?;
    ctx.require("admin")?;
    Ok(Json(app.store.invoices(&ctx.org_id).await?))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CheckoutRequest {
    plan: String,
    /// Buyer country, used by `saas_core::routing::provider_for_country`: the RU
    /// region goes to YooKassa and never to a MoR, the rest go to a MoR/Stripe.
    #[serde(default)]
    country: Option<String>,
}

/// Organisation for the public receipt lookup (`GET /verify/:id`).
///
/// The in-memory demo store has a default organisation. A durable store is
/// multi-tenant and has none, so a single-tenant pilot names it with
/// `CONTROL_PUBLIC_ORG` (fallback `CONTROL_BOOTSTRAP_ORG`). Multi-tenant
/// deployments verify by posting the receipt itself to `/v1/receipts/verify`,
/// which needs no organisation at all.
fn public_verify_org(store_default: Option<String>) -> Option<String> {
    store_default
        .or_else(|| env_org("CONTROL_PUBLIC_ORG"))
        .or_else(|| env_org("CONTROL_BOOTSTRAP_ORG"))
}

fn env_org(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn app_url() -> String {
    std::env::var("CONTROL_PUBLIC_APP_URL")
        .or_else(|_| std::env::var("CONTROL_APP_URL"))
        .unwrap_or_else(|_| "http://localhost:3000".into())
        .trim_end_matches('/')
        .to_string()
}

async fn billing_checkout(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
    Json(req): Json<CheckoutRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let ctx = RequestContext::resolve(&auth, &app)?;
    ctx.require("admin")?;
    let plan = saas_core::find(Product::Aether, &req.plan)
        .ok_or_else(|| ControlError::Invalid(format!("unknown plan '{}'", req.plan)))?;
    if !plan.self_serve {
        return Err(ControlError::Invalid(
            "this plan is sales-assisted; use the pilot application".into(),
        )
        .into());
    }
    // Provider routing (docs/legal/ENTITIES.md §3): the RU region is billed through
    // YooKassa and never through a MoR/Stripe; the rest through a MoR then Stripe.
    // If the chosen provider is not wired yet the answer is a 503 — never a silent
    // fallback that would charge the wrong entity in the wrong currency.
    let providers = saas_core::routing::Providers {
        yookassa: env_org("CONTROL_YOOKASSA_SHOP_ID").is_some()
            && env_org("CONTROL_YOOKASSA_SECRET_KEY").is_some(),
        mor: env_org("CONTROL_MOR_API_KEY").is_some()
            || env_org("CONTROL_MOR_WEBHOOK_SECRET").is_some(),
        stripe: saas_core::StripeConfig::from_env("CONTROL").is_some(),
    };
    match saas_core::routing::provider_for_country(
        req.country.as_deref().unwrap_or(""),
        &providers,
    ) {
        saas_core::routing::Provider::Stripe => {}
        saas_core::routing::Provider::Yookassa => {
            return Err(ControlError::Unavailable(
                "the RU region is billed through YooKassa, which is not wired to checkout yet (never a MoR)".into(),
            )
            .into())
        }
        saas_core::routing::Provider::Mor => {
            return Err(ControlError::Unavailable(
                "the international region is billed through a Merchant of Record, which is not wired to checkout yet".into(),
            )
            .into())
        }
        saas_core::routing::Provider::None => {
            return Err(ControlError::Unavailable(
                "no payment provider is configured for your region".into(),
            )
            .into())
        }
    }
    let config = saas_core::StripeConfig::from_env("CONTROL")
        .ok_or_else(|| ControlError::Unavailable("Stripe is not configured".into()))?;
    let base = app_url();
    let success = format!("{base}/dashboard/account?checkout=success");
    let cancel = format!("{base}/dashboard/account?checkout=cancel");
    let org = ctx.org_id.clone();
    let code = plan.code.clone();
    let url =
        tokio::task::spawn_blocking(move || config.create_checkout(&org, &code, &success, &cancel))
            .await
            .map_err(|error| ControlError::Internal(error.to_string()))?
            .map_err(ControlError::Upstream)?;
    Ok(Json(json!({ "url": url, "planCode": plan.code })))
}

async fn billing_portal(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let ctx = RequestContext::resolve(&auth, &app)?;
    ctx.require("admin")?;
    let config = saas_core::StripeConfig::from_env("CONTROL")
        .ok_or_else(|| ControlError::Unavailable("Stripe is not configured".into()))?;
    let subscription = app.store.subscription(&ctx.org_id).await?;
    let customer = subscription.stripe_customer_id.ok_or_else(|| {
        ControlError::Invalid("start a checkout before opening the portal".into())
    })?;
    let return_url = format!("{}/dashboard/account", app_url());
    let url = tokio::task::spawn_blocking(move || config.create_portal(&customer, &return_url))
        .await
        .map_err(|error| ControlError::Internal(error.to_string()))?
        .map_err(ControlError::Upstream)?;
    Ok(Json(json!({ "url": url })))
}

/// Stripe webhook. Authenticated by `Stripe-Signature`, never by an API key.
async fn billing_webhook(
    State(app): State<Shared>,
    headers: axum::http::HeaderMap,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let config = saas_core::StripeConfig::from_env("CONTROL")
        .ok_or_else(|| ControlError::Unavailable("Stripe is not configured".into()))?;
    let secret = config.webhook_secret.as_deref().ok_or_else(|| {
        ControlError::Unavailable("Stripe webhook secret is not configured".into())
    })?;
    let signature = headers
        .get("stripe-signature")
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| ControlError::Invalid("missing Stripe-Signature header".into()))?;
    if !saas_core::verify_signature(secret, &body, signature) {
        return Err(ControlError::Invalid("invalid Stripe signature".into()).into());
    }
    let event = saas_core::parse_event(&body).map_err(ControlError::Invalid)?;
    let Some(change) = saas_core::subscription_change(&event) else {
        return Ok(StatusCode::OK);
    };
    let existing = app.store.subscription(&change.org_id).await?;
    let mut status = if event.event_type.contains("deleted") {
        saas_core::SubscriptionStatus::Canceled
    } else {
        saas_core::SubscriptionStatus::Active
    };
    let mut trial_ends_at = existing.trial_ends_at.clone();
    if event.event_type == "checkout.session.completed" {
        if let Some(plan) = saas_core::find(Product::Aether, &change.plan_code) {
            if plan.trial_days > 0 {
                status = saas_core::SubscriptionStatus::Trialing;
                trial_ends_at = Some(
                    (chrono::Utc::now() + chrono::Duration::days(plan.trial_days as i64))
                        .to_rfc3339(),
                );
            }
        }
    }
    let subscription = saas_core::Subscription {
        org_id: change.org_id.clone(),
        product: Product::Aether,
        plan_code: change.plan_code.clone(),
        status,
        stripe_customer_id: existing.stripe_customer_id,
        current_period_end: existing.current_period_end,
        trial_ends_at,
        updated_at: chrono::Utc::now().to_rfc3339(),
    };
    app.store
        .set_subscription(&change.org_id, subscription)
        .await?;
    if event.event_type == "invoice.payment_failed" {
        if let Some(plan) = saas_core::find(Product::Aether, &change.plan_code) {
            if let Some(to) = app.store.owner_email(&change.org_id).await? {
                let message = notifications::payment_failed(&to, &plan);
                crate::email::send(&to, &message.subject, &message.body);
            }
        }
    }
    Ok(StatusCode::OK)
}

/// Merchant-of-Record (Paddle-style) webhook. Same effect as the Stripe one: a
/// verified subscription event flips the org's plan.
///
/// The international path is sold through a **MoR** (`docs/legal/ENTITIES.md`), so
/// this is the primary billing webhook for that domain; the RU domain uses ЮKassa
/// instead. Configured with `CONTROL_MOR_WEBHOOK_SECRET`; the signature is
/// `Paddle-Signature: ts=<unix>;h1=<hex hmac-sha256>` over `<ts>:<raw body>`, and the
/// org and plan travel in `data.custom_data`.
async fn mor_webhook(
    State(app): State<Shared>,
    headers: axum::http::HeaderMap,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let secret = std::env::var("CONTROL_MOR_WEBHOOK_SECRET")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| ControlError::Unavailable("MoR webhook secret is not configured".into()))?;
    let signature = headers
        .get("paddle-signature")
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| ControlError::Invalid("missing Paddle-Signature header".into()))?;
    if !saas_core::mor::verify_signature(&secret, &body, signature) {
        return Err(ControlError::Invalid("invalid MoR signature".into()).into());
    }
    let event = saas_core::mor::parse_event(&body).map_err(ControlError::Invalid)?;
    let Some(change) = saas_core::mor::subscription_change(&event) else {
        return Ok(StatusCode::OK);
    };
    let existing = app.store.subscription(&change.org_id).await?;
    let canceled =
        event.event_type.contains("canceled") || event.event_type.contains("cancelled");
    let status = if canceled {
        saas_core::SubscriptionStatus::Canceled
    } else {
        saas_core::SubscriptionStatus::Active
    };
    let subscription = saas_core::Subscription {
        org_id: change.org_id.clone(),
        product: Product::Aether,
        plan_code: change.plan_code.clone(),
        status,
        stripe_customer_id: existing.stripe_customer_id,
        current_period_end: existing.current_period_end,
        trial_ends_at: existing.trial_ends_at,
        updated_at: chrono::Utc::now().to_rfc3339(),
    };
    app.store
        .set_subscription(&change.org_id, subscription)
        .await?;
    Ok(StatusCode::OK)
}

async fn list_api_keys(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
) -> Result<Json<Vec<ApiKeyView>>, ApiError> {
    let ctx = RequestContext::resolve(&auth, &app)?;
    ctx.require("admin")?;
    Ok(Json(app.store.list_api_keys(&ctx.org_id).await?))
}

async fn create_api_key(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
    Json(req): Json<CreateApiKeyRequest>,
) -> Result<(StatusCode, Json<CreatedApiKey>), ApiError> {
    let ctx = RequestContext::resolve(&auth, &app)?;
    ctx.require("admin")?;
    let plan = app.store.plan(&ctx.org_id).await?;
    if plans::is_free(&plan) {
        // Free includes exactly one developer/viewer key. It is enough to call
        // the API, but not to mint owners or a fleet of keys.
        if !matches!(req.role.as_str(), "developer" | "viewer") {
            return Err(ControlError::PlanRequired(
                "the Free plan includes a developer or viewer key; owner/admin keys need Growth"
                    .into(),
            )
            .into());
        }
        let active = app
            .store
            .list_api_keys(&ctx.org_id)
            .await?
            .into_iter()
            .filter(|key| key.revoked_at.is_none())
            .count();
        if active >= 1 {
            return Err(ControlError::PlanRequired(
                "the Free plan includes one API key; revoke it or upgrade to Growth".into(),
            )
            .into());
        }
    } else {
        require_capability(&app, &ctx.org_id, Capability::KeyManagement).await?;
    }
    if req.role == "owner" && ctx.role != "owner" {
        return Err(ControlError::Forbidden("only an owner can create an owner key".into()).into());
    }
    let created = app
        .store
        .create_api_key(&ctx.org_id, &req.name, &req.role, &ctx.actor())
        .await?;
    Ok((StatusCode::CREATED, Json(created)))
}

async fn revoke_api_key(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let ctx = RequestContext::resolve(&auth, &app)?;
    ctx.require("admin")?;
    let plan = app.store.plan(&ctx.org_id).await?;
    if plans::is_free(&plan) {
        let key = app
            .store
            .list_api_keys(&ctx.org_id)
            .await?
            .into_iter()
            .find(|key| key.id == id)
            .ok_or_else(|| ControlError::NotFound(id.clone()))?;
        if matches!(key.role.as_str(), "owner" | "admin") {
            return Err(ControlError::PlanRequired(
                "owner/admin keys need Growth to manage".into(),
            )
            .into());
        }
    } else {
        require_capability(&app, &ctx.org_id, Capability::KeyManagement).await?;
    }
    app.store
        .revoke_api_key(&ctx.org_id, &id, &ctx.actor())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
struct RotateKeyRequest {
    #[serde(default)]
    key_id: Option<String>,
}

async fn rotate_signing_key(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
    Json(body): Json<RotateKeyRequest>,
) -> Result<Json<PublicKeyInfo>, ApiError> {
    let ctx = RequestContext::resolve(&auth, &app)?;
    ctx.require("admin")?;
    require_capability(&app, &ctx.org_id, Capability::KeyManagement).await?;
    let info = app.store.rotate_signing_key(body.key_id.as_deref()).await?;
    audit(
        &app,
        &ctx,
        "signing_key",
        &info.key_id,
        "rotated",
        json!({ "publicKey": info.public_hex.clone() }),
    )
    .await;
    Ok(Json(info))
}

async fn list_audit(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
    Query(filter): Query<AuditFilter>,
) -> Result<Json<Vec<AuditEvent>>, ApiError> {
    let ctx = RequestContext::resolve(&auth, &app)?;
    ctx.require("admin")?;
    require_capability(&app, &ctx.org_id, Capability::Audit).await?;
    Ok(Json(app.store.list_audit(&ctx.org_id, &filter).await?))
}

/// Uniform error envelope: `{ "error": { "code", "message", "requestId" } }`.
pub struct ApiError {
    error: ControlError,
    request_id: String,
}

impl From<ControlError> for ApiError {
    fn from(error: ControlError) -> Self {
        Self {
            error,
            request_id: new_request_id(),
        }
    }
}

fn new_request_id() -> String {
    format!("req_{}", hex::encode(rand::random::<[u8; 12]>()))
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code) = match &self.error {
            ControlError::NotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
            ControlError::Invalid(_) => (StatusCode::BAD_REQUEST, "invalid_request"),
            ControlError::Unauthorized(_) => (StatusCode::UNAUTHORIZED, "unauthorized"),
            ControlError::Forbidden(_) => (StatusCode::FORBIDDEN, "forbidden"),
            ControlError::Conflict { .. }
            | ControlError::NotExecutable(_)
            | ControlError::NotPending
            | ControlError::NoReceipt => (StatusCode::CONFLICT, "conflict"),
            ControlError::QuotaExceeded(_) => (StatusCode::PAYMENT_REQUIRED, "quota_exceeded"),
            ControlError::PlanRequired(_) => (StatusCode::FORBIDDEN, "plan_required"),
            ControlError::Unavailable(_) => (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
            ControlError::Upstream(_) => (StatusCode::BAD_GATEWAY, "upstream_error"),
            ControlError::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal"),
        };
        let mut error = json!({
            "code": code,
            "message": self.error.to_string(),
            "requestId": self.request_id,
        });
        if let ControlError::Conflict {
            original_action_id: Some(original),
            ..
        } = &self.error
        {
            error["originalActionId"] = json!(original);
        }
        let body = json!({ "error": error });
        let mut response = (status, Json(body)).into_response();
        if let Ok(value) = axum::http::HeaderValue::from_str(&self.request_id) {
            response.headers_mut().insert("x-request-id", value);
        }
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ActionStatus, Verdict};
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn json_body(value: Value) -> Body {
        Body::from(value.to_string())
    }

    async fn read<T: serde::de::DeserializeOwned>(response: Response) -> T {
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).expect("json response")
    }

    #[tokio::test]
    async fn health_and_seeded_actions() {
        let app = router(ControlStore::demo());
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let res = app
            .oneshot(
                Request::builder()
                    .uri("/v1/actions")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let actions: Vec<GovernedAction> = read(res).await;
        assert_eq!(actions.len(), 8);
    }

    /// Маршрут — такое же решение, как само действие: он проходит политику и
    /// попадает в receipt (`ext.routing`), включая причину «почему именно туда».
    #[tokio::test]
    async fn routed_action_records_the_route_in_the_receipt() {
        let app = router(ControlStore::demo());
        let body = json!({
            "agent": "refund-agent",
            "workflow": "Refunds & credits",
            "action": "issue_credit",
            "target": "order-1200",
            "amountCents": 12000,
            "effect": "irreversible",
            "basis": ["ticket:TCK-1200"],
            "idempotencyKey": "idem-routed-1200",
            "route": {
                "model": "gpt-5o-mini",
                "provider": "azure",
                "cos": "interactive",
                "budgetMs": 200,
                "cost1mCents": 150
            }
        });
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/actions")
                    .header("content-type", "application/json")
                    .body(json_body(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let action: GovernedAction = read(res).await;
        assert_eq!(action.verdict, Verdict::Allow);
        assert!(action.route_rule.is_some(), "route reason must be recorded");

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/v1/actions/{}/execute", action.id))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let res = app
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/actions/{}/receipt", action.id))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let receipt: ActionReceipt = read(res).await;
        assert!(receipt::verify(&receipt), "receipt must verify");
        let routing = receipt
            .ext
            .as_ref()
            .and_then(|ext| ext.get("routing"))
            .expect("ext.routing");
        assert_eq!(routing["model"], "gpt-5o-mini");
        assert_eq!(routing["cost_1m_cents"], 150);
    }

    #[tokio::test]
    async fn forbidden_model_is_denied_before_the_money_check() {
        let app = router(ControlStore::demo());
        let body = json!({
            "agent": "refund-agent",
            "workflow": "Refunds & credits",
            "action": "issue_credit",
            "target": "order-1201",
            "amountCents": 100,
            "effect": "reversible",
            "basis": ["ticket:TCK-1201"],
            "idempotencyKey": "idem-routed-1201",
            "route": { "model": "gpt-4o", "budgetMs": 100, "cost1mCents": 10 }
        });
        let res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/actions")
                    .header("content-type", "application/json")
                    .body(json_body(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        let action: GovernedAction = read(res).await;
        assert_eq!(action.verdict, Verdict::Deny);
        assert!(action.rule.contains("is not allowed by"), "{}", action.rule);
    }

    #[tokio::test]
    async fn create_execute_and_verify_receipt() {
        let app = router(ControlStore::demo());
        let body = json!({
            "agent": "refund-agent",
            "workflow": "Refunds & credits",
            "action": "issue_credit",
            "target": "order-999",
            "amountCents": 42000,
            "effect": "irreversible",
            "basis": ["ticket:TCK-9999"],
            "idempotencyKey": "key-test-999"
        });
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/actions")
                    .header("content-type", "application/json")
                    .body(json_body(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let action: GovernedAction = read(res).await;
        assert_eq!(action.verdict, Verdict::Allow);
        assert_eq!(action.status, ActionStatus::Approved);

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/v1/actions/{}/execute", action.id))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let executed: ExecutedAction = read(res).await;
        assert_eq!(executed.action.status, ActionStatus::Executed);
        assert!(executed.action.proof.is_some());
        assert!(executed.receipt_id.starts_with("rcpt_"));
        assert_eq!(
            executed.digest,
            executed.action.proof.clone().unwrap_or_default()
        );

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/actions/{}/receipt", action.id))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let receipt: ActionReceipt = read(res).await;
        assert!(receipt::verify(&receipt));

        let res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/receipts/verify")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_string(&receipt).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let value: Value = read(res).await;
        assert_eq!(value["valid"], true);
    }

    #[tokio::test]
    async fn duplicate_key_replays_the_original() {
        let app = router(ControlStore::demo());
        let body = json!({
            "agent": "refund-agent",
            "workflow": "Refunds & credits",
            "action": "issue_credit",
            "target": "order-778",
            "amountCents": 42000,
            "effect": "irreversible",
            "idempotencyKey": "key-credit-778"
        });
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/actions")
                    .header("content-type", "application/json")
                    .body(json_body(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK, "same key and intent replays");
        let action: GovernedAction = read(res).await;
        assert_eq!(action.id, "act-1042");
        assert_eq!(action.status, ActionStatus::Executed);

        // Same key with a different intent is a client error, not a new action.
        let res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/actions")
                    .header("content-type", "application/json")
                    .body(json_body(json!({
                        "agent": "refund-agent",
                        "workflow": "Refunds & credits",
                        "action": "issue_credit",
                        "target": "order-OTHER",
                        "amountCents": 42000,
                        "effect": "irreversible",
                        "idempotencyKey": "key-credit-778"
                    })))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CONFLICT);
        let value: Value = read(res).await;
        assert_eq!(value["error"]["originalActionId"], "act-1042");
    }

    // ─── Auth: control plane не должен быть анонимным ────────────────────────

    const KEY: &str = "sk-control-test-0123456789";
    const OTHER_KEY: &str = "sk-control-northwind-9876543210";

    fn authed_app() -> Router {
        router_with(
            ControlStore::demo(),
            AuthConfig::api_key("org_acme", KEY).with_key("org_northwind", OTHER_KEY),
        )
    }

    fn get_with_key(uri: &str, key: Option<&str>) -> Request<Body> {
        let mut builder = Request::builder().uri(uri);
        if let Some(key) = key {
            builder = builder.header("authorization", format!("Bearer {key}"));
        }
        builder.body(Body::empty()).unwrap()
    }

    fn post_with_key(uri: &str, key: Option<&str>, body: Value) -> Request<Body> {
        let mut builder = Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json");
        if let Some(key) = key {
            builder = builder.header("authorization", format!("Bearer {key}"));
        }
        builder.body(json_body(body)).unwrap()
    }

    #[tokio::test]
    async fn anonymous_requests_are_rejected_when_auth_is_enabled() {
        let app = authed_app();

        let res = app
            .clone()
            .oneshot(get_with_key("/v1/actions", None))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        let res = app
            .clone()
            .oneshot(get_with_key("/v1/actions", Some("sk-control-wrong-0000")))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // Главный инвариант: без ключа действие нельзя ни объявить, ни исполнить.
        let res = app
            .clone()
            .oneshot(post_with_key(
                "/v1/actions",
                None,
                json!({
                    "agent": "refund-agent",
                    "workflow": "Refunds & credits",
                    "action": "issue_credit",
                    "target": "order-auth-1",
                    "amountCents": 42000,
                    "effect": "irreversible",
                    "idempotencyKey": "key-auth-1"
                }),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        let res = app
            .oneshot(get_with_key("/v1/actions", Some(KEY)))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn health_is_public_with_auth_enabled() {
        let res = authed_app()
            .oneshot(get_with_key("/health", None))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn org_id_comes_from_the_key_not_the_body() {
        let app = authed_app();

        // Чужой orgId в теле = подделка тенанта → 403.
        let res = app
            .clone()
            .oneshot(post_with_key(
                "/v1/actions",
                Some(KEY),
                json!({
                    "agent": "refund-agent",
                    "workflow": "Refunds & credits",
                    "action": "issue_credit",
                    "target": "order-auth-2",
                    "amountCents": 1000,
                    "effect": "reversible",
                    "idempotencyKey": "key-auth-2",
                    "orgId": "org_northwind"
                }),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // Без orgId организация подставляется из ключа.
        let res = app
            .clone()
            .oneshot(post_with_key(
                "/v1/actions",
                Some(KEY),
                json!({
                    "agent": "refund-agent",
                    "workflow": "Refunds & credits",
                    "action": "issue_credit",
                    "target": "order-auth-3",
                    "amountCents": 1000,
                    "effect": "reversible",
                    "idempotencyKey": "key-auth-3"
                }),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let action: GovernedAction = read(res).await;
        assert_eq!(action.org_id, "org_acme");

        // Другой tenant не видит чужие действия (tenant-scope на списке).
        let res = app
            .oneshot(get_with_key("/v1/actions", Some(OTHER_KEY)))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let visible: Vec<GovernedAction> = read(res).await;
        assert!(
            visible.iter().all(|a| a.org_id == "org_northwind"),
            "ключ northwind не должен видеть действия acme"
        );
    }

    #[tokio::test]
    async fn rate_limit_rejects_excess_requests() {
        let app = router_with(
            ControlStore::demo(),
            AuthConfig::api_key("org_acme", KEY)
                .with_key("org_northwind", OTHER_KEY)
                .with_rate_limit(2),
        );

        for _ in 0..2 {
            let res = app
                .clone()
                .oneshot(get_with_key("/v1/actions", Some(KEY)))
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK);
        }

        let res = app
            .clone()
            .oneshot(get_with_key("/v1/actions", Some(KEY)))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(res.headers().contains_key("retry-after"));

        // Другой tenant лимитом не задет.
        let res = app
            .oneshot(get_with_key("/v1/actions", Some(OTHER_KEY)))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    // ─── Ed25519: подпись receipt проверяется, а не изображается ─────────────

    async fn post_receipt(app: &Router, uri: &str, receipt: &ActionReceipt) -> Value {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_string(receipt).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        read(response).await
    }

    async fn execute_one(app: &Router) -> (GovernedAction, ActionReceipt) {
        let created = app
            .clone()
            .oneshot(post_with_key(
                "/v1/actions",
                None,
                json!({
                    "agent": "refund-agent",
                    "workflow": "Refunds & credits",
                    "action": "issue_credit",
                    "target": "order-sig-1",
                    "amountCents": 42000,
                    "effect": "irreversible",
                    "idempotencyKey": "key-sig-1"
                }),
            ))
            .await
            .unwrap();
        let action: GovernedAction = read(created).await;
        let executed = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/v1/actions/{}/execute", action.id))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(executed.status(), StatusCode::OK);
        let receipt = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/actions/{}/receipt", action.id))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        (action, read(receipt).await)
    }

    #[tokio::test]
    async fn signed_receipt_verifies_end_to_end() {
        let signer =
            crate::receipt::ReceiptSigner::from_hex("test-key-1", &"11".repeat(32)).unwrap();
        let verifying_key = signer.verifying_key();
        let app = router_with(
            ControlStore::demo().with_signer(signer),
            AuthConfig::disabled(),
        );

        let (_action, receipt) = execute_one(&app).await;
        let signature = receipt.signature.as_ref().expect("receipt подписан");
        assert_eq!(signature.alg, "ed25519");
        assert_eq!(signature.key_id, "test-key-1");
        assert_eq!(
            crate::receipt::verify_signature(&receipt, &verifying_key),
            Ok(())
        );

        let value = post_receipt(&app, "/v1/receipts/verify", &receipt).await;
        assert_eq!(value["valid"], true, "{value}");
        assert_eq!(value["digest"], true);
        assert_eq!(value["signature"]["present"], true);
        assert_eq!(value["signature"]["key_id"], "test-key-1");
        assert_eq!(value["problems"], json!([]));

        // Подмена issued_at: digest всё ещё сходится (он не зависит от времени),
        // но подпись — нет. Именно этого раньше никто не проверял.
        let mut forged = receipt.clone();
        forged.issued_at = "2030-01-01T00:00:00Z".into();
        let value = post_receipt(&app, "/v1/receipts/verify", &forged).await;
        assert_eq!(value["valid"], false);
        assert_eq!(value["digest"], true);
        let problems = value["problems"].as_array().unwrap().clone();
        assert!(
            problems
                .iter()
                .any(|p| p.as_str().unwrap_or("").contains("does not verify")),
            "{problems:?}"
        );

        // Подмена суммы ломает и digest, и подпись.
        let mut forged = receipt.clone();
        forged.intent.amount_cents = 1;
        let value = post_receipt(&app, "/v1/receipts/verify", &forged).await;
        assert_eq!(value["valid"], false);
        assert_eq!(value["digest"], false);
    }

    #[tokio::test]
    async fn require_signature_flag_rejects_unsigned_receipts() {
        // Demo-стор без ключа: receipts не подписаны.
        let app = router(ControlStore::demo());
        let (_action, receipt) = execute_one(&app).await;
        assert!(receipt.signature.is_none());

        let value =
            post_receipt(&app, "/v1/receipts/verify?require_signature=true", &receipt).await;
        assert_eq!(value["valid"], false, "{value}");
        let problems = value["problems"].as_array().unwrap().clone();
        assert!(
            problems
                .iter()
                .any(|p| p.as_str().unwrap_or("").contains("signature is required")),
            "{problems:?}"
        );

        // Без флага неподписанный receipt проверяется по digest (совместимость).
        let value = post_receipt(&app, "/v1/receipts/verify", &receipt).await;
        assert_eq!(value["valid"], true);
        assert_eq!(value["signature"]["present"], false);
    }

    #[tokio::test]
    async fn signed_receipt_without_configured_key_is_not_silently_valid() {
        let signer =
            crate::receipt::ReceiptSigner::from_hex("foreign-key", &"44".repeat(32)).unwrap();
        let producer = router_with(
            ControlStore::demo().with_signer(signer.clone()),
            AuthConfig::disabled(),
        );
        let (_action, receipt) = execute_one(&producer).await;

        // Верификатор без ключа: подпись есть, проверить нечем — это проблема.
        let blind = router(ControlStore::demo());
        let value = post_receipt(&blind, "/v1/receipts/verify", &receipt).await;
        assert_eq!(value["valid"], false, "{value}");
        assert!(value["problems"][0]
            .as_str()
            .unwrap_or("")
            .contains("no issuer public key"));

        // Верификатор с публичным ключом издателя — проверяет.
        let informed = router(ControlStore::demo().with_issuer_key(signer.verifying_key()));
        let value = post_receipt(&informed, "/v1/receipts/verify", &receipt).await;
        assert_eq!(value["valid"], true, "{value}");
    }
}
