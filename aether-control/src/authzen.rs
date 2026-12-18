//! # AuthZEN Authorization API 1.0 adapter — the PDP surface.
//!
//! The control plane already answers "may this agent do this, and why"; it just
//! answers in its own shape at `POST /v1/actions`. AuthZEN (OpenID Foundation,
//! final specification 2026-11-06) is the shape every PEP already asks:
//! `subject × action × resource × context` → `{ "decision": bool }`.
//!
//! Three details separate "AuthZEN-compatible" from a wrapper that merely looks
//! like one:
//!
//! * a **deny is `200 {"decision": false}`** — 4xx/5xx describe a broken request,
//!   not a negative verdict (spec §10.1.2);
//! * an **error body is a plain string** — the control plane's
//!   `{error:{code,message}}` envelope is rewritten for these paths, including
//!   401s produced by the auth middleware before any handler runs;
//! * an **`X-Request-ID` is echoed** when the PEP sends one (spec §10.1.3).
//!
//! Semantics: an evaluation is a *question*, not a write. It runs
//! `store.evaluate` (the same engine the product uses) and records nothing.
//! Recording is opt-in with `context.aether.record = true`, which then requires an
//! idempotency key and returns the governed `action_id` in the decision context.
//!
//! Escalation has no AuthZEN boolean, so it is
//! `{"decision": false, "context": {"aether": {"verdict": "escalate", ...}}}` —
//! a denial the PEP can turn into a request, which is what the AuthZEN Access
//! Request & Approval profile describes.
//!
//! Mapping (documented because every adapter invents one):
//!
//! | AuthZEN | Aether |
//! |---|---|
//! | `subject.id` | `agent` (required) |
//! | `action.name` | `action` (required) |
//! | `resource.id` | `target` (required) |
//! | `action.properties.amount_cents` | `amount_cents` (default 0) |
//! | `action.properties.effect` | `reversible` / `irreversible` (default `irreversible`) |
//! | `action.properties.basis` | `basis` (string array) |
//! | `action.properties.idempotency_key` | `idempotency_key` (required when recording) |
//! | `action.properties.route` | `route` (`model`, `provider`, `cos`, `budgetMs`, `cost1mCents`) |
//! | `context.aether.record` | record the action (default `false`) |
//! | `context.agent` (COAZ-MCP) | the actor (`agent`); `subject.id` stays the human on whose behalf it acts |
//! | `context.aether.workflow` | workflow label (default `authzen`) |
//! | `context.aether.policy_id` | pin a policy instead of the per-action default |

use axum::body::{to_bytes, Body};
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::auth::AuthContext;
use crate::http::{App, Shared};
use crate::model::{CreateActionRequest, Decision, Effect, GovernedAction, RouteRequest, Verdict};

/// Maximum number of items in one `evaluations` (boxcar) request. A PDP that
/// accepts unbounded batches is a denial-of-service endpoint.
const MAX_BATCH: usize = 100;

/// The ID header the spec recommends for both directions.
pub const REQUEST_ID: &str = "x-request-id";

pub fn router() -> Router<Shared> {
    Router::new()
        .route("/access/v1/evaluation", post(evaluation))
        .route("/access/v1/evaluations", post(evaluations))
        .route("/.well-known/authzen-configuration", get(configuration))
}

// ---------------------------------------------------------------------------
// Request model (spec §5–7). Unknown members are ignored, which is what keeps
// the adapter forward-compatible with AuthZEN profiles we have not read yet.
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct Subject {
    #[serde(rename = "type", default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub properties: Option<Map<String, Value>>,
}

#[derive(Debug, Deserialize)]
pub struct Resource {
    #[serde(rename = "type", default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub properties: Option<Map<String, Value>>,
}

#[derive(Debug, Deserialize)]
pub struct Action {
    pub name: String,
    #[serde(default)]
    pub properties: Option<Map<String, Value>>,
}

/// `POST /access/v1/evaluation` (spec §6.1).
#[derive(Debug, Deserialize)]
pub struct EvaluationRequest {
    pub subject: Subject,
    pub action: Action,
    pub resource: Resource,
    #[serde(default)]
    pub context: Option<Map<String, Value>>,
}

/// `POST /access/v1/evaluations` (spec §7.1). The top-level subject, action,
/// resource and context are defaults; each item may override any of them.
#[derive(Debug, Deserialize)]
pub struct EvaluationsRequest {
    #[serde(default)]
    pub subject: Option<Subject>,
    #[serde(default)]
    pub action: Option<Action>,
    #[serde(default)]
    pub resource: Option<Resource>,
    #[serde(default)]
    pub context: Option<Map<String, Value>>,
    #[serde(default)]
    pub evaluations: Vec<EvaluationItem>,
}

#[derive(Debug, Deserialize)]
pub struct EvaluationItem {
    #[serde(default)]
    pub subject: Option<Subject>,
    #[serde(default)]
    pub action: Option<Action>,
    #[serde(default)]
    pub resource: Option<Resource>,
    #[serde(default)]
    pub context: Option<Map<String, Value>>,
}

/// An AuthZEN error: an HTTPS status plus a **plain string** body (spec §10.1.2).
///
/// A deny never travels through this type: it is a successful response.
pub struct AuthZenError {
    status: StatusCode,
    message: String,
}

impl AuthZenError {
    pub fn bad(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }

    fn prefixed(mut self, prefix: &str) -> Self {
        self.message = format!("{prefix}{}", self.message);
        self
    }
}

impl IntoResponse for AuthZenError {
    fn into_response(self) -> Response {
        let mut response = (self.status, self.message).into_response();
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        response
    }
}

// ---------------------------------------------------------------------------
// Mapping
// ---------------------------------------------------------------------------

/// Built request plus whether the caller asked us to record it.
struct IntentRequest {
    create: CreateActionRequest,
    record: bool,
}

fn required<'a>(value: Option<&'a str>, field: &str) -> Result<&'a str, AuthZenError> {
    match value.map(str::trim) {
        Some(value) if !value.is_empty() => Ok(value),
        _ => Err(AuthZenError::bad(format!("{field} is required"))),
    }
}

fn prop<'a>(properties: Option<&'a Map<String, Value>>, key: &str) -> Option<&'a Value> {
    properties
        .and_then(|map| map.get(key))
        .filter(|value| !value.is_null())
}

fn u64_prop(
    properties: Option<&Map<String, Value>>,
    key: &str,
) -> Result<Option<u64>, AuthZenError> {
    let Some(value) = prop(properties, key) else {
        return Ok(None);
    };
    value.as_u64().map(Some).ok_or_else(|| {
        AuthZenError::bad(format!(
            "action.properties.{key} must be a non-negative integer, got {value}"
        ))
    })
}

fn string_prop<'a>(
    properties: Option<&'a Map<String, Value>>,
    key: &str,
) -> Result<Option<&'a str>, AuthZenError> {
    let Some(value) = prop(properties, key) else {
        return Ok(None);
    };
    value.as_str().map(Some).ok_or_else(|| {
        AuthZenError::bad(format!(
            "action.properties.{key} must be a string, got {value}"
        ))
    })
}

fn strings_prop(
    properties: Option<&Map<String, Value>>,
    key: &str,
) -> Result<Vec<String>, AuthZenError> {
    let Some(value) = prop(properties, key) else {
        return Ok(Vec::new());
    };
    let Some(items) = value.as_array() else {
        return Err(AuthZenError::bad(format!(
            "action.properties.{key} must be an array of strings"
        )));
    };
    items
        .iter()
        .map(|item| {
            item.as_str().map(str::to_string).ok_or_else(|| {
                AuthZenError::bad(format!("action.properties.{key} must contain only strings"))
            })
        })
        .collect()
}

fn build_request(
    org_id: Option<&str>,
    subject: &Subject,
    action: &Action,
    resource: &Resource,
    context: Option<&Map<String, Value>>,
) -> Result<IntentRequest, AuthZenError> {
    let subject_id = required(subject.id.as_deref(), "subject.id")?;
    let target = required(resource.id.as_deref(), "resource.id")?;
    let properties = action.properties.as_ref();

    let amount_cents = u64_prop(properties, "amount_cents")?.unwrap_or(0);
    let effect = match prop(properties, "effect") {
        // Fail closed: an action whose effect nobody labelled is treated as
        // irreversible, so `forbid_irreversible` cannot be bypassed by omission.
        None => Effect::Irreversible,
        Some(Value::String(value)) if value == "reversible" => Effect::Reversible,
        Some(Value::String(value)) if value == "irreversible" => Effect::Irreversible,
        Some(other) => {
            return Err(AuthZenError::bad(format!(
                "action.properties.effect must be \"reversible\" or \"irreversible\", got {other}"
            )))
        }
    };
    let basis = strings_prop(properties, "basis")?;
    let idempotency_key = string_prop(properties, "idempotency_key")?
        .unwrap_or_default()
        .to_string();
    let route = match prop(properties, "route") {
        None => None,
        Some(value) => Some(
            serde_json::from_value::<RouteRequest>(value.clone())
                .map_err(|error| AuthZenError::bad(format!("action.properties.route: {error}")))?,
        ),
    };
    let task_id = u64_prop(properties, "task_id")?;

    let aether = context.and_then(|ctx| ctx.get("aether"));

    // COAZ-MCP puts the *agent* in `context.agent` and the *human on whose behalf
    // it acts* in `subject.id`. Aether's actor is the agent, so an explicit agent
    // wins; otherwise the subject is the actor (the native AuthZEN mapping).
    let agent = context
        .and_then(|ctx| ctx.get("agent"))
        .and_then(Value::as_str)
        .or_else(|| {
            aether
                .and_then(|block| block.get("agent"))
                .and_then(Value::as_str)
        })
        .unwrap_or(subject_id);

    let record = aether
        .and_then(|block| block.get("record"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if record && idempotency_key.trim().is_empty() {
        return Err(AuthZenError::bad(
            "action.properties.idempotency_key is required when context.aether.record is true",
        ));
    }
    let workflow = aether
        .and_then(|block| block.get("workflow"))
        .and_then(Value::as_str)
        .unwrap_or("authzen")
        .to_string();
    let policy_id = aether
        .and_then(|block| block.get("policy_id"))
        .and_then(Value::as_str)
        .map(str::to_string);

    Ok(IntentRequest {
        record,
        create: CreateActionRequest {
            agent: agent.to_string(),
            workflow,
            action: action.name.clone(),
            target: target.to_string(),
            amount_cents,
            effect,
            basis,
            idempotency_key,
            route,
            task_id,
            policy_id,
            org_id: org_id.map(str::to_string),
        },
    })
}

/// What the PEP gets back, whether or not we recorded the action.
struct DecisionView {
    verdict: Verdict,
    rule: String,
    policy_id: String,
    policy_version: String,
    latency_ms: Option<u64>,
    action_id: Option<String>,
}

impl DecisionView {
    fn evaluated(decision: Decision) -> Self {
        Self {
            verdict: decision.verdict,
            rule: decision.rule,
            policy_id: decision.policy_id,
            policy_version: decision.policy_version,
            latency_ms: Some(decision.latency_ms),
            action_id: None,
        }
    }

    fn recorded(action: &GovernedAction) -> Self {
        Self {
            verdict: action.verdict,
            rule: action.rule.clone(),
            policy_id: action.policy_id.clone(),
            policy_version: action.policy_version.clone(),
            latency_ms: None,
            action_id: Some(action.id.clone()),
        }
    }

    /// AuthZEN §5.5: `decision` is a boolean and `context` carries everything a
    /// boolean cannot — here the verdict (`escalate` has no boolean), the rule
    /// that produced it and the policy version that was in force.
    fn body(&self) -> Value {
        let mut aether = Map::new();
        aether.insert("verdict".into(), json!(self.verdict.as_str()));
        aether.insert("rule".into(), json!(self.rule));
        aether.insert(
            "policy".into(),
            json!({ "id": self.policy_id, "version": self.policy_version }),
        );
        if let Some(latency) = self.latency_ms {
            aether.insert("latency_ms".into(), json!(latency));
        }
        if let Some(id) = &self.action_id {
            aether.insert("action_id".into(), json!(id));
        }
        json!({
            "decision": matches!(self.verdict, Verdict::Allow),
            "context": { "aether": Value::Object(aether) },
        })
    }
}

async fn decide(
    app: &App,
    org_id: Option<&str>,
    subject: &Subject,
    action: &Action,
    resource: &Resource,
    context: Option<&Map<String, Value>>,
) -> Result<DecisionView, AuthZenError> {
    let request = build_request(org_id, subject, action, resource, context)?;
    let org = match org_id
        .map(str::to_string)
        .or_else(|| app.store.default_org_id())
    {
        Some(org) => org,
        None => {
            return Err(AuthZenError::bad(
                "authentication is required to evaluate against this store",
            ))
        }
    };
    if request.record {
        let outcome = app
            .store
            .create_action(&org, request.create)
            .await
            .map_err(|error| AuthZenError::bad(error.to_string()))?;
        Ok(DecisionView::recorded(outcome.action()))
    } else {
        let decision = app
            .store
            .evaluate(&org, &request.create)
            .await
            .map_err(|error| AuthZenError::bad(error.to_string()))?;
        Ok(DecisionView::evaluated(decision))
    }
}

fn org_id(auth: &Option<Extension<AuthContext>>) -> Option<String> {
    auth.as_ref().map(|Extension(ctx)| ctx.org_id.clone())
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn evaluation(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, AuthZenError> {
    let request: EvaluationRequest = serde_json::from_value(body)
        .map_err(|error| AuthZenError::bad(format!("invalid evaluation request: {error}")))?;
    let org = org_id(&auth);
    let view = decide(
        &app,
        org.as_deref(),
        &request.subject,
        &request.action,
        &request.resource,
        request.context.as_ref(),
    )
    .await?;
    Ok(Json(view.body()))
}

async fn evaluations(
    State(app): State<Shared>,
    auth: Option<Extension<AuthContext>>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, AuthZenError> {
    let request: EvaluationsRequest = serde_json::from_value(body)
        .map_err(|error| AuthZenError::bad(format!("invalid evaluations request: {error}")))?;
    if request.evaluations.is_empty() {
        return Err(AuthZenError::bad(
            "evaluations must contain at least one item",
        ));
    }
    if request.evaluations.len() > MAX_BATCH {
        return Err(AuthZenError::bad(format!(
            "evaluations may contain at most {MAX_BATCH} items"
        )));
    }

    let org = org_id(&auth);
    let mut answers = Vec::with_capacity(request.evaluations.len());
    for (index, item) in request.evaluations.iter().enumerate() {
        let subject = item.subject.as_ref().or(request.subject.as_ref());
        let action = item.action.as_ref().or(request.action.as_ref());
        let resource = item.resource.as_ref().or(request.resource.as_ref());
        let context = item.context.as_ref().or(request.context.as_ref());
        let (Some(subject), Some(action), Some(resource)) = (subject, action, resource) else {
            return Err(AuthZenError::bad(format!(
                "evaluations[{index}] is missing subject, action or resource"
            )));
        };
        let view = decide(&app, org.as_deref(), subject, action, resource, context)
            .await
            .map_err(|error| error.prefixed(&format!("evaluations[{index}]: ")))?;
        answers.push(view.body());
    }
    Ok(Json(json!({ "evaluations": answers })))
}

/// `policy_decision_point` MUST be identical to the URL the well-known suffix was
/// inserted into (spec §9.2.3), so it is derived from the request rather than
/// hard-coded. Behind a proxy, forward `Host` and `X-Forwarded-Proto`.
fn pdp_base(headers: &HeaderMap) -> String {
    let scheme = headers
        .get("x-forwarded-proto")
        .and_then(|value| value.to_str().ok())
        .filter(|value| *value == "http" || *value == "https")
        .unwrap_or("http");
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty())
        .unwrap_or("127.0.0.1:8081");
    format!("{scheme}://{host}")
}

async fn configuration(headers: HeaderMap) -> Json<Value> {
    let base = pdp_base(&headers);
    Json(json!({
        "policy_decision_point": base,
        "access_evaluation_endpoint": format!("{base}/access/v1/evaluation"),
        "access_evaluations_endpoint": format!("{base}/access/v1/evaluations"),
    }))
}

// ---------------------------------------------------------------------------
// Protocol shape: string error bodies and the request-id echo
// ---------------------------------------------------------------------------

fn is_authzen_path(path: &str) -> bool {
    path.starts_with("/access/v1/") || path == "/.well-known/authzen-configuration"
}

/// Makes every response on the AuthZEN paths obey the spec's two easy-to-miss
/// rules, including responses produced before a handler runs: 401 from the auth
/// layer, 429 from the tenant limiter, 413 from the body limit.
///
/// Any other path keeps the control plane's `{error:{code,message}}` envelope.
pub async fn shape_response(request: Request, next: Next) -> Response {
    let request_id = request.headers().get(REQUEST_ID).cloned();
    let authzen = is_authzen_path(request.uri().path());
    let mut response = next.run(request).await;
    if !authzen {
        return response;
    }
    if let Some(value) = request_id {
        response
            .headers_mut()
            .insert(HeaderName::from_static(REQUEST_ID), value);
    }
    if response.status().is_success() {
        return response;
    }

    let (mut parts, body) = response.into_parts();
    let bytes = to_bytes(body, 16 * 1024).await.unwrap_or_default();
    let message = serde_json::from_slice::<Value>(&bytes)
        .ok()
        .and_then(|value| {
            value
                .get("error")
                .and_then(|error| error.get("message"))
                .and_then(Value::as_str)
                .map(str::to_string)
                .or_else(|| {
                    value
                        .get("message")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
        })
        .unwrap_or_else(|| String::from_utf8_lossy(&bytes).trim().to_string());
    let message = if message.is_empty() {
        parts
            .status
            .canonical_reason()
            .unwrap_or("request failed")
            .to_string()
    } else {
        message
    };
    parts.headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    parts.headers.remove(header::CONTENT_LENGTH);
    Response::from_parts(parts, Body::from(message))
}
