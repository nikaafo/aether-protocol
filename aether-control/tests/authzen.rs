//! AuthZEN Authorization API 1.0 conformance of the adapter.
//!
//! These tests assert the things a wrapper usually gets wrong: a deny is a
//! successful response, error bodies are plain strings (including the 401 the
//! auth layer produces), and `X-Request-ID` is echoed. Everything else — the
//! verdict, the rule, the policy version — must come from the same engine the
//! product enforces.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

use aether_control::auth::AuthConfig;
use aether_control::http::{router, router_with};
use aether_control::store::ControlStore;

const KEY: &str = "sk-control-test-0123456789";
const JSON: &str = "application/json";

fn body(value: Value) -> Body {
    Body::from(value.to_string())
}

async fn send(
    app: Router,
    method: &str,
    uri: &str,
    payload: Option<Value>,
    key: Option<&str>,
    headers: &[(&str, &str)],
) -> Response {
    let mut builder = Request::builder().method(method).uri(uri);
    if payload.is_some() {
        builder = builder.header("content-type", JSON);
    }
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    if let Some(key) = key {
        builder = builder.header("authorization", format!("Bearer {key}"));
    }
    let request = builder
        .body(payload.map(body).unwrap_or_else(Body::empty))
        .unwrap();
    app.oneshot(request).await.unwrap()
}

async fn read_json(response: Response) -> Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).expect("json body")
}

async fn read_text(response: Response) -> (StatusCode, String, String) {
    let status = response.status();
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_string();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        content_type,
        String::from_utf8_lossy(&bytes).to_string(),
    )
}

/// `subject × action × resource` with the Aether intent in `action.properties`.
fn evaluation(action: &str, target: &str, properties: Value) -> Value {
    json!({
        "subject": { "type": "agent", "id": "refund-agent" },
        "action": { "name": action, "properties": properties },
        "resource": { "type": "order", "id": target }
    })
}

#[tokio::test]
async fn allows_within_the_auto_approve_limit() {
    let app = router(ControlStore::demo());
    let response = send(
        app,
        "POST",
        "/access/v1/evaluation",
        Some(evaluation(
            "issue_credit",
            "order-900",
            json!({
                "amount_cents": 12_000,
                "effect": "irreversible",
                "basis": ["ticket:TCK-900"],
                "idempotency_key": "idem-az-allow-1"
            }),
        )),
        None,
        &[],
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get("content-type").unwrap(),
        "application/json"
    );
    let body = read_json(response).await;
    assert_eq!(body["decision"], json!(true));
    assert_eq!(body["context"]["aether"]["verdict"], "allow");
    assert_eq!(
        body["context"]["aether"]["policy"]["id"],
        "refunds-limit-v3"
    );
    assert_eq!(body["context"]["aether"]["policy"]["version"], "v3");
    assert!(
        body["context"]["aether"]["rule"]
            .as_str()
            .unwrap()
            .contains("within auto-approve limit $500.00"),
        "rule must explain the decision: {body}"
    );
}

#[tokio::test]
async fn deny_is_a_successful_response_not_a_4xx() {
    let app = router(ControlStore::demo());
    // issue_credit's hard cap is $2,000; $2,500 is a real deny, not a shadow rule.
    let response = send(
        app,
        "POST",
        "/access/v1/evaluation",
        Some(evaluation(
            "issue_credit",
            "order-899",
            json!({ "amount_cents": 250_000, "effect": "irreversible" }),
        )),
        None,
        &[],
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    let body = read_json(response).await;
    assert_eq!(body["decision"], json!(false));
    assert_eq!(body["context"]["aether"]["verdict"], "deny");
    assert!(
        body["context"]["aether"]["rule"]
            .as_str()
            .unwrap()
            .contains("exceeds hard cap"),
        "{body}"
    );
}

/// Shadow mode must not be hidden by the adapter: the boolean is `true` because
/// nothing is blocked, and the rule says what *would* have happened.
#[tokio::test]
async fn a_shadow_decision_allows_and_names_the_would_be_verdict() {
    let app = router(ControlStore::demo());
    let response = send(
        app,
        "POST",
        "/access/v1/evaluation",
        Some(evaluation("delete_account", "acct-1", json!({}))),
        None,
        &[],
    )
    .await;

    let body = read_json(response).await;
    assert_eq!(body["decision"], json!(true));
    assert_eq!(body["context"]["aether"]["verdict"], "allow");
    assert!(
        body["context"]["aether"]["rule"]
            .as_str()
            .unwrap()
            .starts_with("shadow: would deny"),
        "{body}"
    );
}

/// AuthZEN's decision is a boolean; `escalate` has no boolean, so it travels as a
/// denial *plus* the verdict and the rule — a request the PEP can act on.
#[tokio::test]
async fn escalation_is_a_denial_with_the_verdict_in_the_context() {
    let app = router(ControlStore::demo());
    let response = send(
        app,
        "POST",
        "/access/v1/evaluation",
        Some(evaluation(
            "issue_credit",
            "order-901",
            json!({ "amount_cents": 60_000, "effect": "irreversible" }),
        )),
        None,
        &[],
    )
    .await;

    let body = read_json(response).await;
    assert_eq!(body["decision"], json!(false));
    assert_eq!(body["context"]["aether"]["verdict"], "escalate");
    assert!(
        body["context"]["aether"]["rule"]
            .as_str()
            .unwrap()
            .contains("above the auto-approve limit"),
        "{body}"
    );
}

/// An evaluation is a question. If it wrote to the journal, every PEP check would
/// become an "action" and the audit trail would be worthless.
#[tokio::test]
async fn evaluation_records_nothing() {
    let app = router(ControlStore::demo());
    let before = read_json(send(app.clone(), "GET", "/v1/actions", None, None, &[]).await).await;
    let before_len = before.as_array().unwrap().len();

    let response = send(
        app.clone(),
        "POST",
        "/access/v1/evaluation",
        Some(evaluation(
            "issue_credit",
            "order-902",
            json!({ "amount_cents": 1_000, "idempotency_key": "idem-az-no-record" }),
        )),
        None,
        &[],
    )
    .await;
    let body = read_json(response).await;
    assert_eq!(body["decision"], json!(true));
    assert!(
        body["context"]["aether"].get("action_id").is_none(),
        "an evaluation must not create an action: {body}"
    );

    let after = read_json(send(app, "GET", "/v1/actions", None, None, &[]).await).await;
    assert_eq!(after.as_array().unwrap().len(), before_len);
}

#[tokio::test]
async fn recording_is_opt_in_and_returns_the_action_id() {
    let app = router(ControlStore::demo());
    let response = send(
        app.clone(),
        "POST",
        "/access/v1/evaluation",
        Some(json!({
            "subject": { "type": "agent", "id": "refund-agent" },
            "action": {
                "name": "issue_credit",
                "properties": {
                    "amount_cents": 12_000,
                    "effect": "irreversible",
                    "basis": ["ticket:TCK-903"],
                    "idempotency_key": "idem-az-record-1"
                }
            },
            "resource": { "type": "order", "id": "order-903" },
            "context": { "aether": { "record": true, "workflow": "Refunds & credits" } }
        })),
        None,
        &[],
    )
    .await;

    let body = read_json(response).await;
    let action_id = body["context"]["aether"]["action_id"]
        .as_str()
        .expect("recorded evaluation must return the action id")
        .to_string();

    let action = read_json(
        send(
            app,
            "GET",
            &format!("/v1/actions/{action_id}"),
            None,
            None,
            &[],
        )
        .await,
    )
    .await;
    assert_eq!(action["verdict"], "allow");
    assert_eq!(action["workflow"], "Refunds & credits");
    assert_eq!(action["idempotencyKey"], "idem-az-record-1");
}

#[tokio::test]
async fn recording_without_an_idempotency_key_is_rejected() {
    let app = router(ControlStore::demo());
    let (status, content_type, message) = read_text(
        send(
            app,
            "POST",
            "/access/v1/evaluation",
            Some(json!({
                "subject": { "id": "refund-agent" },
                "action": { "name": "issue_credit", "properties": { "amount_cents": 1_000 } },
                "resource": { "id": "order-904" },
                "context": { "aether": { "record": true } }
            })),
            None,
            &[],
        )
        .await,
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(content_type.starts_with("text/plain"), "{content_type}");
    assert!(message.contains("idempotency_key"), "{message}");
}

#[tokio::test]
async fn error_bodies_are_plain_strings() {
    let app = router(ControlStore::demo());
    // subject.id is required; there is no sensible default for "who acts".
    let (status, content_type, message) = read_text(
        send(
            app,
            "POST",
            "/access/v1/evaluation",
            Some(json!({
                "subject": { "type": "agent" },
                "action": { "name": "issue_credit", "properties": {} },
                "resource": { "id": "order-905" }
            })),
            None,
            &[],
        )
        .await,
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(content_type.starts_with("text/plain"), "{content_type}");
    assert_eq!(message, "subject.id is required");
    assert!(
        serde_json::from_str::<Value>(&message).is_err(),
        "the body must not be the control-plane JSON envelope: {message}"
    );
}

/// The 401 comes from the auth layer, before any handler runs — which is exactly
/// where a JSON envelope would leak into an otherwise conformant adapter.
#[tokio::test]
async fn auth_failures_are_plain_strings_and_request_ids_are_echoed() {
    let app = router_with(ControlStore::demo(), AuthConfig::api_key("org_acme", KEY));
    let request_id = "9f1c1f0e-az-1";

    let (status, content_type, message) = read_text(
        send(
            app.clone(),
            "POST",
            "/access/v1/evaluation",
            Some(evaluation("issue_credit", "order-906", json!({}))),
            None,
            &[("x-request-id", request_id)],
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(content_type.starts_with("text/plain"), "{content_type}");
    assert!(message.contains("Bearer"), "{message}");
    assert!(
        serde_json::from_str::<Value>(&message).is_err(),
        "{message}"
    );

    let response = send(
        app,
        "POST",
        "/access/v1/evaluation",
        Some(evaluation("issue_credit", "order-907", json!({}))),
        Some(KEY),
        &[("x-request-id", request_id)],
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get("x-request-id").unwrap(),
        request_id,
        "X-Request-ID must be echoed"
    );
}

#[tokio::test]
async fn boxcar_returns_one_decision_per_item() {
    let app = router(ControlStore::demo());
    let response = send(
        app,
        "POST",
        "/access/v1/evaluations",
        Some(json!({
            "subject": { "type": "agent", "id": "refund-agent" },
            "action": { "name": "issue_credit", "properties": { "amount_cents": 1_000 } },
            "evaluations": [
                { "resource": { "type": "order", "id": "order-908" } },
                {
                    "resource": { "type": "order", "id": "order-909" },
                    "action": {
                        "name": "issue_credit",
                        "properties": { "amount_cents": 250_000 }
                    }
                }
            ]
        })),
        None,
        &[],
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    let body = read_json(response).await;
    let answers = body["evaluations"].as_array().expect("evaluations array");
    assert_eq!(answers.len(), 2);
    assert_eq!(answers[0]["decision"], json!(true));
    assert_eq!(answers[1]["decision"], json!(false));
    assert_eq!(answers[1]["context"]["aether"]["verdict"], "deny");
}

#[tokio::test]
async fn pdp_metadata_is_public_and_absolute() {
    let app = router_with(ControlStore::demo(), AuthConfig::api_key("org_acme", KEY));
    // No Authorization header: AuthZEN discovery must work before a token exists.
    let response = send(
        app,
        "GET",
        "/.well-known/authzen-configuration",
        None,
        None,
        &[("host", "pdp.example.com")],
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    let body = read_json(response).await;
    assert_eq!(body["policy_decision_point"], "http://pdp.example.com");
    assert_eq!(
        body["access_evaluation_endpoint"],
        "http://pdp.example.com/access/v1/evaluation"
    );
    assert_eq!(
        body["access_evaluations_endpoint"],
        "http://pdp.example.com/access/v1/evaluations"
    );
}

/// COAZ-MCP names two identities: `subject.id` is the human on whose behalf the
/// agent acts, `context.agent` is the agent. Aether's actor must be the agent —
/// otherwise the ledger blames the person for what the client did.
#[tokio::test]
async fn coaz_maps_the_human_to_subject_and_the_client_to_the_actor() {
    let app = router(ControlStore::demo());
    let response = send(
        app.clone(),
        "POST",
        "/access/v1/evaluation",
        Some(json!({
            "subject": { "type": "identity", "id": "alice@example.com" },
            "action": {
                "name": "issue_credit",
                "properties": {
                    "amount_cents": 12_000,
                    "effect": "irreversible",
                    "basis": ["ticket:TCK-920", "subject:alice@example.com"],
                    "idempotency_key": "idem-coaz-920"
                }
            },
            "resource": { "type": "order", "id": "order-920" },
            "context": {
                "agent": "mcp-client:refund-ui",
                "aether": { "record": true, "workflow": "Refunds & credits" }
            }
        })),
        None,
        &[],
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    let body = read_json(response).await;
    assert_eq!(body["decision"], json!(true));
    let action_id = body["context"]["aether"]["action_id"]
        .as_str()
        .expect("recorded evaluation must return the action id");

    let action = read_json(
        send(
            app,
            "GET",
            &format!("/v1/actions/{action_id}"),
            None,
            None,
            &[],
        )
        .await,
    )
    .await;
    assert_eq!(action["agent"], "mcp-client:refund-ui");
    assert_eq!(action["basis"][1], "subject:alice@example.com");
}

/// The adapter must not become a way around idempotency: once a key has been
/// executed, asking about it again is a duplicate, even without recording.
#[tokio::test]
async fn a_burned_idempotency_key_is_denied_without_recording() {
    let app = router(ControlStore::demo());
    let response = send(
        app.clone(),
        "POST",
        "/access/v1/evaluation",
        Some(json!({
            "subject": { "type": "agent", "id": "refund-agent" },
            "action": {
                "name": "issue_credit",
                "properties": {
                    "amount_cents": 12_000,
                    "effect": "irreversible",
                    "idempotency_key": "idem-az-dup-1"
                }
            },
            "resource": { "type": "order", "id": "order-910" },
            "context": { "aether": { "record": true } }
        })),
        None,
        &[],
    )
    .await;
    let action_id = read_json(response).await["context"]["aether"]["action_id"]
        .as_str()
        .unwrap()
        .to_string();

    let executed = send(
        app.clone(),
        "POST",
        &format!("/v1/actions/{action_id}/execute"),
        None,
        None,
        &[],
    )
    .await;
    assert_eq!(executed.status(), StatusCode::OK);

    let again = send(
        app,
        "POST",
        "/access/v1/evaluation",
        Some(evaluation(
            "issue_credit",
            "order-910",
            json!({ "amount_cents": 12_000, "idempotency_key": "idem-az-dup-1" }),
        )),
        None,
        &[],
    )
    .await;
    let body = read_json(again).await;
    assert_eq!(body["decision"], json!(false));
    assert!(
        body["context"]["aether"]["rule"]
            .as_str()
            .unwrap()
            .contains("duplicate of executed action"),
        "{body}"
    );
}
