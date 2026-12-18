//! Short no-code contract: `POST /v1/guard` → `{actionId, verdict, rule, policyVersion,
//! status, receiptUrl}` and `POST /v1/guard/:id/execute` → `{actionId, status, receiptId,
//! digest, receiptUrl}`. Same decision, journal and receipt as `/v1/actions`; only the
//! response shape is reduced for a filter step in Zapier / Make / n8n.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

use aether_control::auth::AuthConfig;
use aether_control::http::{router, router_with};
use aether_control::store::ControlStore;

const KEY: &str = "sk-control-guard-0123456789";

fn post(uri: &str, body: Value) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

async fn read(response: Response) -> Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).expect("json response")
}

fn credit(key: &str, target: &str, amount_cents: u64) -> Value {
    json!({
        "agent": "zapier-refunds",
        "workflow": "Refunds & credits",
        "action": "issue_credit",
        "target": target,
        "amountCents": amount_cents,
        "effect": "irreversible",
        "basis": ["ticket:TCK-1"],
        "idempotencyKey": key
    })
}

#[tokio::test]
async fn guard_returns_a_short_allow_decision_with_a_receipt_url() {
    let app = router(ControlStore::demo());
    let response = app
        .oneshot(post("/v1/guard", credit("key-guard-1", "order-g-1", 42_000)))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let body = read(response).await;

    assert_eq!(body["verdict"], "allow");
    assert!(body["rule"]
        .as_str()
        .unwrap_or_default()
        .contains("auto-approve"));
    assert!(body["policyVersion"].is_string());
    assert_eq!(body["status"], "approved");
    let id = body["actionId"].as_str().expect("actionId");
    assert!(body["receiptUrl"]
        .as_str()
        .unwrap_or_default()
        .ends_with(&format!("/verify/{id}")));
    // The short contract does not leak the whole action object.
    assert!(body.get("journal").is_none());
    assert!(body.get("idempotencyKey").is_none());
}

#[tokio::test]
async fn guard_escalates_a_large_amount_instead_of_allowing_it() {
    let app = router(ControlStore::demo());
    let response = app
        .oneshot(post("/v1/guard", credit("key-guard-2", "order-g-2", 120_000)))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let body = read(response).await;
    assert_eq!(body["verdict"], "escalate");
    assert_eq!(body["status"], "pending");
}

#[tokio::test]
async fn guard_execute_runs_once_and_returns_the_receipt_link() {
    let app = router(ControlStore::demo());
    let created = app
        .clone()
        .oneshot(post("/v1/guard", credit("key-guard-3", "order-g-3", 42_000)))
        .await
        .unwrap();
    let action = read(created).await;
    let id = action["actionId"].as_str().unwrap().to_string();

    let first = app
        .clone()
        .oneshot(post(&format!("/v1/guard/{id}/execute"), json!({})))
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    let body = read(first).await;
    assert_eq!(body["actionId"], id);
    assert_eq!(body["status"], "executed");
    assert!(body["receiptId"].as_str().unwrap_or_default().starts_with("rcpt_"));
    assert_eq!(body["digest"].as_str().unwrap_or_default().len(), 64);
    assert!(body["receiptUrl"]
        .as_str()
        .unwrap_or_default()
        .ends_with(&format!("/verify/{id}")));

    // A retry is a duplicate: 409, and no second execution.
    let second = app
        .oneshot(post(&format!("/v1/guard/{id}/execute"), json!({})))
        .await
        .unwrap();
    assert_eq!(second.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn guard_denies_an_amount_above_the_hard_cap() {
    // The refunds policy is in enforce mode with a $2,000 hard cap: $2,500 is denied.
    let app = router(ControlStore::demo());
    let response = app
        .clone()
        .oneshot(post(
            "/v1/guard",
            credit("key-guard-4", "order-g-4", 250_000),
        ))
        .await
        .unwrap();
    let body = read(response).await;
    assert_eq!(body["verdict"], "deny");
    assert!(body["rule"]
        .as_str()
        .unwrap_or_default()
        .contains("hard cap"));
    let id = body["actionId"].as_str().unwrap().to_string();
    let execute = app
        .oneshot(post(&format!("/v1/guard/{id}/execute"), json!({})))
        .await
        .unwrap();
    assert!(!execute.status().is_success());
}

#[tokio::test]
async fn guard_requires_an_api_key_in_apikey_mode() {
    let app = router_with(
        ControlStore::demo(),
        AuthConfig::api_key("org_acme", KEY),
    );
    let unauth = app
        .clone()
        .oneshot(post("/v1/guard", credit("key-guard-5", "order-g-5", 42_000)))
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let request = Request::builder()
        .method("POST")
        .uri("/v1/guard")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {KEY}"))
        .body(Body::from(credit("key-guard-5", "order-g-5", 42_000).to_string()))
        .unwrap();
    let authed = app.oneshot(request).await.unwrap();
    assert_eq!(authed.status(), StatusCode::CREATED);
}
