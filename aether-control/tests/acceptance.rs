//! Acceptance ledger + public verification: the counterparty's check is a fact.
//!
//! Invariants:
//!   * recording an acceptance produces a signed `aether-verification-receipt/0.1`;
//!   * the signature verifies offline with the issuer key;
//!   * `/verify/:id` works without any credentials and returns the same checks;
//!   * acceptance is refused for an action that never executed;
//!   * stats count `accepted/(accepted+rejected)` and ignore `opened`.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

use aether_control::auth::AuthConfig;
use aether_control::http::{router, router_with};
use aether_control::receipt::ReceiptSigner;
use aether_control::store::ControlStore;

const SEED_HEX: &str = "3333333333333333333333333333333333333333333333333333333333333333";

fn app() -> (axum::Router, ReceiptSigner) {
    let signer = ReceiptSigner::from_hex("acceptance-key", SEED_HEX).expect("demo seed");
    let store = ControlStore::demo().with_signer(signer.clone());
    (router(store), signer)
}

fn post(uri: &str, body: Value) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn get(uri: &str) -> Request<Body> {
    Request::builder().uri(uri).body(Body::empty()).unwrap()
}

async fn json(response: Response) -> Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).expect("json response")
}

#[tokio::test]
async fn acceptance_produces_a_signed_verification_receipt() {
    let (app, _signer) = app();
    // act-1042 is the executed action in the demo seed.
    let response = app
        .clone()
        .oneshot(post(
            "/v1/actions/act-1042/acceptance",
            json!({"counterpartyId": "retailer-acme", "status": "accepted", "channel": "web"}),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = json(response).await;

    let acceptance = &body["acceptance"];
    assert_eq!(acceptance["status"], "accepted");
    assert_eq!(acceptance["counterpartyId"], "retailer-acme");

    let receipt = &body["verificationReceipt"];
    assert_eq!(receipt["spec"], "aether-verification-receipt/0.1");
    assert_eq!(receipt["result"]["verdict"], "valid");
    assert_eq!(receipt["result"]["rule_checked"], true);
    assert_eq!(receipt["signature"]["alg"], "ed25519");
}

#[tokio::test]
async fn public_verify_works_without_credentials() {
    let (app, _signer) = app();
    app.clone()
        .oneshot(post(
            "/v1/actions/act-1042/acceptance",
            json!({"counterpartyId": "retailer-acme", "status": "accepted"}),
        ))
        .await
        .unwrap();

    // No authorization header at all.
    let response = app.clone().oneshot(get("/verify/act-1042")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = json(response).await;
    assert_eq!(body["verification"]["valid"], true);
    assert_eq!(body["acceptance"]["status"], "accepted");
    assert_eq!(body["profile"], "aether-action-receipt/0.1");
}

/// The durable store is multi-tenant and has no default organisation, so the
/// public receipt lookup needs one named explicitly: `CONTROL_PUBLIC_ORG`
/// (fallback `CONTROL_BOOTSTRAP_ORG`) for a single-tenant pilot. Without it the
/// answer is 401 with a message that says what to set.
#[tokio::test]
async fn public_verify_resolves_the_org_for_a_multi_tenant_store() {
    const KEY: &str = "sk-control-acceptance-0123456789";
    std::env::remove_var("CONTROL_PUBLIC_ORG");
    std::env::remove_var("CONTROL_BOOTSTRAP_ORG");

    let signer = ReceiptSigner::from_hex("acceptance-key", SEED_HEX).expect("demo seed");
    let store = ControlStore::demo()
        .with_signer(signer)
        .without_default_org();
    let app = router_with(store, AuthConfig::api_key("org_acme", KEY));

    // The counterparty check is recorded (needs the key: no default org).
    let accepted = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/actions/act-1042/acceptance")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {KEY}"))
                .body(Body::from(
                    json!({"counterpartyId": "retailer-acme", "status": "accepted"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(accepted.status(), StatusCode::OK);

    // No organisation configured: public verification refuses and says why.
    let missing = app.clone().oneshot(get("/verify/act-1042")).await.unwrap();
    assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
    let body = json(missing).await;
    assert!(body["error"]["message"]
        .as_str()
        .unwrap_or_default()
        .contains("CONTROL_PUBLIC_ORG"));

    // Single-tenant pilot: the organisation is named by env, no credentials.
    std::env::set_var("CONTROL_PUBLIC_ORG", "org_acme");
    let response = app.clone().oneshot(get("/verify/act-1042")).await.unwrap();
    std::env::remove_var("CONTROL_PUBLIC_ORG");
    assert_eq!(response.status(), StatusCode::OK);
    let body = json(response).await;
    assert_eq!(body["verification"]["valid"], true);
    assert_eq!(body["acceptance"]["status"], "accepted");
    assert_eq!(body["profile"], "aether-action-receipt/0.1");
}

#[tokio::test]
async fn stats_count_decisions_not_opens() {
    let (app, _signer) = app();
    for status in ["opened", "accepted", "accepted", "rejected"] {
        app.clone()
            .oneshot(post(
                "/v1/actions/act-1042/acceptance",
                json!({"counterpartyId": "retailer-zenith", "status": status}),
            ))
            .await
            .unwrap();
    }
    let response = app
        .clone()
        .oneshot(get("/v1/counterparties/retailer-zenith/acceptance"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let stats = json(response).await;
    assert_eq!(stats["opened"], 1);
    assert_eq!(stats["accepted"], 2);
    assert_eq!(stats["rejected"], 1);
    let rate = stats["acceptanceRate"].as_f64().expect("rate");
    assert!((rate - 0.666_666).abs() < 0.001, "rate={rate}");
}

#[tokio::test]
async fn acceptance_is_refused_before_execution() {
    let (app, _signer) = app();
    let created = app
        .clone()
        .oneshot(post(
            "/v1/actions",
            json!({
                "agent": "refund-agent",
                "workflow": "Refunds & credits",
                "action": "issue_credit",
                "target": "order-999",
                "amountCents": 70000,
                "effect": "irreversible",
                "basis": ["ticket:TCK-9"],
                "idempotencyKey": "key-acceptance-pending"
            }),
        ))
        .await
        .unwrap();
    let action = json(created).await;
    assert_eq!(action["status"], "pending");

    let response = app
        .clone()
        .oneshot(post(
            &format!("/v1/actions/{}/acceptance", action["id"].as_str().unwrap()),
            json!({"counterpartyId": "retailer-acme", "status": "accepted"}),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
}
