//! Merchant-of-Record (Paddle-style) webhook: a signed event flips the org plan.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use hmac::{Hmac, Mac};
use http_body_util::BodyExt;
use sha2::Sha256;
use tower::ServiceExt;

use aether_control::http::router;
use aether_control::store::ControlStore;

const SECRET: &str = "pdl_test_webhook_secret";

fn sign(body: &[u8]) -> String {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut mac = Hmac::<Sha256>::new_from_slice(SECRET.as_bytes()).unwrap();
    mac.update(format!("{ts}:").as_bytes());
    mac.update(body);
    format!("ts={ts};h1={}", hex::encode(mac.finalize().into_bytes()))
}

fn post(body: &[u8], signature: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/v1/billing/mor/webhook")
        .header("content-type", "application/json")
        .header("paddle-signature", signature)
        .body(Body::from(body.to_vec()))
        .unwrap()
}

fn get(uri: &str) -> Request<Body> {
    Request::builder().uri(uri).body(Body::empty()).unwrap()
}

async fn read_text(response: Response) -> String {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8_lossy(&bytes).to_string()
}

#[tokio::test]
async fn a_signed_event_flips_the_plan_and_a_tampered_one_is_refused() {
    std::env::set_var("CONTROL_MOR_WEBHOOK_SECRET", SECRET);
    let app = router(ControlStore::demo());

    let body = br#"{"event_id":"evt_1","event_type":"subscription.created","data":{"custom_data":{"org_id":"org_acme","plan_code":"growth"}}}"#;

    // A missing or stale signature is refused.
    let bad = app
        .clone()
        .oneshot(post(body, "ts=1;h1=deadbeef"))
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

    // A valid signature is accepted.
    let good = app
        .clone()
        .oneshot(post(body, &sign(body)))
        .await
        .unwrap();
    assert_eq!(good.status(), StatusCode::OK);

    // The plan flipped: the subscription now names the new plan.
    let subscription = app.oneshot(get("/v1/billing/subscription")).await.unwrap();
    assert_eq!(subscription.status(), StatusCode::OK);
    let text = read_text(subscription).await;
    assert!(
        text.contains("growth"),
        "subscription should name the new plan: {text}"
    );
}
