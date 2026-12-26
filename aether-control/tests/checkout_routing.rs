//! Checkout provider routing: a RU-region buyer is never sent to Stripe or a MoR.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

use aether_control::auth::AuthConfig;
use aether_control::http::router_with;
use aether_control::store::ControlStore;

const ADMIN: &str = "sk-control-checkout-admin-0123456789";

fn app() -> Router {
    router_with(ControlStore::demo(), AuthConfig::api_key("org_acme", ADMIN))
}

fn post_checkout(body: Value) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/v1/billing/checkout")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {ADMIN}"))
        .body(Body::from(body.to_string()))
        .unwrap()
}

async fn body_json(response: Response) -> Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

#[tokio::test]
async fn a_ru_buyer_is_never_sent_to_stripe_or_a_mor() {
    // 1. RU without YooKassa configured -> None -> 503, never a Stripe/MoR URL.
    let response = app()
        .oneshot(post_checkout(json!({ "plan": "starter", "country": "RU" })))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let text = body_json(response).await.to_string();
    assert!(
        !text.contains("\"url\""),
        "a RU buyer must never get a checkout URL from a foreign provider: {text}"
    );

    // 2. RU with YooKassa configured -> the YooKassa path (still 503 until wired,
    //    but it names YooKassa, not Stripe).
    std::env::set_var("CONTROL_YOOKASSA_SHOP_ID", "shop_test");
    std::env::set_var("CONTROL_YOOKASSA_SECRET_KEY", "secret_test");
    let response = app()
        .oneshot(post_checkout(json!({ "plan": "starter", "country": "RU" })))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let text = body_json(response).await.to_string();
    assert!(text.contains("YooKassa"), "expected the RU path: {text}");
    std::env::remove_var("CONTROL_YOOKASSA_SHOP_ID");
    std::env::remove_var("CONTROL_YOOKASSA_SECRET_KEY");
}

#[tokio::test]
async fn a_missing_country_is_not_a_silent_fallback() {
    let response = app()
        .oneshot(post_checkout(json!({ "plan": "starter" })))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}
