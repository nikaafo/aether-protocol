//! Self-serve foundation: public plan catalogue + authenticated entitlements.

use aether_control::http::router;
use aether_control::store::ControlStore;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

async fn json(response: axum::response::Response) -> Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).expect("json body")
}

#[tokio::test]
async fn plans_are_public_and_entitlements_match_the_plan() {
    let app = router(ControlStore::demo().with_plan_code("starter"));

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/plans")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let plans = json(response).await;
    let plans = plans.as_array().expect("plan catalogue");
    assert!(plans.iter().any(|plan| plan["code"] == "starter"));
    assert!(plans.iter().any(|plan| plan["code"] == "growth"));
    assert!(plans.iter().all(|plan| plan["product"] == "aether"));

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/entitlements")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let value = json(response).await;
    assert_eq!(value["planCode"], "starter");
    assert_eq!(value["limits"]["actionsPerMonth"], 50_000);
    assert_eq!(value["limits"]["policies"], 5);
    assert_eq!(
        value["features"],
        serde_json::json!(["verify", "bundle", "batch_over_100"])
    );
    assert_eq!(value["usage"]["quota"]["limit"], 50_000);

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/billing/subscription")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let value = json(response).await;
    assert_eq!(value["planCode"], "starter");
    assert_eq!(value["status"], "active");

    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/billing/invoices")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let invoices = json(response).await;
    assert_eq!(invoices, serde_json::json!([]));
}
