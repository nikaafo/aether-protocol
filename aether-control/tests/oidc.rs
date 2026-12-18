//! OIDC id_token через HTTP-middleware control plane: `Authorization: Bearer
//! <id_token>` (RS256/ES256 по JWKS IdP) пускает именованного пользователя.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

use aether_control::auth::{AuthConfig, OidcConfig, OidcJwks};
use aether_control::http::router_with;
use aether_control::store::ControlStore;

const KEY: &str = "sk-control-oidc-0123456789";

fn jwks() -> OidcJwks {
    serde_json::from_str(include_str!("fixtures/oidc/jwks.json")).expect("jwks fixture")
}

fn app_with_oidc() -> Router {
    let oidc = OidcConfig::new("https://idp.example.com", "aether-control", "org_acme")
        .with_jwks(jwks());
    router_with(
        ControlStore::demo(),
        AuthConfig::api_key("org_acme", KEY).with_oidc(oidc),
    )
}

async fn usage_status(app: &Router, token: &str) -> StatusCode {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/usage")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    response.status()
}

#[tokio::test]
async fn id_token_authenticates_and_returns_the_usage_report() {
    let app = app_with_oidc();
    let rs256 = include_str!("fixtures/oidc/rs256.jwt").trim();
    let es256 = include_str!("fixtures/oidc/es256.jwt").trim();

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/usage")
                .header("authorization", format!("Bearer {rs256}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let usage: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(usage["executed"], 120);

    assert_eq!(usage_status(&app, es256).await, StatusCode::OK);
}

#[tokio::test]
async fn invalid_or_expired_id_token_is_unauthorized() {
    let app = app_with_oidc();
    let forged = include_str!("fixtures/oidc/rs256_other_key.jwt").trim();
    let expired = include_str!("fixtures/oidc/expired.jwt").trim();

    assert_eq!(usage_status(&app, forged).await, StatusCode::UNAUTHORIZED);
    assert_eq!(usage_status(&app, expired).await, StatusCode::UNAUTHORIZED);
    assert_eq!(usage_status(&app, "not-a-token").await, StatusCode::UNAUTHORIZED);
}
