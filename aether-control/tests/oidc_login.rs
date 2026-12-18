//! Browser OIDC login (authorization code + PKCE): `/v1/auth/oidc/config|start|callback`
//! and `/v1/auth/me`, against a local mock IdP (discovery, JWKS, token endpoint).

use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use http_body_util::BodyExt;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{json, Value};
use tower::ServiceExt;

use aether_control::auth::{AuthConfig, OidcConfig};
use aether_control::http::router_with;
use aether_control::store::ControlStore;

const KEY: &str = "sk-control-oidc-login-0123456789";
const LOGIN_JWKS: &str = include_str!("fixtures/oidc/login_jwks.json");
const LOGIN_PEM: &str = include_str!("fixtures/oidc/login_rsa.pem");

const REDIRECT_URL: &str = "http://localhost:3000/control/v1/auth/oidc/callback";

#[derive(Clone)]
struct MockIdp {
    base: String,
    /// Nonce, который IdP обязан вписать в id_token (берётся из authorize URL).
    nonce: Arc<Mutex<Option<String>>>,
}

async fn discovery(State(idp): State<MockIdp>) -> Json<Value> {
    Json(json!({
        "issuer": "https://idp.example.com",
        "authorization_endpoint": format!("{}/authorize", idp.base),
        "token_endpoint": format!("{}/token", idp.base),
        "jwks_uri": format!("{}/jwks", idp.base),
    }))
}

async fn jwks() -> Response {
    ([(header::CONTENT_TYPE, "application/json")], LOGIN_JWKS).into_response()
}

async fn token(State(idp): State<MockIdp>, body: String) -> Response {
    let valid = body.contains("code=good-code")
        && body.contains("code_verifier=")
        && body.contains("client_secret=secret");
    if !valid {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid_grant" })),
        )
            .into_response();
    }
    let nonce = idp.nonce.lock().unwrap().clone().unwrap_or_default();
    let now = chrono::Utc::now().timestamp();
    let claims = json!({
        "iss": "https://idp.example.com",
        "aud": "aether-control",
        "sub": "u-1",
        "email": "ops@acme.test",
        "name": "Ops Admin",
        "role": "admin",
        "nonce": nonce,
        "iat": now,
        "exp": now + 600,
    });
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("test-rsa-1".to_string());
    let key = match EncodingKey::from_rsa_pem(LOGIN_PEM.as_bytes()) {
        Ok(key) => key,
        Err(error) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, error.to_string()).into_response()
        }
    };
    match jsonwebtoken::encode(&header, &claims, &key) {
        Ok(id_token) => (
            StatusCode::OK,
            Json(json!({ "id_token": id_token, "token_type": "Bearer" })),
        )
            .into_response(),
        Err(error) => (StatusCode::INTERNAL_SERVER_ERROR, error.to_string()).into_response(),
    }
}

async fn start_mock_idp() -> (String, Arc<Mutex<Option<String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let nonce = Arc::new(Mutex::new(None));
    let router = Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/jwks", get(jwks))
        .route("/token", post(token))
        .with_state(MockIdp {
            base: base.clone(),
            nonce: nonce.clone(),
        });
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (base, nonce)
}

fn app_with_idp(base: &str, browser_login: bool) -> Router {
    let mut oidc = OidcConfig::new("https://idp.example.com", "aether-control", "org_acme")
        .with_discovery_base(base);
    if browser_login {
        oidc = oidc.with_client("secret", REDIRECT_URL);
    }
    router_with(
        ControlStore::demo(),
        AuthConfig::api_key("org_acme", KEY).with_oidc(oidc),
    )
}

fn http_get(uri: &str) -> axum::http::Request<axum::body::Body> {
    axum::http::Request::builder()
        .uri(uri)
        .body(axum::body::Body::empty())
        .unwrap()
}

fn http_get_auth(uri: &str, token: &str) -> axum::http::Request<axum::body::Body> {
    axum::http::Request::builder()
        .uri(uri)
        .header("authorization", format!("Bearer {token}"))
        .body(axum::body::Body::empty())
        .unwrap()
}

async fn send(app: &Router, request: axum::http::Request<axum::body::Body>) -> Response {
    app.clone().oneshot(request).await.unwrap()
}

fn location(response: &Response) -> String {
    response
        .headers()
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string()
}

/// Pull `state=...` out of the authorize redirect URL.
fn state_from(location: &str) -> String {
    location
        .split(['?', '&'])
        .find_map(|part| part.strip_prefix("state="))
        .expect("state in authorize url")
        .to_string()
}

/// Pull `nonce=...` out of the authorize redirect URL (what the IdP must echo).
fn nonce_from(location: &str) -> String {
    location
        .split(['?', '&'])
        .find_map(|part| part.strip_prefix("nonce="))
        .expect("nonce in authorize url")
        .to_string()
}

async fn json_body(response: Response) -> Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).expect("json")
}

#[tokio::test]
async fn config_reports_browser_login_available() {
    let (base, _nonce) = start_mock_idp().await;
    let app = app_with_idp(&base, true);
    let response = send(&app, http_get("/v1/auth/oidc/config")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["enabled"], true);
    assert_eq!(body["startUrl"], "/v1/auth/oidc/start");

    let off = app_with_idp(&base, false);
    let body = json_body(send(&off, http_get("/v1/auth/oidc/config")).await).await;
    assert_eq!(body["enabled"], false);
}

#[tokio::test]
async fn start_redirects_to_authorize_with_state_nonce_and_pkce() {
    let (base, _nonce) = start_mock_idp().await;
    let app = app_with_idp(&base, true);
    let response = send(&app, http_get("/v1/auth/oidc/start")).await;
    assert!(response.status().is_redirection(), "{}", response.status());
    let location = location(&response);

    assert!(location.starts_with(&format!("{base}/authorize?")), "{location}");
    assert!(location.contains("response_type=code"));
    assert!(location.contains("client_id=aether-control"));
    assert!(location.contains("code_challenge_method=S256"));
    assert!(location.contains("code_challenge="));
    assert!(location.contains("nonce="));
    assert!(location.contains("state="));
    assert!(location.contains("scope=openid%20email%20profile"));
    let redirect_encoded = REDIRECT_URL.replace(':', "%3A").replace('/', "%2F");
    assert!(location.contains(&format!("redirect_uri={redirect_encoded}")));
}

#[tokio::test]
async fn callback_exchanges_the_code_and_the_token_opens_the_cabinet() {
    let (base, nonce_cell) = start_mock_idp().await;
    let app = app_with_idp(&base, true);

    let start = send(&app, http_get("/v1/auth/oidc/start")).await;
    let authorize = location(&start);
    let state = state_from(&authorize);
    *nonce_cell.lock().unwrap() = Some(nonce_from(&authorize));
    let callback = send(
        &app,
        http_get(&format!("/v1/auth/oidc/callback?code=good-code&state={state}")),
    )
    .await;
    assert!(callback.status().is_redirection(), "{}", callback.status());
    let location = location(&callback);
    assert!(
        location.starts_with("http://localhost:3000/login?token="),
        "{location}"
    );
    let token = location.split("token=").nth(1).unwrap().to_string();

    // The id_token works as a Bearer on the control API and on /v1/auth/me.
    let usage = send(&app, http_get_auth("/v1/usage", &token)).await;
    assert_eq!(usage.status(), StatusCode::OK);

    let me = send(&app, http_get_auth("/v1/auth/me", &token)).await;
    assert_eq!(me.status(), StatusCode::OK);
    let profile = json_body(me).await;
    assert_eq!(profile["email"], "ops@acme.test");
    assert_eq!(profile["name"], "Ops Admin");
    assert_eq!(profile["role"], "admin");
    assert_eq!(profile["plan"], "free");
}

#[tokio::test]
async fn state_is_one_time_and_a_bad_code_is_rejected() {
    let (base, nonce_cell) = start_mock_idp().await;
    let app = app_with_idp(&base, true);

    let authorize = location(&send(&app, http_get("/v1/auth/oidc/start")).await);
    let state = state_from(&authorize);
    *nonce_cell.lock().unwrap() = Some(nonce_from(&authorize));
    let first = send(
        &app,
        http_get(&format!("/v1/auth/oidc/callback?code=good-code&state={state}")),
    )
    .await;
    assert!(first.status().is_redirection());

    // Replaying the same state is refused (state is consumed on first use).
    let replay = send(
        &app,
        http_get(&format!("/v1/auth/oidc/callback?code=good-code&state={state}")),
    )
    .await;
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);

    // Unknown state and a bad code (token endpoint 400) are refused as well.
    let bad_state = send(
        &app,
        http_get("/v1/auth/oidc/callback?code=good-code&state=unknown"),
    )
    .await;
    assert_eq!(bad_state.status(), StatusCode::UNAUTHORIZED);

    let state2 = state_from(&location(&send(&app, http_get("/v1/auth/oidc/start")).await));
    let bad_code = send(
        &app,
        http_get(&format!("/v1/auth/oidc/callback?code=bad-code&state={state2}")),
    )
    .await;
    assert_eq!(bad_code.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn start_returns_503_when_browser_login_is_not_configured() {
    let (base, _nonce) = start_mock_idp().await;
    let app = app_with_idp(&base, false);
    let response = send(&app, http_get("/v1/auth/oidc/start")).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}
