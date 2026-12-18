use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use proof_registry::http::router_with_identity;
use proof_registry::identity::{
    IdentityConfig, IdentityError, IdentityVerifier, Introspection, IntrospectionTransport,
};
use proof_registry::Store;
use tower::ServiceExt;

struct Fake {
    result: Result<Introspection, IdentityError>,
}

impl IntrospectionTransport for Fake {
    fn introspect(
        &self,
        _config: &IdentityConfig,
        _key: &str,
    ) -> Result<Introspection, IdentityError> {
        match &self.result {
            Ok(value) => Ok(value.clone()),
            Err(IdentityError::Rejected) => Err(IdentityError::Rejected),
            Err(IdentityError::Unreachable(message)) => {
                Err(IdentityError::Unreachable(message.clone()))
            }
        }
    }
}

fn config(fallback_local: bool) -> IdentityConfig {
    IdentityConfig {
        url: "http://identity.test".into(),
        token: Some("operator".into()),
        product: "proof".into(),
        cache_ttl: Duration::from_secs(60),
        fallback_local,
    }
}

fn introspection(products: &[&str], scopes: &[&str]) -> Introspection {
    Introspection {
        org_id: "org_identity".into(),
        user_id: Some("usr_1".into()),
        role: "member".into(),
        scopes: scopes.iter().map(|item| (*item).to_string()).collect(),
        products: products.iter().map(|item| (*item).to_string()).collect(),
    }
}

fn request(uri: &str, key: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder().method("GET").uri(uri);
    if let Some(key) = key {
        builder = builder.header("authorization", format!("Bearer {key}"));
    }
    builder.body(Body::empty()).unwrap()
}

#[tokio::test]
async fn identity_scope_is_enforced_before_the_handler() {
    let verifier = Arc::new(IdentityVerifier::new(
        config(false),
        Arc::new(Fake {
            result: Ok(introspection(&["aether"], &["aether:*"])),
        }),
    ));
    let app = router_with_identity(Arc::new(Store::default()), Some(verifier));
    let response = app
        .oneshot(request("/v1/proofs", Some("pl_aether")))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_proof_key_is_accepted_without_a_local_store_entry() {
    let verifier = Arc::new(IdentityVerifier::new(
        config(false),
        Arc::new(Fake {
            result: Ok(introspection(&["proof"], &["proof:*"])),
        }),
    ));
    let app = router_with_identity(Arc::new(Store::default()), Some(verifier));
    let response = app
        .oneshot(request("/v1/proofs", Some("pl_proof")))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn an_unreachable_identity_fails_closed_by_default() {
    let verifier = Arc::new(IdentityVerifier::new(
        config(false),
        Arc::new(Fake {
            result: Err(IdentityError::Unreachable("timeout".into())),
        }),
    ));
    let store = Store::with_key("sk_local", "org_local");
    let app = router_with_identity(Arc::new(store), Some(verifier));
    let response = app
        .oneshot(request("/v1/proofs", Some("sk_local")))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn the_offline_key_is_used_only_when_fallback_is_explicit() {
    let verifier = Arc::new(IdentityVerifier::new(
        config(true),
        Arc::new(Fake {
            result: Err(IdentityError::Unreachable("timeout".into())),
        }),
    ));
    let store = Store::with_key("sk_local", "org_local");
    let app = router_with_identity(Arc::new(store), Some(verifier));
    let response = app
        .oneshot(request("/v1/proofs", Some("sk_local")))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}
