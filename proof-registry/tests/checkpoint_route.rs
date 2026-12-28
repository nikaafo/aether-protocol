//! Tests for `GET /v1/checkpoint` and `GET /v1/checkpoint/inclusion/:id`.
//!
//! Run: `cargo test -p proof-registry --test checkpoint_route`

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use evidence_core::{canonical_bytes_without, Signer};
use http_body_util::BodyExt;
use proof_registry::checkpoint::Checkpoint;
use proof_registry::checkpoint_service::CheckpointService;
use proof_registry::domain::{CreateArtifact, Profile};
use proof_registry::http::router_with_checkpoints;
use proof_registry::store::{ProofStore, Store};
use proof_registry::transparency::TransparencyReceipt;
use serde_json::{json, Value};
use tower::ServiceExt;

fn issuer() -> Signer {
    Signer::from_hex_seed("issuer-1", &"11".repeat(32)).unwrap()
}

fn registry_signer() -> Signer {
    let mut acc: u64 = 0x9E37_79B9;
    for byte in "registry-2026".bytes() {
        acc = acc.wrapping_mul(31).wrapping_add(byte as u64);
    }
    let seed = format!("{acc:016x}").repeat(4);
    Signer::from_hex_seed("registry-2026", &seed).unwrap()
}

fn request(public: bool, amount: i64) -> CreateArtifact {
    let payload = json!({
        "action": "issue_credit",
        "target": "order-778",
        "amount_cents": amount,
        "executed_at": "2026-11-17T10:00:00Z"
    });
    let skip = Profile::ActionReceiptV10.skip_fields();
    let signature = issuer().sign_bytes_hex_prefixed(&canonical_bytes_without(&payload, skip));
    CreateArtifact {
        org_id: "org_demo".into(),
        subject_type: "action".into(),
        subject_id: "act_1".into(),
        public,
        profile: "action-receipt/1.0".into(),
        payload,
        signature,
        key_id: "issuer-1".into(),
        public_key_hex: issuer().public_hex(),
    }
}

async fn read_json(response: axum::response::Response) -> Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn the_checkpoint_route_signs_the_public_registry() {
    let store = Store::for_tests();
    let first = store.create(request(true, 12_000)).unwrap();
    let second = store.create(request(true, 42_000)).unwrap();
    // A private artifact must not enter the public tree.
    let _private = store.create(request(false, 9_000)).unwrap();

    let store_arc: Arc<dyn ProofStore> = Arc::new(store);
    let service = Arc::new(CheckpointService::new(registry_signer()));
    let app = router_with_checkpoints(store_arc, None, Some(service));

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/checkpoint")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let checkpoint: Checkpoint = serde_json::from_value(read_json(response).await).unwrap();

    proof_registry::checkpoint::verify(&checkpoint, &registry_signer().public_hex())
        .expect("the checkpoint must verify with the registry public key");
    assert_eq!(
        checkpoint.tree_size, 2,
        "two public artifacts, one private ignored"
    );

    // An inclusion receipt for each public artifact verifies offline.
    for artifact in [&first, &second] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/checkpoint/inclusion/{}", artifact.id))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let receipt: TransparencyReceipt =
            serde_json::from_value(read_json(response).await).unwrap();
        proof_registry::transparency::verify(
            &receipt,
            artifact.digest.as_bytes(),
            &registry_signer().public_hex(),
        )
        .expect("the transparency receipt must verify offline");
    }
}

#[tokio::test]
async fn an_unknown_or_private_artifact_is_404() {
    let store = Store::for_tests();
    let _ = store.create(request(true, 12_000)).unwrap();
    let private = store.create(request(false, 9_000)).unwrap();

    let store_arc: Arc<dyn ProofStore> = Arc::new(store);
    let service = Arc::new(CheckpointService::new(registry_signer()));
    let app = router_with_checkpoints(store_arc, None, Some(service));

    for id in ["does-not-exist".to_string(), private.id] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/checkpoint/inclusion/{id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "id={id}");
    }
}

#[tokio::test]
async fn without_a_signing_key_the_checkpoint_route_is_unavailable() {
    let store_arc: Arc<dyn ProofStore> = Arc::new(Store::for_tests());
    let app = router_with_checkpoints(store_arc, None, None);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/checkpoint")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}
