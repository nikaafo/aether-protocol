use axum::body::Body;
use axum::http::{Request, StatusCode};
use evidence_core::{canonical_bytes, canonical_bytes_without, digest_without, Signer};
use http_body_util::BodyExt;
use proof_registry::domain::*;
use proof_registry::{http::router, Store};
use serde_json::{json, Value};
use tower::ServiceExt;

fn signer() -> Signer {
    Signer::from_hex_seed("issuer-1", &"11".repeat(32)).unwrap()
}

fn verifier() -> Signer {
    Signer::from_hex_seed("verifier-1", &"22".repeat(32)).unwrap()
}

fn payload() -> Value {
    json!({
        "action": "issue_credit",
        "target": "order-778",
        "amount_cents": 42000,
        "executed_at": "2026-11-17T10:00:00Z"
    })
}

fn request(public: bool) -> CreateArtifact {
    let payload = payload();
    let skip = Profile::ActionReceiptV10.skip_fields();
    let signature = signer().sign_bytes_hex_prefixed(&canonical_bytes_without(&payload, skip));
    CreateArtifact {
        org_id: "org_demo".into(),
        subject_type: "action".into(),
        subject_id: "act_1".into(),
        public,
        profile: "action-receipt/1.0".into(),
        payload,
        signature,
        key_id: "issuer-1".into(),
        public_key_hex: signer().public_hex(),
    }
}

fn attestation(artifact: &Artifact) -> CreateAttestation {
    let body = json!({
        "artifact_id": artifact.id,
        "digest": artifact.digest,
        "verifier": "university-lab",
        "status": AttestationStatus::Verified,
        "comment": "reproduced and checked"
    });
    let signature = verifier().sign_bytes_hex_prefixed(&canonical_bytes(&body));
    CreateAttestation {
        verifier: "university-lab".into(),
        status: AttestationStatus::Verified,
        comment: "reproduced and checked".into(),
        key_id: "verifier-1".into(),
        public_key_hex: verifier().public_hex(),
        signature,
    }
}

#[test]
fn create_verify_and_attest() {
    let store = Store::for_tests();
    let artifact = store.create(request(true)).expect("artifact");
    assert_eq!(artifact.status, ArtifactStatus::Claimed);
    assert_eq!(
        artifact.digest,
        digest_without(&artifact.payload, Profile::ActionReceiptV10.skip_fields())
    );

    let report = store.verify(&artifact.id).expect("verify");
    assert!(report.valid, "{report:?}");
    assert!(report.signature_ok);

    let attested = store
        .attest(&artifact.id, attestation(&artifact))
        .expect("attest");
    assert_eq!(attested.status, ArtifactStatus::Verified);
    assert_eq!(attested.attestations.len(), 1);
    assert!(store.verify(&artifact.id).unwrap().valid);
    assert_eq!(store.public_registry().len(), 1);
}

#[test]
fn a_tampered_signature_is_rejected() {
    let store = Store::for_tests();
    let mut req = request(true);
    req.signature = signer().sign_bytes_hex_prefixed(b"different payload");
    assert!(store.create(req).is_err());
}

#[test]
fn private_artifacts_do_not_enter_the_public_registry() {
    let store = Store::for_tests();
    let private = store.create(request(false)).unwrap();
    assert!(store.get(&private.id).is_some());
    assert!(store.public_registry().is_empty());
}

#[tokio::test]
async fn http_create_and_public_verify() {
    let app = router(Store::for_tests());
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/proofs")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&request(true)).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let artifact: Value = serde_json::from_slice(&bytes).unwrap();
    let id = artifact["id"].as_str().unwrap();

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/registry/{id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let response = app
        .oneshot(
            Request::builder()
                .uri(format!("/v1/verify/{id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let report: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(report["valid"], true);
}

#[test]
fn worm_writes_the_artifact_once() {
    use proof_registry::worm::WormStore;
    let root = std::env::temp_dir().join(format!("proof-worm-{}", uuid::Uuid::new_v4()));
    let store = Store::for_tests().with_worm(WormStore::new(&root));
    let artifact = store.create(request(true)).expect("artifact");
    assert!(root.join(format!("proofs/{}.json", artifact.id)).is_file());
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn usage_counts_the_workspace() {
    use proof_registry::store::ProofStore;
    let store = Store::for_tests();
    store.create(request(true)).expect("artifact");
    let usage = store.usage("org_demo").await.expect("usage");
    assert_eq!(usage.used, 1);
    assert_eq!(usage.limit, 1_000);
}
