//! Org-level evidence export (`GET /v1/evidence/export`): every action with its
//! receipt digest, bound by one manifest hash an auditor recomputes offline.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use axum::Router;
use http_body_util::BodyExt;
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use tower::ServiceExt;

use aether_control::http::router;
use aether_control::model::*;
use aether_control::store::ControlStore;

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

async fn read<T: DeserializeOwned>(response: Response) -> T {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).expect("json response")
}

async fn create(app: &Router, key: &str, target: &str) -> GovernedAction {
    let response = app
        .clone()
        .oneshot(post(
            "/v1/actions",
            json!({
                "agent": "refund-agent",
                "workflow": "Refunds & credits",
                "action": "issue_credit",
                "target": target,
                "amountCents": 42_000,
                "effect": "irreversible",
                "basis": ["ticket:TCK-1"],
                "idempotencyKey": key
            }),
        ))
        .await
        .unwrap();
    read(response).await
}

#[tokio::test]
async fn export_requires_starter_and_carries_a_manifest_hash() {
    // Free plan: the export is a Starter+ capability, like the per-action bundle.
    let free = router(ControlStore::demo());
    let denied = free.oneshot(get("/v1/evidence/export")).await.unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let denied: Value = read(denied).await;
    assert_eq!(denied["error"]["code"], "plan_required");

    // Starter: one executed action, then export.
    let starter = router(ControlStore::demo().with_plan_code("starter"));
    let action = create(&starter, "key-export-1", "order-export-1").await;
    starter
        .clone()
        .oneshot(post(&format!("/v1/actions/{}/execute", action.id), json!({})))
        .await
        .unwrap();

    let response = starter.oneshot(get("/v1/evidence/export")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let manifest: Value = read(response).await;

    assert_eq!(manifest["spec"], "aether-evidence-export/1");
    assert!(manifest["org_id"].as_str().is_some());

    let rows = manifest["actions"].as_array().expect("actions array");
    let row = rows
        .iter()
        .find(|row| row["action_id"] == json!(action.id))
        .expect("the executed action is listed");
    assert_eq!(row["status"], "executed");
    let digest = row["receipt_sha256"]
        .as_str()
        .expect("an executed action carries a receipt digest");
    assert_eq!(digest.len(), 64, "receipt digest is a sha256 hex");

    // The append-only chain covers every listed action and verifies.
    assert_eq!(manifest["chain_ok"], json!(true));
    let chain = manifest["chain"].as_array().expect("chain array");
    assert_eq!(chain.len(), rows.len(), "one chain entry per listed action");

    // The manifest hash is SHA-256 over the canonical form without itself, so a
    // third party can recompute it offline.
    let canonical = evidence_core::canonical_bytes_without(&manifest, &["manifest_hash"]);
    let expected = format!("sha256:{}", evidence_core::sha256_hex(&canonical));
    assert_eq!(manifest["manifest_hash"], json!(expected));
}
