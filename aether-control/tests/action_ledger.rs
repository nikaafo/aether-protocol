//! Action Ledger acceptance tests (TZ §11, in-memory store).
//!
//! These exercise the promises that do not need Postgres: replay returns the
//! same action, execute is exactly-once, a denied action has no receipt, and a
//! key from another tenant sees nothing.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use axum::Router;
use http_body_util::BodyExt;
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use tower::ServiceExt;

use aether_control::auth::AuthConfig;
use aether_control::http::{router, router_with};
use aether_control::model::*;
use aether_control::store::ControlStore;

const KEY: &str = "sk-control-ledger-0123456789";
const OTHER_KEY: &str = "sk-control-other-9876543210";

fn post(uri: &str, body: Value) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn get(uri: &str, key: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder().uri(uri);
    if let Some(key) = key {
        builder = builder.header("authorization", format!("Bearer {key}"));
    }
    builder.body(Body::empty()).unwrap()
}

async fn read<T: DeserializeOwned>(response: Response) -> T {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).expect("json response")
}

async fn create(
    app: &Router,
    key: &str,
    target: &str,
    amount: u64,
) -> (StatusCode, GovernedAction) {
    let response = app
        .clone()
        .oneshot(post(
            "/v1/actions",
            json!({
                "agent": "refund-agent",
                "workflow": "Refunds & credits",
                "action": "issue_credit",
                "target": target,
                "amountCents": amount,
                "effect": "irreversible",
                "basis": ["ticket:TCK-1"],
                "idempotencyKey": key
            }),
        ))
        .await
        .unwrap();
    let status = response.status();
    (status, read(response).await)
}

#[tokio::test]
async fn replay_of_a_create_returns_the_same_action_and_200() {
    let app = router(ControlStore::demo());

    let (first_status, first) = create(&app, "key-replay-1", "order-replay-1", 42_000).await;
    assert_eq!(first_status, StatusCode::CREATED);

    let (second_status, second) = create(&app, "key-replay-1", "order-replay-1", 42_000).await;
    assert_eq!(
        second_status,
        StatusCode::OK,
        "replay is not a new resource"
    );
    assert_eq!(second.id, first.id, "the same key must return the same id");
}

#[tokio::test]
async fn execute_twice_is_one_execution_and_one_conflict() {
    let app = router(ControlStore::demo());
    // Демо-store сидит метрики (Executed 120 / Blocked 18 / Duplicated 7 /
    // Escalated 4), поэтому считаем дельту, а не абсолют.
    let before: UsageReport = read(
        app.clone()
            .oneshot(get("/v1/usage", None))
            .await
            .unwrap(),
    )
    .await;
    let (_, action) = create(&app, "key-once-1", "order-once-1", 42_000).await;
    assert_eq!(action.status, ActionStatus::Approved);

    let first = app
        .clone()
        .oneshot(post(
            &format!("/v1/actions/{}/execute", action.id),
            json!({}),
        ))
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    let executed: ExecutedAction = read(first).await;
    assert_eq!(executed.action.status, ActionStatus::Executed);

    let second = app
        .clone()
        .oneshot(post(
            &format!("/v1/actions/{}/execute", action.id),
            json!({}),
        ))
        .await
        .unwrap();
    assert_eq!(second.status(), StatusCode::CONFLICT);

    let usage: UsageReport = read(app.oneshot(get("/v1/usage", None)).await.unwrap()).await;
    assert_eq!(
        usage.executed,
        before.executed + 1,
        "metering counts executions, not allows"
    );
}

#[tokio::test]
async fn denied_action_has_no_receipt_and_shows_the_rule() {
    let app = router(ControlStore::demo());
    let (status, action) = create(&app, "key-deny-1", "order-deny-1", 250_000).await;

    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(action.verdict, Verdict::Deny);
    assert_eq!(action.status, ActionStatus::Blocked);
    assert!(action.rule.contains("hard cap"), "{}", action.rule);

    let receipt = app
        .clone()
        .oneshot(get(&format!("/v1/actions/{}/receipt", action.id), None))
        .await
        .unwrap();
    assert_eq!(receipt.status(), StatusCode::CONFLICT);

    let detail: GovernedAction = read(
        app.oneshot(get(&format!("/v1/actions/{}", action.id), None))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(detail.status, ActionStatus::Blocked);
    assert!(detail.rule.contains("hard cap"));
}

#[tokio::test]
async fn another_tenant_reads_zero_rows() {
    let app = router_with(
        ControlStore::demo(),
        AuthConfig::api_key("org_acme", KEY).with_key("org_northwind", OTHER_KEY),
    );
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/actions")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {KEY}"))
                .body(Body::from(
                    json!({
                        "agent": "refund-agent",
                        "workflow": "Refunds & credits",
                        "action": "issue_credit",
                        "target": "order-tenant-1",
                        "amountCents": 1000,
                        "effect": "reversible",
                        "idempotencyKey": "key-tenant-1"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let action: GovernedAction = read(response).await;

    let foreign = app
        .clone()
        .oneshot(get(&format!("/v1/actions/{}", action.id), Some(OTHER_KEY)))
        .await
        .unwrap();
    assert_eq!(foreign.status(), StatusCode::NOT_FOUND);

    let list: Vec<GovernedAction> = read(
        app.oneshot(get("/v1/actions", Some(OTHER_KEY)))
            .await
            .unwrap(),
    )
    .await;
    assert!(list.is_empty(), "northwind must not see acme actions");
}

#[tokio::test]
async fn shadow_policy_allows_and_says_would_deny() {
    let app = router(ControlStore::demo());
    let response = app
        .oneshot(post(
            "/v1/actions",
            json!({
                "agent": "identity-agent",
                "workflow": "Account deletion",
                "action": "delete_account",
                "target": "account-1",
                "amountCents": 0,
                "effect": "irreversible",
                "basis": [],
                "idempotencyKey": "key-shadow-1",
                "policyId": "irreversible-deny-v1"
            }),
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::CREATED);
    let action: GovernedAction = read(response).await;
    assert_eq!(action.verdict, Verdict::Allow);
    assert!(
        action.rule.starts_with("shadow: would deny"),
        "{}",
        action.rule
    );
}

#[tokio::test]
async fn accepts_agent_id_alias_from_the_quickstart() {
    let app = router(ControlStore::demo());
    let response = app
        .oneshot(post(
            "/v1/actions",
            json!({
                "agentId": "ag_refund",
                "action": "issue_credit",
                "target": "order-778",
                "amountCents": 42000,
                "effect": "irreversible",
                "basis": ["ticket:TCK-4412"],
                "idempotencyKey": "key-778"
            }),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let action: GovernedAction = read(response).await;
    assert_eq!(action.agent, "ag_refund");
    assert_eq!(action.workflow, "", "workflow is optional");
}

#[tokio::test]
async fn verify_is_public_and_available_without_a_key() {
    let app = router_with(
        ControlStore::demo(),
        AuthConfig::api_key("org_acme", KEY).with_key("org_northwind", OTHER_KEY),
    );

    // Fetch a receipt with a key (the cabinet does this)…
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/actions/act-1042/receipt")
                .header("authorization", format!("Bearer {KEY}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let receipt: aether_control::model::ActionReceipt = read(response).await;

    // …then verify it without any credential: invariant 3.
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/receipts/verify")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "receipt": receipt }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let value: Value = read(response).await;
    assert_eq!(value["digestOk"], true, "{value}");
    assert_eq!(value["specOk"], true);
}

#[tokio::test]
async fn idempotency_header_must_match_the_body() {
    let app = router(ControlStore::demo());
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/actions")
                .header("content-type", "application/json")
                .header("idempotency-key", "key-from-header")
                .body(Body::from(
                    json!({
                        "agent": "refund-agent",
                        "workflow": "Refunds & credits",
                        "action": "issue_credit",
                        "target": "order-header-1",
                        "amountCents": 1000,
                        "effect": "reversible",
                        "idempotencyKey": "key-from-body"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn request_id_is_echoed_on_success() {
    let app = router(ControlStore::demo());
    let response = app
        .oneshot(
            Request::builder()
                .uri("/health")
                .header("x-request-id", "req_client_1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        response
            .headers()
            .get("x-request-id")
            .and_then(|value| value.to_str().ok()),
        Some("req_client_1")
    );
}

#[tokio::test]
async fn seeded_history_replays_not_only_runtime_actions() {
    let app = router(ControlStore::demo());
    let (status, action) = create(&app, "key-credit-778", "order-778", 42_000).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(action.id, "act-1042");
    assert_eq!(action.status, ActionStatus::Executed);
}

#[tokio::test]
async fn api_key_lifecycle_authenticates_and_revokes() {
    let admin = "sk-control-admin-0123456789";
    let app = router_with(
        ControlStore::demo()
            .with_key_pepper("test-pepper")
            .with_plan_code("growth"),
        AuthConfig::api_key("org_acme", admin),
    );

    let created = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/api-keys")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {admin}"))
                .body(Body::from(
                    json!({ "name": "CI developer", "role": "developer" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    let created: CreatedApiKey = read(created).await;
    assert!(created.secret.starts_with("sk_live_"));
    assert_eq!(created.api_key.name, "CI developer");

    // The new key authenticates immediately.
    let list = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/actions")
                .header("authorization", format!("Bearer {}", created.secret))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list.status(), StatusCode::OK);

    // A viewer cannot mint keys.
    let viewer = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/api-keys")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {admin}"))
                .body(Body::from(
                    json!({ "name": "Read only", "role": "viewer" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let viewer: CreatedApiKey = read(viewer).await;
    let forbidden = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/api-keys")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {}", viewer.secret))
                .body(Body::from(json!({ "name": "Nope" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    // An admin may not mint an owner key (privilege escalation).
    let admin_key = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/api-keys")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {admin}"))
                .body(Body::from(
                    json!({ "name": "Admin", "role": "admin" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let admin_key: CreatedApiKey = read(admin_key).await;
    let escalation = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/api-keys")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {}", admin_key.secret))
                .body(Body::from(
                    json!({ "name": "Owner", "role": "owner" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(escalation.status(), StatusCode::FORBIDDEN);

    // Revocation is immediate.
    let revoked = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/v1/api-keys/{}", created.api_key.id))
                .header("authorization", format!("Bearer {admin}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoked.status(), StatusCode::NO_CONTENT);

    let after = app
        .oneshot(
            Request::builder()
                .uri("/v1/actions")
                .header("authorization", format!("Bearer {}", created.secret))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(after.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn audit_records_the_action_lifecycle() {
    let app = router(ControlStore::demo().with_plan_code("growth"));
    let (_, action) = create(&app, "key-audit-1", "order-audit-1", 42_000).await;
    let executed = app
        .clone()
        .oneshot(post(
            &format!("/v1/actions/{}/execute", action.id),
            json!({}),
        ))
        .await
        .unwrap();
    assert_eq!(executed.status(), StatusCode::OK);

    let audit: Vec<AuditEvent> =
        read(app.oneshot(get("/v1/audit?limit=20", None)).await.unwrap()).await;
    assert!(
        audit.iter().any(|event| event.action == "created"),
        "created event missing: {audit:?}"
    );
    assert!(
        audit.iter().any(|event| event.action == "executed"),
        "executed event missing: {audit:?}"
    );
    assert!(audit.iter().all(|event| event.org_id == "org_acme"));
}

#[tokio::test]
async fn spec_and_jwks_are_public() {
    let signer =
        aether_control::receipt::ReceiptSigner::from_hex("jwks-key-1", &"11".repeat(32)).unwrap();
    let app = router_with(
        ControlStore::demo().with_signer(signer),
        AuthConfig::api_key("org_acme", KEY),
    );

    let spec = app.clone().oneshot(get("/v1/spec", None)).await.unwrap();
    assert_eq!(spec.status(), StatusCode::OK);
    let spec: Value = read(spec).await;
    assert_eq!(spec["receipt_profiles"][0], "aether-action-receipt/0.1");

    let jwks = app
        .oneshot(get("/.well-known/jwks.json", None))
        .await
        .unwrap();
    assert_eq!(jwks.status(), StatusCode::OK);
    let jwks: Value = read(jwks).await;
    assert_eq!(jwks["keys"][0]["kty"], "OKP");
    assert_eq!(jwks["keys"][0]["kid"], "jwks-key-1");
    assert!(jwks["keys"][0]["x"].as_str().unwrap().len() > 40);
}

#[tokio::test]
async fn public_batch_verify_and_plan_gate() {
    let app = router(ControlStore::demo());
    let (_, action) = create(&app, "key-batch-1", "order-batch-1", 42_000).await;
    let executed = app
        .clone()
        .oneshot(post(
            &format!("/v1/actions/{}/execute", action.id),
            json!({}),
        ))
        .await
        .unwrap();
    assert_eq!(executed.status(), StatusCode::OK);
    let receipt: Value = read(
        app.clone()
            .oneshot(get(&format!("/v1/actions/{}/receipt", action.id), None))
            .await
            .unwrap(),
    )
    .await;

    let mut tampered = receipt.clone();
    tampered["intent"]["amount_cents"] = json!(1);
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/receipts/verify/batch")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "receipts": [receipt.clone(), tampered] }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let batch: Value = read(response).await;
    assert_eq!(batch["total"], 2);
    assert_eq!(batch["valid"], 1);
    assert_eq!(batch["invalid"], 1);

    // More than 100 without a key: plan_required, not a free ride.
    let minimal = json!({
        "spec": "aether-action-receipt/0.1",
        "task_id": 1,
        "action_id": "act_batch",
        "actor": { "agent": "a", "org": "o" },
        "intent": {
            "action": "x", "target": "t", "amount_cents": 1,
            "effect": "reversible", "basis": [], "idempotency_key": "k"
        },
        "policy": { "id": "p", "version": "v1", "verdict": "allow", "rule": "r" },
        "journal": [],
        "issued_at": "2026-11-15T00:00:00Z"
    });
    let many: Vec<Value> = (0..101).map(|_| minimal.clone()).collect();
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/receipts/verify/batch")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "receipts": many }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn bundle_needs_starter_and_carries_verification() {
    let free = router(ControlStore::demo());
    let (_, action) = create(&free, "key-bundle-1", "order-bundle-1", 42_000).await;
    let denied = free
        .oneshot(get(&format!("/v1/actions/{}/bundle", action.id), None))
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let denied: Value = read(denied).await;
    assert_eq!(denied["error"]["code"], "plan_required");

    let starter = router(ControlStore::demo().with_plan_code("starter"));
    let (_, action) = create(&starter, "key-bundle-2", "order-bundle-2", 42_000).await;
    starter
        .clone()
        .oneshot(post(
            &format!("/v1/actions/{}/execute", action.id),
            json!({}),
        ))
        .await
        .unwrap();
    let bundle = starter
        .oneshot(get(&format!("/v1/actions/{}/bundle", action.id), None))
        .await
        .unwrap();
    assert_eq!(bundle.status(), StatusCode::OK);
    let bundle: Value = read(bundle).await;
    assert_eq!(bundle["verification"]["digestOk"], true);
    assert!(bundle["bundle_hash"]
        .as_str()
        .unwrap_or_default()
        .starts_with("sha256:"));
}

#[tokio::test]
async fn free_plan_blocks_paid_capabilities() {
    let admin = "sk-control-free-admin-0123456789";
    let app = router_with(ControlStore::demo(), AuthConfig::api_key("org_acme", admin));

    for (method, uri) in [
        ("POST", "/v1/actions/act-1043/human-decision"),
        ("GET", "/v1/audit"),
    ] {
        let builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {admin}"))
            .header("content-type", "application/json");
        let request = if method == "POST" {
            builder
                .body(Body::from(
                    json!({ "by": "ops@acme", "decision": "approved" }).to_string(),
                ))
                .unwrap()
        } else {
            builder.body(Body::empty()).unwrap()
        };
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(
            response.status(),
            StatusCode::FORBIDDEN,
            "{method} {uri} must be plan-gated"
        );
        let body: Value = read(response).await;
        assert_eq!(body["error"]["code"], "plan_required", "{method} {uri}");
    }

    // Free includes one developer/viewer key, but not owner/admin and not a
    // second key.
    let keys = app
        .clone()
        .oneshot(get("/v1/api-keys", Some(admin)))
        .await
        .unwrap();
    assert_eq!(keys.status(), StatusCode::OK);

    let first = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/api-keys")
                .header("authorization", format!("Bearer {admin}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "name": "Free developer", "role": "developer" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::CREATED);

    let second = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/api-keys")
                .header("authorization", format!("Bearer {admin}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "name": "Second", "role": "developer" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(second.status(), StatusCode::FORBIDDEN);
    let body: Value = read(second).await;
    assert_eq!(body["error"]["code"], "plan_required");

    let admin_key = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/api-keys")
                .header("authorization", format!("Bearer {admin}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "name": "Admin", "role": "admin" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(admin_key.status(), StatusCode::FORBIDDEN);

    // A new policy on Free: one is included, the demo already has four.
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/policies")
                .header("authorization", format!("Bearer {admin}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "id": "extra-policy",
                        "name": "Extra",
                        "scope": "",
                        "version": "v1",
                        "mode": "enforce",
                        "owner": "ops",
                        "allowedActions": ["issue_credit"],
                        "allowedModels": [],
                        "maxCost1mTokensCents": 0,
                        "maxLatencyBudgetMs": 0,
                        "requireRoute": false,
                        "autoApproveLimitCents": 0,
                        "hardCapCents": 0,
                        "forbidIrreversible": false,
                        "forbidDuplicates": true,
                        "rules": [],
                        "updatedAt": "2026-11-15"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body: Value = read(response).await;
    assert_eq!(body["error"]["code"], "plan_required");
}

#[tokio::test]
async fn starter_batch_over_100_is_allowed_with_a_key() {
    let app = router_with(
        ControlStore::demo().with_plan_code("starter"),
        AuthConfig::api_key("org_acme", KEY),
    );
    let receipt = json!({
        "spec": "aether-action-receipt/0.1",
        "task_id": 1,
        "action_id": "act_batch",
        "actor": { "agent": "a", "org": "o" },
        "intent": {
            "action": "x", "target": "t", "amount_cents": 1,
            "effect": "reversible", "basis": [], "idempotency_key": "k"
        },
        "policy": { "id": "p", "version": "v1", "verdict": "allow", "rule": "r" },
        "journal": [],
        "issued_at": "2026-11-15T00:00:00Z"
    });
    let many: Vec<Value> = (0..101).map(|_| receipt.clone()).collect();
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/receipts/verify/batch")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {KEY}"))
                .body(Body::from(json!({ "receipts": many }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = read(response).await;
    assert_eq!(body["total"], 101);
}

#[tokio::test]
async fn growth_plan_allows_approval_keys_and_audit() {
    let admin = "sk-control-growth-admin-0123456789";
    let app = router_with(
        ControlStore::demo().with_plan_code("growth"),
        AuthConfig::api_key("org_acme", admin),
    );

    let keys = app
        .clone()
        .oneshot(get("/v1/api-keys", Some(admin)))
        .await
        .unwrap();
    assert_eq!(keys.status(), StatusCode::OK);

    let audit = app
        .clone()
        .oneshot(get("/v1/audit", Some(admin)))
        .await
        .unwrap();
    assert_eq!(audit.status(), StatusCode::OK);

    let decision = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/actions/act-1043/human-decision")
                .header("authorization", format!("Bearer {admin}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "by": "ops@acme", "decision": "approved" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(decision.status(), StatusCode::OK);
    let action: GovernedAction = read(decision).await;
    assert_eq!(action.status, ActionStatus::Approved);
}

#[tokio::test]
async fn key_rotation_keeps_old_receipts_verifiable() {
    use std::sync::Arc;

    use aether_control::keyring::Keyring;

    let ring = Arc::new(
        Keyring::from_json(
            &json!([
                { "key_id": "key-a", "seed_hex": "11".repeat(32) },
                { "key_id": "key-b", "seed_hex": "22".repeat(32) }
            ])
            .to_string(),
            Some("key-a"),
        )
        .expect("keyring"),
    );
    let app = router(
        ControlStore::demo()
            .with_keyring(ring)
            .with_plan_code("growth"),
    );

    let (_, first) = create(&app, "key-rotate-1", "order-rotate-1", 42_000).await;
    app.clone()
        .oneshot(post(
            &format!("/v1/actions/{}/execute", first.id),
            json!({}),
        ))
        .await
        .unwrap();
    let receipt: Value = read(
        app.clone()
            .oneshot(get(&format!("/v1/actions/{}/receipt", first.id), None))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(receipt["signature"]["key_id"], "key-a");

    let rotated = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/keys/rotate")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "key_id": "key-b" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rotated.status(), StatusCode::OK);
    let rotated: Value = read(rotated).await;
    assert_eq!(rotated["keyId"], "key-b");

    let (_, second) = create(&app, "key-rotate-2", "order-rotate-2", 42_000).await;
    app.clone()
        .oneshot(post(
            &format!("/v1/actions/{}/execute", second.id),
            json!({}),
        ))
        .await
        .unwrap();
    let new_receipt: Value = read(
        app.clone()
            .oneshot(get(&format!("/v1/actions/{}/receipt", second.id), None))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(new_receipt["signature"]["key_id"], "key-b");

    for old in [&receipt, &new_receipt] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/receipts/verify")
                    .header("content-type", "application/json")
                    .body(Body::from(json!({ "receipt": old }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let value: Value = read(response).await;
        assert_eq!(
            value["valid"], true,
            "old key must stay verifiable: {value}"
        );
        assert_eq!(value["signatureOk"], true);
    }

    let jwks: Value = read(
        app.oneshot(get("/.well-known/jwks.json", None))
            .await
            .unwrap(),
    )
    .await;
    let kids: Vec<&str> = jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|key| key["kid"].as_str())
        .collect();
    assert!(kids.contains(&"key-a"));
    assert!(kids.contains(&"key-b"));
}

#[tokio::test]
async fn rotation_is_plan_gated_on_free() {
    use std::sync::Arc;

    use aether_control::keyring::Keyring;

    let ring = Arc::new(
        Keyring::from_json(
            &json!([
                { "key_id": "key-a", "seed_hex": "11".repeat(32) },
                { "key_id": "key-b", "seed_hex": "22".repeat(32) }
            ])
            .to_string(),
            None,
        )
        .expect("keyring"),
    );
    let app = router(ControlStore::demo().with_keyring(ring));
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/keys/rotate")
                .header("content-type", "application/json")
                .body(Body::from(json!({}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn verifier_accepts_v02_receipts() {
    let app = router(ControlStore::demo());
    let action: GovernedAction = read(
        app.clone()
            .oneshot(get("/v1/actions/act-1042", None))
            .await
            .unwrap(),
    )
    .await;

    let mut receipt = aether_control::receipt::build_with_profile(
        &action,
        aether_control::receipt::ReceiptProfile::V02,
    );
    aether_control::receipt::seal(&mut receipt);
    assert_eq!(receipt.spec, aether_control::receipt::SPEC_V02);

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/receipts/verify")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "receipt": receipt }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let value: Value = read(response).await;
    assert_eq!(value["specOk"], true, "{value}");
    assert_eq!(value["digestOk"], true, "{value}");
    assert_eq!(value["profile"], aether_control::receipt::SPEC_V02);
}
