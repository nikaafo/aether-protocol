//! Durable-store acceptance tests (TZ §11, BE-01/BE-02/BE-03).
//!
//! Run with:
//! ```text
//! DATABASE_URL=postgres://... cargo test -p aether-control --features postgres
//! ```
//! Without `DATABASE_URL` the tests return early: a missing database is not a
//! passing test of durability, so CI for this file must provide one.
#![cfg(feature = "postgres")]

use std::sync::Arc;

use aether_control::model::*;
use aether_control::pg::PgStore;
use aether_control::store::ActionStore;

fn request(key: &str, target: &str) -> CreateActionRequest {
    CreateActionRequest {
        agent: "refund-agent".into(),
        workflow: "Refunds & credits".into(),
        action: "issue_credit".into(),
        target: target.into(),
        amount_cents: 42_000,
        effect: Effect::Irreversible,
        basis: vec!["ticket:TCK-PG".into()],
        idempotency_key: key.into(),
        route: None,
        task_id: None,
        policy_id: None,
        org_id: None,
    }
}

async fn setup(url: &str, org: &str) -> Arc<PgStore> {
    let store = Arc::new(PgStore::connect(url).await.expect("connect"));
    store
        .ensure_org(org, "Ledger test", &format!("ledger-{org}"), "starter")
        .await
        .expect("org");
    store
        .upsert_policy(org, Policy::refunds())
        .await
        .expect("policy");
    store
}

#[tokio::test]
async fn be01_parallel_execute_yields_one_execution() {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        return;
    };
    let org = format!("org_pg_{}", hex::encode(rand::random::<[u8; 6]>()));
    let store = setup(&url, &org).await;
    let created = store
        .create_action(&org, request("key-pg-1", "order-pg-1"))
        .await
        .expect("create")
        .into_action();
    assert_eq!(created.status, ActionStatus::Approved);

    let id = created.id.clone();
    let left = store.clone();
    let right = store.clone();
    let (first, second) = tokio::join!(left.execute(&org, &id), right.execute(&org, &id));
    let successes = [first.is_ok(), second.is_ok()]
        .into_iter()
        .filter(|ok| *ok)
        .count();
    assert_eq!(
        successes, 1,
        "exactly one execute must win: {first:?} {second:?}"
    );

    let usage = store.usage(&org).await.expect("usage");
    assert_eq!(usage.executed, 1, "metering follows the single execution");

    let receipt = store.receipt(&org, &id).await.expect("receipt");
    assert!(aether_control::receipt::verify(&receipt));
}

#[tokio::test]
async fn be02_restart_replay_keeps_the_key_burned() {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        return;
    };
    let org = format!("org_pg_{}", hex::encode(rand::random::<[u8; 6]>()));
    let store = setup(&url, &org).await;
    let created = store
        .create_action(&org, request("key-pg-2", "order-pg-2"))
        .await
        .expect("create")
        .into_action();
    store.execute(&org, &created.id).await.expect("execute");

    // A new store instance represents a restarted process: same pool, no
    // in-memory state. The key must still be burned in Postgres.
    let restarted = PgStore::from_pool(store.pool().clone())
        .await
        .expect("restart");
    let replay = restarted
        .execute(&org, &created.id)
        .await
        .expect_err("key is burned");
    assert!(matches!(
        replay,
        aether_control::store::ControlError::NotExecutable(_)
    ));

    let second = restarted
        .create_action(&org, request("key-pg-2", "order-pg-2"))
        .await
        .expect("replay");
    assert!(!second.was_created(), "the same key must replay");
    assert_eq!(second.action().id, created.id);
}

#[tokio::test]
async fn be03_tenant_isolation_returns_zero_rows() {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        return;
    };
    let suffix = hex::encode(rand::random::<[u8; 6]>());
    let org_a = format!("org_pg_a_{suffix}");
    let org_b = format!("org_pg_b_{suffix}");
    let store = setup(&url, &org_a).await;
    store
        .ensure_org(&org_b, "Other", &format!("ledger-{org_b}"), "starter")
        .await
        .expect("org b");

    store
        .create_action(&org_a, request("key-pg-3", "order-pg-3"))
        .await
        .expect("create");

    let foreign = store
        .list_actions(&org_b, &ActionFilter::default())
        .await
        .expect("list");
    assert!(foreign.is_empty(), "org_b must see zero org_a actions");
}

#[tokio::test]
async fn api_keys_authenticate_revoke_and_audit() {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        return;
    };
    let org = format!("org_pg_{}", hex::encode(rand::random::<[u8; 6]>()));
    let store = setup(&url, &org).await;

    let created = store
        .create_api_key(&org, "CI developer", "developer", "test")
        .await
        .expect("create key");
    assert!(created.secret.starts_with("sk_live_"));

    let principal = store
        .authenticate_api_key(&created.secret)
        .await
        .expect("lookup")
        .expect("principal");
    assert_eq!(principal.org_id, org);
    assert_eq!(principal.role, "developer");

    let keys = store.list_api_keys(&org).await.expect("list keys");
    assert_eq!(keys.len(), 1);
    assert!(keys[0].last_used_at.is_some());

    store
        .revoke_api_key(&org, &created.api_key.id, "test")
        .await
        .expect("revoke");
    assert!(store
        .authenticate_api_key(&created.secret)
        .await
        .expect("lookup")
        .is_none());

    let audit = store
        .list_audit(&org, &AuditFilter::default())
        .await
        .expect("audit");
    assert!(audit.iter().any(|event| event.action == "created"));
    assert!(audit.iter().any(|event| event.action == "revoked"));
}

#[tokio::test]
async fn database_key_authenticates_over_http() {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        return;
    };
    let org = format!("org_pg_{}", hex::encode(rand::random::<[u8; 6]>()));
    let store = setup(&url, &org).await;
    let created = store
        .create_api_key(&org, "HTTP key", "viewer", "test")
        .await
        .expect("key");

    let app = aether_control::http::router_shared(
        store.clone(),
        aether_control::auth::AuthConfig::api_key("org_bootstrap", "sk-bootstrap-0123456789"),
    );
    let request = axum::http::Request::builder()
        .uri("/v1/actions")
        .header("authorization", format!("Bearer {}", created.secret))
        .body(axum::body::Body::empty())
        .unwrap();
    let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
}

#[tokio::test]
async fn rotation_persists_public_keys_and_old_receipts_still_verify() {
    use std::sync::Arc;

    use aether_control::keyring::Keyring;
    use aether_control::receipt;

    let Ok(url) = std::env::var("DATABASE_URL") else {
        return;
    };
    let org = format!("org_pg_{}", hex::encode(rand::random::<[u8; 6]>()));
    let base = setup(&url, &org).await;
    let ring = Arc::new(
        Keyring::from_json(
            &serde_json::json!([
                { "key_id": "key-a", "seed_hex": "11".repeat(32) },
                { "key_id": "key-b", "seed_hex": "22".repeat(32) }
            ])
            .to_string(),
            Some("key-a"),
        )
        .expect("keyring"),
    );
    let store = Arc::new(
        aether_control::pg::PgStore::from_pool(base.pool().clone())
            .await
            .expect("store")
            .with_keyring(ring),
    );
    store.register_public_keys().await.expect("register keys");

    let first = store
        .create_action(&org, request("key-rot-1", "order-rot-1"))
        .await
        .expect("create")
        .into_action();
    store.execute(&org, &first.id).await.expect("execute");
    let receipt_a = store.receipt(&org, &first.id).await.expect("receipt");
    assert_eq!(
        receipt_a.signature.as_ref().map(|s| s.key_id.as_str()),
        Some("key-a")
    );

    let rotated = store
        .rotate_signing_key(Some("key-b"))
        .await
        .expect("rotate");
    assert_eq!(rotated.key_id, "key-b");

    let second = store
        .create_action(&org, request("key-rot-2", "order-rot-2"))
        .await
        .expect("create")
        .into_action();
    store.execute(&org, &second.id).await.expect("execute");
    let receipt_b = store.receipt(&org, &second.id).await.expect("receipt");
    assert_eq!(
        receipt_b.signature.as_ref().map(|s| s.key_id.as_str()),
        Some("key-b")
    );

    let keys = store.public_keys();
    let key_a = keys.iter().find(|key| key.key_id == "key-a").expect("a");
    let key_a = receipt::parse_public_key(&key_a.public_hex).expect("key a");
    assert_eq!(receipt::verify_signature(&receipt_a, &key_a), Ok(()));

    // A restarted store (no keyring) loads the public keys from the DB.
    let restarted = aether_control::pg::PgStore::from_pool(store.pool().clone())
        .await
        .expect("restart");
    let keys = restarted.public_keys();
    assert!(keys.iter().any(|key| key.key_id == "key-a"));
    assert!(keys.iter().any(|key| key.key_id == "key-b"));
}

#[tokio::test]
async fn retention_purges_expired_actions_and_respects_legal_hold() {
    use aether_control::retention::AUDIT_RETENTION_DAYS;
    use chrono::{Duration, Utc};

    let Ok(url) = std::env::var("DATABASE_URL") else {
        return;
    };
    let org = format!("org_pg_{}", hex::encode(rand::random::<[u8; 6]>()));
    let store = setup(&url, &org).await; // тариф starter → срок хранения 90 дней
    let created = store
        .create_action(&org, request("key-pg-ret-1", "order-pg-ret-1"))
        .await
        .expect("create")
        .into_action();
    store.execute(&org, &created.id).await.expect("execute");

    // 91 день вперёд: срок тарифа starter (90 дней) истёк. Sweep ограничен org,
    // чтобы не задеть данные параллельных тестов в общей базе.
    let report = store
        .purge_expired(
            Utc::now() + Duration::days(91),
            None,
            AUDIT_RETENTION_DAYS,
            Some(&org),
        )
        .await
        .expect("purge");
    let entry = report
        .organizations
        .iter()
        .find(|entry| entry.org_id == org)
        .unwrap_or_else(|| panic!("no purge entry for {org}: {report:?}"));
    assert_eq!(entry.retention_days, 90);
    assert!(entry.deleted_actions >= 1, "{entry:?}");
    assert!(entry.deleted_receipts >= 1, "{entry:?}");
    assert!(
        store.get_action(&org, &created.id).await.is_err(),
        "expired action must be gone"
    );

    let audit = store
        .list_audit(&org, &AuditFilter::default())
        .await
        .expect("audit");
    assert!(
        audit.iter().any(|event| event.action == "retention.purged"),
        "purge must leave an audit event"
    );

    // legal hold: новое действие переживает sweep до снятия флага.
    let held = store
        .create_action(&org, request("key-pg-ret-2", "order-pg-ret-2"))
        .await
        .expect("create")
        .into_action();
    assert!(store.set_legal_hold(&org, true).await.expect("hold"));
    assert!(store.legal_hold(&org).await.expect("hold state"));
    let now = Utc::now() + Duration::days(91);
    let report = store
        .purge_expired(now, None, AUDIT_RETENTION_DAYS, Some(&org))
        .await
        .expect("purge held");
    assert_eq!(report.total_deleted, 0, "{report:?}");
    let entry = report
        .organizations
        .iter()
        .find(|entry| entry.org_id == org)
        .expect("held org entry");
    assert!(entry.legal_hold);
    assert!(store.get_action(&org, &held.id).await.is_ok());

    store.set_legal_hold(&org, false).await.expect("release");
    let report = store
        .purge_expired(now, None, AUDIT_RETENTION_DAYS, Some(&org))
        .await
        .expect("purge after release");
    assert!(report.total_deleted >= 1);
    assert!(store.get_action(&org, &held.id).await.is_err());
}
