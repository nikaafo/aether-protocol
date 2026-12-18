//! Retention sweep (`docs/RETENTION.md`) на in-memory store.
//!
//! Проверки: срок истёк → удалено; не истёк → на месте; legal hold →
//! сохранено до снятия; повторный запуск ничего не удаляет; audit-события
//! чистятся по собственному сроку (12 месяцев).

use std::sync::Arc;

use chrono::{Duration, Utc};
use serde_json::json;

use aether_control::model::*;
use aether_control::retention::{OrgPurge, PurgeReport, AUDIT_RETENTION_DAYS};
use aether_control::store::{ActionStore, ControlStore};

const ORG: &str = "org_acme";

fn request(key: &str, target: &str) -> CreateActionRequest {
    CreateActionRequest {
        agent: "refund-agent".into(),
        workflow: "Refunds & credits".into(),
        action: "issue_credit".into(),
        target: target.into(),
        amount_cents: 42_000,
        effect: Effect::Irreversible,
        basis: vec!["ticket:TCK-RET".into()],
        idempotency_key: key.into(),
        route: None,
        task_id: None,
        policy_id: None,
        org_id: None,
    }
}

fn demo_store() -> Arc<dyn ActionStore> {
    Arc::new(ControlStore::demo())
}

fn org_entry<'a>(report: &'a PurgeReport, org: &str) -> &'a OrgPurge {
    report
        .organizations
        .iter()
        .find(|entry| entry.org_id == org)
        .unwrap_or_else(|| panic!("no purge entry for {org}: {report:?}"))
}

#[tokio::test]
async fn expired_action_is_deleted_and_audited() {
    let store = demo_store();
    let action = store
        .create_action(ORG, request("key-ret-expired", "order-ret-1"))
        .await
        .expect("create")
        .into_action();
    assert!(store.get_action(ORG, &action.id).await.is_ok());

    // Тариф free — 30 дней: сдвигаем часы на 31 день вперёд.
    let report = store
        .purge_expired(Utc::now() + Duration::days(31), None, AUDIT_RETENTION_DAYS, None)
        .await
        .expect("purge");
    let entry = org_entry(&report, ORG);
    assert_eq!(entry.retention_days, 30);
    assert!(entry.deleted_actions >= 1, "{entry:?}");
    assert!(report.total_deleted >= 1);
    assert!(
        store.get_action(ORG, &action.id).await.is_err(),
        "expired action must be gone"
    );

    let audit = store
        .list_audit(ORG, &AuditFilter::default())
        .await
        .expect("audit");
    assert!(
        audit.iter().any(|event| event.action == "retention.purged"),
        "purge must leave an audit event"
    );
}

#[tokio::test]
async fn fresh_data_survives_the_sweep() {
    let store = demo_store();
    let action = store
        .create_action(ORG, request("key-ret-fresh", "order-ret-2"))
        .await
        .expect("create")
        .into_action();

    // Срок 365 дней: ни свежее действие, ни демо-данные не попадают под срез.
    let report = store
        .purge_expired(Utc::now(), Some(365), AUDIT_RETENTION_DAYS, None)
        .await
        .expect("purge");
    let entry = org_entry(&report, ORG);
    assert_eq!(entry.deleted_actions, 0, "fresh data must survive: {entry:?}");
    assert!(store.get_action(ORG, &action.id).await.is_ok());
}

#[tokio::test]
async fn legal_hold_blocks_purge_until_released() {
    let store = demo_store();
    assert!(store.set_legal_hold(ORG, true).await.expect("hold"));
    assert!(store.legal_hold(ORG).await.expect("hold state"));
    let action = store
        .create_action(ORG, request("key-ret-hold", "order-ret-3"))
        .await
        .expect("create")
        .into_action();

    let now = Utc::now() + Duration::days(31);
    let report = store
        .purge_expired(now, None, AUDIT_RETENTION_DAYS, None)
        .await
        .expect("purge");
    let entry = org_entry(&report, ORG);
    assert!(entry.legal_hold, "report must mark legal hold");
    assert_eq!(report.total_deleted, 0);
    assert!(
        store.get_action(ORG, &action.id).await.is_ok(),
        "legal hold keeps the data"
    );

    store.set_legal_hold(ORG, false).await.expect("release");
    let report = store
        .purge_expired(now, None, AUDIT_RETENTION_DAYS, None)
        .await
        .expect("purge after release");
    assert!(report.total_deleted >= 1);
    assert!(store.get_action(ORG, &action.id).await.is_err());
}

#[tokio::test]
async fn second_sweep_is_idempotent() {
    let store = demo_store();
    let _ = store
        .create_action(ORG, request("key-ret-idem", "order-ret-4"))
        .await
        .expect("create");
    let now = Utc::now() + Duration::days(31);
    let first = store
        .purge_expired(now, None, AUDIT_RETENTION_DAYS, None)
        .await
        .expect("first");
    assert!(first.total_deleted >= 1);
    let second = store
        .purge_expired(now, None, AUDIT_RETENTION_DAYS, None)
        .await
        .expect("second");
    assert_eq!(second.total_deleted, 0, "nothing left to delete: {second:?}");
}

#[tokio::test]
async fn audit_events_have_their_own_window() {
    let store = demo_store();
    let action = store
        .create_action(ORG, request("key-ret-audit", "order-ret-5"))
        .await
        .expect("create")
        .into_action();
    store
        .record_audit(AuditEntry {
            org_id: ORG.into(),
            actor: "ops@acme.test".into(),
            entity_type: "policy".into(),
            entity_id: "refunds-limit-v3".into(),
            action: "policy.updated".into(),
            payload: json!({ "v": 1 }),
        })
        .await
        .expect("audit");

    // Действия сохраняем (огромный срок), audit — 30 дней; часы сдвинуты на 400 дней.
    let now = Utc::now() + Duration::days(400);
    let report = store
        .purge_expired(now, Some(100_000), 30, None)
        .await
        .expect("purge");
    let entry = org_entry(&report, ORG);
    assert_eq!(entry.deleted_actions, 0, "actions are kept: {entry:?}");
    assert!(
        entry.deleted_audit >= 1,
        "old audit events are deleted: {entry:?}"
    );
    assert!(store.get_action(ORG, &action.id).await.is_ok());

    let audit = store
        .list_audit(ORG, &AuditFilter::default())
        .await
        .expect("audit");
    assert!(audit.iter().any(|event| event.action == "retention.purged"));
    assert!(!audit.iter().any(|event| event.action == "policy.updated"));
}
