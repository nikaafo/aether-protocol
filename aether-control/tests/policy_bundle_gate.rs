//! Startup gate for signed policy bundles (S1 in `docs/security/threat-model.md`).
//!
//! Проверяется на **реальном бинаре**: неподписанный, подменённый или
//! «подписанный неизвестно кем» bundle не должен давать старт. И отдельно —
//! что подписанный bundle действительно меняет политику, а не просто грузится.

use std::path::PathBuf;
use std::process::Command;

use aether_control::model::{CreateActionRequest, Effect, Policy, PolicyMode, Verdict};
use aether_control::policy_bundle::PolicyBundle;
use aether_control::receipt::ReceiptSigner;
use aether_control::store::ControlStore;

fn signer() -> ReceiptSigner {
    ReceiptSigner::from_hex("test-policy-key", &"7c".repeat(32)).unwrap()
}

/// Тот же `refunds-limit-v3`, но с лимитом $100 вместо $500: если bundle
/// реально применён, $420 уходит на escalation.
fn bundle() -> PolicyBundle {
    let mut refunds = Policy::refunds();
    refunds.auto_approve_limit_cents = 10_000;
    refunds.version = "v4-bundle".into();
    PolicyBundle {
        org_id: "org_acme".into(),
        version: "2026-11-09".into(),
        policies: vec![refunds],
        signature: None,
    }
}

fn temp_path(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/tmp/policy-bundle-tests");
    std::fs::create_dir_all(&dir).expect("create tmp dir");
    dir.join(name)
}

fn write(name: &str, bundle: &PolicyBundle) -> PathBuf {
    let path = temp_path(name);
    std::fs::write(&path, serde_json::to_vec_pretty(bundle).unwrap()).expect("write bundle");
    path
}

fn run_startup(path: &PathBuf, public_key: Option<&str>) -> (bool, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_aether-control"));
    command
        .env("CONTROL_ADDR", "127.0.0.1:1")
        .env("CONTROL_POLICY_BUNDLE", path)
        .env("RUST_LOG", "error");
    match public_key {
        Some(key) => command.env("CONTROL_POLICY_PUBLIC_KEY", key),
        None => command.env_remove("CONTROL_POLICY_PUBLIC_KEY"),
    };
    let output = command.output().expect("run aether-control");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

#[test]
fn unsigned_bundle_is_refused_at_startup() {
    let path = write("unsigned.json", &bundle());
    let (ok, stderr) = run_startup(&path, Some(&signer().public_hex()));
    assert!(!ok, "неподписанный bundle не должен давать старт");
    assert!(
        stderr.contains("no signature"),
        "ожидалась причина в stderr: {stderr}"
    );
}

#[test]
fn tampered_bundle_is_refused_at_startup() {
    let mut signed = bundle().sign(&signer());
    signed.policies[0].auto_approve_limit_cents = 99_999_999; // подмена лимита
    let path = write("tampered.json", &signed);
    let (ok, stderr) = run_startup(&path, Some(&signer().public_hex()));
    assert!(!ok, "подменённый bundle не должен давать старт");
    assert!(
        stderr.contains("does not verify"),
        "ожидалась причина в stderr: {stderr}"
    );
}

#[test]
fn bundle_without_public_key_is_refused_at_startup() {
    let path = write("signed.json", &bundle().sign(&signer()));
    let (ok, stderr) = run_startup(&path, None);
    assert!(
        !ok,
        "без публичного ключа подпись не проверить — старта нет"
    );
    assert!(
        stderr.contains("CONTROL_POLICY_PUBLIC_KEY"),
        "ожидалась подсказка в stderr: {stderr}"
    );
}

#[test]
fn published_example_bundle_verifies() {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../examples/policy-bundle/bundle.json");
    let bundle = PolicyBundle::load(&path).expect("load example bundle");
    let key = aether_control::receipt::parse_public_key(
        "66dab217a3ebf510eab576e25405499c70beb64bfe1ab526e0c348fe13f2b9e3",
    )
    .expect("demo public key");

    assert_eq!(
        bundle.verify(&key),
        Ok(()),
        "example bundle подпись не сходится"
    );
    assert_eq!(bundle.key_id(), Some("aether-demo-2026"));
    assert_eq!(bundle.org_id, "org_acme");
    // В примере `irreversible-deny-v1` переведён в enforce — это гейт пилота
    // из threat-model §5, зафиксированный кодом.
    assert!(bundle
        .policies
        .iter()
        .any(|p| p.id == "irreversible-deny-v1" && p.mode == PolicyMode::Enforce));
}

#[test]
fn signed_bundle_verifies_and_actually_replaces_the_policy() {
    let signed = bundle().sign(&signer());
    assert_eq!(signed.verify(&signer().verifying_key()), Ok(()));
    assert_eq!(signed.key_id(), Some("test-policy-key"));

    let store = ControlStore::demo().with_policies(signed.policies);
    let action = store
        .create_action_for_org(
            "org_acme",
            CreateActionRequest {
                agent: "refund-agent".into(),
                workflow: "Refunds & credits".into(),
                action: "issue_credit".into(),
                target: "order-bundle-1".into(),
                amount_cents: 42_000,
                effect: Effect::Irreversible,
                basis: vec!["ticket:TCK-1".into()],
                idempotency_key: "key-bundle-1".into(),
                route: None,
                task_id: None,
                policy_id: None,
                org_id: None,
            },
        )
        .expect("decision")
        .into_action();

    // В demo-политике $420 проходит (лимит $500). В bundle лимит $100 —
    // значит политика действительно взята из подписанного файла.
    assert_eq!(action.verdict, Verdict::Escalate, "{}", action.rule);
    assert_eq!(action.policy_version, "v4-bundle");
}
