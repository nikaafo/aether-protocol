//! The CLI is the only interface a stranger needs: feed it a receipt, get
//! `accepted` or a code. Exit codes are part of `spec/errors-v1.md` §2.5.

use std::path::PathBuf;
use std::process::Command;

use evidence_core::{canonical_bytes_without, digest_scope, sha256_hex, Signer};
use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_evidence-verify");

fn receipt() -> Value {
    json!({
        "spec": "aether-action-receipt/0.4",
        "task_id": 7,
        "action_id": "act-cli-1",
        "actor": {"agent": "refund-agent", "org": "acme"},
        "intent": {
            "action": "issue_credit",
            "target": "order-778",
            "amount_cents": 42000,
            "effect": "irreversible",
            "basis": ["ticket:TCK-4412"],
            "idempotency_key": "key-credit-778"
        },
        "policy": {"id": "refunds-limit-v3", "version": "v3", "verdict": "allow", "rule": "limit"},
        "journal": [{"agent": 0, "attempt": 1, "status": "Executed", "reason": "issued"}],
        "issued_at": "2026-11-26T00:00:00Z"
    })
}

/// Write a sealed receipt to a unique temp file; returns (path, public key hex).
fn sealed_file(suffix: &str, sign: bool) -> (PathBuf, String) {
    let mut document = receipt();
    let digest = sha256_hex(&canonical_bytes_without(
        &document,
        digest_scope("aether-action-receipt/0.4"),
    ));
    document["proof"] =
        json!({"alg": "sha256", "canon": evidence_core::CANONICAL_VERSION, "hash": digest});

    let key = if sign {
        let signer = Signer::from_hex_seed("cli-key-1", &"33".repeat(32)).expect("signer");
        document["signature"] = json!({
            "alg": "ed25519",
            "key_id": "cli-key-1",
            "value": signer.sign_bytes(&canonical_bytes_without(&document, &["signature"])),
        });
        signer.public_hex()
    } else {
        String::new()
    };

    let path = std::env::temp_dir().join(format!(
        "evidence-core-cli-{}-{suffix}.json",
        std::process::id()
    ));
    std::fs::write(
        &path,
        serde_json::to_string_pretty(&document).expect("json"),
    )
    .expect("write");
    (path, key)
}

fn run(arguments: &[&str]) -> (i32, String, String) {
    let output = Command::new(BIN)
        .args(arguments)
        .output()
        .expect("run evidence-verify");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

#[test]
fn accepts_a_sealed_receipt() {
    let (path, key) = sealed_file("accept", true);
    let (code, stdout, stderr) = run(&["--receipt", path.to_str().unwrap(), "--key", &key]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stdout.contains("accepted"), "{stdout}");
}

#[test]
fn reports_a_digest_mismatch_with_its_code() {
    let (path, key) = sealed_file("tamper", true);
    let text = std::fs::read_to_string(&path).expect("read");
    std::fs::write(&path, text.replace("42000", "42001")).expect("write");
    let (code, _, stderr) = run(&["--receipt", path.to_str().unwrap(), "--key", &key]);
    assert_eq!(code, 1);
    assert!(stderr.contains("E_DIGEST_MISMATCH"), "{stderr}");
}

#[test]
fn a_signature_without_a_key_is_refused() {
    let (path, _) = sealed_file("nokey", true);
    let (code, _, stderr) = run(&["--receipt", path.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(stderr.contains("E_KEY_UNKNOWN"), "{stderr}");
}

#[test]
fn require_signature_fails_an_unsigned_receipt() {
    let (path, _) = sealed_file("unsigned", false);
    let (code, _, stderr) = run(&["--receipt", path.to_str().unwrap(), "--require-signature"]);
    assert_eq!(code, 1);
    assert!(stderr.contains("E_SIG_MISSING"), "{stderr}");
}

#[test]
fn json_output_is_machine_readable() {
    let (path, key) = sealed_file("json", true);
    let (code, stdout, _) = run(&["--receipt", path.to_str().unwrap(), "--key", &key, "--json"]);
    assert_eq!(code, 0);
    let report: Value = serde_json::from_str(&stdout).expect("json output");
    assert_eq!(report["ok"], json!(true));
    assert_eq!(report["spec"], json!("aether-action-receipt/0.4"));
    assert!(report["digest"]
        .as_str()
        .is_some_and(|digest| digest.len() == 64));
}

#[test]
fn a_missing_file_is_a_usage_error() {
    let (code, _, stderr) = run(&["--receipt", "/nonexistent/receipt.json"]);
    assert_eq!(code, 2);
    assert!(stderr.contains("cannot read"), "{stderr}");
}
