//! Receipt conformance: the Rust verifier must reproduce every checked-in vector
//! byte-for-byte — the same vectors the Python (`sdk/python`) and TypeScript
//! (`sdk/typescript`) verifiers check in CI.
//!
//! A vector file looks like:
//! `{ "receipt": {...}, "canonical": "<exact canonical JSON>", "sha256": "<digest>" }`

use std::fs;
use std::path::PathBuf;

use aether_control::model::ActionReceipt;
use aether_control::receipt;

fn vector_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../spec/vectors/action-receipt")
}

fn vector_paths() -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = fs::read_dir(vector_dir())
        .expect("read vector directory")
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| path.extension().map(|ext| ext == "json").unwrap_or(false))
        .collect();
    paths.sort();
    paths
}

#[test]
fn rust_verifier_matches_every_vector() {
    let paths = vector_paths();
    assert!(paths.len() >= 3, "expected at least 3 vectors");

    // `aether-control` models the v0.x profiles. The frozen 1.0 profile (DID actor, links,
    // rule hashes) is canonicalised by `evidence-core` and validated by the conformance run
    // (`scripts/conformance/run.sh --strict`, see `spec/IMPLEMENTATIONS.md`); this loop must
    // not re-check it with the v0.x model.
    const V0_PROFILES: [&str; 4] = [
        "aether-action-receipt/0.1",
        "aether-action-receipt/0.2",
        "aether-action-receipt/0.3",
        "aether-action-receipt/0.4",
    ];
    let mut checked = 0usize;

    for path in paths {
        let raw = fs::read(&path).expect("read vector");
        let vector: serde_json::Value = serde_json::from_slice(&raw).expect("parse vector");
        let name = path.display();

        let receipt_json = vector.get("receipt").expect("vector has a receipt").clone();
        // Decide by the declared spec before deserialising: the 1.0 "key hash only" vector
        // intentionally omits `idempotency_key`, so the v0.x model cannot even parse it.
        let spec = receipt_json
            .get("spec")
            .and_then(|value| value.as_str())
            .unwrap_or_default();
        if !V0_PROFILES.contains(&spec) {
            continue;
        }
        let receipt: ActionReceipt =
            serde_json::from_value(receipt_json).expect("receipt matches the v0.x model");
        checked += 1;

        let canonical = String::from_utf8(receipt::canonical_bytes(&receipt))
            .expect("canonical bytes are UTF-8");
        assert_eq!(
            canonical,
            vector["canonical"].as_str().expect("vector has canonical"),
            "canonical form differs for {name}"
        );

        let digest = receipt::sha256_hex(&receipt::canonical_bytes(&receipt));
        assert_eq!(
            digest,
            vector["sha256"].as_str().expect("vector has sha256"),
            "digest differs for {name}"
        );

        let mut sealed = receipt;
        let sealed_hash = receipt::seal(&mut sealed);
        assert_eq!(
            sealed_hash, digest,
            "seal must not change the digest ({name})"
        );
        assert!(
            receipt::verify(&sealed),
            "sealed receipt must verify ({name})"
        );

        sealed.policy.rule.push_str(" (tampered)");
        assert!(
            !receipt::verify(&sealed),
            "tampering must be detected ({name})"
        );
    }

    assert!(
        checked >= 3,
        "expected at least 3 v0.x vectors to be checked, got {checked}"
    );
}

#[test]
fn edge_recovery_vector_carries_ext_inside_the_digest() {
    let raw = fs::read(vector_dir().join("v0_1_edge_recovery.json")).expect("read vector");
    let vector: serde_json::Value = serde_json::from_slice(&raw).expect("parse vector");
    let mut receipt: ActionReceipt =
        serde_json::from_value(vector["receipt"].clone()).expect("receipt");

    let baseline = receipt::sha256_hex(&receipt::canonical_bytes(&receipt));
    receipt.ext = Some(serde_json::json!({ "branch": "northwind-branch-12" }));
    let changed = receipt::sha256_hex(&receipt::canonical_bytes(&receipt));
    assert_ne!(baseline, changed, "ext is part of the digest scope");
}
