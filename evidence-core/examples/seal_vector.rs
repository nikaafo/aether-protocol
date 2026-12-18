//! Seal a receipt the way the standard requires: digest, `proof.canon`, signature.
//!
//! ```bash
//! cargo run -q -p evidence-core --example seal_vector -- \
//!     --receipt spec/vectors/action-receipt/v0_1.json \
//!     --seed 1111111111111111111111111111111111111111111111111111111111111111 \
//!     --key-id neg-key-1
//! ```
//!
//! Prints the receipt with `proof` and `signature` added, plus the issuer public
//! key. Used to produce the negative vectors, and by anyone who needs a
//! reproducible signed example without writing Rust.

use evidence_core::{
    canonical_bytes_without, digest_scope, sha256_hex, CheckOptions, Signer, CANONICAL_VERSION,
};
use serde_json::{json, Value};

fn argument(name: &str) -> Option<String> {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == name {
            return args.next();
        }
        if let Some(value) = arg.strip_prefix(&format!("{name}=")) {
            return Some(value.to_string());
        }
    }
    None
}

fn main() {
    let path = argument("--receipt").unwrap_or_else(|| {
        eprintln!("usage: seal_vector --receipt <path> --seed <64 hex> [--key-id <id>]");
        std::process::exit(2);
    });
    let seed = argument("--seed").expect("--seed is required");
    let key_id = argument("--key-id").unwrap_or_else(|| "vector-key".to_string());

    let raw = std::fs::read_to_string(&path).expect("read receipt");
    let document: Value = serde_json::from_str(&raw).expect("parse receipt");
    // Accept either a bare receipt or a conformance vector with a `receipt` member.
    let mut receipt = document
        .get("receipt")
        .cloned()
        .unwrap_or_else(|| document.clone());

    let spec = receipt
        .get("spec")
        .and_then(Value::as_str)
        .expect("receipt.spec")
        .to_string();
    let digest = sha256_hex(&canonical_bytes_without(&receipt, digest_scope(&spec)));
    receipt["proof"] = json!({
        "alg": "sha256",
        "canon": CANONICAL_VERSION,
        "hash": digest,
    });

    let signer = Signer::from_hex_seed(key_id, &seed).expect("seed must be 32 bytes of hex");
    let signature = signer.sign_bytes(&canonical_bytes_without(&receipt, &["signature"]));
    receipt["signature"] = json!({
        "alg": "ed25519",
        "key_id": signer.key_id(),
        "value": signature,
    });

    // Sanity: the tool must produce what the verifier accepts.
    let report =
        evidence_core::check_value(&receipt, &CheckOptions::with_key(&signer.public_hex()));
    assert!(
        report.ok(),
        "sealed receipt does not verify: {:?}",
        report.problems
    );

    let output = json!({
        "public_key": signer.public_hex(),
        "receipt": receipt,
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&output).expect("serialize")
    );
}
