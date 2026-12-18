//! Print the canonical bytes and digest of a receipt, so an implementer can
//! compare byte for byte without writing Rust.
//!
//! ```bash
//! cargo run -q -p evidence-core --example canonical_of -- spec/vectors/action-receipt/v1_0.json
//! ```
//!
//! Accepts a bare receipt or a conformance vector with a `receipt` member, and
//! prints `{ spec, canonical, sha256 }`. `canonical` is the exact string whose
//! SHA-256 is the digest, with the profile's digest scope already removed — the
//! thing a second implementation has to reproduce.

use evidence_core::{canonical_bytes_without, digest_scope, sha256_hex};
use serde_json::{json, Value};

fn main() {
    let path = std::env::args().nth(1).unwrap_or_else(|| {
        eprintln!("usage: canonical_of <receipt-or-vector.json>");
        std::process::exit(2);
    });
    let raw = std::fs::read_to_string(&path).expect("read input");
    let document: Value = serde_json::from_str(&raw).expect("parse input");
    let receipt = document
        .get("receipt")
        .cloned()
        .unwrap_or_else(|| document.clone());
    let spec = receipt
        .get("spec")
        .and_then(Value::as_str)
        .expect("receipt.spec is required")
        .to_string();

    let canonical = String::from_utf8(canonical_bytes_without(&receipt, digest_scope(&spec)))
        .expect("the canonical form is UTF-8");
    let sha256 = sha256_hex(canonical.as_bytes());

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "spec": spec,
            "canonical": canonical,
            "sha256": sha256,
        }))
        .expect("serialize")
    );
}
