//! Demo: build and sign an `aether-usage-receipt/0.1` document.
//!
//! Run: `cargo run -q -p evidence-core --example usage_receipt`
//!
//! The demo key is fixed so the output is reproducible. In production the seed
//! comes from KMS/HSM (`openssl rand -hex 32` for local experiments).

use evidence_core::{canonical_bytes_without, sha256_hex, Signer};
use serde_json::{json, Value};

fn main() {
    let signer = Signer::from_hex_seed("demo-gateway-1", &"11".repeat(32)).expect("demo key");

    // The binary `UsageV0.1` payload stays untouched; the JSON receipt commits to it.
    let legacy_sha = sha256_hex(b"UsageV0.1|req-7f3a91|gpt-5o-mini|1500|250|1200");

    let mut receipt = json!({
        "spec": "aether-usage-receipt/0.1",
        "receipt_id": "ur-demo-0001",
        "tenant": "org_demo",
        "request_id": "req-7f3a91",
        "model": "gpt-5o-mini",
        "provider": "openai",
        "tokens": {"input": 1500, "output": 250, "cached_input": 1200, "reasoning": 0},
        "prices": {
            "in_1m_cents": 15,
            "out_1m_cents": 60,
            "cached_1m_cents": 1,
            "version": "openai-2026-11-01",
            "effective_from": "2026-11-01"
        },
        // ceil((1500*15 + 250*60 + 1200*1) / 1_000_000) = ceil(0.0387) = 1
        "computed_cents": 1,
        "source": "gateway_metered",
        "legacy": {"canon": "UsageV0.1", "sha256": legacy_sha},
        "issued_at": "2026-11-25T10:02:11Z"
    });

    let digest = sha256_hex(&canonical_bytes_without(&receipt, &["proof", "signature"]));
    receipt["proof"] = json!({"alg": "sha256", "hash": digest});

    // Signature covers issued_at and proof; only `signature` itself is excluded.
    let signature = signer.sign_bytes(&canonical_bytes_without(&receipt, &["signature"]));
    receipt["signature"] = json!({
        "alg": "ed25519",
        "key_id": signer.key_id(),
        "value": signature
    });

    let document: Value = json!({
        "description": "gateway-metered usage receipt with a commitment to the binary UsageV0.1 canon",
        "public_key": signer.public_hex(),
        "receipt": receipt
    });
    println!("{}", serde_json::to_string_pretty(&document).expect("json"));
}
