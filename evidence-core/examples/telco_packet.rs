//! Demo: build and sign a `telco-claim-packet/0.1` — a dispute packet whose
//! lines carry the rule, the amounts and the evidence hashes.
//!
//! Run: `cargo run -q -p evidence-core --example telco_packet`
//!
//! This is the shape `dispute-core` will generalise: the counterparty can check
//! *why* money is claimed, not just that a PDF exists.

use evidence_core::{canonical_bytes_without, sha256_hex, Signer};
use serde_json::{json, Value};

fn evidence(kind: &str, content: &str) -> Value {
    json!({"kind": kind, "sha256": sha256_hex(content.as_bytes())})
}

fn main() {
    let signer = Signer::from_hex_seed("demo-carrier-pdp-1", &"22".repeat(32)).expect("demo key");

    let lines = vec![
        json!({
            "line_id": "L1",
            "charge_code": "detention",
            "period": {"from": "2026-11-01", "to": "2026-11-03"},
            "claimed_cents": 2400,
            "defensible_cents": 0,
            "verdict": "invalid",
            "reason": "free_time_not_expired",
            "rule_ref": {"id": "roaming-free-time", "version": "v2", "effective_from": "2026-01-01"},
            "evidence": [
                evidence("cdr", "CDR:site-12:2026-11-01"),
                evidence("gate_out", "GATE:site-12:out:2026-11-01T08:12Z")
            ]
        }),
        json!({
            "line_id": "L2",
            "charge_code": "detention",
            "period": {"from": "2026-11-03", "to": "2026-11-04"},
            "claimed_cents": 0,
            "defensible_cents": 0,
            "verdict": "invalid",
            "reason": "invoice_outside_window",
            "rule_ref": {"id": "fmc-charge-complaint", "version": "2026", "effective_from": "2026-09-01"},
            "evidence": [evidence("invoice", "INV-ROAM-2026-11-771")]
        }),
        json!({
            "line_id": "L3",
            "charge_code": "detention",
            "period": {"from": "2026-11-04", "to": "2026-11-05"},
            "claimed_cents": 800,
            "defensible_cents": 800,
            "verdict": "valid",
            "reason": "within_free_time_and_tariff",
            "rule_ref": {"id": "roaming-tariff", "version": "v5", "effective_from": "2026-06-01"},
            "evidence": [evidence("cdr", "CDR:site-12:2026-11-04")]
        }),
    ];

    let claimed: u64 = lines
        .iter()
        .map(|line| line["claimed_cents"].as_u64().unwrap_or(0))
        .sum();
    let defensible: u64 = lines
        .iter()
        .map(|line| line["defensible_cents"].as_u64().unwrap_or(0))
        .sum();

    let mut packet = json!({
        "spec": "telco-claim-packet/0.1",
        "packet_id": "demo-telco-0001",
        "counterparty": {"type": "carrier", "id": "carrier-demo"},
        "invoice_ref": "INV-ROAM-2026-11-771",
        "deadline": {"dispute_by": "2026-12-10", "rule_ref": "fmc-charge-complaint-2026"},
        "lines": lines,
        "totals": {
            "claimed_cents": claimed,
            "defensible_cents": defensible,
            "disputed_cents": claimed.saturating_sub(defensible)
        },
        "issued_at": "2026-11-25T12:00:00Z"
    });

    let digest = sha256_hex(&canonical_bytes_without(&packet, &["proof", "signature"]));
    packet["proof"] = json!({"alg": "sha256", "hash": digest});
    let signature = signer.sign_bytes(&canonical_bytes_without(&packet, &["signature"]));
    packet["signature"] = json!({
        "alg": "ed25519",
        "key_id": signer.key_id(),
        "value": signature
    });

    let document: Value = json!({
        "description": "carrier invoice dispute packet: rule, amounts and evidence hashes are inside the digest",
        "public_key": signer.public_hex(),
        "packet": packet
    });
    println!("{}", serde_json::to_string_pretty(&document).expect("json"));
}
