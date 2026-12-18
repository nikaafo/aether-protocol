//! # Acceptance ledger — the counterparty's check as a signed fact
//!
//! The product's moat is not the signature, it is the **habit of the
//! counterparty**: a retailer or carrier that opened `/verify/:id` and recorded
//! an outcome. This module turns that act into two things:
//!
//! * an [`Acceptance`] row (`opened`, `accepted`, `rejected`) that the control
//!   plane can count per counterparty;
//! * a signed `aether-verification-receipt/0.1` document (see
//!   `spec/verification-receipt-v0.1.md`) that proves *what* was checked and
//!   *with what result*, verifiable offline.
//!
//! It deliberately does not claim that money moved: "verified" and "paid" are
//! different facts, and mixing them is how evidence becomes marketing.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};
use evidence_core::{canonical_bytes_without, sha256_hex};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::model::ActionReceipt;
use crate::receipt::now_rfc3339;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AcceptanceStatus {
    Opened,
    Accepted,
    Rejected,
}

impl AcceptanceStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            AcceptanceStatus::Opened => "opened",
            AcceptanceStatus::Accepted => "accepted",
            AcceptanceStatus::Rejected => "rejected",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Acceptance {
    pub org_id: String,
    pub action_id: String,
    pub counterparty_id: String,
    pub status: AcceptanceStatus,
    pub channel: String,
    pub recorded_at: String,
    /// Digest of the packet the counterparty verified (binding, not a copy).
    pub packet_digest: String,
    /// The signed verification receipt produced by this act.
    pub verification_receipt: Value,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordAcceptanceRequest {
    pub counterparty_id: String,
    pub status: AcceptanceStatus,
    #[serde(default)]
    pub channel: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AcceptanceStats {
    pub counterparty_id: String,
    pub opened: u64,
    pub accepted: u64,
    pub rejected: u64,
    /// `accepted / (accepted + rejected)`; `null` until a decision exists.
    pub acceptance_rate: Option<f64>,
}

pub fn stats(counterparty_id: &str, rows: &[Acceptance]) -> AcceptanceStats {
    let mut opened = 0;
    let mut accepted = 0;
    let mut rejected = 0;
    for row in rows.iter().filter(|r| r.counterparty_id == counterparty_id) {
        match row.status {
            AcceptanceStatus::Opened => opened += 1,
            AcceptanceStatus::Accepted => accepted += 1,
            AcceptanceStatus::Rejected => rejected += 1,
        }
    }
    let decisions = accepted + rejected;
    AcceptanceStats {
        counterparty_id: counterparty_id.to_string(),
        opened,
        accepted,
        rejected,
        acceptance_rate: (decisions > 0).then(|| accepted as f64 / decisions as f64),
    }
}

/// Build the unsigned verification receipt (digest and `proof` included).
///
/// `digest_ok` / `signature_ok` are the results of the checks the service just
/// performed; the verdict is derived, never passed in, so a caller cannot label
/// a failed check as `valid`.
pub fn unsigned_verification_receipt(
    receipt: &ActionReceipt,
    counterparty_id: &str,
    channel: &str,
    digest_ok: bool,
    signature_ok: bool,
) -> Value {
    let packet_digest = receipt
        .proof
        .as_ref()
        .map(|proof| proof.hash.clone())
        .unwrap_or_default();
    let issuer_key_id = receipt
        .signature
        .as_ref()
        .map(|signature| signature.key_id.clone())
        .unwrap_or_default();
    let rule_checked = !receipt.policy.rule.trim().is_empty();
    let verdict = if digest_ok && signature_ok && rule_checked {
        "valid"
    } else {
        "invalid"
    };
    let stamp = now_rfc3339();
    let receipt_id = format!(
        "vr-{}-{}",
        receipt.action_id,
        stamp.replace([':', '-', 'T', 'Z'], "")
    );

    let mut document = json!({
        "spec": "aether-verification-receipt/0.1",
        "receipt_id": receipt_id,
        "packet": {
            "profile": receipt.spec,
            "digest": packet_digest,
            "issuer_key_id": issuer_key_id,
        },
        "verifier": {
            "counterparty_id": counterparty_id,
            "channel": channel,
        },
        "result": {
            "digest_ok": digest_ok,
            "signature_ok": signature_ok,
            "rule_checked": rule_checked,
            "verdict": verdict,
        },
        "verified_at": stamp,
    });

    let digest = sha256_hex(&canonical_bytes_without(&document, &["proof", "signature"]));
    document["proof"] = json!({"alg": "sha256", "hash": digest});
    document
}

/// Attach an Ed25519 signature over the canonical document (minus `signature`).
pub fn attach_signature(document: &mut Value, key: &SigningKey, key_id: &str) {
    let signature = BASE64.encode(
        key.sign(&canonical_bytes_without(document, &["signature"]))
            .to_bytes(),
    );
    document["signature"] = json!({
        "alg": "ed25519",
        "key_id": key_id,
        "value": signature,
    });
}

/// Build and sign a verification receipt for one acceptance.
pub fn verification_receipt(
    receipt: &ActionReceipt,
    counterparty_id: &str,
    channel: &str,
    digest_ok: bool,
    signature_ok: bool,
    key: &SigningKey,
    key_id: &str,
) -> Value {
    let mut document =
        unsigned_verification_receipt(receipt, counterparty_id, channel, digest_ok, signature_ok);
    attach_signature(&mut document, key, key_id);
    document
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Verifier as _;

    fn receipt() -> ActionReceipt {
        serde_json::from_value(json!({
            "spec": "aether-action-receipt/0.2",
            "task_id": 42,
            "action_id": "act-1",
            "actor": {"agent": "refund-agent", "org": "org_acme"},
            "intent": {
                "action": "issue_credit", "target": "order-778", "amount_cents": 42000,
                "effect": "irreversible", "basis": ["ticket:TCK-1"],
                "idempotency_key": "key-1"
            },
            "policy": {"id": "refunds", "version": "v3", "verdict": "allow", "rule": "within limit"},
            "journal": [],
            "issued_at": "2026-11-25T10:00:00Z",
            "proof": {"alg": "sha256", "hash": "ab".repeat(32)},
            "signature": {"alg": "ed25519", "key_id": "issuer-1", "value": "AA=="}
        }))
        .expect("receipt fixture")
    }

    #[test]
    fn verification_receipt_verifies_offline() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let doc = verification_receipt(
            &receipt(),
            "retailer-acme",
            "web",
            true,
            true,
            &key,
            "ctl-1",
        );

        assert_eq!(doc["spec"], "aether-verification-receipt/0.1");
        assert_eq!(doc["result"]["verdict"], "valid");
        assert_eq!(doc["packet"]["digest"], "ab".repeat(32));

        let digest = sha256_hex(&canonical_bytes_without(&doc, &["proof", "signature"]));
        assert_eq!(doc["proof"]["hash"], digest);

        let signature = doc["signature"]["value"].as_str().expect("signature");
        let raw: [u8; 64] = BASE64
            .decode(signature)
            .expect("base64")
            .try_into()
            .expect("64 bytes");
        key.verifying_key()
            .verify(
                &canonical_bytes_without(&doc, &["signature"]),
                &ed25519_dalek::Signature::from_bytes(&raw),
            )
            .expect("signature verifies");
    }

    #[test]
    fn a_failed_check_can_never_be_labelled_valid() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let doc = verification_receipt(&receipt(), "retailer-x", "api", true, false, &key, "ctl-1");
        assert_eq!(doc["result"]["verdict"], "invalid");
        assert_eq!(doc["result"]["signature_ok"], false);
    }

    #[test]
    fn stats_count_only_decisions_in_the_rate() {
        let rows = vec![
            row("retailer-acme", AcceptanceStatus::Opened),
            row("retailer-acme", AcceptanceStatus::Accepted),
            row("retailer-acme", AcceptanceStatus::Rejected),
            row("other", AcceptanceStatus::Accepted),
        ];
        let acme = stats("retailer-acme", &rows);
        assert_eq!((acme.opened, acme.accepted, acme.rejected), (1, 1, 1));
        assert_eq!(acme.acceptance_rate, Some(0.5));
        assert_eq!(stats("nobody", &rows).acceptance_rate, None);
    }

    fn row(counterparty: &str, status: AcceptanceStatus) -> Acceptance {
        Acceptance {
            org_id: "org_acme".into(),
            action_id: "act-1".into(),
            counterparty_id: counterparty.into(),
            status,
            channel: "web".into(),
            recorded_at: now_rfc3339(),
            packet_digest: "ab".repeat(32),
            verification_receipt: Value::Null,
        }
    }
}
