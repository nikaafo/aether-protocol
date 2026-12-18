//! Action receipts: canonical JSON, sha256 proof, offline verification.
//!
//! The format is defined by `spec/action-receipt-v0.1.md`. The digest excludes
//! `issued_at` and `proof` so the same action always produces the same hash.

use chrono::{SecondsFormat, Utc};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde_json::{json, Map, Value};

use crate::model::{
    ActionReceipt, GovernedAction, HumanDecision, JournalStatus, ReceiptActor,
    ReceiptHumanDecision, ReceiptIntent, ReceiptJournalEntry, ReceiptPolicy, ReceiptProof,
    ReceiptSignature,
};

/// Members excluded from the digest (spec §3.1).
const DIGEST_EXCLUDED: &[&str] = &["issued_at", "proof", "signature"];

pub const SPEC: &str = "aether-action-receipt/0.1";
pub const SPEC_V02: &str = "aether-action-receipt/0.2";
/// v0.3 adds `ext.cost` and `ext.outcome`. The control plane emits the same
/// `ext` members as v0.2 (`execution`, `duplicates`, `approval`); cost and
/// outcome are added by the caller that knows them, and the profile is still
/// valid without either (`spec/action-receipt-v0.3.md` §4 rule 7).
pub const SPEC_V03: &str = "aether-action-receipt/0.3";

/// Wire profile. v0.1 is supported forever; v0.2 and v0.3 are additive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiptProfile {
    V01,
    V02,
    V03,
}

impl ReceiptProfile {
    pub fn spec(self) -> &'static str {
        match self {
            Self::V01 => SPEC,
            Self::V02 => SPEC_V02,
            Self::V03 => SPEC_V03,
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim() {
            "0.1" | "v0.1" | "aether-action-receipt/0.1" => Some(Self::V01),
            "0.2" | "v0.2" | "aether-action-receipt/0.2" => Some(Self::V02),
            "0.3" | "v0.3" | "aether-action-receipt/0.3" => Some(Self::V03),
            _ => None,
        }
    }

    /// `CONTROL_RECEIPT_PROFILE`, default 0.1. An unknown value keeps 0.1
    /// rather than silently changing what is signed.
    pub fn from_env() -> Self {
        std::env::var("CONTROL_RECEIPT_PROFILE")
            .ok()
            .and_then(|value| Self::parse(&value))
            .unwrap_or(Self::V01)
    }
}

pub fn now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Build a receipt without proof, using the configured profile.
pub fn build(action: &GovernedAction) -> ActionReceipt {
    build_with_profile(action, ReceiptProfile::from_env())
}

/// Build a receipt for a specific profile. Tests and callers that need a
/// deterministic profile use this instead of the environment.
pub fn build_with_profile(action: &GovernedAction, profile: ReceiptProfile) -> ActionReceipt {
    ActionReceipt {
        spec: profile.spec().into(),
        task_id: action.task_id,
        action_id: action.id.clone(),
        actor: ReceiptActor {
            agent: action.agent.clone(),
            org: action.org_id.clone(),
        },
        intent: ReceiptIntent {
            action: action.action.clone(),
            target: action.target.clone(),
            amount_cents: action.amount_cents,
            effect: action.effect.as_str().into(),
            basis: action.basis.clone(),
            idempotency_key: action.idempotency_key.clone(),
        },
        policy: ReceiptPolicy {
            id: action.policy_id.clone(),
            version: action.policy_version.clone(),
            verdict: action.verdict.as_str().into(),
            rule: action.rule.clone(),
        },
        journal: action
            .journal
            .iter()
            .map(|entry| ReceiptJournalEntry {
                agent: entry.agent_index,
                attempt: entry.attempt,
                status: format!("{:?}", entry.status),
                reason: entry.reason.clone(),
            })
            .collect(),
        issued_at: now_rfc3339(),
        proof: None,
        human_decision: action.human_decision.as_ref().map(receipt_human_decision),
        evidence_refs: None,
        signature: None,
        ext: ext_for(action, profile),
    }
}

fn receipt_human_decision(decision: &HumanDecision) -> ReceiptHumanDecision {
    ReceiptHumanDecision {
        by: decision.by.clone(),
        at: decision.at.clone(),
        decision: decision.decision.clone(),
    }
}

fn ext_for(action: &GovernedAction, profile: ReceiptProfile) -> Option<Value> {
    let mut ext = Map::new();
    if let Some(routing) = routing_ext(action) {
        ext.insert("routing".into(), routing);
    }
    if matches!(profile, ReceiptProfile::V02 | ReceiptProfile::V03) {
        ext.insert("execution".into(), execution_ext(action));
        ext.insert("duplicates".into(), duplicates_ext(action));
        if let Some(approval) = approval_ext(action) {
            ext.insert("approval".into(), approval);
        }
    }
    if ext.is_empty() {
        None
    } else {
        Some(Value::Object(ext))
    }
}

/// `ext.routing` — the route that was used and the rule that permitted it.
///
/// The v0.1 schema is closed, and `ext` is the member the spec sets aside for
/// profile-specific data; it is covered by both the digest and the signature, so
/// the route is integrity-protected without a new spec version. A receipt that
/// says *why* the request went to this model is the whole point: policy answers
/// "may this action happen", the routing block answers "and why there".
fn routing_ext(action: &GovernedAction) -> Option<Value> {
    let route = action.route.as_ref()?;
    Some(json!({
        "model": route.model,
        "provider": route.provider,
        "cos": route.cos,
        "budget_ms": route.budget_ms,
        "cost_1m_cents": route.cost_1m_cents,
        "rule": action.route_rule.clone().unwrap_or_default(),
    }))
}

fn duplicate_attempts(action: &GovernedAction) -> u64 {
    action
        .journal
        .iter()
        .filter(|entry| {
            matches!(entry.status, JournalStatus::Denied)
                && entry.reason.to_ascii_lowercase().contains("duplicate")
        })
        .count() as u64
}

fn original_action_id(action: &GovernedAction) -> Option<String> {
    action
        .rule
        .split_once("duplicate of executed action ")
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .map(str::to_string)
}

fn execution_ext(action: &GovernedAction) -> Value {
    let attempts = action
        .journal
        .iter()
        .map(|entry| entry.attempt)
        .max()
        .unwrap_or(1);
    let key_burned_at = action
        .journal
        .iter()
        .rfind(|entry| matches!(entry.status, JournalStatus::Executed))
        .map(|entry| entry.at.clone());
    json!({
        "attempts": attempts,
        "idempotency_key": action.idempotency_key.clone(),
        "key_burned_at": key_burned_at,
        "duplicate_attempts_blocked": duplicate_attempts(action),
    })
}

fn duplicates_ext(action: &GovernedAction) -> Value {
    json!({
        "blocked": duplicate_attempts(action),
        "original_action_id": original_action_id(action),
    })
}

fn approval_ext(action: &GovernedAction) -> Option<Value> {
    let decision = action.human_decision.as_ref()?;
    let decision_word = match decision.decision.as_str() {
        "approved" => "approve",
        "rejected" => "reject",
        other => other,
    };
    Some(json!({
        "required": matches!(action.verdict, crate::model::Verdict::Escalate),
        "by": decision.by.clone(),
        "at": decision.at.clone(),
        "decision": decision_word,
        "reason": decision.note.clone(),
    }))
}

/// Canonical bytes: drop `issued_at`, `proof` and `signature`, serialize with
/// sorted keys and no whitespace. The rules live in `evidence-core`, shared with
/// DeductionDesk dispute packets.
pub fn canonical_bytes(receipt: &ActionReceipt) -> Vec<u8> {
    let value = serde_json::to_value(receipt).expect("receipt serializes");
    evidence_core::canonical_bytes_without(&value, DIGEST_EXCLUDED)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    evidence_core::sha256_hex(bytes)
}

/// Add the proof to a receipt.
pub fn seal(receipt: &mut ActionReceipt) -> String {
    let hash = sha256_hex(&canonical_bytes(receipt));
    receipt.proof = Some(ReceiptProof {
        alg: "sha256".into(),
        hash: hash.clone(),
    });
    hash
}

/// Recompute the digest and compare with the stored proof.
pub fn verify(receipt: &ActionReceipt) -> bool {
    match &receipt.proof {
        Some(proof) if proof.alg == "sha256" => {
            evidence_core::matches(&proof.hash, &sha256_hex(&canonical_bytes(receipt)))
        }
        _ => false,
    }
}

// ─── Ed25519 (spec §4 step 4) ────────────────────────────────────────────────

/// Bytes covered by the issuer signature: the canonical **full** receipt minus
/// `signature` only.
///
/// `issued_at` and `proof` ARE signed here, unlike the digest: the timestamp is
/// the first thing a forger rewrites, and `proof` binds the signature to the
/// exact digest it was issued over.
pub fn signable_bytes(receipt: &ActionReceipt) -> Vec<u8> {
    let value = serde_json::to_value(receipt).expect("receipt serializes");
    evidence_core::canonical_bytes_without(&value, &["signature"])
}

/// Sign the receipt over `signable_bytes` and fill `signature`.
pub fn sign(receipt: &mut ActionReceipt, key: &SigningKey, key_id: &str) -> ReceiptSignature {
    let signer = evidence_core::Signer::from_signing_key(key_id, key.clone());
    let value = ReceiptSignature {
        alg: "ed25519".into(),
        key_id: key_id.into(),
        value: signer.sign_bytes(&signable_bytes(receipt)),
    };
    receipt.signature = Some(value.clone());
    value
}

fn core_signature(signature: &ReceiptSignature) -> evidence_core::Signature {
    evidence_core::Signature {
        alg: signature.alg.clone(),
        key_id: signature.key_id.clone(),
        value: signature.value.clone(),
    }
}

/// Verify the Ed25519 signature against the issuer key.
pub fn verify_signature(receipt: &ActionReceipt, key: &VerifyingKey) -> Result<(), String> {
    let signature = receipt
        .signature
        .as_ref()
        .ok_or_else(|| "signature is missing".to_string())?;
    if signature.alg != "ed25519" {
        return Err(format!(
            "unsupported signature alg '{}' (only ed25519)",
            signature.alg
        ));
    }
    let raw = core_signature(signature)
        .decode()
        .map_err(|error| format!("signature.value is not base64 or hex: {error}"))?;
    evidence_core::verify_raw(key, &signable_bytes(receipt), &raw)
}

/// Full verification: digest always, signature when present.
///
/// A signed receipt with no key configured is **not** "probably fine": it is
/// reported as a problem, because a verifier that cannot check the signature
/// must not claim the receipt is authentic.
pub fn verify_with_key(receipt: &ActionReceipt, key: Option<&VerifyingKey>) -> Vec<String> {
    let digest_ok = verify(receipt);
    let signature = receipt.signature.as_ref().map(core_signature);
    let signed = signable_bytes(receipt);
    evidence_core::problems(&evidence_core::VerifyInput {
        digest_ok,
        signature: signature.as_ref(),
        key,
        signed: &signed,
        profile: evidence_core::Profile::ActionReceiptV01,
        expected_key_id: None,
    })
}

/// Issuer key holder. `key_id` is published with the receipt so verifiers pick
/// the right key; it is a label, not a secret.
#[derive(Clone)]
pub struct ReceiptSigner {
    pub key_id: String,
    inner: evidence_core::Signer,
}

impl ReceiptSigner {
    /// `hex_seed`: 64 hex chars (32 bytes) — `openssl rand -hex 32`.
    pub fn from_hex(key_id: impl Into<String>, hex_seed: &str) -> Result<Self, String> {
        let key_id = key_id.into();
        let inner = evidence_core::Signer::from_hex_seed(key_id.clone(), hex_seed)?;
        Ok(Self { key_id, inner })
    }

    pub fn key(&self) -> &SigningKey {
        self.inner.key()
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.inner.verifying_key()
    }

    /// Public key as 64 lowercase hex chars — publish this for auditors.
    pub fn public_hex(&self) -> String {
        self.inner.public_hex()
    }
}

impl std::fmt::Debug for ReceiptSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Никогда не печатаем приватный ключ в логи.
        f.debug_struct("ReceiptSigner")
            .field("key_id", &self.key_id)
            .field("public_hex", &self.public_hex())
            .finish()
    }
}

/// Parse a published Ed25519 public key (64 hex chars, `0x` allowed).
pub fn parse_public_key(hex_key: &str) -> Result<VerifyingKey, String> {
    evidence_core::parse_public_key(hex_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        ActionReceipt, ReceiptActor, ReceiptIntent, ReceiptJournalEntry, ReceiptPolicy,
    };
    use base64::engine::general_purpose::STANDARD as BASE64;
    use base64::Engine as _;

    /// Первое действие демо-набора: у него нет маршрута, поэтому он годится как
    /// база для проверки «receipt без маршрута».
    fn seeded_action() -> crate::model::GovernedAction {
        crate::seed::actions()
            .into_iter()
            .next()
            .expect("seeded action")
    }

    /// The conformance vector in `spec/vectors/action-receipt/v0_1.json`.
    fn vector() -> ActionReceipt {
        ActionReceipt {
            spec: SPEC.into(),
            task_id: 42,
            action_id: "act-1042".into(),
            actor: ReceiptActor {
                agent: "refund-agent".into(),
                org: "acme".into(),
            },
            intent: ReceiptIntent {
                action: "issue_credit".into(),
                target: "order-778".into(),
                amount_cents: 42_000,
                effect: "irreversible".into(),
                basis: vec!["ticket:TCK-4412".into(), "order:ORD-778".into()],
                idempotency_key: "key-credit-778".into(),
            },
            policy: ReceiptPolicy {
                id: "refunds-limit-v3".into(),
                version: "v3".into(),
                verdict: "allow".into(),
                rule: "within auto-approve limit $500.00".into(),
            },
            journal: vec![
                ReceiptJournalEntry {
                    agent: 0,
                    attempt: 1,
                    status: "Sent".into(),
                    reason: "decision=Keep, channel loss 0%".into(),
                },
                ReceiptJournalEntry {
                    agent: 1,
                    attempt: 1,
                    status: "Acknowledged".into(),
                    reason: "received from agent 0".into(),
                },
                ReceiptJournalEntry {
                    agent: 2,
                    attempt: 2,
                    status: "Executed".into(),
                    reason: "credit issued in Stripe".into(),
                },
            ],
            issued_at: "2026-11-09T09:41:03Z".into(),
            proof: None,
            human_decision: None,
            evidence_refs: None,
            signature: None,
            ext: None,
        }
    }

    #[test]
    fn matches_conformance_vector() {
        let receipt = vector();
        assert_eq!(
            sha256_hex(&canonical_bytes(&receipt)),
            "51d7f93065673a98f7125eab44ff9fca521473ed74ff8255e83b2304e439b6c0"
        );
    }

    #[test]
    fn seal_and_verify() {
        let mut receipt = vector();
        let hash = seal(&mut receipt);
        assert_eq!(hash.len(), 64);
        assert!(verify(&receipt));

        receipt.policy.rule.push_str(" (tampered)");
        assert!(!verify(&receipt));
    }

    #[test]
    fn issued_at_is_excluded() {
        let a = vector();
        let mut b = vector();
        b.issued_at = "2030-01-01T00:00:00Z".into();
        assert_eq!(canonical_bytes(&a), canonical_bytes(&b));
    }

    #[test]
    fn ed25519_signature_covers_the_whole_receipt() {
        let signer = ReceiptSigner::from_hex("test-key-1", &"11".repeat(32)).unwrap();
        let mut receipt = vector();
        seal(&mut receipt);
        assert!(
            verify_with_key(&receipt, None).is_empty(),
            "unsigned: nothing to check"
        );

        sign(&mut receipt, signer.key(), &signer.key_id);
        assert_eq!(receipt.signature.as_ref().unwrap().key_id, "test-key-1");
        assert_eq!(
            verify_signature(&receipt, &signer.verifying_key()),
            Ok(()),
            "свежая подпись должна сходиться"
        );
        assert!(verify_with_key(&receipt, Some(&signer.verifying_key())).is_empty());
        assert!(verify(&receipt), "подпись не входит в digest");

        // issued_at вне digest, но ВНУТРИ подписи: подмена времени ловится.
        let mut forged_time = receipt.clone();
        forged_time.issued_at = "2030-01-01T00:00:00Z".into();
        assert!(verify(&forged_time), "digest не зависит от issued_at");
        assert!(
            verify_signature(&forged_time, &signer.verifying_key()).is_err(),
            "подмена issued_at должна ломать подпись"
        );

        // proof тоже подписан: пересчитанный хэш не спасает.
        let mut rehashed = receipt.clone();
        rehashed.proof = Some(ReceiptProof {
            alg: "sha256".into(),
            hash: "0".repeat(64),
        });
        assert!(verify_signature(&rehashed, &signer.verifying_key()).is_err());

        // Чужой ключ не проходит.
        let other = ReceiptSigner::from_hex("test-key-2", &"22".repeat(32)).unwrap();
        assert!(verify_signature(&receipt, &other.verifying_key()).is_err());

        // Подписанный receipt, но у верификатора нет ключа — это проблема,
        // а не «наверное, всё хорошо».
        assert_eq!(verify_with_key(&receipt, None).len(), 1);
    }

    #[test]
    fn public_key_is_publishable_and_parseable() {
        let signer = ReceiptSigner::from_hex("demo", &"ab".repeat(32)).unwrap();
        let hex_key = signer.public_hex();
        assert_eq!(hex_key.len(), 64);
        assert_eq!(parse_public_key(&hex_key).unwrap(), signer.verifying_key());
        assert_eq!(
            parse_public_key(&format!("0x{hex_key}")).unwrap(),
            signer.verifying_key()
        );
        assert!(parse_public_key("zz").is_err());
        assert!(parse_public_key("00").is_err());
        // Debug не должен печатать приватный ключ.
        let debug = format!("{signer:?}");
        assert!(debug.contains(&hex_key));
        assert!(!debug.contains(&"ab".repeat(32)));
    }

    #[test]
    fn broken_signature_shapes_are_reported() {
        let signer = ReceiptSigner::from_hex("k", &"33".repeat(32)).unwrap();
        let mut receipt = vector();
        seal(&mut receipt);

        receipt.signature = None;
        assert_eq!(
            verify_signature(&receipt, &signer.verifying_key()),
            Err("signature is missing".into())
        );

        receipt.signature = Some(ReceiptSignature {
            alg: "rsa".into(),
            key_id: "k".into(),
            value: BASE64.encode([0u8; 64]),
        });
        assert!(verify_signature(&receipt, &signer.verifying_key())
            .unwrap_err()
            .contains("unsupported signature alg"));

        receipt.signature = Some(ReceiptSignature {
            alg: "ed25519".into(),
            key_id: "k".into(),
            value: "not-base64!".into(),
        });
        assert!(verify_signature(&receipt, &signer.verifying_key())
            .unwrap_err()
            .contains("not base64"));

        receipt.signature = Some(ReceiptSignature {
            alg: "ed25519".into(),
            key_id: "k".into(),
            value: BASE64.encode([0u8; 32]),
        });
        assert!(verify_signature(&receipt, &signer.verifying_key())
            .unwrap_err()
            .contains("64 bytes"));
    }

    #[test]
    fn v02_receipt_carries_execution_duplicates_and_approval() {
        let mut action = seeded_action();
        action.verdict = crate::model::Verdict::Escalate;
        action.rule =
            "duplicate of executed action act-1041 (idempotency key key-credit-778)".into();
        action.human_decision = Some(crate::model::HumanDecision {
            by: "ops@acme.com".into(),
            at: "2026-11-16T10:01:00Z".into(),
            decision: "approved".into(),
            note: "verified ticket and order".into(),
        });

        let receipt = build_with_profile(&action, ReceiptProfile::V02);
        assert_eq!(receipt.spec, SPEC_V02);
        let ext = receipt.ext.as_ref().expect("v0.2 ext");
        assert_eq!(
            ext["execution"]["idempotency_key"],
            action.idempotency_key.as_str()
        );
        assert_eq!(ext["duplicates"]["original_action_id"], "act-1041");
        assert_eq!(ext["approval"]["required"], true);
        assert_eq!(ext["approval"]["decision"], "approve");
        assert_eq!(receipt.human_decision.as_ref().unwrap().by, "ops@acme.com");

        let mut sealed = receipt;
        seal(&mut sealed);
        assert!(verify(&sealed));
    }

    #[test]
    fn v01_receipt_keeps_the_small_ext() {
        let action = seeded_action();
        let receipt = build_with_profile(&action, ReceiptProfile::V01);
        assert_eq!(receipt.spec, SPEC);
        assert!(receipt
            .ext
            .as_ref()
            .map(|ext| ext.get("execution").is_none())
            .unwrap_or(true));
    }

    #[test]
    fn receipt_records_the_route_and_stays_integer_only() {
        let mut action = seeded_action();
        action.route = Some(crate::model::RouteRequest {
            model: "gpt-5o-mini".into(),
            provider: "azure".into(),
            cos: "interactive".into(),
            budget_ms: 200,
            cost_1m_cents: 150,
        });
        action.route_rule = Some("model 'gpt-5o-mini' is allowed by refunds-limit-v3 (v3)".into());

        let receipt = build(&action);
        let ext = receipt.ext.as_ref().expect("receipt carries ext");
        let routing = ext.get("routing").expect("ext.routing");

        assert_eq!(routing["model"], "gpt-5o-mini");
        assert_eq!(routing["budget_ms"], 200);
        assert_eq!(routing["cost_1m_cents"], 150);
        assert!(routing["rule"].as_str().unwrap().contains("is allowed by"));

        // Спека §2.1 запрещает float в receipt: маршрут — только строки и целые
        // числа (в тексте правила "$500.00" — это строка, а не число).
        fn has_float(value: &serde_json::Value) -> bool {
            match value {
                serde_json::Value::Number(number) => number.is_f64(),
                serde_json::Value::Array(items) => items.iter().any(has_float),
                serde_json::Value::Object(map) => map.values().any(has_float),
                _ => false,
            }
        }
        let tree = serde_json::to_value(&receipt).expect("to_value");
        assert!(!has_float(&tree), "receipt must not contain floats: {tree}");

        // Digest покрывает ext, значит маршрут защищён подписью.
        let canonical = String::from_utf8(canonical_bytes(&receipt)).expect("utf-8");
        assert!(canonical.contains(r#""routing""#), "{canonical}");
    }

    #[test]
    fn receipt_without_a_route_has_no_ext() {
        let action = seeded_action();
        assert!(
            build(&action).ext.is_none(),
            "ext must stay absent when unrouted"
        );
    }
}
