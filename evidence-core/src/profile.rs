//! Wire-profile detection: what kind of evidence document is this?
//!
//! The crate stays neutral; it only names the profiles its consumers define.

use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    ActionReceiptV01,
    ActionReceiptV02,
    ActionReceiptV03,
    /// v0.4 is additive: it names the canonicalisation in `proof.canon` and
    /// makes the verifier rules normative (unknown spec, integer range, limits).
    /// See `spec/action-receipt-v0.4.md`.
    ActionReceiptV04,
    /// v1.0 is the **frozen** profile: v0.4 plus `policy.rule_id` /
    /// `rule_text_sha256`, `actor.agent_id` / `agent_id_method`,
    /// `intent.idempotency_key_sha256` and `links`. Its member set and its
    /// canonicalisation do not change again — see `spec/FREEZE-POLICY.md`.
    ActionReceiptV10,
    /// Signed fact of LLM consumption (tokens, prices, money) — see
    /// `spec/usage-receipt-v0.1.md`. Not a promise (`SlaObligation`) and not a
    /// policy decision (`ActionReceipt*`): a fact.
    UsageReceiptV01,
    /// Attestation that a counterparty verified a packet — see
    /// `spec/verification-receipt-v0.1.md`. This is the network asset: it turns
    /// "the counterparty checked it" into a measurable, signed fact.
    VerificationReceiptV01,
    DisputePacketV10,
    DisputePacketV11,
    JcsGeneric,
}

impl Profile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ActionReceiptV01 => "aether-action-receipt/0.1",
            Self::ActionReceiptV02 => "aether-action-receipt/0.2",
            Self::ActionReceiptV03 => "aether-action-receipt/0.3",
            Self::ActionReceiptV04 => "aether-action-receipt/0.4",
            Self::ActionReceiptV10 => "aether-action-receipt/1.0",
            Self::UsageReceiptV01 => "aether-usage-receipt/0.1",
            Self::VerificationReceiptV01 => "aether-verification-receipt/0.1",
            Self::DisputePacketV10 => "dd-dispute-packet/1.0",
            Self::DisputePacketV11 => "dd-dispute-packet/1.1",
            Self::JcsGeneric => "jcs-generic",
        }
    }
}

/// Detect by the members the profiles require; no guessing from file names.
pub fn detect_profile(document: &Value) -> Profile {
    if let Some(spec) = document.get("spec").and_then(Value::as_str) {
        return match spec {
            "aether-action-receipt/0.1" => Profile::ActionReceiptV01,
            "aether-action-receipt/0.2" => Profile::ActionReceiptV02,
            "aether-action-receipt/0.3" => Profile::ActionReceiptV03,
            "aether-action-receipt/0.4" => Profile::ActionReceiptV04,
            "aether-action-receipt/1.0" => Profile::ActionReceiptV10,
            "aether-usage-receipt/0.1" => Profile::UsageReceiptV01,
            "aether-verification-receipt/0.1" => Profile::VerificationReceiptV01,
            _ => Profile::JcsGeneric,
        };
    }
    if let Some(version) = document.get("packet_version").and_then(Value::as_str) {
        return match version {
            "1.0" => Profile::DisputePacketV10,
            "1.1" => Profile::DisputePacketV11,
            _ => Profile::JcsGeneric,
        };
    }
    Profile::JcsGeneric
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn detects_every_profile() {
        assert_eq!(
            detect_profile(&json!({"spec": "aether-action-receipt/0.1"})),
            Profile::ActionReceiptV01
        );
        assert_eq!(
            detect_profile(&json!({"spec": "aether-action-receipt/0.2"})),
            Profile::ActionReceiptV02
        );
        assert_eq!(
            detect_profile(&json!({"spec": "aether-action-receipt/0.3"})),
            Profile::ActionReceiptV03
        );
        assert_eq!(
            detect_profile(&json!({"spec": "aether-action-receipt/0.4"})),
            Profile::ActionReceiptV04
        );
        assert_eq!(
            detect_profile(&json!({"spec": "aether-action-receipt/1.0"})),
            Profile::ActionReceiptV10
        );
        assert_eq!(
            detect_profile(&json!({"spec": "aether-usage-receipt/0.1"})),
            Profile::UsageReceiptV01
        );
        assert_eq!(
            detect_profile(&json!({"spec": "aether-verification-receipt/0.1"})),
            Profile::VerificationReceiptV01
        );
        assert_eq!(
            detect_profile(&json!({"packet_version": "1.0"})),
            Profile::DisputePacketV10
        );
        assert_eq!(
            detect_profile(&json!({"packet_version": "1.1"})),
            Profile::DisputePacketV11
        );
        assert_eq!(detect_profile(&json!({"a": 1})), Profile::JcsGeneric);
    }
}
