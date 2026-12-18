use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::time::{SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

const TOLERANCE_SECS: u64 = 300;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StripeEvent {
    pub id: String,
    #[serde(rename = "type")]
    pub event_type: String,
    #[serde(default)]
    pub data: serde_json::Value,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionChange {
    pub org_id: String,
    pub plan_code: String,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs())
        .unwrap_or(0)
}

fn signature(secret: &str, payload: &[u8], timestamp: u64) -> String {
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
    mac.update(format!("{timestamp}.").as_bytes());
    mac.update(payload);
    hex::encode(mac.finalize().into_bytes())
}

fn parse_header(header: &str) -> Option<(u64, String)> {
    let mut timestamp = None;
    let mut value = None;
    for part in header.split(',') {
        if let Some(raw) = part.trim().strip_prefix("t=") {
            timestamp = raw.parse().ok();
        } else if let Some(raw) = part.trim().strip_prefix("v1=") {
            value = Some(raw.to_string());
        }
    }
    Some((timestamp?, value?))
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

/// Verify a Stripe `Stripe-Signature` header. Replays older than five minutes
/// are rejected, matching Stripe's own guidance.
pub fn verify_signature(secret: &str, payload: &[u8], header: &str) -> bool {
    let Some((timestamp, provided)) = parse_header(header) else {
        return false;
    };
    if unix_now().abs_diff(timestamp) > TOLERANCE_SECS {
        return false;
    }
    let expected = signature(secret, payload, timestamp);
    constant_time_eq(expected.as_bytes(), provided.as_bytes())
}

pub fn parse_event(payload: &[u8]) -> Result<StripeEvent, String> {
    serde_json::from_slice(payload).map_err(|error| format!("invalid Stripe event: {error}"))
}

/// Subscription events carry the tenant and plan in metadata. Checkout events
/// additionally carry `client_reference_id`.
pub fn subscription_change(event: &StripeEvent) -> Option<SubscriptionChange> {
    let object = event.data.get("object")?;
    let metadata = object.get("metadata");
    let org_id = metadata
        .and_then(|value| value.get("org_id"))
        .and_then(|value| value.as_str())
        .or_else(|| {
            object
                .get("client_reference_id")
                .and_then(|value| value.as_str())
        })?;
    let plan_code = metadata
        .and_then(|value| value.get("plan_code"))
        .and_then(|value| value.as_str())
        .or_else(|| object.get("plan_code").and_then(|value| value.as_str()))?;
    Some(SubscriptionChange {
        org_id: org_id.to_string(),
        plan_code: plan_code.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signed(secret: &str, payload: &[u8]) -> String {
        let timestamp = unix_now();
        format!("t={timestamp},v1={}", signature(secret, payload, timestamp))
    }

    #[test]
    fn valid_signature_passes_and_tamper_fails() {
        let payload = br#"{"id":"evt_1","type":"customer.subscription.updated"}"#;
        let header = signed("whsec_test", payload);
        assert!(verify_signature("whsec_test", payload, &header));
        assert!(!verify_signature("whsec_other", payload, &header));
        assert!(!verify_signature("whsec_test", b"changed", &header));
    }

    #[test]
    fn old_signature_is_rejected() {
        let payload = b"{}";
        let old = unix_now() - TOLERANCE_SECS - 10;
        let header = format!("t={old},v1={}", signature("whsec_test", payload, old));
        assert!(!verify_signature("whsec_test", payload, &header));
    }

    #[test]
    fn subscription_change_reads_metadata() {
        let event = parse_event(
            br#"{
            "id":"evt_1",
            "type":"customer.subscription.updated",
            "data":{"object":{"metadata":{"org_id":"org_1","plan_code":"growth"}}}
        }"#,
        )
        .unwrap();
        assert_eq!(
            subscription_change(&event),
            Some(SubscriptionChange {
                org_id: "org_1".into(),
                plan_code: "growth".into()
            })
        );
    }
}
