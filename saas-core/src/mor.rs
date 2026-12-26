//! Merchant-of-Record (Paddle-style) webhook: signature and subscription events.
//!
//! The international path is sold through a **Merchant of Record**, not raw Stripe
//! (`docs/legal/ENTITIES.md` §1–§2). The MoR signs with
//! `Paddle-Signature: ts=<unix>;h1=<hex hmac-sha256>` over `<ts>:<raw body>`, and the
//! tenant and plan travel in `data.custom_data`, set on the checkout.
//!
//! Same shape as [`crate::stripe`] on purpose: a caller verifies a signature, parses
//! an event and reads one [`SubscriptionChange`] — the provider is a routing choice,
//! not a second billing model.

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::stripe::SubscriptionChange;

type HmacSha256 = Hmac<Sha256>;

const TOLERANCE_SECS: u64 = 300;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MorEvent {
    pub event_id: String,
    pub event_type: String,
    #[serde(default)]
    pub data: serde_json::Value,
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
    mac.update(format!("{timestamp}:").as_bytes());
    mac.update(payload);
    hex::encode(mac.finalize().into_bytes())
}

fn parse_header(header: &str) -> Option<(u64, String)> {
    let mut timestamp = None;
    let mut value = None;
    for part in header.split(';') {
        let part = part.trim();
        if let Some(raw) = part.strip_prefix("ts=") {
            timestamp = raw.parse().ok();
        } else if let Some(raw) = part.strip_prefix("h1=") {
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

/// Verify a `Paddle-Signature` header (`ts=<unix>;h1=<hex>`, `;`-separated). A replay
/// older than five minutes is refused, matching the provider's own guidance.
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

pub fn parse_event(payload: &[u8]) -> Result<MorEvent, String> {
    serde_json::from_slice(payload).map_err(|error| format!("invalid MoR event: {error}"))
}

/// Subscription events carry the tenant and plan in `data.custom_data` (set on the
/// checkout). Some payloads nest the object under `data.object` instead.
pub fn subscription_change(event: &MorEvent) -> Option<SubscriptionChange> {
    let object = event.data.get("object").unwrap_or(&event.data);
    let custom = object
        .get("custom_data")
        .or_else(|| object.get("customData"))?;
    let org_id = custom.get("org_id").and_then(|value| value.as_str())?;
    let plan_code = custom.get("plan_code").and_then(|value| value.as_str())?;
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
        format!("ts={timestamp};h1={}", signature(secret, payload, timestamp))
    }

    #[test]
    fn valid_signature_passes_and_tamper_fails() {
        let payload = br#"{"event_id":"evt_1","event_type":"subscription.updated"}"#;
        let header = signed("pdl_test", payload);
        assert!(verify_signature("pdl_test", payload, &header));
        assert!(!verify_signature("pdl_other", payload, &header));
        assert!(!verify_signature("pdl_test", b"changed", &header));
    }

    #[test]
    fn old_signature_is_rejected() {
        let payload = b"{}";
        let old = unix_now() - TOLERANCE_SECS - 10;
        let header = format!("ts={old};h1={}", signature("pdl_test", payload, old));
        assert!(!verify_signature("pdl_test", payload, &header));
    }

    #[test]
    fn subscription_change_reads_custom_data() {
        let event = parse_event(
            br#"{
            "event_id": "evt_1",
            "event_type": "subscription.updated",
            "data": { "custom_data": { "org_id": "org_1", "plan_code": "pilot" } }
        }"#,
        )
        .unwrap();
        assert_eq!(
            subscription_change(&event),
            Some(SubscriptionChange {
                org_id: "org_1".into(),
                plan_code: "pilot".into()
            })
        );
    }

    #[test]
    fn subscription_change_reads_object_custom_data() {
        let event = parse_event(
            br#"{
            "event_id": "evt_2",
            "event_type": "subscription.created",
            "data": { "object": { "custom_data": { "org_id": "org_2", "plan_code": "annual" } } }
        }"#,
        )
        .unwrap();
        assert_eq!(
            subscription_change(&event),
            Some(SubscriptionChange {
                org_id: "org_2".into(),
                plan_code: "annual".into()
            })
        );
    }
}
