//! Stripe usage metering for per-proof billing.
//!
//! A usage record belongs to a **subscription item**, and the item belongs to
//! the organisation that created the proof. Two modes:
//!
//! * shared identity (`PLATFORM_IDENTITY_URL` + `PLATFORM_IDENTITY_TOKEN`): read
//!   the org account from `platform-identity` and use its `proof` subscription
//!   item;
//! * legacy single-tenant (`PLATFORM_STRIPE_USAGE_ITEM` + `PLATFORM_ORG_ID`):
//!   report only when the artifact belongs to that one org.
//!
//! No identity and no legacy item means "not metered" (free tier, dev).

use serde_json::Value;

/// Report one proof. A missing configuration is not an error; a configured but
/// broken one is, so the caller can log it.
pub fn report_proof_usage(org_id: &str) -> Result<(), String> {
    let secret = match env("PLATFORM_STRIPE_SECRET") {
        Some(secret) => secret,
        None => return Ok(()),
    };
    let item = match subscription_item_for_org(org_id)? {
        Some(item) => item,
        None => return Ok(()),
    };
    let timestamp = chrono::Utc::now().timestamp();
    let response = ureq::post(&format!(
        "https://api.stripe.com/v1/subscription_items/{item}/usage_records"
    ))
    .set("Authorization", &format!("Bearer {secret}"))
    .send_form(&[
        ("quantity", "1"),
        ("action", "increment"),
        ("timestamp", &timestamp.to_string()),
    ])
    .map_err(|error| error.to_string())?;
    let _: Value = response.into_json().map_err(|error| error.to_string())?;
    Ok(())
}

fn subscription_item_for_org(org_id: &str) -> Result<Option<String>, String> {
    if let Some(base) = env("PLATFORM_IDENTITY_URL") {
        let token = env("PLATFORM_IDENTITY_TOKEN").ok_or_else(|| {
            "PLATFORM_IDENTITY_TOKEN is required for per-org metering".to_string()
        })?;
        let account = ureq::get(&format!(
            "{}/v1/billing/account/{}",
            base.trim_end_matches('/'),
            org_id
        ))
        .set("Authorization", &format!("Bearer {token}"))
        .call()
        .map_err(|error| format!("identity account lookup failed: {error}"))?
        .into_json::<Value>()
        .map_err(|error| format!("identity account is not JSON: {error}"))?;
        return Ok(subscription_item_from_account(&account, "proof"));
    }

    // Legacy single-tenant mode must never bill a different organisation.
    let item = env("PLATFORM_STRIPE_USAGE_ITEM");
    let legacy_org = env("PLATFORM_ORG_ID");
    match (item, legacy_org) {
        (Some(item), Some(legacy_org)) if legacy_org == org_id => Ok(Some(item)),
        (Some(_), Some(_)) => Ok(None),
        (Some(_), None) => Err(
            "PLATFORM_STRIPE_USAGE_ITEM is set without PLATFORM_ORG_ID; refusing to bill an unknown org"
                .into(),
        ),
        _ => Ok(None),
    }
}

/// Pick the `proof` item only when the subscription still grants the plan.
fn subscription_item_from_account(account: &Value, product: &str) -> Option<String> {
    account
        .get("subscriptions")?
        .as_array()?
        .iter()
        .find(|subscription| {
            subscription.get("product").and_then(Value::as_str) == Some(product)
                && matches!(
                    subscription.get("status").and_then(Value::as_str),
                    Some("active") | Some("trialing")
                )
        })
        .and_then(|subscription| subscription.get("stripe_subscription_item_id"))
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn account(status: &str, item: Option<&str>) -> Value {
        json!({
            "subscriptions": [
                {"product": "aether", "status": "active",
                 "stripe_subscription_item_id": "si_aether"},
                {"product": "proof", "status": status,
                 "stripe_subscription_item_id": item}
            ]
        })
    }

    #[test]
    fn picks_the_proof_item_only() {
        assert_eq!(
            subscription_item_from_account(&account("active", Some("si_proof")), "proof"),
            Some("si_proof".into())
        );
        assert_eq!(
            subscription_item_from_account(&account("active", None), "proof"),
            None
        );
        assert_eq!(
            subscription_item_from_account(&account("canceled", Some("si_proof")), "proof"),
            None
        );
    }

    #[test]
    fn an_account_without_subscriptions_is_not_billable() {
        assert_eq!(subscription_item_from_account(&json!({}), "proof"), None);
        assert_eq!(
            subscription_item_from_account(&json!({"subscriptions": []}), "proof"),
            None
        );
    }
}
