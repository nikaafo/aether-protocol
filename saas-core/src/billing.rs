//! Stripe Checkout, Customer Portal and price mapping shared by both products.
//! The module is synchronous (`ureq`); async handlers call it on a blocking
//! thread. Checkout never invents a price: an unconfigured plan is an error.

use std::collections::BTreeMap;

#[derive(Clone, Debug, Default)]
pub struct StripeConfig {
    pub secret_key: String,
    pub webhook_secret: Option<String>,
    prices: BTreeMap<String, String>,
}

impl StripeConfig {
    /// Read `<PREFIX>_STRIPE_SECRET`, `<PREFIX>_STRIPE_WEBHOOK_SECRET` and
    /// `<PREFIX>_STRIPE_PRICE_<PLAN>` variables. Unknown price variables are
    /// kept, so a new plan can be enabled without changing this crate.
    pub fn from_env(prefix: &str) -> Option<Self> {
        let secret_key = std::env::var(format!("{prefix}_STRIPE_SECRET")).ok()?;
        if secret_key.trim().is_empty() {
            return None;
        }
        let mut prices = BTreeMap::new();
        for (key, value) in std::env::vars() {
            let price_prefix = format!("{prefix}_STRIPE_PRICE_");
            if let Some(code) = key.strip_prefix(&price_prefix) {
                if !value.trim().is_empty() {
                    prices.insert(code.to_lowercase(), value);
                }
            }
        }
        Some(Self {
            secret_key,
            webhook_secret: std::env::var(format!("{prefix}_STRIPE_WEBHOOK_SECRET"))
                .ok()
                .filter(|value| !value.trim().is_empty()),
            prices,
        })
    }

    pub fn price_for(&self, plan_code: &str) -> Option<&str> {
        self.prices
            .get(&plan_code.to_lowercase())
            .map(String::as_str)
    }

    pub fn create_checkout(
        &self,
        org_id: &str,
        plan_code: &str,
        success_url: &str,
        cancel_url: &str,
    ) -> Result<String, String> {
        let price = self
            .price_for(plan_code)
            .ok_or_else(|| format!("no Stripe price configured for plan '{plan_code}'"))?;
        let response = ureq::post("https://api.stripe.com/v1/checkout/sessions")
            .set("Authorization", &format!("Bearer {}", self.secret_key))
            .send_form(&[
                ("mode", "subscription"),
                ("line_items[0][price]", price),
                ("line_items[0][quantity]", "1"),
                ("client_reference_id", org_id),
                ("metadata[org_id]", org_id),
                ("metadata[plan_code]", plan_code),
                ("success_url", success_url),
                ("cancel_url", cancel_url),
            ])
            .map_err(|error| error.to_string())?;
        let value: serde_json::Value = response.into_json().map_err(|error| error.to_string())?;
        value
            .get("url")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| "Stripe returned no checkout URL".to_string())
    }

    pub fn create_portal(&self, customer_id: &str, return_url: &str) -> Result<String, String> {
        let response = ureq::post("https://api.stripe.com/v1/billing_portal/sessions")
            .set("Authorization", &format!("Bearer {}", self.secret_key))
            .send_form(&[("customer", customer_id), ("return_url", return_url)])
            .map_err(|error| error.to_string())?;
        let value: serde_json::Value = response.into_json().map_err(|error| error.to_string())?;
        value
            .get("url")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| "Stripe returned no portal URL".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn price_lookup_is_case_insensitive() {
        let mut config = StripeConfig {
            secret_key: "sk_test".into(),
            webhook_secret: None,
            prices: BTreeMap::new(),
        };
        config
            .prices
            .insert("starter".into(), "price_starter".into());
        assert_eq!(config.price_for("STARTER"), Some("price_starter"));
        assert_eq!(config.price_for("growth"), None);
    }
}
