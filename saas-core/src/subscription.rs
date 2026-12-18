use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::Product;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionStatus {
    Active,
    Trialing,
    PastDue,
    Canceled,
    Incomplete,
}

impl SubscriptionStatus {
    pub fn is_active(self) -> bool {
        matches!(self, Self::Active | Self::Trialing)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Subscription {
    pub org_id: String,
    pub product: Product,
    pub plan_code: String,
    pub status: SubscriptionStatus,
    pub stripe_customer_id: Option<String>,
    pub current_period_end: Option<String>,
    pub trial_ends_at: Option<String>,
    pub updated_at: String,
}

fn now_string() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs())
        .unwrap_or(0);
    seconds.to_string()
}

impl Subscription {
    pub fn free(product: Product, org_id: &str) -> Self {
        let plan_code = match product {
            Product::Aether => "free",
            Product::DeductionDesk => "free_audit",
            Product::Proof => "free",
        };
        Self {
            org_id: org_id.into(),
            product,
            plan_code: plan_code.into(),
            status: SubscriptionStatus::Active,
            stripe_customer_id: None,
            current_period_end: None,
            trial_ends_at: None,
            updated_at: now_string(),
        }
    }

    pub fn with_plan(mut self, plan_code: &str) -> Self {
        self.plan_code = plan_code.into();
        self.updated_at = now_string();
        self
    }

    pub fn trial_expired(&self, now: DateTime<Utc>) -> bool {
        if self.status != SubscriptionStatus::Trialing {
            return false;
        }
        self.trial_ends_at
            .as_deref()
            .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
            .map(|value| value.with_timezone(&Utc) <= now)
            .unwrap_or(false)
    }

    pub fn to_free(mut self) -> Self {
        self.plan_code = match self.product {
            crate::Product::Aether => "free".into(),
            crate::Product::DeductionDesk => "free_audit".into(),
            crate::Product::Proof => "free".into(),
        };
        self.status = SubscriptionStatus::Canceled;
        self.trial_ends_at = None;
        self.updated_at = now_string();
        self
    }
}
