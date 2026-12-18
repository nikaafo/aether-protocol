use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::Product;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BillingInvoice {
    pub id: String,
    pub org_id: String,
    pub product: Product,
    pub period_start: String,
    pub period_end: String,
    pub amount_cents: i64,
    pub kind: String,
    pub status: String,
    pub stripe_invoice_id: Option<String>,
    pub created_at: String,
}

impl BillingInvoice {
    pub fn new(
        org_id: &str,
        product: Product,
        period_start: &str,
        period_end: &str,
        amount_cents: i64,
        kind: &str,
    ) -> Self {
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|value| value.as_secs())
            .unwrap_or(0);
        Self {
            id: format!("binv_{seconds}_{}", org_id),
            org_id: org_id.into(),
            product,
            period_start: period_start.into(),
            period_end: period_end.into(),
            amount_cents,
            kind: kind.into(),
            status: "open".into(),
            stripe_invoice_id: None,
            created_at: seconds.to_string(),
        }
    }
}
