use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Product {
    Aether,
    DeductionDesk,
    Proof,
}

impl Product {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Aether => "aether",
            Self::DeductionDesk => "deductiondesk",
            Self::Proof => "proof",
        }
    }

    /// Parse the wire form used by `platform-identity` and the web clients.
    /// `deduction_desk` is accepted as an alias so a hand-written URL does not
    /// silently fall back to the wrong product.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_lowercase().as_str() {
            "aether" => Some(Self::Aether),
            "deductiondesk" | "deduction_desk" | "dd" => Some(Self::DeductionDesk),
            "proof" | "proof-registry" | "proof_registry" => Some(Self::Proof),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BillingModel {
    Subscription,
    Contingency,
    SalesAssisted,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Plan {
    pub code: String,
    pub product: Product,
    pub name: String,
    pub price_monthly_cents: u32,
    pub included_actions: Option<u64>,
    pub included_imports: Option<u64>,
    pub max_policies: Option<u64>,
    pub max_retailers: Option<u64>,
    pub retention_days: Option<u64>,
    pub overage_cents_per_1000_actions: u32,
    pub features: Vec<String>,
    pub billing_model: BillingModel,
    pub self_serve: bool,
    pub trial_days: u32,
}

impl Plan {
    pub fn has(&self, feature: &str) -> bool {
        self.features.iter().any(|item| item == feature)
    }
}

#[allow(clippy::too_many_arguments)] // catalogue literal: one place, explicit fields
fn plan(
    code: &str,
    product: Product,
    name: &str,
    price: u32,
    actions: Option<u64>,
    imports: Option<u64>,
    policies: Option<u64>,
    retailers: Option<u64>,
    retention: Option<u64>,
    overage: u32,
    features: &[&str],
    billing: BillingModel,
    self_serve: bool,
    trial: u32,
) -> Plan {
    Plan {
        code: code.into(),
        product,
        name: name.into(),
        price_monthly_cents: price,
        included_actions: actions,
        included_imports: imports,
        max_policies: policies,
        max_retailers: retailers,
        retention_days: retention,
        overage_cents_per_1000_actions: overage,
        features: features.iter().map(|item| (*item).to_string()).collect(),
        billing_model: billing,
        self_serve,
        trial_days: trial,
    }
}

pub fn catalog() -> Vec<Plan> {
    vec![
        // Aether Action Ledger
        plan(
            "verify",
            Product::Aether,
            "Verify",
            0,
            None,
            None,
            None,
            None,
            None,
            0,
            &["verify"],
            BillingModel::Subscription,
            true,
            0,
        ),
        plan(
            "free",
            Product::Aether,
            "Free",
            0,
            Some(1_000),
            None,
            Some(1),
            None,
            Some(30),
            200,
            &["verify"],
            BillingModel::Subscription,
            true,
            0,
        ),
        plan(
            "starter",
            Product::Aether,
            "Starter",
            19_900,
            Some(50_000),
            None,
            Some(5),
            None,
            Some(90),
            200,
            &["verify", "bundle", "batch_over_100"],
            BillingModel::Subscription,
            true,
            14,
        ),
        plan(
            "growth",
            Product::Aether,
            "Growth",
            99_900,
            Some(500_000),
            None,
            Some(50),
            None,
            Some(365),
            200,
            &[
                "verify",
                "bundle",
                "batch_over_100",
                "human_decision",
                "key_management",
                "audit",
                "sso",
            ],
            BillingModel::Subscription,
            true,
            14,
        ),
        plan(
            "enterprise",
            Product::Aether,
            "Enterprise",
            0,
            None,
            None,
            None,
            None,
            None,
            0,
            &[
                "verify",
                "bundle",
                "batch_over_100",
                "human_decision",
                "key_management",
                "audit",
                "sso",
            ],
            BillingModel::SalesAssisted,
            false,
            0,
        ),
        // DeductionDesk
        plan(
            "free_audit",
            Product::DeductionDesk,
            "Пробная сверка",
            0,
            None,
            Some(1),
            None,
            Some(1),
            Some(30),
            0,
            &["verify"],
            BillingModel::Subscription,
            true,
            0,
        ),
        // SVerka self-serve tiers. `price` is in minor units of ₽ (kopecks):
        // 290_000 = 2 900 ₽, 790_000 = 7 900 ₽, 1_990_000 = 19 900 ₽.
        plan(
            "start",
            Product::DeductionDesk,
            "Start",
            290_000,
            None,
            Some(3),
            None,
            Some(1),
            Some(30),
            0,
            &["verify"],
            BillingModel::Subscription,
            true,
            0,
        ),
        plan(
            "pro",
            Product::DeductionDesk,
            "Pro",
            790_000,
            None,
            Some(30),
            None,
            Some(3),
            Some(90),
            0,
            &["verify", "recurring"],
            BillingModel::Subscription,
            true,
            14,
        ),
        plan(
            "multi",
            Product::DeductionDesk,
            "Мульти-аккаунт",
            1_990_000,
            None,
            None,
            None,
            Some(20),
            Some(180),
            0,
            &["verify", "recurring", "multi_account"],
            BillingModel::Subscription,
            true,
            14,
        ),
        // Proof Registry (Internet Evidence Layer)
        plan(
            "free",
            Product::Proof,
            "Free",
            0,
            Some(100),
            None,
            None,
            None,
            Some(30),
            0,
            &["verify", "public_registry"],
            BillingModel::Subscription,
            true,
            0,
        ),
        plan(
            "starter",
            Product::Proof,
            "Starter",
            2_900,
            Some(10_000),
            None,
            None,
            None,
            Some(90),
            0,
            &["verify", "public_registry", "api_keys", "timestamp"],
            BillingModel::Subscription,
            true,
            14,
        ),
        plan(
            "growth",
            Product::Proof,
            "Growth",
            9_900,
            Some(100_000),
            None,
            None,
            None,
            Some(365),
            0,
            &[
                "verify",
                "public_registry",
                "api_keys",
                "timestamp",
                "object_lock",
                "sso",
            ],
            BillingModel::Subscription,
            true,
            14,
        ),
    ]
}

pub fn catalog_for(product: Product) -> Vec<Plan> {
    catalog()
        .into_iter()
        .filter(|plan| plan.product == product)
        .collect()
}

/// Look up a plan. Legacy aliases keep old accounts working.
pub fn find(product: Product, code: &str) -> Option<Plan> {
    let normalized = match (product, code) {
        (Product::Aether, "pro") => "starter",
        (Product::Aether, "business") => "growth",
        (Product::Aether, "founders") => "enterprise",
        _ => code,
    };
    catalog_for(product)
        .into_iter()
        .find(|plan| plan.code == normalized)
}

pub fn plan_for(product: Product, code: &str) -> Plan {
    find(product, code).unwrap_or_else(|| {
        catalog_for(product)
            .into_iter()
            .find(|plan| plan.code == "free" || plan.code == "free_audit")
            .expect("every product has a free plan")
    })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Limits {
    pub actions_per_month: Option<u64>,
    pub imports_per_month: Option<u64>,
    pub policies: Option<u64>,
    pub retailers: Option<u64>,
    pub retention_days: Option<u64>,
    pub overage_cents_per_1000_actions: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Entitlements {
    pub org_id: String,
    pub product: Product,
    pub plan_code: String,
    pub plan_name: String,
    pub billing_model: BillingModel,
    pub self_serve: bool,
    pub trial_days: u32,
    pub features: Vec<String>,
    pub limits: Limits,
}

pub fn entitlements(product: Product, code: &str, org_id: &str) -> Entitlements {
    let plan = plan_for(product, code);
    Entitlements {
        org_id: org_id.into(),
        product,
        plan_code: plan.code.clone(),
        plan_name: plan.name.clone(),
        billing_model: plan.billing_model,
        self_serve: plan.self_serve,
        trial_days: plan.trial_days,
        features: plan.features.clone(),
        limits: Limits {
            actions_per_month: plan.included_actions,
            imports_per_month: plan.included_imports,
            policies: plan.max_policies,
            retailers: plan.max_retailers,
            retention_days: plan.retention_days,
            overage_cents_per_1000_actions: plan.overage_cents_per_1000_actions,
        },
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Quota {
    pub limit: Option<u64>,
    pub used: u64,
    pub remaining: Option<u64>,
    pub exceeded: bool,
    pub overage_units: u64,
}

pub fn quota(limit: Option<u64>, used: u64) -> Quota {
    match limit {
        Some(limit) => Quota {
            limit: Some(limit),
            used,
            remaining: Some(limit.saturating_sub(used)),
            exceeded: used >= limit,
            overage_units: used.saturating_sub(limit),
        },
        None => Quota {
            limit: None,
            used,
            remaining: None,
            exceeded: false,
            overage_units: 0,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogue_has_every_product() {
        assert_eq!(catalog_for(Product::Aether).len(), 5);
        assert_eq!(catalog_for(Product::DeductionDesk).len(), 4);
        assert_eq!(catalog_for(Product::Proof).len(), 3);
        assert!(find(Product::Aether, "growth").is_some());
        assert!(find(Product::DeductionDesk, "free_audit").is_some());
        assert!(find(Product::Proof, "free").is_some());
    }

    #[test]
    fn product_wire_names_round_trip() {
        for product in [Product::Aether, Product::DeductionDesk, Product::Proof] {
            assert_eq!(Product::parse(product.as_str()), Some(product));
        }
        assert_eq!(Product::parse("dd"), Some(Product::DeductionDesk));
        assert_eq!(Product::parse("unknown"), None);
    }

    #[test]
    fn proof_plans_are_product_scoped() {
        let growth = find(Product::Proof, "growth").unwrap();
        assert_eq!(growth.included_actions, Some(100_000));
        // The same code means different money in another product.
        assert_ne!(
            find(Product::Aether, "growth").unwrap().price_monthly_cents,
            growth.price_monthly_cents
        );
        assert_eq!(plan_for(Product::Proof, "bogus").code, "free");
    }

    #[test]
    fn legacy_aliases_resolve() {
        assert_eq!(find(Product::Aether, "pro").unwrap().code, "starter");
        assert_eq!(find(Product::Aether, "business").unwrap().code, "growth");
    }

    #[test]
    fn entitlements_fall_back_to_free() {
        let value = entitlements(Product::Aether, "bogus", "org_1");
        assert_eq!(value.plan_code, "free");
        assert_eq!(value.limits.actions_per_month, Some(1_000));
        assert!(value.self_serve);
    }

    #[test]
    fn quota_reports_overage() {
        let value = quota(Some(1_000), 1_001);
        assert!(value.exceeded);
        assert_eq!(value.remaining, Some(0));
        assert_eq!(value.overage_units, 1);
        assert!(!quota(None, 10_000_000).exceeded);
    }
}
