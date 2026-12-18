use aether_sdk::plans::{Plan, PlanCode, PlanManager};

fn main() {
    let mut plan = Plan {
        code: PlanCode::Pro,
        name: "Pro".into(),
        included_tokens_per_month: 50_000_000,
        price_monthly_cents: 4900,
        features: [("sla".into(), true)].into_iter().collect(),
        limits: [("projects".into(), 5)].into_iter().collect(),
    };
    plan.features.insert("audit".into(), false);

    let mut manager = PlanManager::new(plan);
    manager.record_tokens(12_500_000);

    println!("plan: {}", manager.plan().code.as_str());
    println!("used tokens: {}", manager.usage().used_tokens);
    println!("remaining tokens: {}", manager.usage().remaining());
    println!("over quota: {}", manager.usage().over_quota());
    println!("sla enabled: {}", manager.has_feature("sla"));
    println!("audit enabled: {}", manager.has_feature("audit"));
    println!("project limit: {}", manager.limit("projects"));

    // Upgrade to Enterprise.
    let enterprise = Plan {
        code: PlanCode::Enterprise,
        name: "Enterprise".into(),
        included_tokens_per_month: 2_000_000_000,
        price_monthly_cents: 200_000,
        features: [("sla".into(), true), ("audit".into(), true)]
            .into_iter()
            .collect(),
        limits: [("projects".into(), 25)].into_iter().collect(),
    };
    manager.upgrade(enterprise);
    println!("upgraded to: {}", manager.plan().code.as_str());
    println!("new remaining: {}", manager.usage().remaining());
}
