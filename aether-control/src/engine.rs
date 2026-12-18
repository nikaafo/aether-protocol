//! Deterministic policy evaluation. No model calls, no I/O, no hidden state.

use std::collections::HashMap;
use std::time::Instant;

use crate::model::{Decision, Intent, Policy, PolicyMode, Verdict};

/// Evaluate an intent against a policy.
///
/// `executed` maps an idempotency key to the action id that burned it.
/// `approved` contains keys approved by a human after escalation.
pub fn evaluate(
    policy: &Policy,
    intent: &Intent,
    executed: &HashMap<String, String>,
    approved: &HashMap<String, String>,
) -> Decision {
    let started = Instant::now();
    let (verdict, rule) = decide(policy, intent, executed, approved);

    if policy.mode == PolicyMode::Shadow {
        let shadow_rule = format!("shadow: would {} — {}", verdict.as_str(), rule);
        return Decision {
            verdict: Verdict::Allow,
            rule: shadow_rule,
            policy_id: policy.id.clone(),
            policy_version: policy.version.clone(),
            latency_ms: started.elapsed().as_millis() as u64,
        };
    }

    Decision {
        verdict,
        rule,
        policy_id: policy.id.clone(),
        policy_version: policy.version.clone(),
        latency_ms: started.elapsed().as_millis() as u64,
    }
}

fn decide(
    policy: &Policy,
    intent: &Intent,
    executed: &HashMap<String, String>,
    approved: &HashMap<String, String>,
) -> (Verdict, String) {
    if !policy
        .allowed_actions
        .iter()
        .any(|allowed| allowed == &intent.action)
    {
        return (
            Verdict::Deny,
            format!(
                "action '{}' is not permitted by {}",
                intent.action, policy.id
            ),
        );
    }

    // Routing is governed like any other action, and it is checked before money:
    // a forbidden model is a hard mistake, not a pricing question. The rule text
    // is what the receipt carries as the reason the request went where it did.
    if policy.require_route && intent.route.is_none() {
        return (
            Verdict::Deny,
            format!("{} requires an explicit route (model)", policy.id),
        );
    }

    if let Some(route) = intent.route.as_ref() {
        if !policy.allowed_models.is_empty()
            && !policy.allowed_models.iter().any(|m| m == &route.model)
        {
            return (
                Verdict::Deny,
                format!(
                    "model '{}' is not allowed by {} (allowed: {})",
                    route.model,
                    policy.id,
                    policy.allowed_models.join(", ")
                ),
            );
        }

        if policy.max_cost_1m_tokens_cents > 0
            && route.cost_1m_cents > policy.max_cost_1m_tokens_cents
        {
            return (
                Verdict::Deny,
                format!(
                    "model '{}' costs {} per 1M tokens, over the {} cap",
                    route.model,
                    money(route.cost_1m_cents),
                    money(policy.max_cost_1m_tokens_cents)
                ),
            );
        }

        if policy.max_latency_budget_ms > 0 && route.budget_ms > policy.max_latency_budget_ms {
            return (
                Verdict::Deny,
                format!(
                    "latency budget {} ms exceeds the {} ms ceiling",
                    route.budget_ms, policy.max_latency_budget_ms
                ),
            );
        }
    }

    if policy.forbid_duplicates {
        if let Some(original) = executed.get(&intent.idempotency_key) {
            return (
                Verdict::Deny,
                format!(
                    "duplicate of executed action {} (idempotency key {})",
                    original, intent.idempotency_key
                ),
            );
        }
    }

    if policy.forbid_irreversible && intent.effect == crate::model::Effect::Irreversible {
        return (Verdict::Deny, "policy forbids irreversible effects".into());
    }

    if policy.hard_cap_cents > 0 && intent.amount_cents > policy.hard_cap_cents {
        return (
            Verdict::Deny,
            format!(
                "amount {} exceeds hard cap {}",
                money(intent.amount_cents),
                money(policy.hard_cap_cents)
            ),
        );
    }

    if approved.contains_key(&intent.idempotency_key) {
        return (
            Verdict::Allow,
            "human approval recorded for this idempotency key".into(),
        );
    }

    if intent.amount_cents > policy.auto_approve_limit_cents {
        return (
            Verdict::Escalate,
            format!(
                "amount {} is above the auto-approve limit {}",
                money(intent.amount_cents),
                money(policy.auto_approve_limit_cents)
            ),
        );
    }

    (
        Verdict::Allow,
        format!(
            "within auto-approve limit {}",
            money(policy.auto_approve_limit_cents)
        ),
    )
}

/// Why the request was allowed to go where it went (receipt `ext.routing.rule`).
///
/// The action rule answers "may this happen"; this answers "why this model".
pub fn route_rule(policy: &Policy, route: &crate::model::RouteRequest) -> String {
    let mut parts = vec![format!(
        "model '{}' is allowed by {} (v{})",
        route.model, policy.id, policy.version
    )];
    if policy.max_cost_1m_tokens_cents > 0 {
        parts.push(format!(
            "cost {} within the {} cap",
            money(route.cost_1m_cents),
            money(policy.max_cost_1m_tokens_cents)
        ));
    }
    if policy.max_latency_budget_ms > 0 {
        parts.push(format!(
            "budget {} ms within the {} ms ceiling",
            route.budget_ms, policy.max_latency_budget_ms
        ));
    }
    parts.join("; ")
}

pub fn money(cents: u64) -> String {
    format!("${}.{:02}", cents / 100, cents % 100)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Effect, Policy};

    fn intent(action: &str, cents: u64, key: &str) -> Intent {
        Intent {
            action: action.into(),
            target: "order-1".into(),
            amount_cents: cents,
            effect: Effect::Irreversible,
            basis: vec!["ticket:1".into()],
            idempotency_key: key.into(),
            route: None,
        }
    }

    fn routed(model: &str, budget_ms: u64, cost_1m_cents: u64) -> crate::model::RouteRequest {
        crate::model::RouteRequest {
            model: model.into(),
            provider: "azure".into(),
            cos: "agentic".into(),
            budget_ms,
            cost_1m_cents,
        }
    }

    #[test]
    fn allows_within_limit() {
        let policy = Policy::refunds();
        let decision = evaluate(
            &policy,
            &intent("issue_credit", 42_000, "k1"),
            &HashMap::new(),
            &HashMap::new(),
        );
        assert_eq!(decision.verdict, Verdict::Allow);
        assert!(decision.rule.contains("within auto-approve"));
    }

    #[test]
    fn escalates_above_limit() {
        let policy = Policy::refunds();
        let decision = evaluate(
            &policy,
            &intent("issue_credit", 120_000, "k2"),
            &HashMap::new(),
            &HashMap::new(),
        );
        assert_eq!(decision.verdict, Verdict::Escalate);
    }

    #[test]
    fn denies_duplicates() {
        let policy = Policy::refunds();
        let mut executed = HashMap::new();
        executed.insert("k3".to_string(), "act-1".to_string());
        let decision = evaluate(
            &policy,
            &intent("issue_credit", 1_000, "k3"),
            &executed,
            &HashMap::new(),
        );
        assert_eq!(decision.verdict, Verdict::Deny);
        assert!(decision.rule.contains("duplicate of executed action act-1"));
    }

    #[test]
    fn denies_unknown_action_and_hard_cap() {
        let policy = Policy::refunds();
        let decision = evaluate(
            &policy,
            &intent("delete_account", 0, "k4"),
            &HashMap::new(),
            &HashMap::new(),
        );
        assert_eq!(decision.verdict, Verdict::Deny);

        let decision = evaluate(
            &policy,
            &intent("issue_credit", 250_000, "k5"),
            &HashMap::new(),
            &HashMap::new(),
        );
        assert_eq!(decision.verdict, Verdict::Deny);
        assert!(decision.rule.contains("hard cap"));
    }

    #[test]
    fn approval_unblocks_escalation() {
        let policy = Policy::refunds();
        let mut approved = HashMap::new();
        approved.insert("k6".to_string(), "ops@acme".to_string());
        let decision = evaluate(
            &policy,
            &intent("issue_credit", 120_000, "k6"),
            &HashMap::new(),
            &approved,
        );
        assert_eq!(decision.verdict, Verdict::Allow);
        assert!(decision.rule.contains("human approval"));
    }

    #[test]
    fn shadow_records_without_blocking() {
        let policy = Policy::irreversible_shadow();
        let decision = evaluate(
            &policy,
            &intent("delete_account", 0, "k7"),
            &HashMap::new(),
            &HashMap::new(),
        );
        assert_eq!(decision.verdict, Verdict::Allow);
        assert!(decision.rule.starts_with("shadow: would deny"));
    }

    #[test]
    fn denies_a_model_outside_the_allow_list() {
        let policy = Policy::refunds();
        let mut i = intent("issue_credit", 10_000, "k8");
        i.route = Some(routed("gpt-4o", 200, 100));

        let decision = evaluate(&policy, &i, &HashMap::new(), &HashMap::new());

        assert_eq!(decision.verdict, Verdict::Deny);
        assert!(
            decision.rule.contains("is not allowed by refunds-limit-v3"),
            "rule must name the policy: {}",
            decision.rule
        );
        assert!(
            decision.rule.contains("gpt-5o-mini"),
            "rule must list what is allowed: {}",
            decision.rule
        );
    }

    #[test]
    fn denies_a_route_over_the_price_cap() {
        let policy = Policy::refunds();
        let mut i = intent("issue_credit", 10_000, "k9");
        i.route = Some(routed("gpt-5o-mini", 200, 450));

        let decision = evaluate(&policy, &i, &HashMap::new(), &HashMap::new());

        assert_eq!(decision.verdict, Verdict::Deny);
        assert!(
            decision.rule.contains("over the $3.00 cap"),
            "{}",
            decision.rule
        );
    }

    #[test]
    fn denies_a_route_over_the_latency_ceiling() {
        let policy = Policy::refunds();
        let mut i = intent("issue_credit", 10_000, "k10");
        i.route = Some(routed("gpt-5o-mini", 900, 100));

        let decision = evaluate(&policy, &i, &HashMap::new(), &HashMap::new());

        assert_eq!(decision.verdict, Verdict::Deny);
        assert!(
            decision.rule.contains("exceeds the 400 ms ceiling"),
            "{}",
            decision.rule
        );
    }

    #[test]
    fn routing_never_overrides_the_allow_list() {
        // Маршрут — сильнее денег, но не сильнее «такого действия нет в политике». :
        // порядок правил фиксирован, иначе вердикт зависел бы от порядка проверок.
        let policy = Policy::refunds();
        let mut i = intent("delete_account", 0, "k11");
        i.route = Some(routed("gpt-5o-mini", 100, 10));

        let decision = evaluate(&policy, &i, &HashMap::new(), &HashMap::new());
        assert_eq!(decision.verdict, Verdict::Deny);
        assert!(
            decision.rule.contains("is not permitted"),
            "{}",
            decision.rule
        );
    }

    #[test]
    fn require_route_denies_an_undeclared_route() {
        let mut policy = Policy::refunds();
        policy.require_route = true;

        let decision = evaluate(
            &policy,
            &intent("issue_credit", 10_000, "k12"),
            &HashMap::new(),
            &HashMap::new(),
        );

        assert_eq!(decision.verdict, Verdict::Deny);
        assert!(
            decision.rule.contains("requires an explicit route"),
            "{}",
            decision.rule
        );
    }

    #[test]
    fn allowed_route_keeps_the_action_verdict_and_explains_itself() {
        let policy = Policy::refunds();
        let mut i = intent("issue_credit", 10_000, "k13");
        let route = routed("gpt-5o-mini", 200, 100);
        i.route = Some(route.clone());

        let decision = evaluate(&policy, &i, &HashMap::new(), &HashMap::new());

        // Действие разрешено по деньгам, а маршрут не меняет вердикт: он
        // объясняется отдельной строкой, которую несёт receipt (ext.routing.rule).
        assert_eq!(decision.verdict, Verdict::Allow);
        let reason = route_rule(&policy, &route);
        assert!(
            reason.contains("model 'gpt-5o-mini' is allowed by refunds-limit-v3"),
            "{reason}"
        );
        assert!(reason.contains("within the $3.00 cap"), "{reason}");
        assert!(reason.contains("within the 400 ms ceiling"), "{reason}");
    }
}
