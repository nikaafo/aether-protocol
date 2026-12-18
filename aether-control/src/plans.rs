//! Plan limits and capability gates for Action Ledger.
//!
//! One table, one function. Handlers ask for a capability; they do not compare
//! plan strings themselves. Verification is free forever and is not gated here.

use crate::store::ControlError;
use saas_core::{plan_for, Product};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capability {
    Bundle,
    BatchOver100,
    HumanDecision,
    KeyManagement,
    Audit,
    Sso,
    Retention,
}

impl Capability {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bundle => "bundle",
            Self::BatchOver100 => "batch_over_100",
            Self::HumanDecision => "human_decision",
            Self::KeyManagement => "key_management",
            Self::Audit => "audit",
            Self::Sso => "sso",
            Self::Retention => "retention",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlanLimits {
    pub actions_per_month: u64,
    pub policies: u64,
    pub bundle: bool,
    pub batch_over_100: bool,
    pub human_decision: bool,
    pub key_management: bool,
    pub audit: bool,
    pub sso: bool,
    pub retention_days: u64,
}

/// Unknown codes fall back to Free: a typo must not unlock a paid capability.
/// True for the Free plan and for unknown codes (fail closed).
pub fn is_free(plan: &str) -> bool {
    !matches!(
        plan,
        "starter" | "pro" | "growth" | "business" | "enterprise" | "founders"
    )
}

pub fn limits(plan: &str) -> PlanLimits {
    let plan = plan_for(Product::Aether, plan);
    PlanLimits {
        actions_per_month: plan.included_actions.unwrap_or(u64::MAX),
        policies: plan.max_policies.unwrap_or(u64::MAX),
        bundle: plan.has("bundle"),
        batch_over_100: plan.has("batch_over_100"),
        human_decision: plan.has("human_decision"),
        key_management: plan.has("key_management"),
        audit: plan.has("audit"),
        sso: plan.has("sso"),
        retention_days: plan.retention_days.unwrap_or(u64::MAX),
    }
}

fn allows(limits: PlanLimits, capability: Capability) -> bool {
    match capability {
        Capability::Bundle => limits.bundle,
        Capability::BatchOver100 => limits.batch_over_100,
        Capability::HumanDecision => limits.human_decision,
        Capability::KeyManagement => limits.key_management,
        Capability::Audit => limits.audit,
        Capability::Sso => limits.sso,
        Capability::Retention => limits.retention_days > 0,
    }
}

pub fn require_capability(plan: &str, capability: Capability) -> Result<(), ControlError> {
    if allows(limits(plan), capability) {
        Ok(())
    } else {
        Err(ControlError::PlanRequired(format!(
            "{} needs a higher plan than '{plan}'",
            capability.as_str()
        )))
    }
}

/// Free includes one policy; Starter five; Growth fifty.
///
/// Updating an existing policy never counts against the limit: a customer at
/// the limit must still be able to fix the policy they already have.
pub fn require_policy_slot(
    plan: &str,
    current_count: u64,
    is_new: bool,
) -> Result<(), ControlError> {
    if !is_new {
        return Ok(());
    }
    let limit = limits(plan).policies;
    if current_count >= limit {
        Err(ControlError::PlanRequired(format!(
            "plan '{plan}' allows {limit} policies; creating another needs a higher plan"
        )))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn free_cannot_use_paid_capabilities() {
        for capability in [
            Capability::Bundle,
            Capability::BatchOver100,
            Capability::HumanDecision,
            Capability::KeyManagement,
            Capability::Audit,
            Capability::Sso,
        ] {
            assert!(
                require_capability("free", capability).is_err(),
                "{capability:?} must be paid"
            );
        }
    }

    #[test]
    fn starter_gets_bundle_and_batch_but_not_approval_or_audit() {
        assert!(require_capability("starter", Capability::Bundle).is_ok());
        assert!(require_capability("starter", Capability::BatchOver100).is_ok());
        assert!(require_capability("starter", Capability::HumanDecision).is_err());
        assert!(require_capability("starter", Capability::Audit).is_err());
        assert_eq!(limits("starter").policies, 5);
    }

    #[test]
    fn growth_gets_approval_keys_and_audit() {
        for capability in [
            Capability::HumanDecision,
            Capability::KeyManagement,
            Capability::Audit,
            Capability::Sso,
        ] {
            assert!(require_capability("growth", capability).is_ok());
        }
        assert_eq!(limits("growth").policies, 50);
    }

    #[test]
    fn unknown_plan_is_free() {
        assert_eq!(limits("enterprise-ish"), limits("free"));
        assert!(require_capability("bogus", Capability::Bundle).is_err());
        assert!(is_free("bogus"));
        assert!(is_free("free"));
        assert!(!is_free("growth"));
    }

    #[test]
    fn policy_slot_allows_updates_but_not_extra_rows() {
        assert!(require_policy_slot("free", 1, false).is_ok());
        assert!(require_policy_slot("free", 1, true).is_err());
        assert!(require_policy_slot("starter", 4, true).is_ok());
        assert!(require_policy_slot("starter", 5, true).is_err());
        assert!(require_policy_slot("enterprise", u64::MAX - 1, true).is_ok());
    }
}
