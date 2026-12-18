//! Plan management SDK — entitlements, quotas, and feature gating.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PlanCode {
    Free,
    Pro,
    Business,
    Enterprise,
}

impl PlanCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            PlanCode::Free => "free",
            PlanCode::Pro => "pro",
            PlanCode::Business => "business",
            PlanCode::Enterprise => "enterprise",
        }
    }

    #[allow(clippy::should_implement_trait)]
    pub fn from_str(value: &str) -> Option<Self> {
        match value {
            "free" => Some(PlanCode::Free),
            "pro" => Some(PlanCode::Pro),
            "business" => Some(PlanCode::Business),
            "enterprise" => Some(PlanCode::Enterprise),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Plan {
    pub code: PlanCode,
    pub name: String,
    pub included_tokens_per_month: u64,
    pub price_monthly_cents: u32,
    pub features: BTreeMap<String, bool>,
    pub limits: BTreeMap<String, u64>,
}

impl Plan {
    pub fn has_feature(&self, feature: &str) -> bool {
        self.features.get(feature).copied().unwrap_or(false)
    }

    pub fn limit(&self, name: &str) -> u64 {
        self.limits.get(name).copied().unwrap_or(0)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entitlements {
    pub plan: PlanCode,
    pub features: BTreeMap<String, bool>,
    pub limits: BTreeMap<String, u64>,
}

#[derive(Debug, Clone)]
pub struct QuotaUsage {
    pub used_tokens: u64,
    pub included_tokens: u64,
}

impl QuotaUsage {
    pub fn remaining(&self) -> u64 {
        self.included_tokens.saturating_sub(self.used_tokens)
    }

    pub fn over_quota(&self) -> bool {
        self.used_tokens > self.included_tokens
    }
}

pub struct PlanManager {
    current: Plan,
    usage: QuotaUsage,
}

impl PlanManager {
    pub fn new(plan: Plan) -> Self {
        let included = plan.included_tokens_per_month;
        Self {
            current: plan,
            usage: QuotaUsage {
                used_tokens: 0,
                included_tokens: included,
            },
        }
    }

    pub fn plan(&self) -> &Plan {
        &self.current
    }

    pub fn entitlements(&self) -> Entitlements {
        Entitlements {
            plan: self.current.code,
            features: self.current.features.clone(),
            limits: self.current.limits.clone(),
        }
    }

    pub fn has_feature(&self, feature: &str) -> bool {
        self.current.has_feature(feature)
    }

    pub fn limit(&self, name: &str) -> u64 {
        self.current.limit(name)
    }

    pub fn usage(&self) -> &QuotaUsage {
        &self.usage
    }

    pub fn record_tokens(&mut self, tokens: u64) {
        self.usage.used_tokens = self.usage.used_tokens.saturating_add(tokens);
    }

    pub fn can_use(&self, feature: &str) -> bool {
        self.has_feature(feature)
    }

    pub fn upgrade(&mut self, plan: Plan) {
        self.current = plan;
        self.usage.included_tokens = self.current.included_tokens_per_month;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn free_plan() -> Plan {
        Plan {
            code: PlanCode::Free,
            name: "Free".into(),
            included_tokens_per_month: 10_000_000,
            price_monthly_cents: 0,
            features: BTreeMap::new(),
            limits: [("projects".into(), 1)].into_iter().collect(),
        }
    }

    #[test]
    fn quota_tracks_usage() {
        let mut manager = PlanManager::new(free_plan());
        manager.record_tokens(1_000_000);
        assert_eq!(manager.usage().used_tokens, 1_000_000);
        assert_eq!(manager.usage().remaining(), 9_000_000);
        assert!(!manager.usage().over_quota());
    }

    #[test]
    fn feature_gating() {
        let mut plan = free_plan();
        plan.features.insert("sla".into(), true);
        let manager = PlanManager::new(plan);
        assert!(manager.has_feature("sla"));
        assert!(!manager.has_feature("audit"));
    }
}
