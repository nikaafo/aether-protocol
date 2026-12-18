//! Domain model for governed agent actions.
//!
//! API structs use camelCase (the frontend consumes them directly). The receipt
//! struct uses snake_case because it is a wire format defined by
//! `spec/action-receipt-v0.1.md`, not by this service.

use serde::{Deserialize, Serialize};

/// What happens to the world if the action executes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Effect {
    Reversible,
    Irreversible,
}

impl Effect {
    pub fn as_str(self) -> &'static str {
        match self {
            Effect::Reversible => "reversible",
            Effect::Irreversible => "irreversible",
        }
    }
}

/// Pre-execution verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Allow,
    Deny,
    Escalate,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Allow => "allow",
            Verdict::Deny => "deny",
            Verdict::Escalate => "escalate",
        }
    }
}

/// Lifecycle of a governed action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ActionStatus {
    Approved,
    Pending,
    Executed,
    Blocked,
    Recovered,
    Failed,
}

/// Journal status, aligned with `demo/src/agent_chain.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JournalStatus {
    Sent,
    Acknowledged,
    Executed,
    Failed,
    Recovered,
    Escalated,
    Denied,
    /// Результат generic-webhook коннектора (пишется после execute, в
    /// подписанный receipt не входит — см. `docs/CONNECTOR.md`).
    Connector,
}

/// Policy mode: record-only or enforcing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyMode {
    Shadow,
    Enforce,
}

/// Client rules for one workflow.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Policy {
    pub id: String,
    pub name: String,
    pub scope: String,
    pub version: String,
    pub mode: PolicyMode,
    pub owner: String,
    pub allowed_actions: Vec<String>,
    /// Модели, которые политика разрешает для этого workflow.
    ///
    /// Пусто = маршрут не ограничен. Заполнено = агент обязан указать `route.model`
    /// из этого списка, иначе действие не разрешено: маршрут — тоже решение,
    /// которое надо разрешать и доказывать.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_models: Vec<String>,
    /// Потолок цены модели за 1M токенов, центы (0 = без лимита).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub max_cost_1m_tokens_cents: u64,
    /// Потолок latency-бюджета маршрута, мс (0 = без лимита).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub max_latency_budget_ms: u64,
    /// Требовать явный маршрут: без `route` действие не разрешено.
    #[serde(default, skip_serializing_if = "is_false")]
    pub require_route: bool,
    pub auto_approve_limit_cents: u64,
    pub hard_cap_cents: u64,
    pub forbid_irreversible: bool,
    pub forbid_duplicates: bool,
    pub rules: Vec<String>,
    /// Необязательный generic-webhook коннектор: после **реального** исполнения
    /// (`allow`, не shadow) control plane делает POST на этот URL и пишет
    /// результат в журнал действия (`status = 'connector'`). Deny/duplicate
    /// коннектор не вызывают; результат не входит в подписанное решение.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub connector_url: String,
    pub updated_at: String,
}

impl Policy {
    pub fn refunds() -> Self {
        Self {
            id: "refunds-limit-v3".into(),
            name: "Refunds and credits".into(),
            scope: "Refund agent · Stripe · order credits".into(),
            version: "v3".into(),
            mode: PolicyMode::Enforce,
            owner: "Head of Support Ops".into(),
            allowed_actions: vec!["issue_credit".into()],
            allowed_models: vec!["gpt-5o-mini".into(), "claude-sonnet-4".into()],
            max_cost_1m_tokens_cents: 300,
            max_latency_budget_ms: 400,
            require_route: false,
            auto_approve_limit_cents: 50_000,
            hard_cap_cents: 200_000,
            forbid_irreversible: false,
            forbid_duplicates: true,
            rules: vec![
                "issue_credit allowed up to $2,000 hard cap".into(),
                "amounts above $500 require human approval".into(),
                "idempotency key is burned after execution".into(),
                "refund must reference a verified ticket and order".into(),
            ],
            connector_url: String::new(),
            updated_at: "2026-11-04".into(),
        }
    }

    pub fn dispatch() -> Self {
        Self {
            id: "dispatch-guard-v2".into(),
            name: "Dispatch guard".into(),
            scope: "Dispatch agent · ServiceNow · field visits".into(),
            version: "v2".into(),
            mode: PolicyMode::Enforce,
            owner: "VP Field Service".into(),
            allowed_actions: vec!["dispatch_technician".into(), "reschedule_visit".into()],
            allowed_models: vec!["claude-sonnet-4".into()],
            max_cost_1m_tokens_cents: 900,
            max_latency_budget_ms: 800,
            require_route: false,
            auto_approve_limit_cents: 0,
            hard_cap_cents: 0,
            forbid_irreversible: false,
            forbid_duplicates: true,
            rules: vec![
                "dispatch requires an open work order".into(),
                "no second technician on the same site and day".into(),
                "reschedule requires customer confirmation".into(),
            ],
            connector_url: String::new(),
            updated_at: "2026-10-28".into(),
        }
    }

    pub fn ap() -> Self {
        Self {
            id: "ap-approval-v5".into(),
            name: "Vendor payments".into(),
            scope: "AP agent · ERP · payment approvals".into(),
            version: "v5".into(),
            mode: PolicyMode::Enforce,
            owner: "Controller".into(),
            allowed_actions: vec!["approve_payment".into()],
            allowed_models: vec![],
            max_cost_1m_tokens_cents: 0,
            max_latency_budget_ms: 0,
            require_route: false,
            auto_approve_limit_cents: 1_000_000,
            hard_cap_cents: 10_000_000,
            forbid_irreversible: false,
            forbid_duplicates: true,
            rules: vec![
                "payments above $10,000 require dual approval".into(),
                "segregation of duties: creator cannot approve".into(),
                "invoice must match an active contract".into(),
            ],
            connector_url: String::new(),
            updated_at: "2026-11-06".into(),
        }
    }

    pub fn irreversible_shadow() -> Self {
        Self {
            id: "irreversible-deny-v1".into(),
            name: "Irreversible actions (shadow)".into(),
            scope: "All agents · account and identity records".into(),
            version: "v1".into(),
            mode: PolicyMode::Shadow,
            owner: "Risk & Compliance".into(),
            allowed_actions: vec!["change_plan".into(), "approve_claim".into()],
            allowed_models: vec![],
            max_cost_1m_tokens_cents: 0,
            max_latency_budget_ms: 0,
            require_route: false,
            auto_approve_limit_cents: 2_500_000,
            hard_cap_cents: 5_000_000,
            forbid_irreversible: false,
            forbid_duplicates: true,
            rules: vec![
                "delete_account is denied in enforce mode".into(),
                "shadow mode records violations without blocking".into(),
            ],
            connector_url: String::new(),
            updated_at: "2026-11-08".into(),
        }
    }
}

/// Serde helper: не сериализовать значение по умолчанию.
///
/// Подписанный policy bundle канонизируется из сериализованной `Policy`. Если бы
/// новые поля всегда попадали в JSON, любое расширение схемы ломало бы все
/// существующие подписи. Поэтому «пустое» поле в канон не входит.
fn is_zero<T: PartialEq + Default>(value: &T) -> bool {
    *value == T::default()
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Where the request should go: model, provider, class of service and the
/// budget the agent claims for it.
///
/// Routing is governed like any other action: policy may forbid a model, cap its
/// price per 1M tokens or refuse a route whose latency budget breaks the
/// ceiling. Only integers and strings, so the route can go into a receipt that
/// the spec forbids floats in.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteRequest {
    /// Model the agent intends to use, as clients name it.
    pub model: String,
    /// Provider / upstream route. Empty = policy does not care.
    #[serde(default)]
    pub provider: String,
    /// Class of service: `interactive` / `agentic` / `bulk`.
    #[serde(default)]
    pub cos: String,
    /// Latency budget the route claims per token, ms (0 = none claimed).
    #[serde(default)]
    pub budget_ms: u64,
    /// Price of the model per 1M tokens, cents (0 = unknown or free).
    #[serde(default)]
    pub cost_1m_cents: u64,
}

/// The routing block a receipt carries in `ext.routing`.
///
/// Records the route that was actually used and the rule that permitted it —
/// the receipt proves not only that the action was allowed, but why it went
/// *there*.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReceiptRouting {
    pub model: String,
    pub provider: String,
    pub cos: String,
    pub budget_ms: u64,
    pub cost_1m_cents: u64,
    /// Rule text that governed the route (reason it was allowed).
    pub rule: String,
}

/// What the agent says it is about to do.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Intent {
    pub action: String,
    pub target: String,
    pub amount_cents: u64,
    pub effect: Effect,
    pub basis: Vec<String>,
    pub idempotency_key: String,
    /// Where the request is meant to go. `None` = the caller did not declare a
    /// route (policy may still require one).
    #[serde(default)]
    pub route: Option<RouteRequest>,
}

/// A verdict plus the rule that produced it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Decision {
    pub verdict: Verdict,
    pub rule: String,
    pub policy_id: String,
    pub policy_version: String,
    pub latency_ms: u64,
}

/// One append-only journal entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JournalEntry {
    pub at: String,
    pub agent: String,
    #[serde(default)]
    pub agent_index: u8,
    #[serde(default = "default_attempt")]
    pub attempt: u32,
    pub status: JournalStatus,
    pub reason: String,
}

/// A human decision on an escalated action.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HumanDecision {
    pub by: String,
    pub at: String,
    pub decision: String,
    pub note: String,
}

/// The governed action as returned by the API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GovernedAction {
    pub id: String,
    pub org_id: String,
    pub task_id: u64,
    pub agent: String,
    pub workflow: String,
    pub action: String,
    pub target: String,
    pub amount_cents: u64,
    pub effect: Effect,
    pub basis: Vec<String>,
    pub idempotency_key: String,
    pub route: Option<RouteRequest>,
    /// Why this route was permitted (receipt `ext.routing.rule`).
    pub route_rule: Option<String>,
    pub policy_id: String,
    pub policy_version: String,
    pub verdict: Verdict,
    pub rule: String,
    pub status: ActionStatus,
    pub risk: String,
    pub created_at: String,
    pub journal: Vec<JournalEntry>,
    pub proof: Option<String>,
    pub human_decision: Option<HumanDecision>,
}

impl GovernedAction {
    /// The same key must describe the same intent; anything else is a client bug.
    pub fn matches_intent(&self, req: &CreateActionRequest) -> bool {
        self.agent == req.agent
            && self.action == req.action
            && self.target == req.target
            && self.amount_cents == req.amount_cents
            && self.effect == req.effect
    }

    pub fn apply_decision(&mut self, decision: &Decision) {
        self.verdict = decision.verdict;
        self.rule = decision.rule.clone();
        self.policy_id = decision.policy_id.clone();
        self.policy_version = decision.policy_version.clone();
        self.status = match decision.verdict {
            Verdict::Allow => ActionStatus::Approved,
            Verdict::Escalate => ActionStatus::Pending,
            Verdict::Deny => ActionStatus::Blocked,
        };
    }

    pub fn is_executable(&self) -> bool {
        matches!(
            self.status,
            ActionStatus::Approved | ActionStatus::Recovered
        )
    }

    pub fn risk(&self) -> &'static str {
        match (self.effect, self.amount_cents) {
            (Effect::Irreversible, cents) if cents >= 1_000_000 => "high",
            (Effect::Irreversible, _) => "medium",
            _ => "low",
        }
    }
}

/// Request: declare an intent and receive a decision.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateActionRequest {
    /// `agent` (Aether) — `agentId` is accepted as an alias (Action Ledger API).
    #[serde(alias = "agentId")]
    pub agent: String,
    #[serde(default)]
    pub workflow: String,
    pub action: String,
    pub target: String,
    #[serde(default)]
    pub amount_cents: u64,
    pub effect: Effect,
    #[serde(default)]
    pub basis: Vec<String>,
    pub idempotency_key: String,
    /// Optional route the agent intends to use (model/provider/budget).
    #[serde(default)]
    pub route: Option<RouteRequest>,
    #[serde(default)]
    pub task_id: Option<u64>,
    #[serde(default)]
    pub policy_id: Option<String>,
    #[serde(default)]
    pub org_id: Option<String>,
}

/// Request: append a journal entry.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JournalRequest {
    pub agent: String,
    #[serde(default)]
    pub agent_index: u8,
    #[serde(default = "default_attempt")]
    pub attempt: u32,
    pub status: JournalStatus,
    pub reason: String,
}

fn default_attempt() -> u32 {
    1
}

/// Request: human approves or rejects an escalated action.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HumanDecisionRequest {
    pub by: String,
    #[serde(default)]
    pub note: String,
    /// `approved` or `rejected`.
    pub decision: String,
}

/// Action receipt, exactly as defined by `spec/action-receipt-v0.1.md`.
///
/// The optional members are part of the closed v0.1 schema: `human_decision`,
/// `evidence_refs` and `ext` are covered by `proof.hash`; `signature` is not.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionReceipt {
    pub spec: String,
    pub task_id: u64,
    pub action_id: String,
    pub actor: ReceiptActor,
    pub intent: ReceiptIntent,
    pub policy: ReceiptPolicy,
    pub journal: Vec<ReceiptJournalEntry>,
    pub issued_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proof: Option<ReceiptProof>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub human_decision: Option<ReceiptHumanDecision>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_refs: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<ReceiptSignature>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ext: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptActor {
    pub agent: String,
    pub org: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptIntent {
    pub action: String,
    pub target: String,
    pub amount_cents: u64,
    pub effect: String,
    pub basis: Vec<String>,
    pub idempotency_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptPolicy {
    pub id: String,
    pub version: String,
    pub verdict: String,
    pub rule: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptJournalEntry {
    pub agent: u8,
    pub attempt: u32,
    pub status: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptProof {
    pub alg: String,
    pub hash: String,
}

/// Human decision attached to an escalated action (part of the digest scope).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptHumanDecision {
    pub by: String,
    pub at: String,
    /// `approved` or `rejected`.
    pub decision: String,
}

/// Issuer signature over the canonical full receipt (excluded from the digest).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptSignature {
    pub alg: String,
    pub key_id: String,
    /// Base64 of the raw 64-byte Ed25519 signature.
    pub value: String,
}

/// Agent registry row.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentRecord {
    pub id: String,
    pub name: String,
    pub workflow: String,
    pub effect_classes: Vec<String>,
    pub actions_today: u64,
    pub blocked_today: u64,
    pub channel_score: f64,
    pub channel_decision: String,
    pub store_depth: u64,
    pub last_action_at: String,
}

/// Incident row.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IncidentRecord {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub status: String,
    pub opened_at: String,
    pub affected_actions: u64,
    pub summary: String,
    pub next_step: String,
}

/// Channel health row.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelRecord {
    pub id: String,
    pub path: String,
    pub score: f64,
    pub decision: String,
    pub loss: String,
    pub store_depth: u64,
    pub ttl_minutes: u64,
}

/// Usage summary for the overview.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsageSummary {
    pub actions_today: u64,
    pub auto_approved_pct: u64,
    pub blocked_today: u64,
    pub escalated_today: u64,
    pub recovered_today: u64,
    pub exposure_prevented_cents: u64,
    pub decision_latency_p99_ms: u64,
}

// ─── Action Ledger additions (TZ §3) ────────────────────────────────────────

impl ActionStatus {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "approved" => Some(Self::Approved),
            "pending" => Some(Self::Pending),
            "executed" => Some(Self::Executed),
            "blocked" => Some(Self::Blocked),
            "recovered" => Some(Self::Recovered),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Pending => "pending",
            Self::Executed => "executed",
            Self::Blocked => "blocked",
            Self::Recovered => "recovered",
            Self::Failed => "failed",
        }
    }
}

impl Verdict {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "allow" => Some(Self::Allow),
            "deny" => Some(Self::Deny),
            "escalate" => Some(Self::Escalate),
            _ => None,
        }
    }
}

impl Effect {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "reversible" => Some(Self::Reversible),
            "irreversible" => Some(Self::Irreversible),
            _ => None,
        }
    }
}

impl PolicyMode {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "shadow" => Some(Self::Shadow),
            "enforce" => Some(Self::Enforce),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Shadow => "shadow",
            Self::Enforce => "enforce",
        }
    }
}

impl JournalStatus {
    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "sent" => Some(Self::Sent),
            "acknowledged" => Some(Self::Acknowledged),
            "executed" => Some(Self::Executed),
            "failed" => Some(Self::Failed),
            "recovered" => Some(Self::Recovered),
            "escalated" => Some(Self::Escalated),
            "denied" => Some(Self::Denied),
            "connector" => Some(Self::Connector),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sent => "sent",
            Self::Acknowledged => "acknowledged",
            Self::Executed => "executed",
            Self::Failed => "failed",
            Self::Recovered => "recovered",
            Self::Escalated => "escalated",
            Self::Denied => "denied",
            Self::Connector => "connector",
        }
    }

    /// Терминальная запись закрывает журнал действия.
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Executed | Self::Denied | Self::Escalated | Self::Failed | Self::Recovered
        )
    }
}

/// Immutable snapshot of a policy version (`policy_versions`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyVersion {
    pub policy_id: String,
    pub version: String,
    pub snapshot: serde_json::Value,
    pub signed_at: Option<String>,
    pub signature: Option<String>,
}

/// Policy plus its immutable version history.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDetail {
    pub policy: Policy,
    pub versions: Vec<PolicyVersion>,
}

/// Filters accepted by `GET /v1/actions` (TZ §5.1).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionFilter {
    pub status: Option<String>,
    pub verdict: Option<String>,
    pub agent: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    /// Search by target (the query parameter is `q`; `target` is accepted too).
    #[serde(alias = "target")]
    pub q: Option<String>,
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

impl ActionFilter {
    pub const DEFAULT_LIMIT: usize = 50;
    pub const MAX_LIMIT: usize = 200;

    pub fn limit(&self) -> usize {
        self.limit
            .unwrap_or(Self::DEFAULT_LIMIT)
            .clamp(1, Self::MAX_LIMIT)
    }

    /// Пустой фильтр: ни одного ограничения (полезно в тестах).
    pub fn is_empty(&self) -> bool {
        self.status.is_none()
            && self.verdict.is_none()
            && self.agent.is_none()
            && self.from.is_none()
            && self.to.is_none()
            && self.q.is_none()
            && self.cursor.is_none()
            && self.limit.is_none()
    }
}

/// Metering event kinds (TZ §8). Only `executed` is billed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UsageKind {
    Executed,
    Blocked,
    Duplicated,
    Escalated,
    Approved,
}

impl UsageKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Executed => "executed",
            Self::Blocked => "blocked",
            Self::Duplicated => "duplicated",
            Self::Escalated => "escalated",
            Self::Approved => "approved",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "executed" => Some(Self::Executed),
            "blocked" => Some(Self::Blocked),
            "duplicated" => Some(Self::Duplicated),
            "escalated" => Some(Self::Escalated),
            "approved" => Some(Self::Approved),
            _ => None,
        }
    }
}

/// Plan limits from TZ §8. `enterprise` is quoted per contract: unlimited.
pub fn plan_action_limit(plan_code: &str) -> u64 {
    match plan_code {
        "free" => 1_000,
        "starter" => 50_000,
        "growth" => 500_000,
        _ => u64::MAX,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Quota {
    pub plan: String,
    pub limit: u64,
    pub used: u64,
    pub remaining: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BillingInvoice {
    pub id: String,
    pub org_id: String,
    pub period_start: String,
    pub period_end: String,
    pub amount_cents: i64,
    pub kind: String,
    pub status: String,
    pub stripe_invoice_id: Option<String>,
    pub created_at: String,
}

/// `GET /v1/usage` (TZ §5.5).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsageReport {
    pub period_start: String,
    pub period_end: String,
    pub executed: u64,
    pub blocked: u64,
    pub duplicated: u64,
    pub escalated: u64,
    pub quota: Quota,
}

/// One append-only metering row.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsageEvent {
    pub org_id: String,
    pub action_id: String,
    pub kind: UsageKind,
    pub amount_cents: i64,
    pub latency_ms: i64,
    pub occurred_at: String,
}

/// Result of `POST /v1/actions/:id/execute` (TZ §5.3).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutedAction {
    pub action: GovernedAction,
    pub receipt_id: String,
    pub digest: String,
}

/// Public view of an API key. The secret is never returned again after creation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiKeyView {
    pub id: String,
    pub name: String,
    pub prefix: String,
    pub role: String,
    pub last_used_at: Option<String>,
    pub revoked_at: Option<String>,
    pub created_at: String,
}

/// `POST /v1/api-keys` response: the only time the secret is visible.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatedApiKey {
    pub api_key: ApiKeyView,
    pub secret: String,
}

/// What the auth middleware learns from a database key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiPrincipal {
    pub org_id: String,
    pub role: String,
    pub key_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEvent {
    pub id: i64,
    pub org_id: String,
    pub actor: String,
    pub entity_type: String,
    pub entity_id: String,
    pub action: String,
    pub payload: serde_json::Value,
    pub at: String,
}

/// Input for appending an audit event.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEntry {
    pub org_id: String,
    pub actor: String,
    pub entity_type: String,
    pub entity_id: String,
    pub action: String,
    #[serde(default)]
    pub payload: serde_json::Value,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditFilter {
    pub entity_type: Option<String>,
    pub cursor: Option<String>,
    pub limit: Option<usize>,
}

impl AuditFilter {
    pub const DEFAULT_LIMIT: usize = 50;
    pub const MAX_LIMIT: usize = 200;

    pub fn limit(&self) -> usize {
        self.limit
            .unwrap_or(Self::DEFAULT_LIMIT)
            .clamp(1, Self::MAX_LIMIT)
    }
}

// ─── API key requests ───────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateApiKeyRequest {
    pub name: String,
    #[serde(default = "default_developer_role")]
    pub role: String,
}

fn default_developer_role() -> String {
    "developer".into()
}

pub fn valid_role(role: &str) -> bool {
    matches!(role, "owner" | "admin" | "developer" | "viewer")
}

/// Result of `POST /v1/actions`: created (201) or replayed (200).
#[derive(Debug, Clone)]
pub enum CreateOutcome {
    Created(GovernedAction),
    Replayed(GovernedAction),
}

impl CreateOutcome {
    pub fn action(&self) -> &GovernedAction {
        match self {
            Self::Created(action) | Self::Replayed(action) => action,
        }
    }

    pub fn into_action(self) -> GovernedAction {
        match self {
            Self::Created(action) | Self::Replayed(action) => action,
        }
    }

    pub fn was_created(&self) -> bool {
        matches!(self, Self::Created(_))
    }
}

/// A published issuer key for JWKS. Public material only.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeyInfo {
    pub key_id: String,
    pub public_hex: String,
}
