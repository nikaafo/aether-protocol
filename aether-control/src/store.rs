//! Action store: one trait, two implementations.
//!
//! * [`ControlStore`] — in-memory store (`InMemoryStore`): the demo fixture and
//!   the fast path for unit tests. It keeps the same *semantics* as Postgres:
//!   one idempotency key burns exactly one execution, receipts exist only for
//!   executed actions, and metering is written from the execution itself.
//! * [`crate::pg::PgStore`] — durable, multi-tenant Postgres store (feature
//!   `postgres`). Its `execute` performs the burn, the status change, the
//!   receipt and the usage event in one transaction.
//!
//! The HTTP layer talks to `Arc<dyn ActionStore>`; handlers never choose an
//! organisation from the request body, they pass the one from `AuthContext`.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use ed25519_dalek::VerifyingKey;
use thiserror::Error;

use crate::engine;
use crate::keyring::Keyring;
use crate::keys;
use crate::model::*;
use crate::receipt::{self, ReceiptSigner};
use crate::seed;
use saas_core::{Product, Subscription};

/// Alias promised by the TZ: the demo store is the in-memory implementation.
pub type InMemoryStore = ControlStore;

#[derive(Debug, Error)]
pub enum ControlError {
    #[error("action not found: {0}")]
    NotFound(String),
    #[error("action is not executable in status {0:?}")]
    NotExecutable(ActionStatus),
    #[error("action is not pending a human decision")]
    NotPending,
    #[error("receipt is only available for executed actions")]
    NoReceipt,
    #[error("invalid request: {0}")]
    Invalid(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("{message}")]
    Conflict {
        message: String,
        original_action_id: Option<String>,
    },
    #[error("quota exceeded: {0}")]
    QuotaExceeded(String),
    #[error("plan required: {0}")]
    PlanRequired(String),
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("service unavailable: {0}")]
    Unavailable(String),
    #[error("upstream error: {0}")]
    Upstream(String),
    #[error("internal error: {0}")]
    Internal(String),
}

impl ControlError {
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::Conflict {
            message: message.into(),
            original_action_id: None,
        }
    }

    pub fn conflict_with_original(message: impl Into<String>, original: impl Into<String>) -> Self {
        Self::Conflict {
            message: message.into(),
            original_action_id: Some(original.into()),
        }
    }
}

/// Store surface used by HTTP and AuthZEN. Everything is tenant-scoped: the
/// caller passes the organisation resolved from the API key.
#[async_trait]
pub trait ActionStore: Send + Sync {
    /// Organisation used when auth is disabled (loopback demo). `None` means
    /// the store cannot serve an unauthenticated request.
    fn default_org_id(&self) -> Option<String>;

    async fn list_actions(
        &self,
        org_id: &str,
        filter: &ActionFilter,
    ) -> Result<Vec<GovernedAction>, ControlError>;

    async fn get_action(&self, org_id: &str, id: &str) -> Result<GovernedAction, ControlError>;

    async fn create_action(
        &self,
        org_id: &str,
        req: CreateActionRequest,
    ) -> Result<CreateOutcome, ControlError>;

    /// Decision without recording anything (AuthZEN PDP path).
    async fn evaluate(
        &self,
        org_id: &str,
        req: &CreateActionRequest,
    ) -> Result<Decision, ControlError>;

    async fn append_journal(
        &self,
        org_id: &str,
        id: &str,
        req: JournalRequest,
    ) -> Result<GovernedAction, ControlError>;

    /// Execute exactly once. The idempotency key is burned in the same
    /// transaction (or under the same write lock) as the status change.
    async fn execute(&self, org_id: &str, id: &str) -> Result<ExecutedAction, ControlError>;

    async fn human_decision(
        &self,
        org_id: &str,
        id: &str,
        req: HumanDecisionRequest,
    ) -> Result<GovernedAction, ControlError>;

    async fn receipt(&self, org_id: &str, id: &str) -> Result<ActionReceipt, ControlError>;

    async fn policies(&self, org_id: &str) -> Result<Vec<Policy>, ControlError>;

    async fn policy_detail(&self, org_id: &str, id: &str) -> Result<PolicyDetail, ControlError>;

    async fn upsert_policy(&self, org_id: &str, policy: Policy) -> Result<Policy, ControlError>;

    async fn agents(&self, org_id: &str) -> Result<Vec<AgentRecord>, ControlError>;

    async fn incidents(&self, org_id: &str) -> Result<Vec<IncidentRecord>, ControlError>;

    async fn channels(&self, org_id: &str) -> Result<Vec<ChannelRecord>, ControlError>;

    async fn usage(&self, org_id: &str) -> Result<UsageReport, ControlError>;

    // ─── API keys and audit ─────────────────────────────────────────────────
    async fn list_api_keys(&self, org_id: &str) -> Result<Vec<ApiKeyView>, ControlError>;

    async fn create_api_key(
        &self,
        org_id: &str,
        name: &str,
        role: &str,
        actor: &str,
    ) -> Result<CreatedApiKey, ControlError>;

    async fn revoke_api_key(&self, org_id: &str, id: &str, actor: &str)
        -> Result<(), ControlError>;

    /// Resolve a presented secret to its organisation and role.
    async fn authenticate_api_key(
        &self,
        presented: &str,
    ) -> Result<Option<ApiPrincipal>, ControlError>;

    async fn record_audit(&self, entry: AuditEntry) -> Result<(), ControlError>;

    async fn list_audit(
        &self,
        org_id: &str,
        filter: &AuditFilter,
    ) -> Result<Vec<AuditEvent>, ControlError>;

    /// Retention sweep (`docs/RETENTION.md`): удаляет данные старше срока
    /// хранения. `retention_override` перекрывает срок тарифа (например,
    /// `CONTROL_RETENTION_DAYS`); `audit_days` — срок для `audit_events`.
    /// Организации с legal hold пропускаются (отчёт помечает `legal_hold`).
    /// В организацию с удалёнными данными пишется audit-событие `retention.purged`.
    async fn purge_expired(
        &self,
        now: chrono::DateTime<chrono::Utc>,
        retention_override: Option<u64>,
        audit_days: u64,
        org: Option<&str>,
    ) -> Result<crate::retention::PurgeReport, ControlError>;

    /// Включить/выключить legal hold (запрет автоматического удаления данных).
    async fn set_legal_hold(&self, org_id: &str, hold: bool) -> Result<bool, ControlError>;

    /// Текущее значение legal hold для организации.
    async fn legal_hold(&self, org_id: &str) -> Result<bool, ControlError>;

    fn verify_receipt(&self, receipt: &ActionReceipt) -> Vec<String>;

    fn digest_ok(&self, receipt: &ActionReceipt) -> bool;

    /// Issuer public key used for verifying incoming receipts, if configured.
    fn verifying_key(&self) -> Option<VerifyingKey>;

    /// Public issuer keys for JWKS (no secrets).
    fn public_keys(&self) -> Vec<PublicKeyInfo>;

    /// Switch the active signing key. `None` asks the store to pick the next
    /// key in its keyring.
    async fn rotate_signing_key(&self, key_id: Option<&str>)
        -> Result<PublicKeyInfo, ControlError>;

    /// Plan code for an organisation (`free`, `starter`, `growth`, …).
    async fn plan(&self, org_id: &str) -> Result<String, ControlError>;

    /// Current commercial subscription, defaulting to the product's free plan.
    async fn subscription(&self, org_id: &str) -> Result<Subscription, ControlError>;

    /// Persist a subscription and update the fast `orgs.plan_code` gate.
    async fn set_subscription(
        &self,
        org_id: &str,
        subscription: Subscription,
    ) -> Result<(), ControlError>;

    /// Billing invoices for the organisation, newest first.
    async fn invoices(&self, org_id: &str) -> Result<Vec<BillingInvoice>, ControlError>;

    /// Owner/admin email for billing notifications.
    async fn owner_email(&self, org_id: &str) -> Result<Option<String>, ControlError>;

    /// All subscriptions, used by the trial-expiry sweep.
    async fn list_subscriptions(&self) -> Result<Vec<Subscription>, ControlError>;

    /// Record a counterparty acceptance (`opened` / `accepted` / `rejected`).
    ///
    /// The default refuses: a store that cannot persist the ledger must not
    /// silently accept and lose it.
    async fn record_acceptance(
        &self,
        _org_id: &str,
        _acceptance: crate::acceptance::Acceptance,
    ) -> Result<crate::acceptance::Acceptance, ControlError> {
        Err(ControlError::Unavailable(
            "this store does not persist the acceptance ledger".into(),
        ))
    }

    /// Acceptances recorded for an organisation.
    async fn acceptances(
        &self,
        _org_id: &str,
    ) -> Result<Vec<crate::acceptance::Acceptance>, ControlError> {
        Ok(Vec::new())
    }

    /// Sign arbitrary canonical bytes with the active receipt key.
    ///
    /// Returns `(key_id, base64 signature)`. `None` means signing is disabled;
    /// callers must refuse rather than emit an unsigned "proof".
    fn sign_bytes(&self, _message: &[u8]) -> Option<(String, String)> {
        None
    }
}

/// Internal API key row: the secret is never stored, only its HMAC.
#[derive(Debug, Clone)]
pub struct StoredApiKey {
    pub id: String,
    pub org_id: String,
    pub name: String,
    pub prefix: String,
    pub hash: String,
    pub role: String,
    pub last_used_at: Option<String>,
    pub revoked_at: Option<String>,
    pub created_at: String,
}

pub struct ControlState {
    pub org_id: String,
    pub plan_code: String,
    /// Legal hold: автоматическое удаление данных организации запрещено.
    pub legal_hold: bool,
    pub policies: Vec<Policy>,
    pub policy_versions: Vec<PolicyVersion>,
    pub actions: Vec<GovernedAction>,
    pub agents: Vec<AgentRecord>,
    pub incidents: Vec<IncidentRecord>,
    pub channels: Vec<ChannelRecord>,
    /// API keys (hash only, never the secret).
    pub api_keys: Vec<StoredApiKey>,
    /// Append-only audit log.
    pub audit: Vec<AuditEvent>,
    /// Pepper for HMAC-SHA256 key hashing.
    pub key_pepper: String,
    /// (org_id, idempotency_key) -> approver
    pub approvals: HashMap<(String, String), String>,
    /// Append-only metering rows.
    pub usage_events: Vec<UsageEvent>,
    /// Commercial subscription. `plan_code` above remains the fast gate.
    pub subscription: Option<Subscription>,
    /// Billing invoices (subscription/overage).
    pub invoices: Vec<BillingInvoice>,
    /// Counterparty acceptance ledger (see `crate::acceptance`).
    pub acceptances: Vec<crate::acceptance::Acceptance>,
    pub decision_latency_p99_ms: u64,
    /// Подписывает исходящие receipts (`CONTROL_RECEIPT_SIGNING_KEY`).
    pub signer: Option<ReceiptSigner>,
    /// Keyring for rotation; `signer` is always the active key.
    pub keyring: Option<Arc<Keyring>>,
    /// Публичный ключ издателя для проверки **входящих** receipts
    /// (`CONTROL_RECEIPT_PUBLIC_KEY`).
    pub issuer_key: Option<VerifyingKey>,
    next_id: u64,
    next_audit_id: i64,
}

pub struct ControlStore {
    inner: RwLock<ControlState>,
    /// `false` — the durable (multi-tenant) shape: there is no implicit default
    /// organisation, so an unauthenticated lookup (public receipt verification)
    /// needs an explicit one (`CONTROL_PUBLIC_ORG`). `true` for the demo store.
    has_default_org: bool,
}

impl ControlStore {
    pub fn new(state: ControlState) -> Self {
        Self {
            inner: RwLock::new(state),
            has_default_org: true,
        }
    }

    /// Test seam: behave like the durable (multi-tenant) store and expose no
    /// default organisation.
    pub fn without_default_org(mut self) -> Self {
        self.has_default_org = false;
        self
    }

    /// Подписывать исходящие receipts (Ed25519). Ключ не попадает в логи:
    /// `Debug` у `ReceiptSigner` печатает только `key_id` и публичную часть.
    pub fn with_signer(mut self, signer: ReceiptSigner) -> Self {
        if let Ok(state) = self.inner.get_mut() {
            state.signer = Some(signer);
        }
        self
    }

    /// Публичный ключ издателя — для проверки входящих подписанных receipts.
    pub fn with_issuer_key(mut self, key: VerifyingKey) -> Self {
        if let Ok(state) = self.inner.get_mut() {
            state.issuer_key = Some(key);
        }
        self
    }

    /// Attach a keyring; its active key becomes the signer.
    pub fn with_keyring(mut self, keyring: Arc<Keyring>) -> Self {
        if let Ok(state) = self.inner.get_mut() {
            state.signer = Some(keyring.active().clone());
            state.keyring = Some(keyring);
        }
        self
    }

    /// Switch the active signing key inside the attached keyring.
    pub fn rotate_signing_key_inner(
        &self,
        requested: Option<&str>,
    ) -> Result<PublicKeyInfo, ControlError> {
        let mut state = self.inner.write().expect("store lock");
        let keyring = state
            .keyring
            .clone()
            .ok_or_else(|| ControlError::Invalid("no signing keyring configured".into()))?;
        let current = state
            .signer
            .as_ref()
            .map(|signer| signer.key_id.clone())
            .unwrap_or_else(|| keyring.active_id().to_string());
        let selected = match requested {
            Some(id) => keyring
                .get(id)
                .cloned()
                .ok_or_else(|| ControlError::NotFound(format!("signing key {id}")))?,
            None => keyring
                .next_after(&current)
                .cloned()
                .ok_or_else(|| ControlError::Invalid("keyring has no other key".into()))?,
        };
        let info = PublicKeyInfo {
            key_id: selected.key_id.clone(),
            public_hex: selected.public_hex(),
        };
        state.signer = Some(selected);
        Ok(info)
    }

    /// Заменить политики — например, подписанным bundle при старте
    /// (`CONTROL_POLICY_BUNDLE`). Подпись проверяется до вызова, в `main`.
    pub fn with_policies(mut self, policies: Vec<Policy>) -> Self {
        if let Ok(state) = self.inner.get_mut() {
            state.policies = policies;
        }
        self
    }

    /// Override the plan for tests and demos.
    pub fn with_plan_code(mut self, plan_code: impl Into<String>) -> Self {
        let plan_code = plan_code.into();
        if let Ok(state) = self.inner.get_mut() {
            state.plan_code = plan_code.clone();
            state.subscription =
                Some(Subscription::free(Product::Aether, &state.org_id).with_plan(&plan_code));
        }
        self
    }
    pub fn signer(&self) -> Option<ReceiptSigner> {
        self.inner.read().ok().and_then(|s| s.signer.clone())
    }

    /// Ключ для проверки: явно заданный публичный ключ издателя, иначе —
    /// публичная часть собственного ключа подписи.
    pub fn verifier(&self) -> Option<VerifyingKey> {
        let state = self.inner.read().ok()?;
        state
            .issuer_key
            .or_else(|| state.signer.as_ref().map(|s| s.verifying_key()))
    }

    /// Только digest (без подписи) — для поля `digest` в ответе API.
    pub fn digest_ok(&self, receipt: &ActionReceipt) -> bool {
        receipt::verify(receipt)
    }

    /// Seed the demo organisation used by the landing and the cabinet prototype.
    pub fn demo() -> Self {
        let mut state =
            ControlState {
                org_id: "org_acme".into(),
                plan_code: std::env::var("CONTROL_DEMO_PLAN").unwrap_or_else(|_| "free".into()),
                legal_hold: false,
                policies: vec![
                    Policy::refunds(),
                    Policy::dispatch(),
                    Policy::ap(),
                    Policy::irreversible_shadow(),
                ],
                policy_versions: Vec::new(),
                actions: seed::actions(),
                agents: seed::agents(),
                incidents: seed::incidents(),
                channels: seed::channels(),
                api_keys: Vec::new(),
                audit: Vec::new(),
                key_pepper: keys::pepper_from_env(),
                approvals: HashMap::new(),
                // Overview KPIs of the demo org: 120 executed / 18 blocked /
                // 7 duplicated / 4 escalated (same as the cabinet fixtures).
                usage_events: seed::usage_events("org_acme"),
                subscription: Some(Subscription::free(Product::Aether, "org_acme").with_plan(
                    &std::env::var("CONTROL_DEMO_PLAN").unwrap_or_else(|_| "free".into()),
                )),
                invoices: Vec::new(),
                acceptances: Vec::new(),
                decision_latency_p99_ms: 12,
                signer: None,
                keyring: None,
                issuer_key: None,
                next_id: 1100,
                next_audit_id: 0,
            };

        for action in &mut state.actions {
            if matches!(
                action.status,
                ActionStatus::Executed | ActionStatus::Recovered
            ) {
                let mut receipt = receipt::build(action);
                let hash = receipt::seal(&mut receipt);
                action.proof = Some(hash);
            }
        }

        Self::new(state)
    }

    fn policy_by_id(state: &ControlState, action: &str, requested: Option<&str>) -> Policy {
        if let Some(id) = requested {
            if let Some(policy) = state.policies.iter().find(|p| p.id == id) {
                return policy.clone();
            }
        }
        let policy_id = match action {
            "issue_credit" => "refunds-limit-v3",
            "dispatch_technician" | "reschedule_visit" => "dispatch-guard-v2",
            "approve_payment" => "ap-approval-v5",
            _ => "irreversible-deny-v1",
        };
        state
            .policies
            .iter()
            .find(|p| p.id == policy_id)
            .cloned()
            .unwrap_or_else(Policy::refunds)
    }
}

impl ControlStore {
    /// Create an intent and record the deterministic decision.
    ///
    /// The same `idempotency_key` never creates a second action: the replay
    /// index returns the original row (TZ §5.2). Duplicate protection for keys
    /// that already executed lives in the engine (step 8).
    pub fn create_action_for_org(
        &self,
        org_id: &str,
        req: CreateActionRequest,
    ) -> Result<CreateOutcome, ControlError> {
        if req.idempotency_key.trim().is_empty() {
            return Err(ControlError::Invalid("idempotencyKey is required".into()));
        }
        let mut state = self.inner.write().expect("store lock");
        if !state.policies.is_empty() && org_id != state.org_id {
            return Err(ControlError::Invalid(format!(
                "no policy configured for organisation {org_id}"
            )));
        }
        if let Some(existing) = replay_candidate(&state, org_id, &req) {
            if existing.matches_intent(&req) {
                // Replay works for any recorded action, including seeded
                // history and rows written before a restart.
                return Ok(CreateOutcome::Replayed(existing.clone()));
            }
            return Err(ControlError::conflict_with_original(
                format!(
                    "idempotency key {} was already used for a different intent",
                    req.idempotency_key
                ),
                existing.id.clone(),
            ));
        }

        let intent = intent_of(&req);
        let policy = Self::policy_by_id(&state, &req.action, req.policy_id.as_deref());
        let executed: HashMap<String, String> = state
            .actions
            .iter()
            .filter(|a| {
                a.org_id == org_id
                    && matches!(a.status, ActionStatus::Executed | ActionStatus::Recovered)
            })
            .map(|a| (a.idempotency_key.clone(), a.id.clone()))
            .collect();
        let approved: HashMap<String, String> = state
            .approvals
            .iter()
            .filter(|((org, _), _)| org == org_id)
            .map(|((_, key), approver)| (key.clone(), approver.clone()))
            .collect();
        let decision = engine::evaluate(&policy, &intent, &executed, &approved);

        state.next_id += 1;
        let id = format!("act-{}", state.next_id);
        let mut action = GovernedAction {
            id: id.clone(),
            org_id: org_id.to_string(),
            task_id: req.task_id.unwrap_or(state.next_id),
            agent: req.agent,
            workflow: req.workflow,
            action: req.action,
            target: req.target,
            amount_cents: req.amount_cents,
            effect: req.effect,
            basis: req.basis,
            idempotency_key: req.idempotency_key.clone(),
            route: req.route,
            route_rule: None,
            policy_id: policy.id.clone(),
            policy_version: policy.version.clone(),
            verdict: decision.verdict,
            rule: decision.rule.clone(),
            status: ActionStatus::Blocked,
            risk: String::new(),
            created_at: receipt::now_rfc3339(),
            journal: Vec::new(),
            proof: None,
            human_decision: None,
        };
        action.apply_decision(&decision);
        // Route reason is computed once, at decision time, and travels with the
        // action so the receipt can state why the request went where it did.
        action.route_rule = action
            .route
            .as_ref()
            .map(|route| engine::route_rule(&policy, route));
        action.risk = action.risk().to_string();

        let journal_status = match decision.verdict {
            Verdict::Allow => JournalStatus::Sent,
            Verdict::Escalate => JournalStatus::Escalated,
            Verdict::Deny => JournalStatus::Denied,
        };
        action.journal.push(JournalEntry {
            at: receipt::now_rfc3339(),
            agent: "origin".into(),
            agent_index: 0,
            attempt: 1,
            status: journal_status,
            reason: format!(
                "intent recorded, {}: {}",
                decision.verdict.as_str(),
                decision.rule
            ),
        });

        let kind = match decision.verdict {
            Verdict::Escalate => Some(UsageKind::Escalated),
            Verdict::Deny if decision.rule.contains("duplicate") => Some(UsageKind::Duplicated),
            Verdict::Deny => Some(UsageKind::Blocked),
            Verdict::Allow => None,
        };
        if let Some(kind) = kind {
            state.usage_events.push(UsageEvent {
                org_id: org_id.to_string(),
                action_id: id.clone(),
                kind,
                amount_cents: action.amount_cents as i64,
                latency_ms: decision.latency_ms as i64,
                occurred_at: action.created_at.clone(),
            });
        }

        state.actions.insert(0, action.clone());
        Ok(CreateOutcome::Created(action))
    }
}

/// Pick the row a repeated idempotency key should refer to.
///
/// An executed original wins over a later blocked duplicate; otherwise the
/// newest row is used. The index is rebuilt from `actions` on every call, so it
/// covers seeded history and rows written before a restart.
fn replay_candidate<'a>(
    state: &'a ControlState,
    org_id: &str,
    req: &CreateActionRequest,
) -> Option<&'a GovernedAction> {
    let mut fallback = None;
    for action in state
        .actions
        .iter()
        .filter(|a| a.org_id == org_id && a.idempotency_key == req.idempotency_key)
    {
        if matches!(
            action.status,
            ActionStatus::Executed | ActionStatus::Recovered
        ) {
            return Some(action);
        }
        fallback.get_or_insert(action);
    }
    fallback
}

impl ControlStore {
    /// Evaluate an intent **without recording it** (AuthZEN PDP path).
    pub fn evaluate_for_org(
        &self,
        org_id: &str,
        req: &CreateActionRequest,
    ) -> Result<Decision, ControlError> {
        let state = self.inner.read().expect("store lock");
        if !state.policies.is_empty() && org_id != state.org_id {
            return Err(ControlError::Invalid(format!(
                "no policy configured for organisation {org_id}"
            )));
        }
        let policy = Self::policy_by_id(&state, &req.action, req.policy_id.as_deref());
        let executed: HashMap<String, String> = state
            .actions
            .iter()
            .filter(|a| {
                a.org_id == org_id
                    && matches!(a.status, ActionStatus::Executed | ActionStatus::Recovered)
            })
            .map(|a| (a.idempotency_key.clone(), a.id.clone()))
            .collect();
        let approved: HashMap<String, String> = state
            .approvals
            .iter()
            .filter(|((org, _), _)| org == org_id)
            .map(|((_, key), approver)| (key.clone(), approver.clone()))
            .collect();
        Ok(engine::evaluate(
            &policy,
            &intent_of(req),
            &executed,
            &approved,
        ))
    }

    /// Filtered, tenant-scoped list in newest-first order.
    pub fn list_actions_filtered(
        &self,
        org_id: &str,
        filter: &ActionFilter,
    ) -> Vec<GovernedAction> {
        let state = self.inner.read().expect("store lock");
        let status = filter
            .status
            .as_deref()
            .filter(|s| !s.is_empty() && *s != "all")
            .and_then(ActionStatus::parse);
        let verdict = filter.verdict.as_deref().and_then(Verdict::parse);
        let from = filter
            .from
            .as_deref()
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok());
        let to = filter
            .to
            .as_deref()
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok());
        let q = filter.q.as_deref().map(str::to_ascii_lowercase);

        let mut rows: Vec<GovernedAction> = state
            .actions
            .iter()
            .filter(|a| a.org_id == org_id)
            .filter(|a| status.is_none_or(|s| a.status == s))
            .filter(|a| verdict.is_none_or(|v| a.verdict == v))
            .filter(|a| filter.agent.as_deref().is_none_or(|agent| a.agent == agent))
            .filter(|a| {
                q.as_deref()
                    .is_none_or(|q| a.target.to_ascii_lowercase().contains(q))
            })
            .filter(|a| {
                let at = chrono::DateTime::parse_from_rfc3339(&a.created_at).ok();
                from.is_none_or(|from| at.is_some_and(|at| at >= from))
                    && to.is_none_or(|to| at.is_some_and(|at| at <= to))
            })
            .cloned()
            .collect();

        if let Some(cursor) = filter.cursor.as_deref() {
            if let Some(position) = rows.iter().position(|a| a.id == cursor) {
                rows.drain(..=position);
            }
        }
        rows.truncate(filter.limit());
        rows
    }

    pub fn get_for_org(&self, org_id: &str, id: &str) -> Result<GovernedAction, ControlError> {
        let state = self.inner.read().expect("store lock");
        state
            .actions
            .iter()
            .find(|a| a.id == id && a.org_id == org_id)
            .cloned()
            .ok_or_else(|| ControlError::NotFound(id.to_string()))
    }
}

impl ControlStore {
    pub fn journal_for_org(
        &self,
        org_id: &str,
        id: &str,
        req: JournalRequest,
    ) -> Result<GovernedAction, ControlError> {
        let mut state = self.inner.write().expect("store lock");
        let action = state
            .actions
            .iter_mut()
            .find(|a| a.id == id && a.org_id == org_id)
            .ok_or_else(|| ControlError::NotFound(id.to_string()))?;
        action.journal.push(JournalEntry {
            at: receipt::now_rfc3339(),
            agent: req.agent,
            agent_index: req.agent_index,
            attempt: req.attempt,
            status: req.status,
            reason: req.reason,
        });
        Ok(action.clone())
    }

    /// Execute exactly once.
    ///
    /// Порядок проверок — сам по себе гарантия: статус, затем уже сожжённый
    /// ключ, и только потом запись. Всё под одним write-lock, поэтому два
    /// параллельных `execute` не могут оба увидеть `approved`.
    pub fn execute_for_org(&self, org_id: &str, id: &str) -> Result<ExecutedAction, ControlError> {
        let mut state = self.inner.write().expect("store lock");

        let plan = if org_id == state.org_id {
            state.plan_code.clone()
        } else {
            "free".to_string()
        };
        let limit = plan_action_limit(&plan);
        let used = executed_in_period(&state, org_id);
        if used >= limit {
            return Err(ControlError::QuotaExceeded(format!(
                "plan '{plan}' allows {limit} executed actions per month; hard stop reached"
            )));
        }

        let index = state
            .actions
            .iter()
            .position(|a| a.id == id && a.org_id == org_id)
            .ok_or_else(|| ControlError::NotFound(id.to_string()))?;
        let status = state.actions[index].status;
        if !state.actions[index].is_executable() {
            return Err(ControlError::NotExecutable(status));
        }
        let key = state.actions[index].idempotency_key.clone();
        if let Some(original) = state.actions.iter().find(|a| {
            a.org_id == org_id
                && a.idempotency_key == key
                && a.id != id
                && matches!(a.status, ActionStatus::Executed | ActionStatus::Recovered)
        }) {
            return Err(ControlError::conflict_with_original(
                format!("idempotency key {key} already burned"),
                original.id.clone(),
            ));
        }

        let signer = state.signer.clone();
        let action = &mut state.actions[index];
        action.status = ActionStatus::Executed;
        let attempt = action.journal.len() as u32 + 1;
        action.journal.push(JournalEntry {
            at: receipt::now_rfc3339(),
            agent: "execution".into(),
            agent_index: 2,
            attempt,
            status: JournalStatus::Executed,
            reason: "action executed by control plane".into(),
        });
        let mut receipt = receipt::build(action);
        let hash = receipt::seal(&mut receipt);
        if let Some(signer) = &signer {
            receipt::sign(&mut receipt, signer.key(), &signer.key_id);
        }
        action.proof = Some(hash.clone());
        let cloned = action.clone();
        state.usage_events.push(UsageEvent {
            org_id: org_id.to_string(),
            action_id: cloned.id.clone(),
            kind: UsageKind::Executed,
            amount_cents: cloned.amount_cents as i64,
            latency_ms: 0,
            occurred_at: receipt::now_rfc3339(),
        });
        Ok(ExecutedAction {
            receipt_id: format!("rcpt_{}", cloned.id),
            action: cloned,
            digest: hash,
        })
    }
}

impl ControlStore {
    pub fn human_decision_for_org(
        &self,
        org_id: &str,
        id: &str,
        req: HumanDecisionRequest,
    ) -> Result<GovernedAction, ControlError> {
        let mut state = self.inner.write().expect("store lock");
        let action = state
            .actions
            .iter_mut()
            .find(|a| a.id == id && a.org_id == org_id)
            .ok_or_else(|| ControlError::NotFound(id.to_string()))?;
        if !matches!(action.status, ActionStatus::Pending) {
            return Err(ControlError::NotPending);
        }
        let approved = req.decision.eq_ignore_ascii_case("approved");
        action.human_decision = Some(HumanDecision {
            by: req.by.clone(),
            at: receipt::now_rfc3339(),
            decision: if approved {
                "approved".into()
            } else {
                "rejected".into()
            },
            note: req.note,
        });
        let attempt = action.journal.len() as u32 + 1;
        if approved {
            action.status = ActionStatus::Approved;
            action.journal.push(JournalEntry {
                at: receipt::now_rfc3339(),
                agent: "origin".into(),
                agent_index: 0,
                attempt,
                status: JournalStatus::Escalated,
                reason: "human approved the escalated action".into(),
            });
        } else {
            action.status = ActionStatus::Blocked;
            action.journal.push(JournalEntry {
                at: receipt::now_rfc3339(),
                agent: "origin".into(),
                agent_index: 0,
                attempt,
                status: JournalStatus::Denied,
                reason: "human rejected the escalated action".into(),
            });
        }
        let cloned = action.clone();
        let key = action.idempotency_key.clone();
        if approved {
            state.approvals.insert((org_id.to_string(), key), req.by);
            state.usage_events.push(UsageEvent {
                org_id: org_id.to_string(),
                action_id: cloned.id.clone(),
                kind: UsageKind::Approved,
                amount_cents: cloned.amount_cents as i64,
                latency_ms: 0,
                occurred_at: receipt::now_rfc3339(),
            });
        }
        Ok(cloned)
    }

    pub fn receipt_for_org(&self, org_id: &str, id: &str) -> Result<ActionReceipt, ControlError> {
        let action = self.get_for_org(org_id, id)?;
        if !matches!(
            action.status,
            ActionStatus::Executed | ActionStatus::Recovered
        ) {
            return Err(ControlError::NoReceipt);
        }
        let mut receipt = receipt::build(&action);
        receipt::seal(&mut receipt);
        if let Some(signer) = self.signer() {
            receipt::sign(&mut receipt, signer.key(), &signer.key_id);
        }
        Ok(receipt)
    }
}

impl ControlStore {
    // ─── Reads ──────────────────────────────────────────────────────────────

    pub fn policies_for_org(&self, org_id: &str) -> Vec<Policy> {
        let state = self.inner.read().expect("store lock");
        if state.policies.is_empty() || org_id == state.org_id {
            state.policies.clone()
        } else {
            Vec::new()
        }
    }

    pub fn policy_detail_for_org(
        &self,
        org_id: &str,
        id: &str,
    ) -> Result<PolicyDetail, ControlError> {
        let state = self.inner.read().expect("store lock");
        if org_id != state.org_id && !state.policies.is_empty() {
            return Err(ControlError::NotFound(id.to_string()));
        }
        let policy = state
            .policies
            .iter()
            .find(|p| p.id == id)
            .cloned()
            .ok_or_else(|| ControlError::NotFound(id.to_string()))?;
        let versions = state
            .policy_versions
            .iter()
            .filter(|v| v.policy_id == id)
            .cloned()
            .collect();
        Ok(PolicyDetail { policy, versions })
    }

    pub fn upsert_policy_for_org(
        &self,
        org_id: &str,
        mut policy: Policy,
    ) -> Result<Policy, ControlError> {
        if policy.id.trim().is_empty() {
            return Err(ControlError::Invalid("policy id is required".into()));
        }
        let mut state = self.inner.write().expect("store lock");
        if org_id != state.org_id && !state.policies.is_empty() {
            return Err(ControlError::Forbidden(
                "policy belongs to another organisation".into(),
            ));
        }
        let existing = state.policies.iter().position(|p| p.id == policy.id);
        match existing {
            Some(index) => {
                let previous = &state.policies[index];
                if policy.version.trim().is_empty() || policy.version == previous.version {
                    policy.version = next_version(&previous.version);
                }
            }
            None => {
                if policy.version.trim().is_empty() {
                    policy.version = "v1".into();
                }
            }
        }
        if policy.updated_at.trim().is_empty() {
            policy.updated_at = receipt::now_rfc3339();
        }
        let snapshot = serde_json::to_value(&policy).unwrap_or(serde_json::Value::Null);
        if let Some(index) = existing {
            state.policies[index] = policy.clone();
        } else {
            state.policies.push(policy.clone());
        }
        state.policy_versions.push(PolicyVersion {
            policy_id: policy.id.clone(),
            version: policy.version.clone(),
            snapshot,
            signed_at: None,
            signature: None,
        });
        Ok(policy)
    }

    pub fn agents_for_org(&self, org_id: &str) -> Vec<AgentRecord> {
        let state = self.inner.read().expect("store lock");
        if org_id == state.org_id {
            state.agents.clone()
        } else {
            Vec::new()
        }
    }

    pub fn incidents_for_org(&self, org_id: &str) -> Vec<IncidentRecord> {
        let state = self.inner.read().expect("store lock");
        if org_id == state.org_id {
            state.incidents.clone()
        } else {
            Vec::new()
        }
    }

    pub fn channels_for_org(&self, org_id: &str) -> Vec<ChannelRecord> {
        let state = self.inner.read().expect("store lock");
        if org_id == state.org_id {
            state.channels.clone()
        } else {
            Vec::new()
        }
    }
}

impl ControlStore {
    pub fn usage_report_for_org(&self, org_id: &str) -> UsageReport {
        let state = self.inner.read().expect("store lock");
        let (period_start, period_end) = period_bounds();
        let mut executed = 0u64;
        let mut blocked = 0u64;
        let mut duplicated = 0u64;
        let mut escalated = 0u64;
        for event in state.usage_events.iter().filter(|e| e.org_id == org_id) {
            let Some(at) = chrono::DateTime::parse_from_rfc3339(&event.occurred_at).ok() else {
                continue;
            };
            if at < period_start || at > period_end {
                continue;
            }
            match event.kind {
                UsageKind::Executed => executed += 1,
                UsageKind::Blocked => blocked += 1,
                UsageKind::Duplicated => duplicated += 1,
                UsageKind::Escalated => escalated += 1,
                UsageKind::Approved => {}
            }
        }
        let plan = if org_id == state.org_id {
            state.plan_code.clone()
        } else {
            "free".to_string()
        };
        let limit = plan_action_limit(&plan);
        UsageReport {
            period_start: period_start.format("%Y-%m-%d").to_string(),
            period_end: period_end.format("%Y-%m-%d").to_string(),
            executed,
            blocked,
            duplicated,
            escalated,
            quota: Quota {
                plan,
                limit,
                used: executed,
                remaining: limit.saturating_sub(executed),
            },
        }
    }

    /// Overview numbers kept for the existing dashboard endpoint.
    pub fn usage_summary(&self) -> UsageSummary {
        let state = self.inner.read().expect("store lock");
        let total = state.actions.len() as u64;
        let blocked = state
            .actions
            .iter()
            .filter(|a| matches!(a.status, ActionStatus::Blocked))
            .count() as u64;
        let pending = state
            .actions
            .iter()
            .filter(|a| matches!(a.status, ActionStatus::Pending))
            .count() as u64;
        let recovered = state
            .actions
            .iter()
            .filter(|a| matches!(a.status, ActionStatus::Recovered))
            .count() as u64;
        let exposure: u64 = state
            .actions
            .iter()
            .filter(|a| matches!(a.status, ActionStatus::Blocked | ActionStatus::Pending))
            .map(|a| a.amount_cents)
            .sum();
        let auto_approved = total
            .saturating_sub(blocked + pending)
            .saturating_mul(100)
            .checked_div(total)
            .unwrap_or(0);
        UsageSummary {
            actions_today: total,
            auto_approved_pct: auto_approved,
            blocked_today: blocked,
            escalated_today: pending,
            recovered_today: recovered,
            exposure_prevented_cents: exposure,
            decision_latency_p99_ms: state.decision_latency_p99_ms,
        }
    }
}

/// The intent as the engine sees it. Shared by `create_action` and the no-write
/// `evaluate`, so both interpret the same request identically.
fn intent_of(req: &CreateActionRequest) -> Intent {
    Intent {
        action: req.action.clone(),
        target: req.target.clone(),
        amount_cents: req.amount_cents,
        effect: req.effect,
        basis: req.basis.clone(),
        idempotency_key: req.idempotency_key.clone(),
        route: req.route.clone(),
    }
}

fn next_version(version: &str) -> String {
    if let Some(number) = version
        .strip_prefix('v')
        .and_then(|v| v.parse::<u32>().ok())
    {
        return format!("v{}", number + 1);
    }
    format!("{version}-next")
}

/// First and last instant of the current UTC month (billing period).
fn period_bounds() -> (chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>) {
    use chrono::{Datelike, TimeZone, Utc};
    let now = Utc::now();
    let start = Utc
        .with_ymd_and_hms(now.year(), now.month(), 1, 0, 0, 0)
        .single()
        .unwrap_or(now);
    let (year, month) = if now.month() == 12 {
        (now.year() + 1, 1)
    } else {
        (now.year(), now.month() + 1)
    };
    let next = Utc
        .with_ymd_and_hms(year, month, 1, 0, 0, 0)
        .single()
        .unwrap_or(now);
    (start, next - chrono::Duration::seconds(1))
}

fn executed_in_period(state: &ControlState, org_id: &str) -> u64 {
    let (start, end) = period_bounds();
    state
        .usage_events
        .iter()
        .filter(|e| e.org_id == org_id && e.kind == UsageKind::Executed)
        .filter(|e| {
            chrono::DateTime::parse_from_rfc3339(&e.occurred_at)
                .map(|at| at >= start && at <= end)
                .unwrap_or(false)
        })
        .count() as u64
}

#[async_trait]
impl ActionStore for ControlStore {
    fn default_org_id(&self) -> Option<String> {
        if !self.has_default_org {
            return None;
        }
        Some(self.inner.read().expect("store lock").org_id.clone())
    }

    async fn list_actions(
        &self,
        org_id: &str,
        filter: &ActionFilter,
    ) -> Result<Vec<GovernedAction>, ControlError> {
        Ok(self.list_actions_filtered(org_id, filter))
    }

    async fn get_action(&self, org_id: &str, id: &str) -> Result<GovernedAction, ControlError> {
        self.get_for_org(org_id, id)
    }

    async fn create_action(
        &self,
        org_id: &str,
        req: CreateActionRequest,
    ) -> Result<CreateOutcome, ControlError> {
        self.create_action_for_org(org_id, req)
    }

    async fn evaluate(
        &self,
        org_id: &str,
        req: &CreateActionRequest,
    ) -> Result<Decision, ControlError> {
        self.evaluate_for_org(org_id, req)
    }

    async fn append_journal(
        &self,
        org_id: &str,
        id: &str,
        req: JournalRequest,
    ) -> Result<GovernedAction, ControlError> {
        self.journal_for_org(org_id, id, req)
    }

    async fn execute(&self, org_id: &str, id: &str) -> Result<ExecutedAction, ControlError> {
        self.execute_for_org(org_id, id)
    }

    async fn human_decision(
        &self,
        org_id: &str,
        id: &str,
        req: HumanDecisionRequest,
    ) -> Result<GovernedAction, ControlError> {
        self.human_decision_for_org(org_id, id, req)
    }

    async fn receipt(&self, org_id: &str, id: &str) -> Result<ActionReceipt, ControlError> {
        self.receipt_for_org(org_id, id)
    }

    async fn policies(&self, org_id: &str) -> Result<Vec<Policy>, ControlError> {
        Ok(self.policies_for_org(org_id))
    }

    async fn policy_detail(&self, org_id: &str, id: &str) -> Result<PolicyDetail, ControlError> {
        self.policy_detail_for_org(org_id, id)
    }

    async fn upsert_policy(&self, org_id: &str, policy: Policy) -> Result<Policy, ControlError> {
        self.upsert_policy_for_org(org_id, policy)
    }

    async fn agents(&self, org_id: &str) -> Result<Vec<AgentRecord>, ControlError> {
        Ok(self.agents_for_org(org_id))
    }

    async fn incidents(&self, org_id: &str) -> Result<Vec<IncidentRecord>, ControlError> {
        Ok(self.incidents_for_org(org_id))
    }

    async fn channels(&self, org_id: &str) -> Result<Vec<ChannelRecord>, ControlError> {
        Ok(self.channels_for_org(org_id))
    }

    async fn usage(&self, org_id: &str) -> Result<UsageReport, ControlError> {
        Ok(self.usage_report_for_org(org_id))
    }

    async fn list_api_keys(&self, org_id: &str) -> Result<Vec<ApiKeyView>, ControlError> {
        Ok(self.list_api_keys_inner(org_id))
    }

    async fn create_api_key(
        &self,
        org_id: &str,
        name: &str,
        role: &str,
        actor: &str,
    ) -> Result<CreatedApiKey, ControlError> {
        self.create_api_key_inner(org_id, name, role, actor)
    }

    async fn revoke_api_key(
        &self,
        org_id: &str,
        id: &str,
        actor: &str,
    ) -> Result<(), ControlError> {
        self.revoke_api_key_inner(org_id, id, actor)
    }

    async fn authenticate_api_key(
        &self,
        presented: &str,
    ) -> Result<Option<ApiPrincipal>, ControlError> {
        self.authenticate_api_key_inner(presented)
    }

    async fn record_audit(&self, entry: AuditEntry) -> Result<(), ControlError> {
        self.record_audit_inner(entry)
    }

    async fn purge_expired(
        &self,
        now: chrono::DateTime<chrono::Utc>,
        retention_override: Option<u64>,
        audit_days: u64,
        org: Option<&str>,
    ) -> Result<crate::retention::PurgeReport, ControlError> {
        self.purge_expired_inner(now, retention_override, audit_days, org)
    }

    async fn set_legal_hold(&self, org_id: &str, hold: bool) -> Result<bool, ControlError> {
        self.set_legal_hold_inner(org_id, hold)
    }

    async fn legal_hold(&self, org_id: &str) -> Result<bool, ControlError> {
        Ok(self.legal_hold_for(org_id))
    }

    async fn list_audit(
        &self,
        org_id: &str,
        filter: &AuditFilter,
    ) -> Result<Vec<AuditEvent>, ControlError> {
        Ok(self.list_audit_inner(org_id, filter))
    }

    fn public_keys(&self) -> Vec<PublicKeyInfo> {
        let state = self.inner.read().expect("store lock");
        let mut keys = state
            .keyring
            .as_ref()
            .map(|keyring| keyring.public_keys())
            .unwrap_or_default();
        if let Some(signer) = &state.signer {
            if !keys.iter().any(|key| key.key_id == signer.key_id) {
                keys.push(PublicKeyInfo {
                    key_id: signer.key_id.clone(),
                    public_hex: signer.public_hex(),
                });
            }
        }
        if let Some(issuer) = &state.issuer_key {
            let hex = hex::encode(issuer.to_bytes());
            if !keys.iter().any(|key| key.public_hex == hex) {
                keys.push(PublicKeyInfo {
                    key_id: "issuer".into(),
                    public_hex: hex,
                });
            }
        }
        keys
    }

    async fn rotate_signing_key(
        &self,
        key_id: Option<&str>,
    ) -> Result<PublicKeyInfo, ControlError> {
        self.rotate_signing_key_inner(key_id)
    }

    async fn plan(&self, org_id: &str) -> Result<String, ControlError> {
        let state = self.inner.read().expect("store lock");
        if org_id == state.org_id {
            Ok(state.plan_code.clone())
        } else {
            Ok("free".into())
        }
    }

    async fn subscription(&self, org_id: &str) -> Result<Subscription, ControlError> {
        let state = self.inner.read().expect("store lock");
        if org_id == state.org_id {
            Ok(state
                .subscription
                .clone()
                .unwrap_or_else(|| Subscription::free(Product::Aether, org_id)))
        } else {
            Ok(Subscription::free(Product::Aether, org_id))
        }
    }

    async fn set_subscription(
        &self,
        org_id: &str,
        subscription: Subscription,
    ) -> Result<(), ControlError> {
        let mut state = self.inner.write().expect("store lock");
        if org_id != state.org_id {
            return Err(ControlError::NotFound(format!("org {org_id}")));
        }
        state.plan_code = subscription.plan_code.clone();
        state.subscription = Some(subscription);
        Ok(())
    }

    async fn invoices(&self, org_id: &str) -> Result<Vec<BillingInvoice>, ControlError> {
        let state = self.inner.read().expect("store lock");
        let mut invoices: Vec<BillingInvoice> = state
            .invoices
            .iter()
            .filter(|invoice| invoice.org_id == org_id)
            .cloned()
            .collect();
        invoices.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        Ok(invoices)
    }

    async fn owner_email(&self, _org_id: &str) -> Result<Option<String>, ControlError> {
        Ok(std::env::var("CONTROL_BILLING_EMAIL")
            .ok()
            .filter(|value| !value.trim().is_empty()))
    }

    async fn list_subscriptions(&self) -> Result<Vec<Subscription>, ControlError> {
        let state = self.inner.read().expect("store lock");
        Ok(state.subscription.clone().into_iter().collect())
    }

    async fn record_acceptance(
        &self,
        org_id: &str,
        acceptance: crate::acceptance::Acceptance,
    ) -> Result<crate::acceptance::Acceptance, ControlError> {
        if acceptance.org_id != org_id {
            return Err(ControlError::Forbidden(
                "acceptance orgId does not match the caller's organisation".into(),
            ));
        }
        let mut state = self.inner.write().expect("store lock");
        state.acceptances.push(acceptance.clone());
        Ok(acceptance)
    }

    async fn acceptances(
        &self,
        org_id: &str,
    ) -> Result<Vec<crate::acceptance::Acceptance>, ControlError> {
        let state = self.inner.read().expect("store lock");
        Ok(state
            .acceptances
            .iter()
            .filter(|row| row.org_id == org_id)
            .cloned()
            .collect())
    }

    fn sign_bytes(&self, message: &[u8]) -> Option<(String, String)> {
        use base64::engine::general_purpose::STANDARD as BASE64;
        use base64::Engine as _;
        use ed25519_dalek::Signer as _;

        let signer = self.signer()?;
        let signature = BASE64.encode(signer.key().sign(message).to_bytes());
        Some((signer.key_id.clone(), signature))
    }

    fn verify_receipt(&self, receipt: &ActionReceipt) -> Vec<String> {
        receipt::verify_with_key(receipt, self.verifier().as_ref())
    }

    fn digest_ok(&self, receipt: &ActionReceipt) -> bool {
        receipt::verify(receipt)
    }

    fn verifying_key(&self) -> Option<VerifyingKey> {
        self.verifier()
    }
}

impl ControlStore {
    /// Override the HMAC pepper (tests, self-hosted deployments).
    pub fn with_key_pepper(mut self, pepper: impl Into<String>) -> Self {
        if let Ok(state) = self.inner.get_mut() {
            state.key_pepper = pepper.into();
        }
        self
    }

    pub fn list_api_keys_inner(&self, org_id: &str) -> Vec<ApiKeyView> {
        let state = self.inner.read().expect("store lock");
        state
            .api_keys
            .iter()
            .filter(|key| key.org_id == org_id)
            .map(stored_to_view)
            .collect()
    }

    pub fn create_api_key_inner(
        &self,
        org_id: &str,
        name: &str,
        role: &str,
        actor: &str,
    ) -> Result<CreatedApiKey, ControlError> {
        if name.trim().is_empty() {
            return Err(ControlError::Invalid("name is required".into()));
        }
        if !valid_role(role) {
            return Err(ControlError::Invalid(format!("invalid role '{role}'")));
        }
        let mut state = self.inner.write().expect("store lock");
        if !state.policies.is_empty() && org_id != state.org_id {
            return Err(ControlError::Forbidden(
                "cannot create a key for another organisation".into(),
            ));
        }
        let secret = keys::generate_secret();
        let now = receipt::now_rfc3339();
        let view = ApiKeyView {
            id: format!("key_{}", hex::encode(rand::random::<[u8; 8]>())),
            name: name.trim().to_string(),
            prefix: keys::key_prefix(&secret),
            role: role.to_string(),
            last_used_at: None,
            revoked_at: None,
            created_at: now.clone(),
        };
        let hash = keys::hash_secret(&state.key_pepper, &secret);
        state.api_keys.insert(
            0,
            StoredApiKey {
                id: view.id.clone(),
                org_id: org_id.to_string(),
                name: view.name.clone(),
                prefix: view.prefix.clone(),
                hash,
                role: view.role.clone(),
                last_used_at: None,
                revoked_at: None,
                created_at: now,
            },
        );
        push_audit(
            &mut state,
            AuditEntry {
                org_id: org_id.to_string(),
                actor: actor.to_string(),
                entity_type: "api_key".into(),
                entity_id: view.id.clone(),
                action: "created".into(),
                payload: serde_json::json!({
                    "name": view.name,
                    "prefix": view.prefix,
                    "role": view.role,
                }),
            },
        );
        Ok(CreatedApiKey {
            api_key: view,
            secret,
        })
    }

    pub fn revoke_api_key_inner(
        &self,
        org_id: &str,
        id: &str,
        actor: &str,
    ) -> Result<(), ControlError> {
        let mut state = self.inner.write().expect("store lock");
        let key = state
            .api_keys
            .iter_mut()
            .find(|key| key.org_id == org_id && key.id == id)
            .ok_or_else(|| ControlError::NotFound(id.to_string()))?;
        key.revoked_at = Some(receipt::now_rfc3339());
        let name = key.name.clone();
        push_audit(
            &mut state,
            AuditEntry {
                org_id: org_id.to_string(),
                actor: actor.to_string(),
                entity_type: "api_key".into(),
                entity_id: id.to_string(),
                action: "revoked".into(),
                payload: serde_json::json!({ "name": name }),
            },
        );
        Ok(())
    }
}

impl ControlStore {
    pub fn authenticate_api_key_inner(
        &self,
        presented: &str,
    ) -> Result<Option<ApiPrincipal>, ControlError> {
        if presented.is_empty() {
            return Ok(None);
        }
        let mut state = self.inner.write().expect("store lock");
        let hash = keys::hash_secret(&state.key_pepper, presented);
        // Compare against every active key: no early exit, no timing signal.
        let mut found: Option<usize> = None;
        for (index, key) in state.api_keys.iter().enumerate() {
            if key.revoked_at.is_some() {
                continue;
            }
            if keys::constant_time_eq(&hash, &key.hash) {
                found = Some(index);
            }
        }
        let Some(index) = found else {
            return Ok(None);
        };
        state.api_keys[index].last_used_at = Some(receipt::now_rfc3339());
        let key = &state.api_keys[index];
        Ok(Some(ApiPrincipal {
            org_id: key.org_id.clone(),
            role: key.role.clone(),
            key_id: key.id.clone(),
        }))
    }

    /// Retention sweep для in-memory store (одна организация `state.org_id`).
    ///
    /// Чеки и журнал хранятся внутри действий, поэтому удаление старого
    /// действия удаляет и их. `usage_events` фильтруются по времени;
    /// `audit_events` — по `audit_days`; согласования в памяти не имеют
    /// времени и не очищаются. Legal hold пропускает организацию целиком.
    pub fn purge_expired_inner(
        &self,
        now: chrono::DateTime<chrono::Utc>,
        retention_override: Option<u64>,
        audit_days: u64,
        org: Option<&str>,
    ) -> Result<crate::retention::PurgeReport, ControlError> {
        let mut state = self.inner.write().expect("store lock");
        let org_id = state.org_id.clone();
        if org.is_some_and(|scope| scope != org_id) {
            return Ok(crate::retention::PurgeReport {
                ran_at: now.to_rfc3339(),
                audit_retention_days: audit_days,
                organizations: Vec::new(),
                total_deleted: 0,
            });
        }
        let plan_code = state.plan_code.clone();
        let effective = crate::retention::effective_retention_days(&plan_code, retention_override);
        let mut entry = crate::retention::OrgPurge {
            org_id: org_id.clone(),
            plan_code,
            retention_days: effective.unwrap_or(0),
            legal_hold: state.legal_hold,
            ..Default::default()
        };
        if state.legal_hold {
            return Ok(crate::retention::PurgeReport {
                ran_at: now.to_rfc3339(),
                audit_retention_days: audit_days,
                organizations: vec![entry],
                total_deleted: 0,
            });
        }
        if let Some(days) = effective {
            let cutoff = crate::retention::cutoff(now, days);
            let older =
                |value: &str| crate::retention::parse_at(value).is_some_and(|at| at < cutoff);
            let before = state.actions.len();
            state.actions.retain(|action| !older(&action.created_at));
            entry.deleted_actions = (before - state.actions.len()) as u64;
            let before = state.usage_events.len();
            state
                .usage_events
                .retain(|event| !older(&event.occurred_at));
            entry.deleted_usage = (before - state.usage_events.len()) as u64;
        }
        let audit_cutoff = crate::retention::cutoff(now, audit_days);
        let before = state.audit.len();
        state.audit.retain(|event| {
            crate::retention::parse_at(&event.at).is_none_or(|at| at >= audit_cutoff)
        });
        entry.deleted_audit = (before - state.audit.len()) as u64;
        let deleted = entry.deleted();
        if deleted > 0 {
            state.next_audit_id += 1;
            let audit_id = state.next_audit_id;
            state.audit.push(AuditEvent {
                id: audit_id,
                org_id: org_id.clone(),
                actor: "system:retention".into(),
                entity_type: "org".into(),
                entity_id: org_id,
                action: "retention.purged".into(),
                payload: serde_json::json!({
                    "deleted": deleted,
                    "actions": entry.deleted_actions,
                    "journal": entry.deleted_journal,
                    "receipts": entry.deleted_receipts,
                    "usage": entry.deleted_usage,
                    "audit": entry.deleted_audit,
                    "retentionDays": effective,
                    "auditRetentionDays": audit_days,
                }),
                at: now.to_rfc3339(),
            });
        }
        Ok(crate::retention::PurgeReport {
            ran_at: now.to_rfc3339(),
            audit_retention_days: audit_days,
            organizations: vec![entry],
            total_deleted: deleted,
        })
    }

    pub fn set_legal_hold_inner(&self, org_id: &str, hold: bool) -> Result<bool, ControlError> {
        let mut state = self.inner.write().expect("store lock");
        if state.org_id != org_id {
            return Err(ControlError::NotFound(org_id.to_string()));
        }
        state.legal_hold = hold;
        Ok(state.legal_hold)
    }

    pub fn legal_hold_for(&self, org_id: &str) -> bool {
        let state = self.inner.read().expect("store lock");
        state.org_id == org_id && state.legal_hold
    }

    pub fn record_audit_inner(&self, entry: AuditEntry) -> Result<(), ControlError> {
        let mut state = self.inner.write().expect("store lock");
        push_audit(&mut state, entry);
        Ok(())
    }

    pub fn list_audit_inner(&self, org_id: &str, filter: &AuditFilter) -> Vec<AuditEvent> {
        let state = self.inner.read().expect("store lock");
        let cursor = filter
            .cursor
            .as_deref()
            .and_then(|value| value.parse::<i64>().ok());
        state
            .audit
            .iter()
            .rev()
            .filter(|event| event.org_id == org_id)
            .filter(|event| {
                filter
                    .entity_type
                    .as_deref()
                    .is_none_or(|kind| event.entity_type == kind)
            })
            .filter(|event| cursor.is_none_or(|cursor| event.id < cursor))
            .take(filter.limit())
            .cloned()
            .collect()
    }
}

fn stored_to_view(key: &StoredApiKey) -> ApiKeyView {
    ApiKeyView {
        id: key.id.clone(),
        name: key.name.clone(),
        prefix: key.prefix.clone(),
        role: key.role.clone(),
        last_used_at: key.last_used_at.clone(),
        revoked_at: key.revoked_at.clone(),
        created_at: key.created_at.clone(),
    }
}

fn push_audit(state: &mut ControlState, entry: AuditEntry) -> AuditEvent {
    state.next_audit_id += 1;
    let event = AuditEvent {
        id: state.next_audit_id,
        org_id: entry.org_id,
        actor: entry.actor,
        entity_type: entry.entity_type,
        entity_id: entry.entity_id,
        action: entry.action,
        payload: entry.payload,
        at: receipt::now_rfc3339(),
    };
    state.audit.push(event.clone());
    event
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A key burned by an executed action can never execute a second action;
    /// the 409 names the original (TZ §5.3).
    #[test]
    fn execute_conflict_names_the_original_action() {
        let store = ControlStore::demo();
        {
            let mut state = store.inner.write().expect("store lock");
            let original = state
                .actions
                .iter()
                .find(|a| a.id == "act-1042")
                .expect("seeded executed action")
                .clone();
            let mut duplicate = original;
            duplicate.id = "act-9999".into();
            duplicate.status = ActionStatus::Approved;
            duplicate.journal.clear();
            state.actions.push(duplicate);
        }

        let error = store
            .execute_for_org("org_acme", "act-9999")
            .expect_err("the key is burned");
        match error {
            ControlError::Conflict {
                original_action_id, ..
            } => assert_eq!(original_action_id.as_deref(), Some("act-1042")),
            other => panic!("expected conflict, got {other:?}"),
        }
    }

    #[test]
    fn execute_writes_metering_and_one_receipt() {
        let store = ControlStore::demo();
        let before = store.usage_report_for_org("org_acme").executed;
        let created = store
            .create_action_for_org(
                "org_acme",
                CreateActionRequest {
                    agent: "refund-agent".into(),
                    workflow: "Refunds & credits".into(),
                    action: "issue_credit".into(),
                    target: "order-meter-1".into(),
                    amount_cents: 42_000,
                    effect: Effect::Irreversible,
                    basis: vec!["ticket:TCK-1".into()],
                    idempotency_key: "key-meter-1".into(),
                    route: None,
                    task_id: None,
                    policy_id: None,
                    org_id: None,
                },
            )
            .expect("created")
            .into_action();
        assert_eq!(created.status, ActionStatus::Approved);

        let executed = store
            .execute_for_org("org_acme", &created.id)
            .expect("executed");
        assert_eq!(executed.action.status, ActionStatus::Executed);
        assert!(store.receipt_for_org("org_acme", &created.id).is_ok());

        let second = store
            .execute_for_org("org_acme", &created.id)
            .expect_err("second execution");
        assert!(matches!(second, ControlError::NotExecutable(_)));

        let report = store.usage_report_for_org("org_acme");
        assert_eq!(report.executed, before + 1);
        assert_eq!(report.quota.used, before + 1);
    }

    #[test]
    fn demo_usage_matches_the_cabinet_kpis() {
        let store = ControlStore::demo();
        let report = store.usage_report_for_org("org_acme");
        assert_eq!(report.executed, 120);
        assert_eq!(report.blocked, 18);
        assert_eq!(report.duplicated, 7);
        assert_eq!(report.escalated, 4);
    }
}
