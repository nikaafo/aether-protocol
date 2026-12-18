//! Durable, multi-tenant Postgres store (feature `postgres`).
//!
//! Every request runs in a transaction that first executes
//! `select set_config('app.org_id', $1, true)`, so RLS policies see the tenant.
//! Application queries also carry an explicit `org_id` predicate: RLS is the
//! second line of defence, not the only one.
//!
//! The single most important transaction is [`PgStore::execute`]:
//!
//! ```text
//! BEGIN
//!   INSERT INTO idempotency_keys ... ON CONFLICT DO NOTHING RETURNING action_id
//!   -> 0 rows: the key is burned; return 409 + originalActionId
//!   UPDATE actions SET status='executed' WHERE status IN ('approved','recovered')
//!   INSERT INTO action_journal (terminal 'executed')
//!   INSERT INTO receipts (...)
//!   INSERT INTO usage_events (kind='executed')
//! COMMIT
//! ```
//!
//! A crash before `COMMIT` leaves nothing behind; a crash after it leaves
//! exactly one executed action and one burned key.

use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use chrono::{DateTime, NaiveDate, Utc};
use ed25519_dalek::VerifyingKey;
use saas_core::{Product, Subscription, SubscriptionStatus};
use sqlx::postgres::{PgPool, PgPoolOptions, PgRow, Postgres};
use sqlx::{QueryBuilder, Row, Transaction};

use crate::engine;
use crate::keyring::Keyring;
use crate::model::*;
use crate::receipt::{self, ReceiptSigner};
use crate::store::{ActionStore, ControlError};

pub struct PgStore {
    pool: PgPool,
    signer: RwLock<Option<ReceiptSigner>>,
    keyring: Option<Arc<Keyring>>,
    issuer_key: Option<VerifyingKey>,
    key_pepper: String,
    public_keys_cache: RwLock<Vec<PublicKeyInfo>>,
}

impl PgStore {
    /// Connect, run migrations and return a store without receipt keys.
    pub async fn connect(database_url: &str) -> Result<Self, sqlx::Error> {
        let pool = PgPoolOptions::new()
            .max_connections(10)
            .connect(database_url)
            .await?;
        sqlx::migrate!().run(&pool).await?;
        let keys = load_signing_keys(&pool).await?;
        Ok(Self {
            pool,
            signer: RwLock::new(None),
            keyring: None,
            issuer_key: None,
            key_pepper: crate::keys::pepper_from_env(),
            public_keys_cache: RwLock::new(keys),
        })
    }

    /// Connect with an existing pool (tests, shared runtime).
    pub async fn from_pool(pool: PgPool) -> Result<Self, sqlx::Error> {
        sqlx::migrate!().run(&pool).await?;
        let keys = load_signing_keys(&pool).await?;
        Ok(Self {
            pool,
            signer: RwLock::new(None),
            keyring: None,
            issuer_key: None,
            key_pepper: crate::keys::pepper_from_env(),
            public_keys_cache: RwLock::new(keys),
        })
    }

    pub fn with_signer(self, signer: ReceiptSigner) -> Self {
        *self.signer.write().expect("signer lock") = Some(signer);
        self
    }

    /// Attach a keyring; its active key becomes the signer.
    pub fn with_keyring(mut self, keyring: Arc<Keyring>) -> Self {
        *self.signer.write().expect("signer lock") = Some(keyring.active().clone());
        self.keyring = Some(keyring);
        self
    }

    pub fn with_issuer_key(mut self, key: VerifyingKey) -> Self {
        self.issuer_key = Some(key);
        self
    }

    pub fn with_key_pepper(mut self, pepper: impl Into<String>) -> Self {
        self.key_pepper = pepper.into();
        self
    }

    fn configured_public_keys(&self) -> Vec<PublicKeyInfo> {
        let mut keys = self
            .keyring
            .as_ref()
            .map(|keyring| keyring.public_keys())
            .unwrap_or_default();
        if let Some(signer) = self.signer.read().ok().and_then(|s| s.clone()) {
            if !keys.iter().any(|key| key.key_id == signer.key_id) {
                keys.push(PublicKeyInfo {
                    key_id: signer.key_id.clone(),
                    public_hex: signer.public_hex(),
                });
            }
        }
        if let Some(issuer) = &self.issuer_key {
            let public_hex = hex::encode(issuer.to_bytes());
            if !keys.iter().any(|key| key.public_hex == public_hex) {
                keys.push(PublicKeyInfo {
                    key_id: "issuer".into(),
                    public_hex,
                });
            }
        }
        keys
    }

    /// Persist the configured public keys and refresh the JWKS cache.
    pub async fn register_public_keys(&self) -> Result<(), ControlError> {
        let keys = self.configured_public_keys();
        let mut tx = self.pool.begin().await.map_err(db)?;
        for key in &keys {
            sqlx::query(
                "insert into signing_keys (key_id, public_hex) values ($1,$2) \
                 on conflict (key_id) do update set public_hex = excluded.public_hex",
            )
            .bind(&key.key_id)
            .bind(&key.public_hex)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        }
        tx.commit().await.map_err(db)?;
        self.refresh_public_keys().await
    }

    async fn refresh_public_keys(&self) -> Result<(), ControlError> {
        let keys = load_signing_keys(&self.pool).await.map_err(db)?;
        if let Ok(mut cache) = self.public_keys_cache.write() {
            *cache = keys;
        }
        Ok(())
    }

    async fn rotate_signing_key_inner(
        &self,
        requested: Option<&str>,
    ) -> Result<PublicKeyInfo, ControlError> {
        let keyring = self
            .keyring
            .clone()
            .ok_or_else(|| ControlError::Invalid("no signing keyring configured".into()))?;
        let current = self
            .signer
            .read()
            .ok()
            .and_then(|signer| signer.clone())
            .map(|signer| signer.key_id)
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

        let mut tx = self.pool.begin().await.map_err(db)?;
        sqlx::query(
            "insert into signing_keys (key_id, public_hex) values ($1,$2) \
             on conflict (key_id) do update set public_hex = excluded.public_hex",
        )
        .bind(&info.key_id)
        .bind(&info.public_hex)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        if current != info.key_id {
            sqlx::query(
                "update signing_keys set retired_at = now() \
                 where key_id = $1 and retired_at is null",
            )
            .bind(&current)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        }
        tx.commit().await.map_err(db)?;

        *self.signer.write().expect("signer lock") = Some(selected);
        self.refresh_public_keys().await?;
        Ok(info)
    }

    /// Idempotently register an organisation. Used by onboarding and tests.
    pub async fn ensure_org(
        &self,
        org_id: &str,
        name: &str,
        slug: &str,
        plan_code: &str,
    ) -> Result<(), ControlError> {
        let mut tx = self.tenant_tx(org_id).await?;
        sqlx::query(
            "insert into orgs (id, name, slug, plan_code) values ($1,$2,$3,$4) \
             on conflict (id) do update set name = excluded.name, slug = excluded.slug",
        )
        .bind(org_id)
        .bind(name)
        .bind(slug)
        .bind(plan_code)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(())
    }

    /// Insert a policy only when the organisation has no policy with that id.
    /// Onboarding must not bump versions on every restart.
    pub async fn ensure_policy(
        &self,
        org_id: &str,
        policy: crate::model::Policy,
    ) -> Result<(), ControlError> {
        let mut tx = self.tenant_tx(org_id).await?;
        let existing: Option<String> =
            sqlx::query_scalar("select id from policies where org_id = $1 and id = $2")
                .bind(org_id)
                .bind(&policy.id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?;
        tx.commit().await.map_err(db)?;
        if existing.is_none() {
            self.upsert_policy(org_id, policy).await?;
        }
        Ok(())
    }
    /// still set `app.org_id` themselves for tenant-scoped reads.
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    async fn tenant_tx(&self, org_id: &str) -> Result<Transaction<'_, Postgres>, ControlError> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        sqlx::query("select set_config('app.org_id', $1, true)")
            .bind(org_id)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        Ok(tx)
    }
}

fn db(error: sqlx::Error) -> ControlError {
    ControlError::Internal(format!("postgres: {error}"))
}

fn parse_subscription_status(value: &str) -> SubscriptionStatus {
    match value {
        "trialing" => SubscriptionStatus::Trialing,
        "past_due" => SubscriptionStatus::PastDue,
        "canceled" => SubscriptionStatus::Canceled,
        "incomplete" => SubscriptionStatus::Incomplete,
        _ => SubscriptionStatus::Active,
    }
}

fn subscription_status_str(status: SubscriptionStatus) -> &'static str {
    match status {
        SubscriptionStatus::Active => "active",
        SubscriptionStatus::Trialing => "trialing",
        SubscriptionStatus::PastDue => "past_due",
        SubscriptionStatus::Canceled => "canceled",
        SubscriptionStatus::Incomplete => "incomplete",
    }
}

fn parse_time(value: &Option<String>) -> Option<DateTime<Utc>> {
    value
        .as_deref()
        .and_then(|raw| DateTime::parse_from_rfc3339(raw).ok())
        .map(|value| value.with_timezone(&Utc))
}

async fn load_signing_keys(pool: &PgPool) -> Result<Vec<PublicKeyInfo>, sqlx::Error> {
    let rows =
        sqlx::query("select key_id, public_hex from signing_keys order by created_at, key_id")
            .fetch_all(pool)
            .await?;
    rows.iter()
        .map(|row| {
            Ok(PublicKeyInfo {
                key_id: row.try_get("key_id")?,
                public_hex: row.try_get("public_hex")?,
            })
        })
        .collect()
}

impl PgStore {
    async fn load_journal(
        tx: &mut Transaction<'_, Postgres>,
        action_id: &str,
    ) -> Result<Vec<JournalEntry>, ControlError> {
        let rows = sqlx::query(
            "select agent, agent_index, attempt, status, reason, at \
             from action_journal where action_id = $1 order by id asc",
        )
        .bind(action_id)
        .fetch_all(&mut **tx)
        .await
        .map_err(db)?;
        rows.iter().map(journal_from_row).collect()
    }

    async fn load_action(
        tx: &mut Transaction<'_, Postgres>,
        org_id: &str,
        id: &str,
    ) -> Result<GovernedAction, ControlError> {
        let row = sqlx::query("select * from actions where id = $1 and org_id = $2")
            .bind(id)
            .bind(org_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(db)?
            .ok_or_else(|| ControlError::NotFound(id.to_string()))?;
        let mut action = action_from_row(&row)?;
        action.journal = Self::load_journal(tx, id).await?;
        Ok(action)
    }

    async fn load_policy(
        tx: &mut Transaction<'_, Postgres>,
        org_id: &str,
        action: &str,
        requested: Option<&str>,
    ) -> Result<Policy, ControlError> {
        if let Some(id) = requested {
            if let Some(row) = sqlx::query("select * from policies where org_id = $1 and id = $2")
                .bind(org_id)
                .bind(id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(db)?
            {
                return policy_from_row(&row);
            }
        }
        let default_id = match action {
            "issue_credit" => "refunds-limit-v3",
            "dispatch_technician" | "reschedule_visit" => "dispatch-guard-v2",
            "approve_payment" => "ap-approval-v5",
            _ => "irreversible-deny-v1",
        };
        if let Some(row) = sqlx::query("select * from policies where org_id = $1 and id = $2")
            .bind(org_id)
            .bind(default_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(db)?
        {
            return policy_from_row(&row);
        }
        if let Some(row) =
            sqlx::query("select * from policies where org_id = $1 order by updated_at desc limit 1")
                .bind(org_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(db)?
        {
            return policy_from_row(&row);
        }
        Err(ControlError::Invalid(format!(
            "no policy configured for organisation {org_id}"
        )))
    }

    async fn executed_keys(
        tx: &mut Transaction<'_, Postgres>,
        org_id: &str,
    ) -> Result<std::collections::HashMap<String, String>, ControlError> {
        let rows = sqlx::query(
            "select id, idempotency_key from actions \
             where org_id = $1 and status in ('executed','recovered')",
        )
        .bind(org_id)
        .fetch_all(&mut **tx)
        .await
        .map_err(db)?;
        let mut map = std::collections::HashMap::new();
        for row in rows {
            map.insert(
                row.try_get::<String, _>("idempotency_key").map_err(db)?,
                row.try_get::<String, _>("id").map_err(db)?,
            );
        }
        Ok(map)
    }

    async fn approved_keys(
        tx: &mut Transaction<'_, Postgres>,
        org_id: &str,
    ) -> Result<std::collections::HashMap<String, String>, ControlError> {
        let rows = sqlx::query(
            "select idempotency_key, approver from approvals \
             where org_id = $1 and decision = 'approved'",
        )
        .bind(org_id)
        .fetch_all(&mut **tx)
        .await
        .map_err(db)?;
        let mut map = std::collections::HashMap::new();
        for row in rows {
            map.insert(
                row.try_get::<String, _>("idempotency_key").map_err(db)?,
                row.try_get::<String, _>("approver").map_err(db)?,
            );
        }
        Ok(map)
    }
}

fn api_key_view_from_row(row: &PgRow) -> Result<ApiKeyView, ControlError> {
    let last_used: Option<chrono::DateTime<chrono::Utc>> =
        row.try_get("last_used_at").map_err(db)?;
    let revoked: Option<chrono::DateTime<chrono::Utc>> = row.try_get("revoked_at").map_err(db)?;
    let created: chrono::DateTime<chrono::Utc> = row.try_get("created_at").map_err(db)?;
    Ok(ApiKeyView {
        id: row.try_get("id").map_err(db)?,
        name: row.try_get("name").map_err(db)?,
        prefix: row.try_get("prefix").map_err(db)?,
        role: row.try_get("role").map_err(db)?,
        last_used_at: last_used.map(ts),
        revoked_at: revoked.map(ts),
        created_at: ts(created),
    })
}

fn audit_from_row(row: &PgRow) -> Result<AuditEvent, ControlError> {
    let at: chrono::DateTime<chrono::Utc> = row.try_get("at").map_err(db)?;
    Ok(AuditEvent {
        id: row.try_get("id").map_err(db)?,
        org_id: row.try_get("org_id").map_err(db)?,
        actor: row.try_get("actor").map_err(db)?,
        entity_type: row.try_get("entity_type").map_err(db)?,
        entity_id: row.try_get("entity_id").map_err(db)?,
        action: row.try_get("action").map_err(db)?,
        payload: row.try_get("payload").map_err(db)?,
        at: ts(at),
    })
}

async fn insert_audit(
    tx: &mut Transaction<'_, Postgres>,
    entry: &AuditEntry,
) -> Result<(), ControlError> {
    sqlx::query(
        "insert into audit_events (org_id, actor, entity_type, entity_id, action, payload) \
         values ($1,$2,$3,$4,$5,$6)",
    )
    .bind(&entry.org_id)
    .bind(&entry.actor)
    .bind(&entry.entity_type)
    .bind(&entry.entity_id)
    .bind(&entry.action)
    .bind(&entry.payload)
    .execute(&mut **tx)
    .await
    .map_err(db)?;
    Ok(())
}

fn internal(error: impl std::fmt::Display) -> ControlError {
    ControlError::Internal(error.to_string())
}

fn ts(value: chrono::DateTime<chrono::Utc>) -> String {
    value.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn count(value: i64) -> u64 {
    value.max(0) as u64
}

fn action_from_row(row: &PgRow) -> Result<GovernedAction, ControlError> {
    let route: Option<serde_json::Value> = row.try_get("route").map_err(db)?;
    let human: Option<serde_json::Value> = row.try_get("human_decision").map_err(db)?;
    let effect = row.try_get::<String, _>("effect").map_err(db)?;
    let verdict = row.try_get::<String, _>("verdict").map_err(db)?;
    let status = row.try_get::<String, _>("status").map_err(db)?;
    Ok(GovernedAction {
        id: row.try_get("id").map_err(db)?,
        org_id: row.try_get("org_id").map_err(db)?,
        task_id: count(row.try_get("task_id").map_err(db)?),
        agent: row.try_get("agent_id").map_err(db)?,
        workflow: row.try_get("workflow").map_err(db)?,
        action: row.try_get("action").map_err(db)?,
        target: row.try_get("target").map_err(db)?,
        amount_cents: count(row.try_get("amount_cents").map_err(db)?),
        effect: Effect::parse(&effect)
            .ok_or_else(|| internal(format!("unknown effect '{effect}'")))?,
        basis: row.try_get("basis").map_err(db)?,
        idempotency_key: row.try_get("idempotency_key").map_err(db)?,
        route: route
            .map(serde_json::from_value)
            .transpose()
            .map_err(internal)?,
        route_rule: row.try_get("route_rule").map_err(db)?,
        policy_id: row.try_get("policy_id").map_err(db)?,
        policy_version: row.try_get("policy_version").map_err(db)?,
        verdict: Verdict::parse(&verdict)
            .ok_or_else(|| internal(format!("unknown verdict '{verdict}'")))?,
        rule: row.try_get("rule").map_err(db)?,
        status: ActionStatus::parse(&status)
            .ok_or_else(|| internal(format!("unknown action status '{status}'")))?,
        risk: row.try_get("risk").map_err(db)?,
        created_at: ts(row.try_get("created_at").map_err(db)?),
        journal: Vec::new(),
        proof: row.try_get("proof").map_err(db)?,
        human_decision: human
            .map(serde_json::from_value)
            .transpose()
            .map_err(internal)?,
    })
}

fn journal_from_row(row: &PgRow) -> Result<JournalEntry, ControlError> {
    let status = row.try_get::<String, _>("status").map_err(db)?;
    Ok(JournalEntry {
        at: ts(row.try_get("at").map_err(db)?),
        agent: row.try_get("agent").map_err(db)?,
        agent_index: row
            .try_get::<i32, _>("agent_index")
            .map_err(db)?
            .clamp(0, 255) as u8,
        attempt: row.try_get::<i32, _>("attempt").map_err(db)?.max(0) as u32,
        status: JournalStatus::parse(&status)
            .ok_or_else(|| internal(format!("unknown journal status '{status}'")))?,
        reason: row.try_get("reason").map_err(db)?,
    })
}

fn policy_from_row(row: &PgRow) -> Result<Policy, ControlError> {
    let mode = row.try_get::<String, _>("mode").map_err(db)?;
    let updated: chrono::DateTime<chrono::Utc> = row.try_get("updated_at").map_err(db)?;
    Ok(Policy {
        id: row.try_get("id").map_err(db)?,
        name: row.try_get("name").map_err(db)?,
        scope: row.try_get("scope").map_err(db)?,
        version: row.try_get("version").map_err(db)?,
        mode: PolicyMode::parse(&mode)
            .ok_or_else(|| internal(format!("unknown policy mode '{mode}'")))?,
        owner: row.try_get("owner").map_err(db)?,
        allowed_actions: row.try_get("allowed_actions").map_err(db)?,
        allowed_models: row.try_get("allowed_models").map_err(db)?,
        max_cost_1m_tokens_cents: count(row.try_get("max_cost_1m_tokens_cents").map_err(db)?),
        max_latency_budget_ms: count(row.try_get("max_latency_budget_ms").map_err(db)?),
        require_route: row.try_get("require_route").map_err(db)?,
        auto_approve_limit_cents: count(row.try_get("auto_approve_limit_cents").map_err(db)?),
        hard_cap_cents: count(row.try_get("hard_cap_cents").map_err(db)?),
        forbid_irreversible: row.try_get("forbid_irreversible").map_err(db)?,
        forbid_duplicates: row.try_get("forbid_duplicates").map_err(db)?,
        rules: row.try_get("rules").map_err(db)?,
        connector_url: row
            .try_get::<String, _>("connector_url")
            .unwrap_or_default(),
        updated_at: updated.format("%Y-%m-%d").to_string(),
    })
}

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

fn new_action_id() -> String {
    format!("act_{}", hex::encode(rand::random::<[u8; 8]>()))
}

fn same_intent(existing: &GovernedAction, req: &CreateActionRequest) -> bool {
    existing.agent == req.agent
        && existing.action == req.action
        && existing.target == req.target
        && existing.amount_cents == req.amount_cents
        && existing.effect == req.effect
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

#[async_trait]
impl ActionStore for PgStore {
    fn default_org_id(&self) -> Option<String> {
        None
    }

    async fn list_actions(
        &self,
        org_id: &str,
        filter: &ActionFilter,
    ) -> Result<Vec<GovernedAction>, ControlError> {
        let mut tx = self.tenant_tx(org_id).await?;
        let mut qb = QueryBuilder::<Postgres>::new("select * from actions where org_id = ");
        qb.push_bind(org_id.to_string());
        if let Some(status) = filter
            .status
            .as_deref()
            .filter(|s| !s.is_empty() && *s != "all")
        {
            qb.push(" and status = ").push_bind(status.to_string());
        }
        if let Some(verdict) = filter.verdict.as_deref().filter(|s| !s.is_empty()) {
            qb.push(" and verdict = ").push_bind(verdict.to_string());
        }
        if let Some(agent) = filter.agent.as_deref().filter(|s| !s.is_empty()) {
            qb.push(" and agent_id = ").push_bind(agent.to_string());
        }
        if let Some(q) = filter.q.as_deref().filter(|s| !s.is_empty()) {
            qb.push(" and target ilike ").push_bind(format!("%{q}%"));
        }
        if let Some(from) = filter
            .from
            .as_deref()
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        {
            qb.push(" and created_at >= ")
                .push_bind(from.with_timezone(&chrono::Utc));
        }
        if let Some(to) = filter
            .to
            .as_deref()
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        {
            qb.push(" and created_at <= ")
                .push_bind(to.with_timezone(&chrono::Utc));
        }
        if let Some(cursor) = filter.cursor.as_deref().filter(|s| !s.is_empty()) {
            qb.push(" and (created_at, id) < (select created_at, id from actions where org_id = ")
                .push_bind(org_id.to_string())
                .push(" and id = ")
                .push_bind(cursor.to_string())
                .push(")");
        }
        qb.push(" order by created_at desc, id desc limit ")
            .push_bind(filter.limit() as i64);
        let rows = qb.build().fetch_all(&mut *tx).await.map_err(db)?;
        tx.commit().await.map_err(db)?;
        rows.iter().map(action_from_row).collect()
    }

    async fn get_action(&self, org_id: &str, id: &str) -> Result<GovernedAction, ControlError> {
        let mut tx = self.tenant_tx(org_id).await?;
        let action = Self::load_action(&mut tx, org_id, id).await?;
        tx.commit().await.map_err(db)?;
        Ok(action)
    }

    async fn create_action(
        &self,
        org_id: &str,
        req: CreateActionRequest,
    ) -> Result<CreateOutcome, ControlError> {
        if req.idempotency_key.trim().is_empty() {
            return Err(ControlError::Invalid("idempotencyKey is required".into()));
        }
        let mut tx = self.tenant_tx(org_id).await?;

        // Replay: the same key and the same intent returns the original action.
        if let Some(row) = sqlx::query(
            "select * from actions where org_id = $1 and idempotency_key = $2 \
             order by (status in ('executed','recovered')) desc, created_at asc, id asc limit 1",
        )
        .bind(org_id)
        .bind(&req.idempotency_key)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?
        {
            let mut existing = action_from_row(&row)?;
            if same_intent(&existing, &req) {
                existing.journal = Self::load_journal(&mut tx, &existing.id).await?;
                tx.commit().await.map_err(db)?;
                return Ok(CreateOutcome::Replayed(existing));
            }
            // Reusing a key for a different intent is a client bug, not a new
            // action: one key means one intent, forever.
            return Err(ControlError::conflict_with_original(
                format!(
                    "idempotency key {} was already used for a different intent",
                    req.idempotency_key
                ),
                existing.id,
            ));
        }

        let policy =
            Self::load_policy(&mut tx, org_id, &req.action, req.policy_id.as_deref()).await?;
        let executed = Self::executed_keys(&mut tx, org_id).await?;
        let approved = Self::approved_keys(&mut tx, org_id).await?;
        let decision = engine::evaluate(&policy, &intent_of(&req), &executed, &approved);

        let id = new_action_id();
        let created_at = chrono::Utc::now();
        let mut action = GovernedAction {
            id: id.clone(),
            org_id: org_id.to_string(),
            task_id: req.task_id.unwrap_or(0),
            agent: req.agent,
            workflow: req.workflow,
            action: req.action,
            target: req.target,
            amount_cents: req.amount_cents,
            effect: req.effect,
            basis: req.basis,
            idempotency_key: req.idempotency_key,
            route: req.route,
            route_rule: None,
            policy_id: policy.id.clone(),
            policy_version: policy.version.clone(),
            verdict: decision.verdict,
            rule: decision.rule.clone(),
            status: ActionStatus::Blocked,
            risk: String::new(),
            created_at: ts(created_at),
            journal: Vec::new(),
            proof: None,
            human_decision: None,
        };
        action.apply_decision(&decision);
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
            at: ts(created_at),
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

        let route = action
            .route
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .map_err(internal)?;
        sqlx::query(
            "insert into actions (\
                id, org_id, task_id, agent_id, workflow, policy_id, policy_version, \
                action, target, amount_cents, effect, basis, idempotency_key, route, \
                route_rule, verdict, rule, status, risk, created_at\
             ) values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)",
        )
        .bind(&action.id)
        .bind(&action.org_id)
        .bind(action.task_id as i64)
        .bind(&action.agent)
        .bind(&action.workflow)
        .bind(&action.policy_id)
        .bind(&action.policy_version)
        .bind(&action.action)
        .bind(&action.target)
        .bind(action.amount_cents as i64)
        .bind(action.effect.as_str())
        .bind(&action.basis)
        .bind(&action.idempotency_key)
        .bind(route)
        .bind(&action.route_rule)
        .bind(action.verdict.as_str())
        .bind(&action.rule)
        .bind(action.status.as_str())
        .bind(&action.risk)
        .bind(created_at)
        .execute(&mut *tx)
        .await
        .map_err(db)?;

        let entry = &action.journal[0];
        sqlx::query(
            "insert into action_journal (action_id, agent, agent_index, attempt, status, reason, at) \
             values ($1,$2,$3,$4,$5,$6,$7)",
        )
        .bind(&action.id)
        .bind(&entry.agent)
        .bind(entry.agent_index as i32)
        .bind(entry.attempt as i32)
        .bind(entry.status.as_str())
        .bind(&entry.reason)
        .bind(created_at)
        .execute(&mut *tx)
        .await
        .map_err(db)?;

        let kind = match decision.verdict {
            Verdict::Escalate => Some(UsageKind::Escalated),
            Verdict::Deny if decision.rule.contains("duplicate") => Some(UsageKind::Duplicated),
            Verdict::Deny => Some(UsageKind::Blocked),
            Verdict::Allow => None,
        };
        if let Some(kind) = kind {
            sqlx::query(
                "insert into usage_events (org_id, action_id, kind, amount_cents, latency_ms, occurred_at) \
                 values ($1,$2,$3,$4,$5,$6)",
            )
            .bind(org_id)
            .bind(&action.id)
            .bind(kind.as_str())
            .bind(action.amount_cents as i64)
            .bind(decision.latency_ms as i64)
            .bind(created_at)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        }

        tx.commit().await.map_err(db)?;
        Ok(CreateOutcome::Created(action))
    }

    async fn evaluate(
        &self,
        org_id: &str,
        req: &CreateActionRequest,
    ) -> Result<Decision, ControlError> {
        let mut tx = self.tenant_tx(org_id).await?;
        let policy =
            Self::load_policy(&mut tx, org_id, &req.action, req.policy_id.as_deref()).await?;
        let executed = Self::executed_keys(&mut tx, org_id).await?;
        let approved = Self::approved_keys(&mut tx, org_id).await?;
        let decision = engine::evaluate(&policy, &intent_of(req), &executed, &approved);
        tx.commit().await.map_err(db)?;
        Ok(decision)
    }

    async fn append_journal(
        &self,
        org_id: &str,
        id: &str,
        req: JournalRequest,
    ) -> Result<GovernedAction, ControlError> {
        let mut tx = self.tenant_tx(org_id).await?;
        let exists: Option<String> =
            sqlx::query_scalar("select id from actions where id = $1 and org_id = $2")
                .bind(id)
                .bind(org_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?;
        if exists.is_none() {
            return Err(ControlError::NotFound(id.to_string()));
        }
        sqlx::query(
            "insert into action_journal (action_id, agent, agent_index, attempt, status, reason) \
             values ($1,$2,$3,$4,$5,$6)",
        )
        .bind(id)
        .bind(&req.agent)
        .bind(req.agent_index as i32)
        .bind(req.attempt as i32)
        .bind(req.status.as_str())
        .bind(&req.reason)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        let action = Self::load_action(&mut tx, org_id, id).await?;
        tx.commit().await.map_err(db)?;
        Ok(action)
    }

    async fn execute(&self, org_id: &str, id: &str) -> Result<ExecutedAction, ControlError> {
        let mut tx = self.tenant_tx(org_id).await?;

        let row = sqlx::query(
            "select status, idempotency_key from actions where id = $1 and org_id = $2",
        )
        .bind(id)
        .bind(org_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?
        .ok_or_else(|| ControlError::NotFound(id.to_string()))?;
        let status_text: String = row.try_get("status").map_err(db)?;
        let status = ActionStatus::parse(&status_text)
            .ok_or_else(|| internal(format!("unknown action status '{status_text}'")))?;
        if !matches!(status, ActionStatus::Approved | ActionStatus::Recovered) {
            return Err(ControlError::NotExecutable(status));
        }
        let key: String = row.try_get("idempotency_key").map_err(db)?;

        // Quota is enforced on execution, not on allow (TZ invariant 5).
        let plan: Option<String> = sqlx::query_scalar("select plan_code from orgs where id = $1")
            .bind(org_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?;
        let plan = plan.unwrap_or_else(|| "free".into());
        let limit = plan_action_limit(&plan);
        // A finite plan needs a serialisation point: without it two executions
        // at N-1 could both pass the quota check and bill N+1.
        if limit != u64::MAX {
            sqlx::query("select pg_advisory_xact_lock(hashtext($1)::bigint)")
                .bind(org_id)
                .execute(&mut *tx)
                .await
                .map_err(db)?;
        }
        let used: i64 = sqlx::query_scalar(
            "select count(*) from usage_events \
             where org_id = $1 and kind = 'executed' and occurred_at >= date_trunc('month', now())",
        )
        .bind(org_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        if used as u64 >= limit {
            return Err(ControlError::QuotaExceeded(format!(
                "plan '{plan}' allows {limit} executed actions per month; hard stop reached"
            )));
        }

        // The burn. This single statement is the durable guarantee.
        let burned: Option<String> = sqlx::query_scalar(
            "insert into idempotency_keys (org_id, key, action_id) values ($1,$2,$3) \
             on conflict (org_id, key) do nothing returning action_id",
        )
        .bind(org_id)
        .bind(&key)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        if burned.is_none() {
            let original: Option<String> = sqlx::query_scalar(
                "select action_id from idempotency_keys where org_id = $1 and key = $2",
            )
            .bind(org_id)
            .bind(&key)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?;
            let mut error = ControlError::conflict(format!("idempotency key {key} already burned"));
            if let ControlError::Conflict {
                original_action_id, ..
            } = &mut error
            {
                *original_action_id = original;
            }
            return Err(error);
        }

        let updated = sqlx::query(
            "update actions set status = 'executed', executed_at = now() \
             where id = $1 and org_id = $2 and status in ('approved','recovered')",
        )
        .bind(id)
        .bind(org_id)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        if updated.rows_affected() == 0 {
            return Err(ControlError::NotExecutable(status));
        }

        let attempt: i64 =
            sqlx::query_scalar("select count(*) from action_journal where action_id = $1")
                .bind(id)
                .fetch_one(&mut *tx)
                .await
                .map_err(db)?;
        sqlx::query(
            "insert into action_journal (action_id, agent, agent_index, attempt, status, reason) \
             values ($1,'execution',2,$2,'executed','action executed by control plane')",
        )
        .bind(id)
        .bind((attempt + 1) as i32)
        .execute(&mut *tx)
        .await
        .map_err(db)?;

        let action = Self::load_action(&mut tx, org_id, id).await?;
        let mut receipt = receipt::build(&action);
        let hash = receipt::seal(&mut receipt);
        if let Some(signer) = self.signer.read().ok().and_then(|signer| signer.clone()) {
            receipt::sign(&mut receipt, signer.key(), &signer.key_id);
        }
        let receipt_id = format!("rcpt_{}", action.id);
        let payload = serde_json::to_value(&receipt).map_err(internal)?;
        let signature = receipt.signature.as_ref().map(|s| s.value.clone());
        let key_id = receipt.signature.as_ref().map(|s| s.key_id.clone());
        sqlx::query(
            "insert into receipts (id, org_id, action_id, spec, payload, digest, signature, key_id) \
             values ($1,$2,$3,$4,$5,$6,$7,$8) \
             on conflict (org_id, action_id) do nothing",
        )
        .bind(&receipt_id)
        .bind(org_id)
        .bind(&action.id)
        .bind(receipt::SPEC)
        .bind(payload)
        .bind(&hash)
        .bind(signature)
        .bind(key_id)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        sqlx::query("update actions set proof = $3 where id = $1 and org_id = $2")
            .bind(id)
            .bind(org_id)
            .bind(&hash)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        sqlx::query(
            "insert into usage_events (org_id, action_id, kind, amount_cents, latency_ms) \
             values ($1,$2,'executed',$3,0)",
        )
        .bind(org_id)
        .bind(id)
        .bind(action.amount_cents as i64)
        .execute(&mut *tx)
        .await
        .map_err(db)?;

        tx.commit().await.map_err(db)?;
        Ok(ExecutedAction {
            action,
            receipt_id,
            digest: hash,
        })
    }

    async fn human_decision(
        &self,
        org_id: &str,
        id: &str,
        req: HumanDecisionRequest,
    ) -> Result<GovernedAction, ControlError> {
        let mut tx = self.tenant_tx(org_id).await?;
        let row = sqlx::query(
            "select status, idempotency_key, amount_cents from actions \
             where id = $1 and org_id = $2 for update",
        )
        .bind(id)
        .bind(org_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?
        .ok_or_else(|| ControlError::NotFound(id.to_string()))?;
        let status_text: String = row.try_get("status").map_err(db)?;
        let status = ActionStatus::parse(&status_text)
            .ok_or_else(|| internal(format!("unknown action status '{status_text}'")))?;
        if !matches!(status, ActionStatus::Pending) {
            return Err(ControlError::NotPending);
        }
        let key: String = row.try_get("idempotency_key").map_err(db)?;
        let amount: i64 = row.try_get("amount_cents").map_err(db)?;
        let approved = req.decision.eq_ignore_ascii_case("approved");
        let decision = if approved { "approved" } else { "rejected" };
        let at = chrono::Utc::now();
        let human = HumanDecision {
            by: req.by.clone(),
            at: ts(at),
            decision: decision.into(),
            note: req.note.clone(),
        };
        let human_json = serde_json::to_value(&human).map_err(internal)?;
        let new_status = if approved {
            ActionStatus::Approved
        } else {
            ActionStatus::Blocked
        };
        sqlx::query(
            "update actions set status = $3, human_decision = $4 where id = $1 and org_id = $2",
        )
        .bind(id)
        .bind(org_id)
        .bind(new_status.as_str())
        .bind(human_json)
        .execute(&mut *tx)
        .await
        .map_err(db)?;

        let attempt: i64 =
            sqlx::query_scalar("select count(*) from action_journal where action_id = $1")
                .bind(id)
                .fetch_one(&mut *tx)
                .await
                .map_err(db)?;
        let (journal_status, reason) = if approved {
            (
                JournalStatus::Escalated,
                "human approved the escalated action",
            )
        } else {
            (JournalStatus::Denied, "human rejected the escalated action")
        };
        sqlx::query(
            "insert into action_journal (action_id, agent, agent_index, attempt, status, reason) \
             values ($1,'origin',0,$2,$3,$4)",
        )
        .bind(id)
        .bind((attempt + 1) as i32)
        .bind(journal_status.as_str())
        .bind(reason)
        .execute(&mut *tx)
        .await
        .map_err(db)?;

        if approved {
            sqlx::query(
                "insert into approvals (org_id, idempotency_key, approver, decision, reason, at) \
                 values ($1,$2,$3,'approved',$4,$5) \
                 on conflict (org_id, idempotency_key) do update \
                 set approver = excluded.approver, decision = excluded.decision, \
                     reason = excluded.reason, at = excluded.at",
            )
            .bind(org_id)
            .bind(&key)
            .bind(&req.by)
            .bind(&req.note)
            .bind(at)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            sqlx::query(
                "insert into usage_events (org_id, action_id, kind, amount_cents, latency_ms) \
                 values ($1,$2,'approved',$3,0)",
            )
            .bind(org_id)
            .bind(id)
            .bind(amount)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        }

        let action = Self::load_action(&mut tx, org_id, id).await?;
        tx.commit().await.map_err(db)?;
        Ok(action)
    }

    async fn receipt(&self, org_id: &str, id: &str) -> Result<ActionReceipt, ControlError> {
        let mut tx = self.tenant_tx(org_id).await?;
        let payload: Option<serde_json::Value> =
            sqlx::query_scalar("select payload from receipts where org_id = $1 and action_id = $2")
                .bind(org_id)
                .bind(id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?;
        let status: Option<String> =
            sqlx::query_scalar("select status from actions where org_id = $1 and id = $2")
                .bind(org_id)
                .bind(id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?;
        let status = status.ok_or_else(|| ControlError::NotFound(id.to_string()))?;
        let status = ActionStatus::parse(&status)
            .ok_or_else(|| internal(format!("unknown action status '{status}'")))?;
        let receipt = match payload {
            Some(payload) => serde_json::from_value(payload).map_err(internal)?,
            None if matches!(status, ActionStatus::Executed | ActionStatus::Recovered) => {
                return Err(ControlError::Internal(format!(
                    "receipt for executed action {id} is missing"
                )))
            }
            None => return Err(ControlError::NoReceipt),
        };
        tx.commit().await.map_err(db)?;
        Ok(receipt)
    }

    async fn policies(&self, org_id: &str) -> Result<Vec<Policy>, ControlError> {
        let mut tx = self.tenant_tx(org_id).await?;
        let rows = sqlx::query("select * from policies where org_id = $1 order by name")
            .bind(org_id)
            .fetch_all(&mut *tx)
            .await
            .map_err(db)?;
        tx.commit().await.map_err(db)?;
        rows.iter().map(policy_from_row).collect()
    }

    async fn policy_detail(&self, org_id: &str, id: &str) -> Result<PolicyDetail, ControlError> {
        let mut tx = self.tenant_tx(org_id).await?;
        let row = sqlx::query("select * from policies where org_id = $1 and id = $2")
            .bind(org_id)
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?
            .ok_or_else(|| ControlError::NotFound(id.to_string()))?;
        let policy = policy_from_row(&row)?;
        let rows = sqlx::query(
            "select version, snapshot, signed_at, signature from policy_versions \
             where org_id = $1 and policy_id = $2 order by created_at desc",
        )
        .bind(org_id)
        .bind(id)
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        let versions = rows
            .iter()
            .map(|row| {
                let signed_at: Option<chrono::DateTime<chrono::Utc>> =
                    row.try_get("signed_at").map_err(db)?;
                Ok(PolicyVersion {
                    policy_id: id.to_string(),
                    version: row.try_get("version").map_err(db)?,
                    snapshot: row.try_get("snapshot").map_err(db)?,
                    signed_at: signed_at.map(ts),
                    signature: row.try_get("signature").map_err(db)?,
                })
            })
            .collect::<Result<Vec<_>, ControlError>>()?;
        tx.commit().await.map_err(db)?;
        Ok(PolicyDetail { policy, versions })
    }

    async fn upsert_policy(&self, org_id: &str, policy: Policy) -> Result<Policy, ControlError> {
        if policy.id.trim().is_empty() {
            return Err(ControlError::Invalid("policy id is required".into()));
        }
        let mut policy = policy;
        let mut tx = self.tenant_tx(org_id).await?;
        let current: Option<String> =
            sqlx::query_scalar("select version from policies where org_id = $1 and id = $2")
                .bind(org_id)
                .bind(&policy.id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?;
        match current {
            Some(current) => {
                if policy.version.trim().is_empty() || policy.version == current {
                    policy.version = next_version(&current);
                }
            }
            None => {
                if policy.version.trim().is_empty() {
                    policy.version = "v1".into();
                }
            }
        }
        if policy.updated_at.trim().is_empty() {
            policy.updated_at = chrono::Utc::now().format("%Y-%m-%d").to_string();
        }
        sqlx::query(
            "insert into policies (\
                id, org_id, name, scope, version, mode, owner, allowed_actions, allowed_models, \
                max_cost_1m_tokens_cents, max_latency_budget_ms, require_route, \
                auto_approve_limit_cents, hard_cap_cents, forbid_irreversible, \
                forbid_duplicates, rules, connector_url, updated_at\
             ) values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,now()) \
             on conflict (org_id, id) do update set \
                name = excluded.name, scope = excluded.scope, version = excluded.version, \
                mode = excluded.mode, owner = excluded.owner, \
                allowed_actions = excluded.allowed_actions, \
                allowed_models = excluded.allowed_models, \
                max_cost_1m_tokens_cents = excluded.max_cost_1m_tokens_cents, \
                max_latency_budget_ms = excluded.max_latency_budget_ms, \
                require_route = excluded.require_route, \
                auto_approve_limit_cents = excluded.auto_approve_limit_cents, \
                hard_cap_cents = excluded.hard_cap_cents, \
                forbid_irreversible = excluded.forbid_irreversible, \
                forbid_duplicates = excluded.forbid_duplicates, \
                rules = excluded.rules, connector_url = excluded.connector_url, updated_at = now()",
        )
        .bind(&policy.id)
        .bind(org_id)
        .bind(&policy.name)
        .bind(&policy.scope)
        .bind(&policy.version)
        .bind(policy.mode.as_str())
        .bind(&policy.owner)
        .bind(&policy.allowed_actions)
        .bind(&policy.allowed_models)
        .bind(policy.max_cost_1m_tokens_cents as i64)
        .bind(policy.max_latency_budget_ms as i64)
        .bind(policy.require_route)
        .bind(policy.auto_approve_limit_cents as i64)
        .bind(policy.hard_cap_cents as i64)
        .bind(policy.forbid_irreversible)
        .bind(policy.forbid_duplicates)
        .bind(&policy.rules)
        .bind(&policy.connector_url)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        let snapshot = serde_json::to_value(&policy).map_err(internal)?;
        sqlx::query(
            "insert into policy_versions (org_id, policy_id, version, snapshot) \
             values ($1,$2,$3,$4) \
             on conflict (org_id, policy_id, version) do update set snapshot = excluded.snapshot",
        )
        .bind(org_id)
        .bind(&policy.id)
        .bind(&policy.version)
        .bind(snapshot)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(policy)
    }

    async fn agents(&self, org_id: &str) -> Result<Vec<AgentRecord>, ControlError> {
        let mut tx = self.tenant_tx(org_id).await?;
        let rows = sqlx::query(
            "select id, name, description, created_at from agents \
             where org_id = $1 order by name",
        )
        .bind(org_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        let agents = rows
            .iter()
            .map(|row| {
                let created: chrono::DateTime<chrono::Utc> =
                    row.try_get("created_at").map_err(db)?;
                Ok(AgentRecord {
                    id: row.try_get("id").map_err(db)?,
                    name: row.try_get("name").map_err(db)?,
                    workflow: row.try_get::<String, _>("description").unwrap_or_default(),
                    effect_classes: Vec::new(),
                    actions_today: 0,
                    blocked_today: 0,
                    channel_score: 1.0,
                    channel_decision: "ok".into(),
                    store_depth: 0,
                    last_action_at: ts(created),
                })
            })
            .collect::<Result<Vec<_>, ControlError>>()?;
        tx.commit().await.map_err(db)?;
        Ok(agents)
    }

    async fn incidents(&self, _org_id: &str) -> Result<Vec<IncidentRecord>, ControlError> {
        Ok(Vec::new())
    }

    async fn channels(&self, _org_id: &str) -> Result<Vec<ChannelRecord>, ControlError> {
        Ok(Vec::new())
    }

    async fn usage(&self, org_id: &str) -> Result<UsageReport, ControlError> {
        let mut tx = self.tenant_tx(org_id).await?;
        let plan: Option<String> = sqlx::query_scalar("select plan_code from orgs where id = $1")
            .bind(org_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?;
        let plan = plan.unwrap_or_else(|| "free".into());
        let period = sqlx::query(
            "select (date_trunc('month', now()))::date::text as period_start, \
                    (date_trunc('month', now()) + interval '1 month - 1 day')::date::text \
                        as period_end",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        let rows = sqlx::query(
            "select kind, count(*) as n from usage_events \
             where org_id = $1 and occurred_at >= date_trunc('month', now()) group by kind",
        )
        .bind(org_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        let (mut executed, mut blocked, mut duplicated, mut escalated) = (0u64, 0u64, 0u64, 0u64);
        for row in &rows {
            let kind: String = row.try_get("kind").map_err(db)?;
            let n: i64 = row.try_get("n").map_err(db)?;
            match UsageKind::parse(&kind) {
                Some(UsageKind::Executed) => executed = count(n),
                Some(UsageKind::Blocked) => blocked = count(n),
                Some(UsageKind::Duplicated) => duplicated = count(n),
                Some(UsageKind::Escalated) => escalated = count(n),
                _ => {}
            }
        }
        let limit = plan_action_limit(&plan);
        let report = UsageReport {
            period_start: period.try_get("period_start").map_err(db)?,
            period_end: period.try_get("period_end").map_err(db)?,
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
        };
        tx.commit().await.map_err(db)?;
        Ok(report)
    }

    async fn list_api_keys(&self, org_id: &str) -> Result<Vec<ApiKeyView>, ControlError> {
        let mut tx = self.tenant_tx(org_id).await?;
        let rows = sqlx::query(
            "select id, name, prefix, role, last_used_at, revoked_at, created_at \
             from api_keys where org_id = $1 order by created_at desc",
        )
        .bind(org_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        let keys = rows
            .iter()
            .map(api_key_view_from_row)
            .collect::<Result<Vec<_>, ControlError>>()?;
        tx.commit().await.map_err(db)?;
        Ok(keys)
    }

    async fn create_api_key(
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
        let secret = crate::keys::generate_secret();
        let prefix = crate::keys::key_prefix(&secret);
        let hash = crate::keys::hash_secret(&self.key_pepper, &secret);
        let id = format!("key_{}", hex::encode(rand::random::<[u8; 8]>()));
        let mut tx = self.tenant_tx(org_id).await?;
        let created_at: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
            "insert into api_keys (id, org_id, name, prefix, hash, role) \
             values ($1,$2,$3,$4,$5,$6) returning created_at",
        )
        .bind(&id)
        .bind(org_id)
        .bind(name.trim())
        .bind(&prefix)
        .bind(&hash)
        .bind(role)
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        insert_audit(
            &mut tx,
            &AuditEntry {
                org_id: org_id.to_string(),
                actor: actor.to_string(),
                entity_type: "api_key".into(),
                entity_id: id.clone(),
                action: "created".into(),
                payload: serde_json::json!({
                    "name": name.trim(),
                    "prefix": prefix,
                    "role": role,
                }),
            },
        )
        .await?;
        tx.commit().await.map_err(db)?;
        Ok(CreatedApiKey {
            api_key: ApiKeyView {
                id,
                name: name.trim().to_string(),
                prefix,
                role: role.to_string(),
                last_used_at: None,
                revoked_at: None,
                created_at: ts(created_at),
            },
            secret,
        })
    }

    async fn revoke_api_key(
        &self,
        org_id: &str,
        id: &str,
        actor: &str,
    ) -> Result<(), ControlError> {
        let mut tx = self.tenant_tx(org_id).await?;
        let name: Option<String> = sqlx::query_scalar(
            "update api_keys set revoked_at = now() \
             where org_id = $1 and id = $2 and revoked_at is null returning name",
        )
        .bind(org_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        let Some(name) = name else {
            return Err(ControlError::NotFound(id.to_string()));
        };
        insert_audit(
            &mut tx,
            &AuditEntry {
                org_id: org_id.to_string(),
                actor: actor.to_string(),
                entity_type: "api_key".into(),
                entity_id: id.to_string(),
                action: "revoked".into(),
                payload: serde_json::json!({ "name": name }),
            },
        )
        .await?;
        tx.commit().await.map_err(db)?;
        Ok(())
    }

    async fn authenticate_api_key(
        &self,
        presented: &str,
    ) -> Result<Option<ApiPrincipal>, ControlError> {
        if presented.is_empty() {
            return Ok(None);
        }
        let mut tx = self.pool.begin().await.map_err(db)?;
        // One controlled bypass for the lookup itself; writes still need org_id.
        sqlx::query("select set_config('app.api_key_auth', 'on', true)")
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        let rows =
            sqlx::query("select id, org_id, role, hash from api_keys where revoked_at is null")
                .fetch_all(&mut *tx)
                .await
                .map_err(db)?;
        let hash = crate::keys::hash_secret(&self.key_pepper, presented);
        let mut found: Option<(String, String, String)> = None;
        // Constant-time comparison over every active key.
        for row in &rows {
            let stored: String = row.try_get("hash").map_err(db)?;
            if crate::keys::constant_time_eq(&hash, &stored) {
                found = Some((
                    row.try_get("id").map_err(db)?,
                    row.try_get("org_id").map_err(db)?,
                    row.try_get("role").map_err(db)?,
                ));
            }
        }
        let Some((key_id, org_id, role)) = found else {
            tx.commit().await.map_err(db)?;
            return Ok(None);
        };
        sqlx::query("select set_config('app.org_id', $1, true)")
            .bind(&org_id)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        sqlx::query("update api_keys set last_used_at = now() where id = $1 and org_id = $2")
            .bind(&key_id)
            .bind(&org_id)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(Some(ApiPrincipal {
            org_id,
            role,
            key_id,
        }))
    }

    async fn record_audit(&self, entry: AuditEntry) -> Result<(), ControlError> {
        let mut tx = self.tenant_tx(&entry.org_id).await?;
        insert_audit(&mut tx, &entry).await?;
        tx.commit().await.map_err(db)?;
        Ok(())
    }

    async fn purge_expired(
        &self,
        now: DateTime<Utc>,
        retention_override: Option<u64>,
        audit_days: u64,
        org: Option<&str>,
    ) -> Result<crate::retention::PurgeReport, ControlError> {
        // Список организаций: sweep читает `orgs` в транзакции с
        // `app.retention_sweep='on'` (миграция 0006).
        let mut tx = self.tenant_tx("global").await?;
        sqlx::query("select set_config('app.retention_sweep', 'on', true)")
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        let rows = sqlx::query("select id, plan_code, legal_hold from orgs order by id")
            .fetch_all(&mut *tx)
            .await
            .map_err(db)?;
        tx.commit().await.map_err(db)?;

        let mut organizations = Vec::with_capacity(rows.len());
        let mut total_deleted = 0u64;
        let audit_cutoff = crate::retention::cutoff(now, audit_days);
        for row in rows {
            let org_id: String = row.try_get("id").map_err(db)?;
            if org.is_some_and(|scope| scope != org_id) {
                continue;
            }
            let plan_code: String = row.try_get("plan_code").map_err(db)?;
            let hold: bool = row.try_get("legal_hold").map_err(db)?;
            let effective =
                crate::retention::effective_retention_days(&plan_code, retention_override);
            let mut entry = crate::retention::OrgPurge {
                org_id: org_id.clone(),
                plan_code,
                retention_days: effective.unwrap_or(0),
                legal_hold: hold,
                ..Default::default()
            };
            if hold {
                organizations.push(entry);
                continue;
            }
            let mut tx = self.tenant_tx(&org_id).await?;
            // Audit старше срока удаляется первым, чтобы новый `retention.purged`
            // не попал под тот же DELETE.
            entry.deleted_audit =
                sqlx::query("delete from audit_events where org_id = $1 and at < $2")
                    .bind(&org_id)
                    .bind(audit_cutoff)
                    .execute(&mut *tx)
                    .await
                    .map_err(db)?
                    .rows_affected();
            if let Some(days) = effective {
                let cutoff = crate::retention::cutoff(now, days);
                entry.deleted_journal = sqlx::query(
                    "delete from action_journal j using actions a \
                     where j.action_id = a.id and a.org_id = $1 and a.created_at < $2",
                )
                .bind(&org_id)
                .bind(cutoff)
                .execute(&mut *tx)
                .await
                .map_err(db)?
                .rows_affected();
                entry.deleted_receipts =
                    sqlx::query("delete from receipts where org_id = $1 and issued_at < $2")
                        .bind(&org_id)
                        .bind(cutoff)
                        .execute(&mut *tx)
                        .await
                        .map_err(db)?
                        .rows_affected();
                entry.deleted_actions =
                    sqlx::query("delete from actions where org_id = $1 and created_at < $2")
                        .bind(&org_id)
                        .bind(cutoff)
                        .execute(&mut *tx)
                        .await
                        .map_err(db)?
                        .rows_affected();
                entry.deleted_usage = sqlx::query(
                    "delete from usage_events where org_id = $1 and occurred_at < $2",
                )
                .bind(&org_id)
                .bind(cutoff)
                .execute(&mut *tx)
                .await
                .map_err(db)?
                .rows_affected();
                entry.deleted_approvals =
                    sqlx::query("delete from approvals where org_id = $1 and at < $2")
                        .bind(&org_id)
                        .bind(cutoff)
                        .execute(&mut *tx)
                        .await
                        .map_err(db)?
                        .rows_affected();
                entry.deleted_idempotency_keys = sqlx::query(
                    "delete from idempotency_keys where org_id = $1 and burned_at < $2",
                )
                .bind(&org_id)
                .bind(cutoff)
                .execute(&mut *tx)
                .await
                .map_err(db)?
                .rows_affected();
            }
            let deleted = entry.deleted();
            if deleted > 0 {
                let payload = serde_json::json!({
                    "deleted": deleted,
                    "actions": entry.deleted_actions,
                    "journal": entry.deleted_journal,
                    "receipts": entry.deleted_receipts,
                    "usage": entry.deleted_usage,
                    "approvals": entry.deleted_approvals,
                    "idempotencyKeys": entry.deleted_idempotency_keys,
                    "audit": entry.deleted_audit,
                    "retentionDays": effective,
                    "auditRetentionDays": audit_days,
                });
                sqlx::query(
                    "insert into audit_events (org_id, actor, entity_type, entity_id, action, payload, at) \
                     values ($1, 'system:retention', 'org', $1, 'retention.purged', $2, $3)",
                )
                .bind(&org_id)
                .bind(payload)
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(db)?;
            }
            total_deleted += deleted;
            tx.commit().await.map_err(db)?;
            organizations.push(entry);
        }
        Ok(crate::retention::PurgeReport {
            ran_at: now.to_rfc3339(),
            audit_retention_days: audit_days,
            organizations,
            total_deleted,
        })
    }

    async fn set_legal_hold(&self, org_id: &str, hold: bool) -> Result<bool, ControlError> {
        let mut tx = self.tenant_tx(org_id).await?;
        let updated = sqlx::query("update orgs set legal_hold = $2 where id = $1")
            .bind(org_id)
            .bind(hold)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        if updated.rows_affected() == 0 {
            return Err(ControlError::NotFound(org_id.to_string()));
        }
        sqlx::query(
            "insert into audit_events (org_id, actor, entity_type, entity_id, action, payload) \
             values ($1, 'system:retention', 'org', $1, 'legal_hold.set', $2)",
        )
        .bind(org_id)
        .bind(serde_json::json!({ "legalHold": hold }))
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(hold)
    }

    async fn legal_hold(&self, org_id: &str) -> Result<bool, ControlError> {
        let mut tx = self.tenant_tx(org_id).await?;
        let row = sqlx::query("select legal_hold from orgs where id = $1")
            .bind(org_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?;
        tx.commit().await.map_err(db)?;
        let row = row.ok_or_else(|| ControlError::NotFound(org_id.to_string()))?;
        row.try_get("legal_hold").map_err(db)
    }

    async fn list_audit(
        &self,
        org_id: &str,
        filter: &AuditFilter,
    ) -> Result<Vec<AuditEvent>, ControlError> {
        let mut tx = self.tenant_tx(org_id).await?;
        let cursor = filter
            .cursor
            .as_deref()
            .and_then(|value| value.parse::<i64>().ok());
        let rows = sqlx::query(
            "select id, org_id, actor, entity_type, entity_id, action, payload, at \
             from audit_events where org_id = $1 \
             and ($2::text is null or entity_type = $2) \
             and ($3::bigint is null or id < $3) \
             order by id desc limit $4",
        )
        .bind(org_id)
        .bind(filter.entity_type.as_deref())
        .bind(cursor)
        .bind(filter.limit() as i64)
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        let events = rows
            .iter()
            .map(audit_from_row)
            .collect::<Result<Vec<_>, ControlError>>()?;
        tx.commit().await.map_err(db)?;
        Ok(events)
    }

    fn public_keys(&self) -> Vec<PublicKeyInfo> {
        let mut keys = self
            .public_keys_cache
            .read()
            .map(|cache| cache.clone())
            .unwrap_or_default();
        for key in self.configured_public_keys() {
            if !keys.iter().any(|existing| existing.key_id == key.key_id) {
                keys.push(key);
            }
        }
        keys
    }

    async fn rotate_signing_key(
        &self,
        key_id: Option<&str>,
    ) -> Result<PublicKeyInfo, ControlError> {
        self.rotate_signing_key_inner(key_id).await
    }

    async fn plan(&self, org_id: &str) -> Result<String, ControlError> {
        let mut tx = self.tenant_tx(org_id).await?;
        let plan: Option<String> = sqlx::query_scalar("select plan_code from orgs where id = $1")
            .bind(org_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(plan.unwrap_or_else(|| "free".into()))
    }

    async fn subscription(&self, org_id: &str) -> Result<Subscription, ControlError> {
        let mut tx = self.tenant_tx(org_id).await?;
        let row = sqlx::query(
            "select plan_code, status, current_period_end, stripe_customer_id, trial_ends_at, updated_at
             from subscriptions where org_id = $1",
        )
        .bind(org_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        if let Some(row) = row {
            let plan_code: String = row.try_get("plan_code").map_err(db)?;
            let status: String = row.try_get("status").map_err(db)?;
            let current_period_end: Option<DateTime<Utc>> =
                row.try_get("current_period_end").map_err(db)?;
            let stripe_customer_id: Option<String> =
                row.try_get("stripe_customer_id").map_err(db)?;
            let trial_ends_at: Option<DateTime<Utc>> = row.try_get("trial_ends_at").map_err(db)?;
            let updated_at: DateTime<Utc> = row.try_get("updated_at").map_err(db)?;
            tx.commit().await.map_err(db)?;
            return Ok(Subscription {
                org_id: org_id.into(),
                product: Product::Aether,
                plan_code,
                status: parse_subscription_status(&status),
                stripe_customer_id,
                current_period_end: current_period_end.map(|value| value.to_rfc3339()),
                trial_ends_at: trial_ends_at.map(|value| value.to_rfc3339()),
                updated_at: updated_at.to_rfc3339(),
            });
        }
        let plan: Option<String> = sqlx::query_scalar("select plan_code from orgs where id = $1")
            .bind(org_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(
            Subscription::free(Product::Aether, org_id)
                .with_plan(plan.as_deref().unwrap_or("free")),
        )
    }

    async fn set_subscription(
        &self,
        org_id: &str,
        subscription: Subscription,
    ) -> Result<(), ControlError> {
        let mut tx = self.tenant_tx(org_id).await?;
        sqlx::query(
            "insert into subscriptions
               (org_id, plan_code, status, current_period_end, stripe_customer_id, trial_ends_at, updated_at)
             values ($1,$2,$3,$4,$5,$6,now())
             on conflict (org_id) do update set
               plan_code = excluded.plan_code,
               status = excluded.status,
               current_period_end = excluded.current_period_end,
               stripe_customer_id = excluded.stripe_customer_id,
               trial_ends_at = excluded.trial_ends_at,
               updated_at = now()",
        )
        .bind(org_id)
        .bind(&subscription.plan_code)
        .bind(subscription_status_str(subscription.status))
        .bind(parse_time(&subscription.current_period_end))
        .bind(&subscription.stripe_customer_id)
        .bind(parse_time(&subscription.trial_ends_at))
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        sqlx::query("update orgs set plan_code = $2 where id = $1")
            .bind(org_id)
            .bind(&subscription.plan_code)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(())
    }

    async fn invoices(&self, org_id: &str) -> Result<Vec<BillingInvoice>, ControlError> {
        let mut tx = self.tenant_tx(org_id).await?;
        let rows = sqlx::query(
            "select id, org_id, period_start, period_end, amount_cents, kind, status,
                    stripe_invoice_id, created_at
             from invoices where org_id = $1 order by created_at desc",
        )
        .bind(org_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        let mut invoices = Vec::with_capacity(rows.len());
        for row in rows {
            let period_start: NaiveDate = row.try_get("period_start").map_err(db)?;
            let period_end: NaiveDate = row.try_get("period_end").map_err(db)?;
            let created_at: DateTime<Utc> = row.try_get("created_at").map_err(db)?;
            invoices.push(BillingInvoice {
                id: row.try_get("id").map_err(db)?,
                org_id: row.try_get("org_id").map_err(db)?,
                period_start: period_start.to_string(),
                period_end: period_end.to_string(),
                amount_cents: row.try_get("amount_cents").map_err(db)?,
                kind: row.try_get("kind").map_err(db)?,
                status: row.try_get("status").map_err(db)?,
                stripe_invoice_id: row.try_get("stripe_invoice_id").map_err(db)?,
                created_at: created_at.to_rfc3339(),
            });
        }
        tx.commit().await.map_err(db)?;
        Ok(invoices)
    }

    async fn owner_email(&self, org_id: &str) -> Result<Option<String>, ControlError> {
        let mut tx = self.tenant_tx(org_id).await?;
        let email: Option<String> = sqlx::query_scalar(
            "select email from users where org_id = $1
             order by case role when 'owner' then 0 when 'admin' then 1 else 2 end
             limit 1",
        )
        .bind(org_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(email)
    }

    async fn list_subscriptions(&self) -> Result<Vec<Subscription>, ControlError> {
        let mut tx = self.tenant_tx("global").await?;
        sqlx::query("select set_config('app.billing_sweep', 'on', true)")
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        let rows = sqlx::query(
            "select org_id, plan_code, status, current_period_end, stripe_customer_id,
                    trial_ends_at, updated_at
             from subscriptions order by org_id",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        let mut items = Vec::with_capacity(rows.len());
        for row in rows {
            let status: String = row.try_get("status").map_err(db)?;
            let current_period_end: Option<DateTime<Utc>> =
                row.try_get("current_period_end").map_err(db)?;
            let trial_ends_at: Option<DateTime<Utc>> = row.try_get("trial_ends_at").map_err(db)?;
            let updated_at: DateTime<Utc> = row.try_get("updated_at").map_err(db)?;
            items.push(Subscription {
                org_id: row.try_get("org_id").map_err(db)?,
                product: Product::Aether,
                plan_code: row.try_get("plan_code").map_err(db)?,
                status: parse_subscription_status(&status),
                stripe_customer_id: row.try_get("stripe_customer_id").map_err(db)?,
                current_period_end: current_period_end.map(|value| value.to_rfc3339()),
                trial_ends_at: trial_ends_at.map(|value| value.to_rfc3339()),
                updated_at: updated_at.to_rfc3339(),
            });
        }
        tx.commit().await.map_err(db)?;
        Ok(items)
    }

    fn verify_receipt(&self, receipt: &ActionReceipt) -> Vec<String> {
        receipt::verify_with_key(receipt, self.verifying_key().as_ref())
    }

    fn digest_ok(&self, receipt: &ActionReceipt) -> bool {
        receipt::verify(receipt)
    }

    fn verifying_key(&self) -> Option<VerifyingKey> {
        self.issuer_key.or_else(|| {
            self.signer
                .read()
                .ok()
                .and_then(|signer| signer.as_ref().map(ReceiptSigner::verifying_key))
        })
    }
}
