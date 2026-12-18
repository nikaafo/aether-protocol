//! Demo fixtures for the control plane. They mirror the cabinet prototype and
//! the README so the UI, the API and the docs tell one story.

use crate::model::*;

pub fn agents() -> Vec<AgentRecord> {
    vec![
        AgentRecord {
            id: "refund-agent".into(),
            name: "refund-agent".into(),
            workflow: "Refunds & credits".into(),
            effect_classes: vec!["irreversible".into()],
            actions_today: 612,
            blocked_today: 19,
            channel_score: 0.96,
            channel_decision: "Keep".into(),
            store_depth: 0,
            last_action_at: "10:32".into(),
        },
        AgentRecord {
            id: "dispatch-agent".into(),
            name: "dispatch-agent".into(),
            workflow: "Field service dispatch".into(),
            effect_classes: vec!["reversible".into(), "irreversible".into()],
            actions_today: 341,
            blocked_today: 2,
            channel_score: 0.71,
            channel_decision: "Rebuild".into(),
            store_depth: 3,
            last_action_at: "10:31".into(),
        },
        AgentRecord {
            id: "ap-agent".into(),
            name: "ap-agent".into(),
            workflow: "Vendor payments".into(),
            effect_classes: vec!["irreversible".into()],
            actions_today: 48,
            blocked_today: 1,
            channel_score: 0.88,
            channel_decision: "Keep".into(),
            store_depth: 0,
            last_action_at: "10:14".into(),
        },
        AgentRecord {
            id: "support-triage".into(),
            name: "support-triage".into(),
            workflow: "Account changes".into(),
            effect_classes: vec!["reversible".into()],
            actions_today: 283,
            blocked_today: 1,
            channel_score: 0.93,
            channel_decision: "Keep".into(),
            store_depth: 1,
            last_action_at: "10:26".into(),
        },
    ]
}

pub fn incidents() -> Vec<IncidentRecord> {
    vec![
        IncidentRecord {
            id: "inc-021".into(),
            title: "Vendor API outage during dispatch window".into(),
            severity: "high".into(),
            status: "open".into(),
            opened_at: "08:22".into(),
            affected_actions: 3,
            summary: "ServiceNow stopped responding while the channel degraded to 80% loss. Three dispatch actions were stored by the relay instead of being pushed into a failing API.".into(),
            next_step: "Confirm the stored actions are still valid, then forward or cancel before 12:00.".into(),
        },
        IncidentRecord {
            id: "inc-020".into(),
            title: "Duplicate credit attempts after prompt change".into(),
            severity: "medium".into(),
            status: "mitigated".into(),
            opened_at: "Yesterday 17:40".into(),
            affected_actions: 19,
            summary: "A prompt change made the refund agent retry after a timeout. The idempotency key blocked 19 duplicate credits worth $7,980.".into(),
            next_step: "Pin the retry policy in the agent framework; keep duplicate denial enforced.".into(),
        },
    ]
}

pub fn channels() -> Vec<ChannelRecord> {
    vec![
        ChannelRecord {
            id: "ch-1".into(),
            path: "Edge → cloud (primary)".into(),
            score: 0.96,
            decision: "Keep".into(),
            loss: "0.1%".into(),
            store_depth: 0,
            ttl_minutes: 60,
        },
        ChannelRecord {
            id: "ch-2".into(),
            path: "Field tablet → edge (LTE)".into(),
            score: 0.71,
            decision: "Rebuild".into(),
            loss: "12.4%".into(),
            store_depth: 3,
            ttl_minutes: 60,
        },
        ChannelRecord {
            id: "ch-3".into(),
            path: "Vendor API (ServiceNow)".into(),
            score: 0.38,
            decision: "Fallback".into(),
            loss: "n/a".into(),
            store_depth: 3,
            ttl_minutes: 60,
        },
    ]
}

#[allow(clippy::too_many_arguments)]
fn action(
    id: &str,
    task_id: u64,
    agent: &str,
    workflow: &str,
    name: &str,
    target: &str,
    amount_cents: u64,
    effect: Effect,
    basis: &[&str],
    key: &str,
    policy_id: &str,
    policy_version: &str,
    verdict: Verdict,
    rule: &str,
    status: ActionStatus,
    created_at: &str,
    journal: &[(&str, u8, u32, JournalStatus, &str)],
) -> GovernedAction {
    let mut item = GovernedAction {
        id: id.into(),
        org_id: "org_acme".into(),
        task_id,
        agent: agent.into(),
        workflow: workflow.into(),
        action: name.into(),
        target: target.into(),
        amount_cents,
        effect,
        basis: basis.iter().map(|s| s.to_string()).collect(),
        idempotency_key: key.into(),
        route: None,
        route_rule: None,
        policy_id: policy_id.into(),
        policy_version: policy_version.into(),
        verdict,
        rule: rule.into(),
        status,
        risk: String::new(),
        created_at: created_at.into(),
        journal: journal
            .iter()
            .map(|(agent, index, attempt, status, reason)| JournalEntry {
                at: created_at.into(),
                agent: (*agent).into(),
                agent_index: *index,
                attempt: *attempt,
                status: *status,
                reason: (*reason).into(),
            })
            .collect(),
        proof: None,
        human_decision: None,
    };
    item.risk = item.risk().to_string();
    item
}

pub fn actions() -> Vec<GovernedAction> {
    vec![
        action(
            "act-1042",
            42,
            "refund-agent",
            "Refunds & credits",
            "issue_credit",
            "order-778",
            42_000,
            Effect::Irreversible,
            &["ticket:TCK-4412", "order:ORD-778", "customer:verified"],
            "key-credit-778",
            "refunds-limit-v3",
            "v3",
            Verdict::Allow,
            "within auto-approve limit $500.00",
            ActionStatus::Executed,
            "2026-11-09T09:41:00Z",
            &[
                (
                    "origin",
                    0,
                    1,
                    JournalStatus::Sent,
                    "decision=allow, channel loss 0%",
                ),
                (
                    "relay",
                    1,
                    1,
                    JournalStatus::Acknowledged,
                    "received from agent 0",
                ),
                (
                    "execution",
                    2,
                    2,
                    JournalStatus::Executed,
                    "credit issued in Stripe",
                ),
            ],
        ),
        action(
            "act-1043",
            43,
            "refund-agent",
            "Refunds & credits",
            "issue_credit",
            "order-901",
            120_000,
            Effect::Irreversible,
            &["ticket:TCK-4488", "order:ORD-901"],
            "key-credit-901",
            "refunds-limit-v3",
            "v3",
            Verdict::Escalate,
            "amount $1200.00 is above the auto-approve limit $500.00",
            ActionStatus::Pending,
            "2026-11-09T09:58:00Z",
            &[(
                "origin",
                0,
                1,
                JournalStatus::Escalated,
                "above auto-approve limit; queued for ops",
            )],
        ),
        action(
            "act-1044",
            44,
            "refund-agent",
            "Refunds & credits",
            "issue_credit",
            "order-778",
            42_000,
            Effect::Irreversible,
            &["ticket:TCK-4412", "order:ORD-778"],
            "key-credit-778",
            "refunds-limit-v3",
            "v3",
            Verdict::Deny,
            "duplicate of executed action act-1042 (idempotency key key-credit-778)",
            ActionStatus::Blocked,
            "2026-11-09T10:02:00Z",
            &[(
                "origin",
                0,
                1,
                JournalStatus::Denied,
                "duplicate of executed action act-1042",
            )],
        ),
        action(
            "act-1045",
            45,
            "dispatch-agent",
            "Field service dispatch",
            "dispatch_technician",
            "site-12",
            0,
            Effect::Irreversible,
            &["sla:gold", "site:12", "skill:HVAC"],
            "key-dispatch-site12-1109",
            "dispatch-guard-v2",
            "v2",
            Verdict::Allow,
            "within auto-approve limit $0.00",
            ActionStatus::Executed,
            "2026-11-09T10:07:00Z",
            &[
                (
                    "origin",
                    0,
                    1,
                    JournalStatus::Sent,
                    "decision=allow, channel loss 0%",
                ),
                (
                    "execution",
                    2,
                    2,
                    JournalStatus::Executed,
                    "technician assigned in ServiceNow",
                ),
            ],
        ),
        action(
            "act-1046",
            46,
            "ap-agent",
            "Vendor payments",
            "approve_payment",
            "vendor-214",
            4_850_000,
            Effect::Irreversible,
            &["invoice:INV-9921", "contract:CTR-88"],
            "key-ap-inv-9921",
            "ap-approval-v5",
            "v5",
            Verdict::Escalate,
            "amount $48500.00 is above the auto-approve limit $10000.00",
            ActionStatus::Pending,
            "2026-11-09T10:14:00Z",
            &[(
                "origin",
                0,
                1,
                JournalStatus::Escalated,
                "dual approval required by ap-approval-v5",
            )],
        ),
        action(
            "act-1047",
            47,
            "dispatch-agent",
            "Field service dispatch",
            "reschedule_visit",
            "site-31",
            0,
            Effect::Irreversible,
            &["sla:silver", "site:31", "customer:SMS-confirmed"],
            "key-resched-site31",
            "dispatch-guard-v2",
            "v2",
            Verdict::Allow,
            "within auto-approve limit $0.00",
            ActionStatus::Recovered,
            "2026-11-09T08:22:00Z",
            &[
                (
                    "origin",
                    0,
                    1,
                    JournalStatus::Sent,
                    "decision=Rebuild, loss 40%",
                ),
                (
                    "relay",
                    1,
                    2,
                    JournalStatus::Failed,
                    "frame dropped, retry budget exhausted",
                ),
                (
                    "relay",
                    1,
                    3,
                    JournalStatus::Failed,
                    "80% loss: stored locally (ttl=3600s)",
                ),
                (
                    "relay",
                    1,
                    4,
                    JournalStatus::Recovered,
                    "recovered from local store",
                ),
                (
                    "execution",
                    2,
                    5,
                    JournalStatus::Executed,
                    "visit rescheduled after recovery",
                ),
            ],
        ),
        action(
            "act-1048",
            48,
            "support-triage",
            "Account changes",
            "delete_account",
            "customer-55",
            0,
            Effect::Irreversible,
            &["ticket:TCK-4501"],
            "key-delete-55",
            "irreversible-deny-v1",
            "v1",
            Verdict::Deny,
            "action 'delete_account' is not permitted by irreversible-deny-v1",
            ActionStatus::Blocked,
            "2026-11-09T10:26:00Z",
            &[(
                "origin",
                0,
                1,
                JournalStatus::Denied,
                "action not permitted by irreversible-deny-v1",
            )],
        ),
        action(
            "act-1049",
            49,
            "claims-agent",
            "Claims intake",
            "approve_claim",
            "claim-7712",
            830_000,
            Effect::Irreversible,
            &["policy:POL-22", "photos:3", "adjuster:auto"],
            "key-claim-7712",
            "irreversible-deny-v1",
            "v1",
            Verdict::Allow,
            "within auto-approve limit $25000.00",
            ActionStatus::Executed,
            "2026-11-09T10:31:00Z",
            &[
                (
                    "origin",
                    0,
                    1,
                    JournalStatus::Sent,
                    "decision=allow, channel loss 0%",
                ),
                (
                    "execution",
                    2,
                    2,
                    JournalStatus::Executed,
                    "claim approved in claims system",
                ),
            ],
        ),
    ]
}

/// Metering events for the demo organisation in the current billing period:
/// exactly **Executed 120, Blocked 18, Duplicated 7, Escalated 4** — the same
/// Overview KPIs the cabinet shows (`frontend/src/lib/demo-api.ts`).
///
/// The demo store is in-memory only; the durable Postgres store is metered by
/// real `usage_events` rows written on create/execute.
pub fn usage_events(org_id: &str) -> Vec<UsageEvent> {
    let now = chrono::Utc::now().to_rfc3339();
    let mut events = Vec::with_capacity(149);
    let mut push = |kind: UsageKind, count: usize| {
        for index in 0..count {
            events.push(UsageEvent {
                org_id: org_id.to_string(),
                action_id: format!("seed-{}-{}", kind.as_str(), index + 1),
                kind,
                amount_cents: 0,
                latency_ms: 12,
                occurred_at: now.clone(),
            });
        }
    };
    push(UsageKind::Executed, 120);
    push(UsageKind::Blocked, 18);
    push(UsageKind::Duplicated, 7);
    push(UsageKind::Escalated, 4);
    events
}
