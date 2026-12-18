#![forbid(unsafe_code)]
//! Governed agent chain — a reproducible demonstration.
//!
//! Three agents (origin → relay → execution) handle business actions that move
//! money, people or records. Before anything is executed the action is checked
//! against client policy; every delivery attempt is journaled; when the channel
//! breaks the task is stored locally and forwarded after recovery; the last
//! agent executes and produces a deterministic proof over the whole journal.
//!
//! ```bash
//! cargo run --bin aether-agent-chain
//! ```
//!
//! The demo uses the real `aether-relay` building blocks:
//! - `reputation_engine` — live control loop (probe → score → decide)
//! - `duct` — deterministic lossy channel model
//! - `store` — store-and-forward buffer with TTL
//!
//! Timestamps are intentionally excluded from the proof hash so the proof is
//! reproducible across runs and machines.

use std::collections::HashSet;
use std::fmt::Write as _;

use aether_relay::duct::{LossyUdpDuct, LossyUdpDuctConfig};
use aether_relay::reputation_engine::{
    PathDecision, ProbeOutcome, ReputationEngine, ReputationEngineConfig,
};
use aether_relay::store::{transfer_shard_id, Store};
use sha2::{Digest, Sha256};

/// What happens to the world if this action executes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Effect {
    Reversible,
    Irreversible,
}

impl Effect {
    fn as_str(self) -> &'static str {
        match self {
            Effect::Reversible => "reversible",
            Effect::Irreversible => "irreversible",
        }
    }
}

/// What the agent says it is about to do, and on what basis.
#[derive(Debug, Clone)]
struct Intent {
    action: String,
    target: String,
    amount_cents: u64,
    effect: Effect,
    basis: Vec<String>,
    idempotency_key: String,
}

/// Client policy: what an agent may do without a human, and what is forbidden.
#[derive(Debug, Clone)]
struct Policy {
    version: &'static str,
    allowed_actions: &'static [&'static str],
    auto_approve_limit_cents: u64,
    hard_cap_cents: u64,
    forbid_irreversible: bool,
    forbid_duplicates: bool,
}

impl Policy {
    fn demo() -> Self {
        Self {
            version: "aether-policy-v3",
            allowed_actions: &["issue_credit", "dispatch_technician", "send_report"],
            auto_approve_limit_cents: 50_000,
            hard_cap_cents: 200_000,
            forbid_irreversible: false,
            forbid_duplicates: true,
        }
    }
}

/// Outcome of a policy evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Allow,
    Escalate,
    Deny,
}

impl Verdict {
    fn as_str(self) -> &'static str {
        match self {
            Verdict::Allow => "ALLOW",
            Verdict::Escalate => "ESCALATE",
            Verdict::Deny => "DENY",
        }
    }
}

/// A verdict plus the rule that produced it (auditable, not a black box).
#[derive(Debug, Clone)]
struct Decision {
    verdict: Verdict,
    rule: String,
}

/// Policy engine with memory: executed idempotency keys and human approvals.
#[derive(Debug)]
struct Governor {
    policy: Policy,
    executed: HashSet<String>,
    approved: HashSet<String>,
}

impl Governor {
    fn new(policy: Policy) -> Self {
        Self {
            policy,
            executed: HashSet::new(),
            approved: HashSet::new(),
        }
    }

    /// Evaluate an intent before execution. Order matters and is documented:
    /// allow-list → duplicate → hard cap → human approval threshold.
    fn evaluate(&self, intent: &Intent) -> Decision {
        let allowed = self
            .policy
            .allowed_actions
            .iter()
            .any(|a| *a == intent.action);
        if !allowed {
            return Decision {
                verdict: Verdict::Deny,
                rule: format!(
                    "action '{}' is not permitted by {}",
                    intent.action, self.policy.version
                ),
            };
        }

        if self.policy.forbid_duplicates && self.executed.contains(&intent.idempotency_key) {
            return Decision {
                verdict: Verdict::Deny,
                rule: format!(
                    "duplicate of an executed action (idempotency key {})",
                    intent.idempotency_key
                ),
            };
        }

        if self.policy.forbid_irreversible && intent.effect == Effect::Irreversible {
            return Decision {
                verdict: Verdict::Deny,
                rule: "policy forbids irreversible effects".to_string(),
            };
        }

        if intent.amount_cents > self.policy.hard_cap_cents {
            return Decision {
                verdict: Verdict::Deny,
                rule: format!(
                    "amount {} exceeds hard cap {}",
                    money(intent.amount_cents),
                    money(self.policy.hard_cap_cents)
                ),
            };
        }

        if self.approved.contains(&intent.idempotency_key) {
            return Decision {
                verdict: Verdict::Allow,
                rule: "human approval recorded for this idempotency key".to_string(),
            };
        }

        if intent.amount_cents > self.policy.auto_approve_limit_cents {
            return Decision {
                verdict: Verdict::Escalate,
                rule: format!(
                    "amount {} is above the auto-approve limit {}",
                    money(intent.amount_cents),
                    money(self.policy.auto_approve_limit_cents)
                ),
            };
        }

        Decision {
            verdict: Verdict::Allow,
            rule: format!(
                "within auto-approve limit {}",
                money(self.policy.auto_approve_limit_cents)
            ),
        }
    }

    /// A human approved an escalated action.
    fn approve(&mut self, intent: &Intent) {
        self.approved.insert(intent.idempotency_key.clone());
    }

    /// The action ran; the idempotency key is burned forever.
    fn commit(&mut self, intent: &Intent) {
        self.executed.insert(intent.idempotency_key.clone());
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Delivery journal
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeliveryStatus {
    Sent,
    Acknowledged,
    Executed,
    Failed,
    Recovered,
    Escalated,
}

impl DeliveryStatus {
    fn as_str(self) -> &'static str {
        match self {
            DeliveryStatus::Sent => "Sent",
            DeliveryStatus::Acknowledged => "Acknowledged",
            DeliveryStatus::Executed => "Executed",
            DeliveryStatus::Failed => "Failed",
            DeliveryStatus::Recovered => "Recovered",
            DeliveryStatus::Escalated => "Escalated",
        }
    }
}

/// One entry in the audit trail.
#[derive(Debug, Clone)]
struct DeliveryAttempt {
    attempt_id: u32,
    task_id: u64,
    status: DeliveryStatus,
    reason: String,
}

/// Per-agent journal. Timestamps live outside the proof hash on purpose.
#[derive(Debug, Default)]
struct DeliveryJournal {
    next_id: u32,
    entries: Vec<DeliveryAttempt>,
}

impl DeliveryJournal {
    fn record(&mut self, task_id: u64, status: DeliveryStatus, reason: impl Into<String>) -> u32 {
        self.next_id += 1;
        let attempt_id = self.next_id;
        self.entries.push(DeliveryAttempt {
            attempt_id,
            task_id,
            status,
            reason: reason.into(),
        });
        attempt_id
    }

    fn for_task(&self, task_id: u64) -> impl Iterator<Item = &DeliveryAttempt> {
        self.entries.iter().filter(move |e| e.task_id == task_id)
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Agents, channel and recovery
// ─────────────────────────────────────────────────────────────────────────────

/// One agent in the chain: its own journal and its own store-and-forward buffer.
struct Agent {
    index: u8,
    name: &'static str,
    ttl_secs: u64,
    journal: DeliveryJournal,
    store: Store,
}

impl Agent {
    fn new(index: u8, name: &'static str, ttl_secs: u64) -> Self {
        Self {
            index,
            name,
            ttl_secs,
            journal: DeliveryJournal::default(),
            store: Store::new(ttl_secs),
        }
    }

    fn record(&mut self, task_id: u64, status: DeliveryStatus, reason: impl Into<String>) {
        self.journal.record(task_id, status, reason);
    }
}

/// Deterministic lossy channel + the live reputation control loop.
struct Network {
    engine: ReputationEngine,
    duct: LossyUdpDuct,
    data: LossyUdpDuct,
    loss_pct: u32,
    probes: Vec<ProbeLine>,
}

#[derive(Debug, Clone, Copy)]
struct ProbeLine {
    index: usize,
    outcome: ProbeOutcome,
    decision: PathDecision,
    score: f64,
    bad_streak: u32,
}

impl Network {
    /// Demo config: same defaults as `ReputationEngineConfig`, with a smaller
    /// window so the recovery phase fits in a short, readable run.
    fn new(loss: f64, seed: u64) -> Self {
        let config = ReputationEngineConfig {
            healthy_threshold: 0.85,
            rebuild_threshold: 0.60,
            bad_streak_before_fallback: 5,
            window: 8,
        };
        Self {
            engine: ReputationEngine::new(config),
            duct: LossyUdpDuct::new(LossyUdpDuctConfig {
                loss,
                reorder: 0.0,
                delay_ms: 1,
                seed,
            }),
            data: LossyUdpDuct::new(LossyUdpDuctConfig {
                loss,
                reorder: 0.0,
                delay_ms: 1,
                seed,
            }),
            loss_pct: (loss * 100.0).round() as u32,
            probes: Vec::new(),
        }
    }

    /// Switch the channel profile. `data_pattern` pins the next data-frame
    /// outcomes (true = delivered) so the demonstration is reproducible on any
    /// machine instead of depending on a lucky random draw.
    fn set_loss(&mut self, loss: f64, seed: u64, data_pattern: &[bool]) {
        self.duct = LossyUdpDuct::new(LossyUdpDuctConfig {
            loss,
            reorder: 0.0,
            delay_ms: 1,
            seed,
        });
        self.data = LossyUdpDuct::new(LossyUdpDuctConfig {
            loss,
            reorder: 0.0,
            delay_ms: 1,
            seed: data_seed_for(loss, data_pattern),
        });
        self.loss_pct = (loss * 100.0).round() as u32;
    }

    /// One probe of the channel: observe the duct, update the engine.
    fn probe(&mut self) -> ProbeLine {
        let outcome = if self.duct.passes() {
            ProbeOutcome::Ok
        } else {
            ProbeOutcome::Lost
        };
        let decision = self.engine.observe(outcome);
        let line = ProbeLine {
            index: self.probes.len() + 1,
            outcome,
            decision,
            score: self.engine.score(),
            bad_streak: self.engine.snapshot(decision).bad_streak,
        };
        self.probes.push(line);
        line
    }

    /// Probe until the engine reaches `target` (bounded, never infinite).
    fn settle(&mut self, target: PathDecision, max_probes: usize) -> Vec<ProbeLine> {
        let mut lines = Vec::new();
        for _ in 0..max_probes {
            let line = self.probe();
            let done = line.decision == target;
            lines.push(line);
            if done {
                break;
            }
        }
        lines
    }

    fn decision(&self) -> PathDecision {
        self.engine.decide(self.engine.score())
    }

    /// Does a single data frame survive the channel right now?
    fn frame_passes(&mut self) -> bool {
        self.data.passes()
    }
}

/// Smallest seed whose first frames match `pattern` (true = delivered).
/// Deterministic across machines and Rust versions.
fn data_seed_for(loss: f64, pattern: &[bool]) -> u64 {
    for seed in 0..100_000u64 {
        let mut duct = LossyUdpDuct::new(LossyUdpDuctConfig {
            loss,
            reorder: 0.0,
            delay_ms: 1,
            seed,
        });
        if pattern.iter().all(|want| duct.passes() == *want) {
            return seed;
        }
    }
    0
}

/// Result of one governed transmission attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Transmit {
    Delivered,
    Stored,
    Failed(String),
}

/// Send a task from one agent to the next under the live channel decision.
///
/// - `Keep` / `Rebuild` → try one frame; journal `Sent`, then `Acknowledged` or `Failed`.
/// - `Fallback` → do not push a doomed frame: store the payload locally, journal `Failed`.
fn monitor_and_send(
    net: &mut Network,
    sender: &mut Agent,
    receiver: &mut Agent,
    task_id: u64,
    payload: &[u8],
) -> Transmit {
    let decision = net.decision();
    let loss = net.loss_pct;

    match decision {
        PathDecision::Fallback => {
            let shard = transfer_shard_id(task_id as u32, 0);
            sender.store.put(shard, payload.to_vec());
            let reason = format!(
                "{loss}% loss: fallback active, task stored locally (ttl={}s)",
                sender.ttl_secs
            );
            sender.record(task_id, DeliveryStatus::Failed, reason.clone());
            Transmit::Stored
        }
        PathDecision::Rebuild | PathDecision::Keep => {
            sender.record(
                task_id,
                DeliveryStatus::Sent,
                format!("decision={decision:?}, channel loss {loss}%"),
            );
            if net.frame_passes() {
                receiver.record(
                    task_id,
                    DeliveryStatus::Acknowledged,
                    format!("received from agent {}", sender.index),
                );
                Transmit::Delivered
            } else {
                let reason = format!("{loss}% loss: frame dropped, retry budget exhausted");
                sender.record(task_id, DeliveryStatus::Failed, reason.clone());
                Transmit::Failed(reason)
            }
        }
    }
}

/// After recovery: take the stored payload and forward it on the healthy channel.
fn recover_and_forward(
    net: &mut Network,
    relay: &mut Agent,
    receiver: &mut Agent,
    task_id: u64,
) -> Transmit {
    let shard = transfer_shard_id(task_id as u32, 0);
    let recovered = match relay.store.take(shard) {
        Some(entry) => {
            relay.record(
                task_id,
                DeliveryStatus::Recovered,
                format!(
                    "recovered from local store ({} bytes, shard {shard})",
                    entry.data.len()
                ),
            );
            entry.data
        }
        None => {
            let reason = "no stored task found for recovery".to_string();
            relay.record(task_id, DeliveryStatus::Failed, reason.clone());
            return Transmit::Failed(reason);
        }
    };

    monitor_and_send(net, relay, receiver, task_id, &recovered)
}

// ─────────────────────────────────────────────────────────────────────────────
// Proof, formatting and helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Money for humans: cents → `$420.00`.
fn money(cents: u64) -> String {
    format!("${}.{:02}", cents / 100, cents % 100)
}

/// Deterministic proof over task, policy version, intent and the full journal.
///
/// Anyone holding the journal can recompute this hash — no vendor secret.
fn proof(task_id: u64, intent: &Intent, policy: &Policy, agents: &[&Agent]) -> (String, usize) {
    let mut canonical = String::new();
    let _ = writeln!(canonical, "task={task_id}");
    let _ = writeln!(canonical, "policy={}", policy.version);
    let _ = writeln!(
        canonical,
        "intent={}|{}|{}|{}|basis={}",
        intent.action,
        intent.target,
        intent.amount_cents,
        intent.idempotency_key,
        intent.basis.join("+")
    );
    let mut entries = 0;
    for agent in agents {
        for e in agent.journal.for_task(task_id) {
            let _ = writeln!(
                canonical,
                "{}|{}|{}|{}",
                agent.index,
                e.attempt_id,
                e.status.as_str(),
                e.reason
            );
            entries += 1;
        }
    }
    let digest = Sha256::digest(canonical.as_bytes());
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    (hex, entries)
}

/// Serialized task as it would be stored by the relay (stands in for ciphertext).
fn payload(task_id: u64, intent: &Intent) -> Vec<u8> {
    format!(
        "ciphertext-stub|task={task_id}|action={}|target={}|amount={}|key={}",
        intent.action, intent.target, intent.amount_cents, intent.idempotency_key
    )
    .into_bytes()
}

fn describe_probe(line: &ProbeLine) -> String {
    let outcome = match line.outcome {
        ProbeOutcome::Ok => "ok  ",
        ProbeOutcome::Lost => "lost",
    };
    format!(
        "probe {:02}: {outcome} → {:?} (score={:.2}, bad_streak={})",
        line.index, line.decision, line.score, line.bad_streak
    )
}

fn print_probes(lines: &[ProbeLine]) {
    for line in lines {
        println!("  {}", describe_probe(line));
    }
    if let Some(last) = lines.last() {
        println!(
            "  → {} probe(s), decision={:?}, score={:.2}, bad_streak={}",
            lines.len(),
            last.decision,
            last.score,
            last.bad_streak
        );
    }
}

fn print_journal(agents: &[&Agent], task_id: u64) {
    for agent in agents {
        for e in agent.journal.for_task(task_id) {
            println!(
                "  a{} {:<14} #{:<2} {:<12} {}",
                agent.index,
                agent.name,
                e.attempt_id,
                e.status.as_str(),
                e.reason
            );
        }
    }
}

fn print_proof(task_id: u64, intent: &Intent, policy: &Policy, agents: &[&Agent]) {
    let (hash, entries) = proof(task_id, intent, policy, agents);
    println!("  PROOF[task={task_id}, agents_journal={entries}, hash=0x{hash}]");
}

fn print_decision(label: &str, intent: &Intent, decision: &Decision) {
    println!(
        "  {:<8} {:<20} {:<10} {:<12} {:<9} {}",
        label,
        format!("{} {}", intent.action, money(intent.amount_cents)),
        intent.target,
        intent.effect.as_str(),
        decision.verdict.as_str(),
        decision.rule
    );
}

fn intent(action: &str, target: &str, amount_cents: u64, effect: Effect, key: &str) -> Intent {
    Intent {
        action: action.to_string(),
        target: target.to_string(),
        amount_cents,
        effect,
        basis: vec!["ticket:TCK-4412".to_string(), "order:ORD-778".to_string()],
        idempotency_key: key.to_string(),
    }
}

fn heading(text: &str) {
    println!("\n── {text} ──");
}

// ─────────────────────────────────────────────────────────────────────────────
// Demonstration
// ─────────────────────────────────────────────────────────────────────────────

fn describe_transmit(result: &Transmit) -> String {
    match result {
        Transmit::Delivered => "delivered".to_string(),
        Transmit::Stored => "stored (store-and-forward)".to_string(),
        Transmit::Failed(reason) => format!("failed: {reason}"),
    }
}

fn main() {
    println!("Aether — governed agent chain (3 agents, unstable network)");
    println!("intent → policy → journal → proof → recovery");

    let policy = Policy::demo();
    println!(
        "\npolicy {}: allow={:?}, auto-approve<={}, hard-cap={}, duplicates={}",
        policy.version,
        policy.allowed_actions,
        money(policy.auto_approve_limit_cents),
        money(policy.hard_cap_cents),
        if policy.forbid_duplicates {
            "deny"
        } else {
            "allow"
        }
    );
    println!("agents: 0 origin → 1 relay → 2 execution");

    // ── Scenario 1: the gate ────────────────────────────────────────────────
    heading("Scenario 1: the gate — intent is checked before execution");
    let mut governor = Governor::new(policy.clone());

    let small = intent(
        "issue_credit",
        "order-778",
        42_000,
        Effect::Irreversible,
        "key-credit-778",
    );
    let large = intent(
        "issue_credit",
        "order-901",
        120_000,
        Effect::Irreversible,
        "key-credit-901",
    );
    let forbidden = intent(
        "delete_account",
        "customer-55",
        0,
        Effect::Irreversible,
        "key-delete-55",
    );
    let capped = intent(
        "issue_credit",
        "order-902",
        250_000,
        Effect::Irreversible,
        "key-credit-902",
    );

    let report = intent(
        "send_report",
        "customer-55",
        0,
        Effect::Reversible,
        "key-report-55",
    );
    print_decision("intent", &small, &governor.evaluate(&small));
    print_decision("intent", &report, &governor.evaluate(&report));
    print_decision("intent", &large, &governor.evaluate(&large));
    print_decision("intent", &forbidden, &governor.evaluate(&forbidden));
    print_decision("intent", &capped, &governor.evaluate(&capped));
    governor.approve(&large);
    print_decision("human", &large, &governor.evaluate(&large));
    governor.commit(&small);
    print_decision("replay", &small, &governor.evaluate(&small));

    // ── The chain ───────────────────────────────────────────────────────────
    let mut a0 = Agent::new(0, "origin", 3600);
    let mut a1 = Agent::new(1, "relay", 3600);
    let mut a2 = Agent::new(2, "execution", 3600);
    let mut net = Network::new(0.0, 11);

    // ── Phase 1: healthy ────────────────────────────────────────────────────
    heading("Phase 1: healthy channel (0% loss) — task 42");
    let probes = net.settle(PathDecision::Keep, 8);
    print_probes(&probes);

    let t42 = intent(
        "issue_credit",
        "order-778",
        42_000,
        Effect::Irreversible,
        "key-task-42",
    );
    print_decision("intent", &t42, &governor.evaluate(&t42));
    let pay42 = payload(42, &t42);
    let r1 = monitor_and_send(&mut net, &mut a0, &mut a1, 42, &pay42);
    let r2 = monitor_and_send(&mut net, &mut a1, &mut a2, 42, &pay42);
    println!("  agent 0 → agent 1: {}", describe_transmit(&r1));
    println!("  agent 1 → agent 2: {}", describe_transmit(&r2));
    a2.record(42, DeliveryStatus::Executed, "action executed by agent 2");
    governor.commit(&t42);

    println!("\n  journal (task 42):");
    print_journal(&[&a0, &a1, &a2], 42);
    print_proof(42, &t42, &policy, &[&a0, &a1, &a2]);

    // ── Phase 2: degradation ────────────────────────────────────────────────
    heading("Phase 2: degradation (40% loss) — task 43");
    net.set_loss(0.40, 23, &[true, false]);
    let probes = net.settle(PathDecision::Rebuild, 32);
    print_probes(&probes);

    let t43 = intent(
        "issue_credit",
        "order-901",
        120_000,
        Effect::Irreversible,
        "key-task-43",
    );
    print_decision("intent", &t43, &governor.evaluate(&t43));
    a0.record(
        43,
        DeliveryStatus::Escalated,
        "above auto-approve limit; approved by ops@acme",
    );
    governor.approve(&t43);
    let pay43 = payload(43, &t43);
    let r3 = monitor_and_send(&mut net, &mut a0, &mut a1, 43, &pay43);
    println!("  agent 0 → agent 1: {}", describe_transmit(&r3));
    let r4 = monitor_and_send(&mut net, &mut a1, &mut a2, 43, &pay43);
    println!("  agent 1 → agent 2: {}", describe_transmit(&r4));

    // ── Phase 3: break / fallback ───────────────────────────────────────────
    heading("Phase 3: network break (80% loss) — fallback activates");
    net.set_loss(0.80, 37, &[false]);
    let probes = net.settle(PathDecision::Fallback, 64);
    print_probes(&probes);
    let r5 = monitor_and_send(&mut net, &mut a1, &mut a2, 43, &pay43);
    println!("  agent 1 → agent 2: {}", describe_transmit(&r5));
    println!("  store depth at agent 1: {} task(s)", a1.store.count());

    // ── Phase 4: recovery ───────────────────────────────────────────────────
    heading("Phase 4: recovery (10% loss) — stored task is forwarded");
    net.set_loss(0.10, 41, &[true]);
    let probes = net.settle(PathDecision::Keep, 64);
    print_probes(&probes);
    let r6 = recover_and_forward(&mut net, &mut a1, &mut a2, 43);
    println!("  agent 1 → agent 2: {}", describe_transmit(&r6));
    a2.record(
        43,
        DeliveryStatus::Executed,
        "action executed by agent 2 after recovery",
    );
    governor.commit(&t43);
    println!("  store depth at agent 1: {} task(s)", a1.store.count());

    println!("\n  journal (task 43):");
    print_journal(&[&a0, &a1, &a2], 43);
    print_proof(43, &t43, &policy, &[&a0, &a1, &a2]);

    // ── Phase 5: restored chain ─────────────────────────────────────────────
    heading("Phase 5: restored chain — task 44");
    net.set_loss(0.10, 43, &[true, true]);
    let t44 = intent(
        "dispatch_technician",
        "site-12",
        0,
        Effect::Irreversible,
        "key-task-44",
    );
    print_decision("intent", &t44, &governor.evaluate(&t44));
    let pay44 = payload(44, &t44);
    let r7 = monitor_and_send(&mut net, &mut a0, &mut a1, 44, &pay44);
    let r8 = monitor_and_send(&mut net, &mut a1, &mut a2, 44, &pay44);
    println!("  agent 0 → agent 1: {}", describe_transmit(&r7));
    println!("  agent 1 → agent 2: {}", describe_transmit(&r8));
    a2.record(44, DeliveryStatus::Executed, "action executed by agent 2");
    governor.commit(&t44);

    println!("\n  journal (task 44):");
    print_journal(&[&a0, &a1, &a2], 44);
    print_proof(44, &t44, &policy, &[&a0, &a1, &a2]);

    // ── Verification ────────────────────────────────────────────────────────
    heading("Verification");
    println!(
        "  journal entries across agents: {}",
        a0.journal.len() + a1.journal.len() + a2.journal.len()
    );
    println!(
        "  store ttl eviction (short run): {} expired",
        a1.store.evict_expired()
    );
    println!("  proof = sha256(task | policy | intent | agent|attempt|status|reason)");
    println!("  reproduce: cargo run --bin aether-agent-chain");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_intent(action: &str, cents: u64, key: &str) -> Intent {
        intent(action, "order-1", cents, Effect::Irreversible, key)
    }

    #[test]
    fn policy_allows_within_limit() {
        let governor = Governor::new(Policy::demo());
        let decision = governor.evaluate(&test_intent("issue_credit", 42_000, "k-1"));
        assert_eq!(decision.verdict, Verdict::Allow);
    }

    #[test]
    fn policy_escalates_above_limit_and_approval_unblocks() {
        let mut governor = Governor::new(Policy::demo());
        let request = test_intent("issue_credit", 120_000, "k-2");
        assert_eq!(governor.evaluate(&request).verdict, Verdict::Escalate);
        governor.approve(&request);
        assert_eq!(governor.evaluate(&request).verdict, Verdict::Allow);
    }

    #[test]
    fn policy_denies_duplicates() {
        let mut governor = Governor::new(Policy::demo());
        let request = test_intent("issue_credit", 1_000, "k-3");
        assert_eq!(governor.evaluate(&request).verdict, Verdict::Allow);
        governor.commit(&request);
        let replay = governor.evaluate(&request);
        assert_eq!(replay.verdict, Verdict::Deny);
        assert!(replay.rule.contains("duplicate"));
    }

    #[test]
    fn policy_denies_unknown_action_and_hard_cap() {
        let governor = Governor::new(Policy::demo());
        assert_eq!(
            governor
                .evaluate(&test_intent("delete_account", 0, "k-4"))
                .verdict,
            Verdict::Deny
        );
        assert_eq!(
            governor
                .evaluate(&test_intent("issue_credit", 250_000, "k-5"))
                .verdict,
            Verdict::Deny
        );
    }

    #[test]
    fn fallback_stores_task_for_recovery() {
        let mut net = Network::new(1.0, 7);
        let lines = net.settle(PathDecision::Fallback, 32);
        assert_eq!(lines.last().unwrap().decision, PathDecision::Fallback);

        let mut origin = Agent::new(0, "origin", 60);
        let mut relay = Agent::new(1, "relay", 60);
        let request = test_intent("issue_credit", 1_000, "k-6");
        let result = monitor_and_send(&mut net, &mut origin, &mut relay, 1, &payload(1, &request));

        assert_eq!(result, Transmit::Stored);
        assert_eq!(origin.store.count(), 1);
        assert_ne!(origin.journal.len(), 0);
        assert!(origin
            .journal
            .for_task(1)
            .any(|e| e.status == DeliveryStatus::Failed));
    }

    #[test]
    fn recovery_forwards_stored_task() {
        let mut net = Network::new(1.0, 7);
        let _ = net.settle(PathDecision::Fallback, 32);

        let mut relay = Agent::new(1, "relay", 60);
        let mut execution = Agent::new(2, "execution", 60);
        let request = test_intent("issue_credit", 1_000, "k-7");
        let _ = monitor_and_send(
            &mut net,
            &mut relay,
            &mut execution,
            2,
            &payload(2, &request),
        );
        assert_eq!(relay.store.count(), 1);

        net.set_loss(0.0, 9, &[]);
        let lines = net.settle(PathDecision::Keep, 64);
        assert_eq!(lines.last().unwrap().decision, PathDecision::Keep);

        let result = recover_and_forward(&mut net, &mut relay, &mut execution, 2);
        assert_eq!(result, Transmit::Delivered);
        assert_eq!(relay.store.count(), 0);
        assert!(relay
            .journal
            .for_task(2)
            .any(|e| e.status == DeliveryStatus::Recovered));
        assert!(execution
            .journal
            .for_task(2)
            .any(|e| e.status == DeliveryStatus::Acknowledged));
    }

    #[test]
    fn proof_is_deterministic_and_sensitive_to_journal() {
        let policy = Policy::demo();
        let request = test_intent("issue_credit", 42_000, "k-8");
        let mut origin = Agent::new(0, "origin", 60);
        let mut relay = Agent::new(1, "relay", 60);
        origin.record(8, DeliveryStatus::Sent, "sent");
        relay.record(8, DeliveryStatus::Acknowledged, "received");

        let (first, entries) = proof(8, &request, &policy, &[&origin, &relay]);
        let (again, _) = proof(8, &request, &policy, &[&origin, &relay]);
        assert_eq!(first, again);
        assert_eq!(entries, 2);
        assert_eq!(first.len(), 64);

        relay.record(8, DeliveryStatus::Executed, "executed");
        let (changed, _) = proof(8, &request, &policy, &[&origin, &relay]);
        assert_ne!(first, changed);
    }

    #[test]
    fn channel_degrades_and_recovers() {
        let mut net = Network::new(0.0, 1);
        assert_eq!(
            net.settle(PathDecision::Keep, 4).last().unwrap().decision,
            PathDecision::Keep
        );

        net.set_loss(0.8, 3, &[]);
        assert_eq!(
            net.settle(PathDecision::Fallback, 64)
                .last()
                .unwrap()
                .decision,
            PathDecision::Fallback
        );

        net.set_loss(0.0, 5, &[]);
        assert_eq!(
            net.settle(PathDecision::Keep, 64).last().unwrap().decision,
            PathDecision::Keep
        );
    }
}
