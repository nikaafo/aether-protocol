//! The state machine, as a matrix.
//!
//! Enums drift silently: a variant is renamed, a serialization rule changes, a new
//! status appears and nothing fails. This file pins every value an action and a
//! journal entry can take, in one place, so a rename is a red build — and it pins
//! the invariant the receipt relies on: an in-flight journal is not evidence.
//!
//! Run: `cargo test -p aether-control --test state_machine`

use aether_control::model::{ActionStatus, Effect, JournalStatus, PolicyMode, Verdict};

/// Every status a governed action can be in, and its wire form.
const ACTION_STATUSES: &[(&str, ActionStatus)] = &[
    ("approved", ActionStatus::Approved),
    ("pending", ActionStatus::Pending),
    ("executed", ActionStatus::Executed),
    ("blocked", ActionStatus::Blocked),
    ("recovered", ActionStatus::Recovered),
    ("failed", ActionStatus::Failed),
];

/// Every journal status. `connector` is written by the webhook connector after an
/// execute and is **not** part of the signed receipt (`docs/CONNECTOR.md`).
const JOURNAL_STATUSES: &[(&str, JournalStatus)] = &[
    ("sent", JournalStatus::Sent),
    ("acknowledged", JournalStatus::Acknowledged),
    ("executed", JournalStatus::Executed),
    ("failed", JournalStatus::Failed),
    ("recovered", JournalStatus::Recovered),
    ("escalated", JournalStatus::Escalated),
    ("denied", JournalStatus::Denied),
    ("connector", JournalStatus::Connector),
];

/// The journal statuses a **signed receipt** may carry, capitalised (`spec/action-receipt-v1.0.md` §2.1).
const RECEIPT_JOURNAL_STATUSES: &[&str] = &[
    "Sent",
    "Acknowledged",
    "Executed",
    "Failed",
    "Recovered",
    "Escalated",
    "Denied",
];

/// The receipt statuses that may **end** a journal: an in-flight receipt is not evidence yet.
const TERMINAL: &[&str] = &["Executed", "Denied", "Escalated", "Failed", "Recovered"];

#[test]
fn action_status_round_trips_and_the_set_is_pinned() {
    for (wire, status) in ACTION_STATUSES {
        assert_eq!(status.as_str(), *wire, "wire form drifted");
        assert_eq!(ActionStatus::parse(wire), Some(*status), "parse({wire})");
    }
    // Fail-closed: an unknown value never silently becomes a status.
    assert_eq!(ActionStatus::parse("denied"), None, "denied is a receipt verdict, not an action status");
    assert_eq!(ActionStatus::parse("Sent"), None, "action statuses are lowercase on the wire");
}

#[test]
fn journal_status_round_trips_and_the_set_is_pinned() {
    for (wire, status) in JOURNAL_STATUSES {
        assert_eq!(status.as_str(), *wire, "wire form drifted");
        assert_eq!(JournalStatus::parse(wire), Some(*status), "parse({wire})");
        // parse is case-insensitive: the receipt capitalises, the API lowercases.
        assert_eq!(JournalStatus::parse(&wire.to_uppercase()), Some(*status), "case-insensitive parse({wire})");
    }
    assert_eq!(JournalStatus::parse("done"), None, "unknown journal status must be refused");
}

#[test]
fn every_receipt_journal_status_is_a_known_journal_status() {
    for wire in RECEIPT_JOURNAL_STATUSES {
        assert!(
            JournalStatus::parse(wire).is_some(),
            "receipt status {wire} must be a known journal status"
        );
    }
}

#[test]
fn connector_is_journal_only_and_not_a_receipt_status() {
    assert!(!RECEIPT_JOURNAL_STATUSES.contains(&"Connector"));
    assert_eq!(JournalStatus::Connector.as_str(), "connector");
    assert_eq!(JournalStatus::parse("connector"), Some(JournalStatus::Connector));
}

#[test]
fn terminal_statuses_partition_the_receipt_journal() {
    for wire in TERMINAL {
        assert!(RECEIPT_JOURNAL_STATUSES.contains(wire), "{wire} must be a receipt status");
    }
    for wire in RECEIPT_JOURNAL_STATUSES {
        let in_flight = matches!(*wire, "Sent" | "Acknowledged");
        assert_eq!(
            !in_flight,
            TERMINAL.contains(wire),
            "{wire}: terminal/in-flight classification mismatch"
        );
    }
    // The partition is exhaustive and the in-flight set is exactly {Sent, Acknowledged}.
    assert_eq!(RECEIPT_JOURNAL_STATUSES.len() - TERMINAL.len(), 2, "exactly two in-flight statuses");
}

#[test]
fn verdict_effect_and_policy_mode_round_trip() {
    for (wire, verdict) in [
        ("allow", Verdict::Allow),
        ("deny", Verdict::Deny),
        ("escalate", Verdict::Escalate),
    ] {
        assert_eq!(Verdict::parse(wire), Some(verdict));
        assert_eq!(verdict.as_str(), wire, "verdict wire form drifted");
    }
    assert_eq!(Verdict::parse("block"), None);

    for (wire, effect) in [("reversible", Effect::Reversible), ("irreversible", Effect::Irreversible)] {
        assert_eq!(Effect::parse(wire), Some(effect));
    }
    assert_eq!(Effect::parse("none"), None);

    for (wire, mode) in [("shadow", PolicyMode::Shadow), ("enforce", PolicyMode::Enforce)] {
        assert_eq!(PolicyMode::parse(wire), Some(mode));
        assert_eq!(mode.as_str(), wire);
    }
    assert_eq!(PolicyMode::parse("record"), None, "the mode is shadow | enforce, never record");
}
