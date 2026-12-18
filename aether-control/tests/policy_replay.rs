//! Replay fixture parity: the Rust policy engine and the CI gate must agree.
//!
//! `scripts/aether_policy_gate.py` re-implements the decision ladder in Python so
//! that a CI job needs no Rust toolchain. This test pins both implementations to
//! the same golden fixture — `examples/policy-gate/replay.jsonl` — so they cannot
//! drift apart without a red build.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use aether_control::engine;
use aether_control::model::{Intent, Policy, Verdict};
use serde::Deserialize;

fn example_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../examples/policy-gate")
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Case {
    id: String,
    intent: Intent,
    #[serde(default)]
    prior_executed: Vec<String>,
    #[serde(default)]
    executed_action: Option<String>,
    #[serde(default)]
    approved_by: Vec<String>,
    expect: Expect,
    #[serde(default)]
    observed: Option<Observed>,
    #[serde(default)]
    breaking_ok: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Expect {
    verdict: String,
    #[serde(default)]
    rule_contains: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Observed {
    #[serde(default)]
    verdict: Option<String>,
    #[serde(default)]
    executed: Option<bool>,
}

fn load_cases() -> Vec<Case> {
    let path = example_dir().join("replay.jsonl");
    let text = fs::read_to_string(&path).expect("read replay fixture");
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("parse replay case"))
        .collect()
}

fn load_policy() -> Policy {
    let path = example_dir().join("policy.json");
    let raw = fs::read(&path).expect("read policy fixture");
    serde_json::from_slice(&raw).expect("parse policy fixture")
}

#[test]
fn replay_fixture_matches_rust_engine() {
    let policy = load_policy();
    let cases = load_cases();
    assert_eq!(cases.len(), 14, "the gate ships with 14 replay cases");

    let mut verdicts: HashMap<&'static str, u32> = HashMap::new();
    let mut dropped = 0;
    let mut unwaived = 0;
    let mut changed = 0;

    for case in &cases {
        let executed: HashMap<String, String> = case
            .prior_executed
            .iter()
            .map(|key| {
                (
                    key.clone(),
                    case.executed_action
                        .clone()
                        .unwrap_or_else(|| "prior-action".into()),
                )
            })
            .collect();
        let approved: HashMap<String, String> = case
            .approved_by
            .iter()
            .map(|who| (who.clone(), who.clone()))
            .collect();

        let decision = engine::evaluate(&policy, &case.intent, &executed, &approved);
        assert_eq!(
            decision.verdict.as_str(),
            case.expect.verdict,
            "case {} produced the wrong verdict (rule: {})",
            case.id,
            decision.rule
        );
        if let Some(fragment) = &case.expect.rule_contains {
            assert!(
                decision.rule.contains(fragment),
                "case {} rule {:?} does not contain {:?}",
                case.id,
                decision.rule,
                fragment
            );
        }
        *verdicts.entry(decision.verdict.as_str()).or_insert(0) += 1;

        let executed_before = case
            .observed
            .as_ref()
            .and_then(|observed| observed.executed)
            .unwrap_or_else(|| {
                case.observed.as_ref().and_then(|o| o.verdict.as_deref()) == Some("allow")
            });
        if let Some(observed) = &case.observed {
            if observed.verdict.as_deref() != Some(decision.verdict.as_str()) {
                changed += 1;
            }
        }
        if executed_before && decision.verdict != Verdict::Allow {
            dropped += 1;
            if case.breaking_ok.is_none() {
                unwaived += 1;
            }
        }
    }

    assert_eq!(verdicts.get("allow"), Some(&7));
    assert_eq!(verdicts.get("deny"), Some(&6));
    assert_eq!(verdicts.get("escalate"), Some(&1));
    assert_eq!(changed, 8, "eight historical verdicts change");
    assert_eq!(dropped, 6, "six historically executed actions change");
    assert_eq!(
        unwaived, 0,
        "every behaviour change carries a documented waiver"
    );
}

#[test]
fn every_waived_change_documents_its_reason() {
    for case in load_cases() {
        if let Some(exception) = case.breaking_ok {
            let reason = exception
                .get("reason")
                .and_then(|value| value.as_str())
                .unwrap_or_default();
            assert!(
                reason.len() >= 10,
                "case {} waives a behaviour change without a reason",
                case.id
            );
        }
    }
}
