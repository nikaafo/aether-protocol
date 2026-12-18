"""Tests for policy_synth v0.1 (policy-from-replay threshold search).

Run: ``python3 scripts/tests/test_policy_synth.py``
Standard library only — same contract as the synthesizer itself.
"""

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO / "scripts"))
sys.path.insert(0, str(REPO / "sdk" / "python"))

import aether_policy_gate as gate  # noqa: E402
import policy_synth as synth  # noqa: E402

SYNTH = REPO / "examples" / "policy-synth"
GATE_CASES = REPO / "examples" / "policy-gate" / "replay.jsonl"


def quiet(fn, *args, **kwargs):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = fn(*args, **kwargs)
    return code, out.getvalue(), err.getvalue()


class HistorySynthTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.out = Path(self.tmp.name)
        code, _, err = quiet(
            synth.main,
            [
                "derive",
                "--history", str(SYNTH / "history.jsonl"),
                "--mapping", str(SYNTH / "mapping.json"),
                "--outcomes", str(SYNTH / "outcomes.jsonl"),
                "--owner", "Head of Support Ops",
                "--out-dir", str(self.out),
            ],
        )
        self.assertEqual(code, 0, err)
        self.policy = gate.read_json(self.out / "candidate.policy.json")
        self.report = (self.out / "report.md").read_text(encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_candidate_passes_lint_and_is_shadow(self):
        errors, _ = gate.lint_policy(self.policy)
        self.assertEqual(errors, [])
        self.assertEqual(self.policy["mode"], "shadow")

    def test_six_fixture_requirements(self):
        # 1. 300 actions, 2 types, 0 unusable rows
        self.assertEqual(self.policy["allowedActions"], ["issue_credit", "issue_store_credit"])
        self.assertIn("| rows read | 300 |", self.report)
        self.assertIn("| unusable rows | 0 |", self.report)
        # 2. auto-approve limit just below the smallest reversal ($420)
        self.assertEqual(self.policy["autoApproveLimitCents"], 41999)
        self.assertIn("$419.99", self.report)
        # 3. duplicate key blocked by rule, not by amount
        self.assertTrue(self.policy["forbidDuplicates"])
        self.assertIn("key-1080", self.report)
        # 4. route violations: rare models denied
        self.assertEqual(self.policy["allowedModels"], ["claude-sonnet-4"])
        self.assertIn("| route violations (rare models) | 2 |", self.report)
        # 5. hard cap keeps $1,800 and denies $2,100+ reversals
        self.assertEqual(self.policy["hardCapCents"], 200000)
        self.assertIn("$2000.00", self.report)
        # 6. time split: no duplicate key leaks into the holdout
        self.assertIn("leakage (duplicate key in both parts): none", self.report)

    def test_no_known_bad_action_is_auto_approved(self):
        self.assertIn("known bad actions auto-approved: **0**", self.report)
        self.assertNotIn("BAD AUTO-APPROVED", self.report)


class CasesSynthTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.out = Path(self.tmp.name)
        code, _, err = quiet(
            synth.main,
            ["derive", "--cases", str(GATE_CASES), "--out-dir", str(self.out)],
        )
        self.assertEqual(code, 0, err)
        self.policy = gate.read_json(self.out / "candidate.policy.json")
        self.cases = gate.read_jsonl(GATE_CASES)

    def tearDown(self):
        self.tmp.cleanup()

    def test_candidate_matches_all_replay_expectations(self):
        self.assertEqual(self.policy["id"], "refunds-limit-v4")
        self.assertEqual(self.policy["version"], "v4")
        self.assertEqual(self.policy["mode"], "shadow")
        report = gate.replay(self.policy, self.cases, shadow=False)
        self.assertEqual(report["expectation_failures"], 0)
        self.assertEqual(report["breaking"], 0)

    def test_thresholds_follow_the_cases(self):
        self.assertEqual(self.policy["allowedActions"], ["issue_credit", "issue_store_credit"])
        self.assertEqual(self.policy["autoApproveLimitCents"], 30000)
        self.assertEqual(self.policy["hardCapCents"], 150000)
        self.assertEqual(self.policy["maxCost1mTokensCents"], 1000)
        self.assertEqual(self.policy["maxLatencyBudgetMs"], 800)
        self.assertTrue(self.policy["forbidDuplicates"])


class InvariantTests(unittest.TestCase):
    def test_raising_a_cap_requires_allow_raise(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            # Pretend an earlier, tighter candidate is already in out-dir.
            existing = {
                "id": "policy-from-replay",
                "version": "v1",
                "mode": "shadow",
                "autoApproveLimitCents": 10000,
                "hardCapCents": 50000,
            }
            (out / "candidate.policy.json").write_text(json.dumps(existing), encoding="utf-8")
            args = [
                "derive",
                "--history", str(SYNTH / "history.jsonl"),
                "--mapping", str(SYNTH / "mapping.json"),
                "--outcomes", str(SYNTH / "outcomes.jsonl"),
                "--out-dir", str(out),
            ]
            code, _, err = quiet(synth.main, args)
            self.assertEqual(code, 1)
            self.assertIn("--allow-raise", err)
            code, _, err = quiet(synth.main, args + ["--allow-raise"])
            self.assertEqual(code, 0, err)
            policy = gate.read_json(out / "candidate.policy.json")
            self.assertEqual(policy["autoApproveLimitCents"], 41999)


if __name__ == "__main__":
    unittest.main(verbosity=2)
