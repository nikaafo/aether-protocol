"""Tests for the CI/CD policy gate.

Run: ``python3 scripts/tests/test_policy_gate.py``
Standard library only — same contract as the gate itself.
"""

import contextlib
import copy
import io
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO / "scripts"))
sys.path.insert(0, str(REPO / "sdk" / "python"))

import aether_policy_gate as gate  # noqa: E402
from aether_sdk import receipt as action_receipt  # noqa: E402

EXAMPLES = REPO / "examples" / "policy-gate"
POLICY = EXAMPLES / "policy.json"
CASES = EXAMPLES / "replay.jsonl"
RECEIPTS = EXAMPLES / "receipts"
WORK = REPO / "target" / "tmp" / "policy-gate-tests"

# The demo issuer public key. The seed is derived from the phrase
# `aether-demo-signing-key-v1` (sha256), so the repository holds no secret
# and any implementation can reproduce the signature.
DEMO_PUBLIC_KEY = "66dab217a3ebf510eab576e25405499c70beb64bfe1ab526e0c348fe13f2b9e3"


def run(argv):
    """Run the CLI, capture stdout/stderr, return (exit code, stdout)."""
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = gate.main(argv)
    return code, out.getvalue(), err.getvalue()


def replay_argv(*extra):
    return ["replay", "--policy", str(POLICY), "--cases", str(CASES), *extra]


class LintTests(unittest.TestCase):
    def test_fixture_policy_is_valid(self):
        code, out, _ = run(["lint", "--policy", str(POLICY)])
        self.assertEqual(code, 0, out)
        self.assertIn("lint: OK", out)

    def test_limit_above_cap_is_rejected(self):
        policy = gate.read_json(POLICY)
        policy["autoApproveLimitCents"] = policy["hardCapCents"] + 1
        WORK.mkdir(parents=True, exist_ok=True)
        path = WORK / "broken-policy.json"
        path.write_text(json.dumps(policy), encoding="utf-8")

        code, out, _ = run(["lint", "--policy", str(path)])
        self.assertEqual(code, 1)
        self.assertIn("MUST NOT exceed", out)

    def test_shadow_mode_is_a_warning_and_strict_fails_on_it(self):
        policy = gate.read_json(POLICY)
        policy["mode"] = "shadow"
        WORK.mkdir(parents=True, exist_ok=True)
        path = WORK / "shadow-policy.json"
        path.write_text(json.dumps(policy), encoding="utf-8")

        code, out, _ = run(["lint", "--policy", str(path)])
        self.assertEqual(code, 0)
        self.assertIn("warning", out)

        code, _, _ = run(["lint", "--policy", str(path), "--strict"])
        self.assertEqual(code, 1)

    def test_missing_field_is_rejected(self):
        policy = gate.read_json(POLICY)
        del policy["owner"]
        WORK.mkdir(parents=True, exist_ok=True)
        path = WORK / "incomplete-policy.json"
        path.write_text(json.dumps(policy), encoding="utf-8")

        code, out, _ = run(["lint", "--policy", str(path)])
        self.assertEqual(code, 1)
        self.assertIn("missing required field 'owner'", out)

    def test_non_object_policy_is_rejected(self):
        WORK.mkdir(parents=True, exist_ok=True)
        path = WORK / "array-policy.json"
        path.write_text(json.dumps([{"id": "nope"}]), encoding="utf-8")

        code, out, _ = run(["lint", "--policy", str(path)])
        self.assertEqual(code, 1)
        self.assertIn("MUST be a JSON object", out)


class ReplayTests(unittest.TestCase):
    def test_fixture_passes(self):
        code, out, _ = run(replay_argv())
        self.assertEqual(code, 0, out)
        self.assertIn("cases=14", out)
        self.assertIn("allow=7, deny=6, escalate=1", out)
        self.assertIn("breaking: 0 · waived: 6", out)
        self.assertIn("GATE: PASS", out)


    def test_routing_ladder_matches_the_engine(self):
        """The route is checked before money, with the same words as in engine.rs."""
        policy = copy.deepcopy(gate.read_json(POLICY))
        policy["allowedModels"] = ["claude-sonnet-4"]
        policy["maxCost1mTokensCents"] = 1000
        policy["maxLatencyBudgetMs"] = 800
        policy["requireRoute"] = False

        base = {
            "action": "issue_credit",
            "target": "order-1",
            "amountCents": 100,
            "effect": "reversible",
            "idempotencyKey": "k",
        }

        # An allowed route does not change the action verdict.
        allowed = dict(
            base,
            route={"model": "claude-sonnet-4", "budgetMs": 200, "cost1mCents": 150},
        )
        verdict, rule = gate.evaluate(policy, allowed, {}, {})
        self.assertEqual(verdict, "allow")
        self.assertIn("within auto-approve limit", rule)

        # A forbidden model is a deny, and the rule names what is allowed.
        forbidden = dict(base, route={"model": "gpt-4o", "budgetMs": 100, "cost1mCents": 10})
        verdict, rule = gate.evaluate(policy, forbidden, {}, {})
        self.assertEqual(verdict, "deny")
        self.assertEqual(
            rule,
            "model 'gpt-4o' is not allowed by refunds-limit-v4 (allowed: claude-sonnet-4)",
        )

        # Route price and budget have their own ceilings.
        pricey = dict(
            base, route={"model": "claude-sonnet-4", "budgetMs": 200, "cost1mCents": 1200}
        )
        self.assertIn("over the $10.00 cap", gate.evaluate(policy, pricey, {}, {})[1])
        slow = dict(
            base, route={"model": "claude-sonnet-4", "budgetMs": 900, "cost1mCents": 100}
        )
        self.assertIn("exceeds the 800 ms ceiling", gate.evaluate(policy, slow, {}, {})[1])

        # requireRoute: without a declared route the action is not permitted.
        policy["requireRoute"] = True
        verdict, rule = gate.evaluate(policy, base, {}, {})
        self.assertEqual(verdict, "deny")
        self.assertIn("requires an explicit route", rule)

    def test_ignoring_waivers_fails_the_gate(self):
        code, out, _ = run(replay_argv("--no-exceptions"))
        self.assertEqual(code, 1, out)
        self.assertIn("breaking: 6", out)
        self.assertIn("exposure at risk: $2350.00", out)
        self.assertIn("GATE: FAIL", out)

    def test_shadow_flag_never_fails(self):
        code, out, _ = run(replay_argv("--no-exceptions", "--shadow"))
        self.assertEqual(code, 0, out)
        self.assertIn("GATE: SHADOW", out)

    def test_shadow_policy_runs_report_only(self):
        policy = gate.read_json(POLICY)
        policy["mode"] = "shadow"
        WORK.mkdir(parents=True, exist_ok=True)
        path = WORK / "shadow-policy.json"
        path.write_text(json.dumps(policy), encoding="utf-8")

        code, out, _ = run(["replay", "--policy", str(path), "--cases", str(CASES)])
        self.assertEqual(code, 0, out)
        self.assertIn("GATE: SHADOW", out)

        code, out, _ = run(
            ["replay", "--policy", str(path), "--cases", str(CASES), "--require-enforce"]
        )
        self.assertEqual(code, 0, out)  # no findings, so nothing to fail on

        code, out, _ = run(
            [
                "replay",
                "--policy",
                str(path),
                "--cases",
                str(CASES),
                "--require-enforce",
                "--no-exceptions",
            ]
        )
        self.assertEqual(code, 1, out)

    def test_expectation_mismatch_fails(self):
        case = json.loads(CASES.read_text(encoding="utf-8").splitlines()[0])
        case["expect"] = {"verdict": "deny"}
        WORK.mkdir(parents=True, exist_ok=True)
        path = WORK / "wrong-expectation.jsonl"
        path.write_text(json.dumps(case) + "\n", encoding="utf-8")

        code, out, _ = run(["replay", "--policy", str(POLICY), "--cases", str(path)])
        self.assertEqual(code, 1, out)
        self.assertIn("expected verdict deny, got allow", out)

    def test_json_report_is_written(self):
        WORK.mkdir(parents=True, exist_ok=True)
        report_path = WORK / "report.json"
        code, out, _ = run(replay_argv("--report", str(report_path)))
        self.assertEqual(code, 0, out)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(report["cases"], 14)
        self.assertEqual(report["breaking"], 0)
        self.assertEqual(report["whitelisted"], 6)
        self.assertFalse(report["failed"])

    def test_github_annotations(self):
        code, out, _ = run(replay_argv("--github-annotations"))
        self.assertEqual(code, 0, out)
        self.assertIn("::warning title=policy gate: r-003", out)

    def test_missing_cases_flag_is_a_usage_error(self):
        code, _, err = run(["replay", "--policy", str(POLICY)])
        self.assertEqual(code, 2)
        self.assertIn("requires --policy and --cases", err)


class ReceiptTests(unittest.TestCase):
    def argv(self, *extra):
        # The samples are signed with the demo key, so the key is passed by default:
        # a gate that cannot verify a signature must not pass.
        return [
            "receipts",
            "--receipts",
            str(RECEIPTS),
            "--public-key",
            DEMO_PUBLIC_KEY,
            *extra,
        ]

    def test_fixture_receipts_pass(self):
        code, out, _ = run(self.argv("--policy", str(POLICY)))
        self.assertEqual(code, 0, out)
        self.assertIn("receipts=3", out)
        self.assertIn("GATE: PASS", out)

    def test_tampered_receipt_fails(self):
        WORK.mkdir(parents=True, exist_ok=True)
        sealed = json.loads((RECEIPTS / "act-5001.json").read_text(encoding="utf-8"))
        tampered = copy.deepcopy(sealed)
        tampered["intent"]["amount_cents"] = 1
        path = WORK / "tampered-receipt.json"
        path.write_text(json.dumps(tampered), encoding="utf-8")

        code, out, _ = run(
            ["receipts", "--receipts", str(path), "--public-key", DEMO_PUBLIC_KEY]
        )
        self.assertEqual(code, 1, out)
        self.assertIn("digest mismatch", out)

    def test_policy_binding_is_enforced(self):
        other = gate.read_json(POLICY)
        other["id"] = "refunds-limit-v3"
        other["version"] = "v3"
        WORK.mkdir(parents=True, exist_ok=True)
        path = WORK / "v3-policy.json"
        path.write_text(json.dumps(other), encoding="utf-8")

        code, out, _ = run(self.argv("--policy", str(path)))
        self.assertEqual(code, 1, out)
        self.assertIn("gate expects refunds-limit-v3 v3", out)

        code, out, _ = run(self.argv("--policy", str(path), "--allow-any-policy"))
        self.assertEqual(code, 0, out)

    def test_require_signature(self):
        # Without a key the gate must refuse, not "verify" the shape.
        code, _out, err = run(
            ["receipts", "--receipts", str(RECEIPTS), "--require-signature"]
        )
        self.assertEqual(code, 2, err)
        self.assertIn("--public-key", err)

    def test_signed_receipts_require_a_public_key(self):
        code, _out, err = run(["receipts", "--receipts", str(RECEIPTS)])
        self.assertEqual(code, 2, err)
        self.assertIn("--public-key", err)

    def test_require_signature_with_public_key_passes(self):
        code, out, _ = run(self.argv("--require-signature"))
        self.assertEqual(code, 0, out)
        self.assertIn("GATE: PASS", out)

    def test_require_signature_with_wrong_key_fails(self):
        code, out, _ = run(
            [
                "receipts",
                "--receipts",
                str(RECEIPTS),
                "--require-signature",
                "--public-key",
                "00" * 32,
            ]
        )
        self.assertEqual(code, 1, out)
        self.assertIn("does not verify", out)

    def test_forged_signature_is_rejected_with_a_key(self):
        """A signature made of base64 zeros used to pass. Now it does not."""
        WORK.mkdir(parents=True, exist_ok=True)
        sealed = json.loads((RECEIPTS / "act-5001.json").read_text(encoding="utf-8"))
        forged = copy.deepcopy(sealed)
        forged["signature"]["value"] = "A" * 86 + "=="
        path = WORK / "forged-signature.json"
        path.write_text(json.dumps(forged), encoding="utf-8")

        code, out, _ = run(
            ["receipts", "--receipts", str(path), "--require-signature",
             "--public-key", DEMO_PUBLIC_KEY]
        )
        self.assertEqual(code, 1, out)
        self.assertIn("does not verify", out)

    def test_unsigned_receipt_object_is_rejected(self):
        sealed = json.loads((RECEIPTS / "act-5001.json").read_text(encoding="utf-8"))
        del sealed["proof"]
        problems = action_receipt.verify_receipt(sealed)
        self.assertTrue(any("proof is missing" in problem for problem in problems))


if __name__ == "__main__":
    unittest.main(verbosity=2)
