"""Tests for the OpenTelemetry attribute mapping.

Run: ``python3 sdk/python/tests/test_otel.py`` (standard library only).
"""

import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
REPO = HERE.parents[3]
sys.path.insert(0, str(REPO / "sdk" / "python"))

from aether_sdk import otel  # noqa: E402

ALLOW = {
    "decision": True,
    "context": {
        "aether": {
            "verdict": "allow",
            "rule": "within auto-approve limit $500.00",
            "policy": {"id": "refunds-limit-v3", "version": "v3"},
            "latency_ms": 2,
            "action_id": "act-1101",
        }
    },
}

DENY = {
    "decision": False,
    "context": {
        "aether": {
            "verdict": "deny",
            "rule": "amount $2500.00 exceeds hard cap $2000.00",
            "policy": {"id": "refunds-limit-v3", "version": "v3"},
        }
    },
}

RECEIPT = {
    "spec": "aether-action-receipt/0.1",
    "proof": {"alg": "sha256", "hash": "AB" * 32},
}


class SpanAttributes(unittest.TestCase):
    def test_allowed_recorded_decision(self):
        attributes = otel.span_attributes(ALLOW, org="org_acme", workflow="Refunds & credits")
        self.assertEqual(attributes[otel.ALLOWED], True)
        self.assertEqual(attributes[otel.VERDICT], "allow")
        self.assertEqual(attributes[otel.POLICY_ID], "refunds-limit-v3")
        self.assertEqual(attributes[otel.POLICY_VERSION], "v3")
        self.assertEqual(attributes[otel.ACTION_ID], "act-1101")
        self.assertEqual(attributes[otel.RECORDED], True)
        self.assertEqual(attributes[otel.DECISION_LATENCY_MS], 2)
        self.assertEqual(attributes[otel.ORG], "org_acme")
        self.assertEqual(attributes[otel.WORKFLOW], "Refunds & credits")

    def test_deny_without_recording_has_no_action_id(self):
        attributes = otel.span_attributes(DENY)
        self.assertEqual(attributes[otel.ALLOWED], False)
        self.assertEqual(attributes[otel.RECORDED], False)
        self.assertNotIn(otel.ACTION_ID, attributes)
        self.assertIn("exceeds hard cap", attributes[otel.RULE])

    def test_receipt_digest_is_normalized(self):
        attributes = otel.span_attributes(ALLOW, RECEIPT)
        self.assertEqual(attributes[otel.RECEIPT_DIGEST], "ab" * 32)
        self.assertEqual(attributes[otel.RECEIPT_SPEC], "aether-action-receipt/0.1")

    def test_0x_prefix_is_stripped(self):
        receipt = {"proof": {"hash": "0x" + "cd" * 32}}
        attributes = otel.span_attributes(ALLOW, receipt)
        self.assertEqual(attributes[otel.RECEIPT_DIGEST], "cd" * 32)

    def test_values_are_primitives_only(self):
        attributes = otel.span_attributes(ALLOW, RECEIPT, org="org_acme")
        for name, value in attributes.items():
            self.assertIsInstance(value, (str, bool, int, float), name)

    def test_malformed_input_fails_loudly(self):
        with self.assertRaises(TypeError):
            otel.span_attributes("not a decision")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            otel.span_attributes(ALLOW, "not a receipt")  # type: ignore[arg-type]

    def test_unknown_fields_are_ignored(self):
        attributes = otel.span_attributes({"decision": True, "context": {"other": 1}})
        self.assertEqual(attributes, {otel.ALLOWED: True})


if __name__ == "__main__":
    unittest.main()
