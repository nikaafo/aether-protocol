#!/usr/bin/env python3
"""Tests for the reference connector: signature check and apply-once idempotency."""

import importlib.util
import os
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("connector", HERE / "connector.py")
connector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(connector)


class ConnectorTests(unittest.TestCase):
    def test_a_valid_signature_passes_and_a_tampered_one_fails(self):
        import hashlib
        import hmac

        secret, ts, body = "shared", "1700000000", '{"actionId":"act-1"}'
        sig = hmac.new(secret.encode(), ("%s.%s" % (ts, body)).encode(), hashlib.sha256).hexdigest()
        self.assertTrue(connector.verify_signature(secret, ts, body, sig))
        self.assertFalse(connector.verify_signature("other", ts, body, sig))
        self.assertFalse(connector.verify_signature(secret, ts, body + "x", sig))

    def test_the_side_effect_is_applied_once_per_action_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "state.json")
            action = {"actionId": "act-1", "action": "issue_credit", "target": "order-1"}
            self.assertEqual(connector.apply_once(path, action), "applied")
            self.assertEqual(connector.apply_once(path, action), "already-applied")
            self.assertEqual(connector.load_state(path)["applied"]["act-1"]["target"], "order-1")


if __name__ == "__main__":
    unittest.main()
