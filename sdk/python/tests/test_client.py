"""Contract tests for the Python action client.

Run: ``python3 sdk/python/tests/test_client.py`` (standard library only).
"""

import io
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from aether_sdk.client import (  # noqa: E402
    AetherClient,
    AetherError,
    DuplicateAction,
    QuotaExceeded,
)


def response(body: dict) -> io.BytesIO:
    buf = io.BytesIO(json.dumps(body).encode())
    buf.__enter__ = lambda: buf  # type: ignore[attr-defined]
    buf.__exit__ = lambda *a: False  # type: ignore[attr-defined]
    return buf


def http_error(code: int, body: dict) -> Exception:
    return __import__("urllib.error", fromlist=["HTTPError"]).HTTPError(
        "http://api.test", code, "x", {}, io.BytesIO(json.dumps(body).encode())
    )


class ClientTest(unittest.TestCase):
    def setUp(self) -> None:
        self.client = AetherClient("http://api.test", "sk-test")

    def test_declare_sends_the_intent_with_its_key(self) -> None:
        with mock.patch("aether_sdk.client.urllib.request.urlopen", return_value=response({"id": "act_1"})) as m:
            self.client.declare("issue_credit", "cust_42", amount_cents=12000, idempotency_key="order-1")
        req = m.call_args[0][0]
        body = json.loads(req.data.decode())
        self.assertEqual(body["idempotency_key"], "order-1")
        self.assertEqual(body["amount_cents"], 12000)
        self.assertEqual(body["target"], "cust_42")
        self.assertEqual(req.get_header("Authorization"), "Bearer sk-test")

    def test_duplicate_keeps_the_original_action(self) -> None:
        with mock.patch(
            "aether_sdk.client.urllib.request.urlopen",
            side_effect=http_error(409, {"id": "act_2", "original_action_id": "act_1"}),
        ):
            with self.assertRaises(DuplicateAction) as ctx:
                self.client.declare("issue_credit", "cust_42", idempotency_key="order-1")
        self.assertEqual(ctx.exception.original_action_id, "act_1")

    def test_full_plan_is_quota_exceeded(self) -> None:
        with mock.patch(
            "aether_sdk.client.urllib.request.urlopen",
            side_effect=http_error(402, {"error": {"code": "period_limit_reached", "message": "plan limit reached"}}),
        ):
            with self.assertRaises(QuotaExceeded):
                self.client.declare("issue_credit", "cust_42")

    def test_unknown_failure_keeps_code_and_status(self) -> None:
        with mock.patch(
            "aether_sdk.client.urllib.request.urlopen",
            side_effect=http_error(500, {"error": {"code": "error", "message": "boom"}}),
        ):
            with self.assertRaises(AetherError) as ctx:
                self.client.get("act_1")
        self.assertEqual(ctx.exception.status, 500)
        self.assertEqual(ctx.exception.code, "error")

    def test_execute_and_receipt_hit_the_action_endpoints(self) -> None:
        with mock.patch(
            "aether_sdk.client.urllib.request.urlopen",
            side_effect=lambda *a, **k: response({"id": "act_1"}),
        ) as m:
            self.client.execute("act_1")
            self.client.receipt("act_1")
        urls = [c[0][0].full_url for c in m.call_args_list]
        self.assertTrue(urls[0].endswith("/v1/actions/act_1/execute"))
        self.assertTrue(urls[1].endswith("/v1/actions/act_1/receipt"))


if __name__ == "__main__":
    unittest.main()
