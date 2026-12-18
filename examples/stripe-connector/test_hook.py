#!/usr/bin/env python3
"""Tests for the Stripe connector shim. Stdlib only: ``python3 test_hook.py``."""

import hashlib
import hmac
import json
import os
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import hook

SECRET = "whsec_test"
TIMESTAMP = "1700000000"


class FakeStripe(BaseHTTPRequestHandler):
    requests = []

    def log_message(self, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(length).decode("utf-8")
        FakeStripe.requests.append(
            {
                "path": self.path,
                "idempotency": self.headers.get("Idempotency-Key"),
                "authorization": self.headers.get("Authorization"),
                "body": body,
            }
        )
        payload = json.dumps({"id": "re_test_1", "status": "succeeded"}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


class StripeConnectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stripe = ThreadingHTTPServer(("127.0.0.1", 0), FakeStripe)
        threading.Thread(target=cls.stripe.serve_forever, daemon=True).start()
        os.environ.update(
            {
                "STRIPE_TEST_KEY": "sk_test_x",
                "STRIPE_API_BASE": "http://127.0.0.1:%d" % cls.stripe.server_address[1],
                "CONNECTOR_SHARED_SECRET": SECRET,
                "CONNECTOR_ACTIONS": "issue_credit",
            }
        )
        os.environ.pop("CONNECTOR_PAYMENT_INTENT", None)
        cls.connector = hook.make_server("127.0.0.1:0")
        threading.Thread(target=cls.connector.serve_forever, daemon=True).start()
        cls.url = "http://127.0.0.1:%d/hook" % cls.connector.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.connector.shutdown()
        cls.stripe.shutdown()
        cls.connector.server_close()
        cls.stripe.server_close()

    def setUp(self):
        FakeStripe.requests.clear()

    def _post(self, payload, secret=SECRET, sign=True):
        body = json.dumps(payload)
        request = urllib.request.Request(
            self.url, data=body.encode("utf-8"), method="POST"
        )
        request.add_header("content-type", "application/json")
        request.add_header("x-aether-timestamp", TIMESTAMP)
        if sign:
            digest = hmac.new(
                secret.encode("utf-8"),
                ("%s.%s" % (TIMESTAMP, body)).encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            request.add_header("x-aether-signature", digest)
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read().decode("utf-8"))

    def _payload(self, **overrides):
        payload = {
            "actionId": "act-1",
            "action": "issue_credit",
            "target": "pi_test_1",
            "amountCents": 42000,
            "orgId": "org_acme",
        }
        payload.update(overrides)
        return payload

    def test_signed_refund_reaches_stripe_once_with_idempotency_key(self):
        status, response = self._post(self._payload())
        self.assertEqual(status, 200)
        self.assertTrue(response["ok"])
        self.assertEqual(len(FakeStripe.requests), 1)
        request = FakeStripe.requests[0]
        self.assertEqual(request["path"], "/v1/refunds")
        self.assertEqual(request["idempotency"], "act-1")
        self.assertEqual(request["authorization"], "Bearer sk_test_x")
        self.assertIn("amount=42000", request["body"])
        self.assertIn("payment_intent=pi_test_1", request["body"])

    def test_forged_or_unsigned_request_never_reaches_stripe(self):
        status, _ = self._post(self._payload(), secret="whsec_wrong")
        self.assertEqual(status, 401)
        status, _ = self._post(self._payload(), sign=False)
        self.assertEqual(status, 401)
        self.assertEqual(FakeStripe.requests, [])

    def test_disallowed_action_and_unknown_target_never_reach_stripe(self):
        status, _ = self._post(self._payload(action="delete_account"))
        self.assertEqual(status, 400)
        status, _ = self._post(self._payload(target="order-778"))
        self.assertEqual(status, 400)
        self.assertEqual(FakeStripe.requests, [])

    def test_retry_reuses_the_same_idempotency_key(self):
        self.assertEqual(self._post(self._payload())[0], 200)
        self.assertEqual(self._post(self._payload())[0], 200)
        keys = [request["idempotency"] for request in FakeStripe.requests]
        self.assertEqual(keys, ["act-1", "act-1"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
