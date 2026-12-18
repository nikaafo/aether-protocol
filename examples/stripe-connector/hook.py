#!/usr/bin/env python3
"""Stripe refunds connector for Aether (generic-webhook connector #1).

Aether's control plane POSTs every **real** execution to `policy.connector_url`
and only then does the side effect happen in Stripe:

    Aether control ──POST /hook──▶ hook.py ──POST /v1/refunds──▶ Stripe (test mode)

Guarantees this shim adds on top of the control plane:
  * signature — when `CONNECTOR_SHARED_SECRET` is set (the same value as
    `CONTROL_WEBHOOK_SECRET` on the control plane), the request must carry
    `x-aether-signature = hex(HMAC-SHA256(secret, "{x-aether-timestamp}.{body}"))`.
    A forged request never reaches Stripe (401).
  * idempotency — Stripe `Idempotency-Key` is the Aether `actionId`, so a
    retried delivery of the same action cannot refund twice.
  * allow-list — only `CONNECTOR_ACTIONS` (default `issue_credit`) are refunded;
    anything else is refused before Stripe is called (400).
  * deny / duplicate never arrive here: Aether never calls a connector when the
    decision is deny or the idempotency key is already burned.

Environment:
  STRIPE_TEST_KEY           sk_test_… (required)
  CONNECTOR_SHARED_SECRET   same as CONTROL_WEBHOOK_SECRET (optional, recommended)
  CONNECTOR_ACTIONS         comma-separated allow-list, default "issue_credit"
  CONNECTOR_PAYMENT_INTENT  fallback Stripe PaymentIntent when `target` has no
                            `pi_`/`ch_` prefix (single-pilot convenience)
  STRIPE_API_BASE           default https://api.stripe.com (override in tests)
  CONNECTOR_ADDR            default 127.0.0.1:8099

Run:  STRIPE_TEST_KEY=sk_test_… CONNECTOR_SHARED_SECRET=… python3 hook.py
"""

import hashlib
import hmac
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DEFAULT_ADDR = "127.0.0.1:8099"


def verify_signature(secret, timestamp, body, signature):
    """Constant-time check of `x-aether-signature` (same formula as control)."""
    if not secret:
        return True
    if not timestamp or not signature:
        return False
    expected = hmac.new(
        secret.encode("utf-8"),
        ("%s.%s" % (timestamp, body)).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected, signature.strip().lower())


def payment_intent_for(target, fallback=""):
    target = (target or "").strip()
    if target.startswith("pi_") or target.startswith("ch_"):
        return target
    return fallback or ""


def stripe_refund(api_base, secret_key, action_id, payment_intent, amount_cents):
    """POST /v1/refunds with Idempotency-Key = actionId. Returns (status, body)."""
    form = urllib.parse.urlencode(
        {"payment_intent": payment_intent, "amount": int(amount_cents)}
    ).encode("utf-8")
    request = urllib.request.Request(
        api_base.rstrip("/") + "/v1/refunds",
        data=form,
        method="POST",
        headers={
            "Authorization": "Bearer %s" % secret_key,
            "Idempotency-Key": action_id,
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, response.read().decode("utf-8")
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode("utf-8", "replace")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # quiet by default
        if os.environ.get("CONNECTOR_VERBOSE") == "1":
            sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def _reply(self, status, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.send_header("connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path.split("?")[0] != "/hook":
            self._reply(404, {"ok": False, "error": "not found"})
            return
        length = int(self.headers.get("content-length") or 0)
        raw = self.rfile.read(length) if length else b""
        body = raw.decode("utf-8", "replace")

        secret = os.environ.get("CONNECTOR_SHARED_SECRET", "")
        if not verify_signature(
            secret,
            self.headers.get("x-aether-timestamp", ""),
            body,
            self.headers.get("x-aether-signature", ""),
        ):
            self._reply(401, {"ok": False, "error": "bad signature"})
            return

        try:
            payload = json.loads(body or "{}")
        except ValueError:
            self._reply(400, {"ok": False, "error": "body is not JSON"})
            return

        action_id = str(payload.get("actionId") or "")
        action = str(payload.get("action") or "")
        target = str(payload.get("target") or "")
        amount_cents = int(payload.get("amountCents") or 0)
        allow = [
            item.strip()
            for item in os.environ.get("CONNECTOR_ACTIONS", "issue_credit").split(",")
            if item.strip()
        ]
        if not action_id or amount_cents <= 0:
            self._reply(
                400, {"ok": False, "error": "actionId and positive amountCents required"}
            )
            return
        if action not in allow:
            self._reply(
                400,
                {"ok": False, "error": "action %r is not allowed to move money" % action},
            )
            return

        payment_intent = payment_intent_for(
            target, os.environ.get("CONNECTOR_PAYMENT_INTENT", "")
        )
        if not payment_intent:
            self._reply(
                400,
                {"ok": False, "error": "no Stripe payment_intent for target %r" % target},
            )
            return

        stripe_key = os.environ.get("STRIPE_TEST_KEY", "")
        if not stripe_key:
            self._reply(500, {"ok": False, "error": "STRIPE_TEST_KEY is not set"})
            return
        api_base = os.environ.get("STRIPE_API_BASE", "https://api.stripe.com")

        status, stripe_body = stripe_refund(
            api_base, stripe_key, action_id, payment_intent, amount_cents
        )
        if 200 <= status < 300:
            self._reply(200, {"ok": True, "actionId": action_id, "stripe": status})
        else:
            self._reply(
                502,
                {
                    "ok": False,
                    "actionId": action_id,
                    "stripe": status,
                    "detail": stripe_body[:400],
                },
            )


def make_server(addr=None):
    host, port = (addr or os.environ.get("CONNECTOR_ADDR", DEFAULT_ADDR)).rsplit(":", 1)
    return ThreadingHTTPServer((host, int(port)), Handler)


def main():
    server = make_server()
    host, port = server.server_address[:2]
    print("stripe-connector listening on http://%s:%d/hook" % (host, port), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
