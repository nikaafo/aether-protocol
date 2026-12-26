#!/usr/bin/env python3
"""Reference connector — a generic "system of record" behind the Aether webhook.

Contract: docs/CONNECTOR-CONTRACT.md. It verifies `x-aether-signature`, allow-lists the
action, and applies the side effect **once per actionId** to a JSON file (the "system of
record"). No external dependencies.

    CONNECTOR_SHARED_SECRET=... python3 connector.py
    # then set policy.connector_url = http://127.0.0.1:8098/apply
"""

import hashlib
import hmac
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_ADDR = os.environ.get("CONNECTOR_ADDR", "127.0.0.1:8098")
SECRET = os.environ.get("CONNECTOR_SHARED_SECRET", "")
ACTIONS = {
    part.strip()
    for part in os.environ.get("CONNECTOR_ACTIONS", "issue_credit").split(",")
    if part.strip()
}
STATE_PATH = os.environ.get("CONNECTOR_STATE", "connector-state.json")

_lock = threading.Lock()


def verify_signature(secret, timestamp, body, signature):
    """Constant-time check of `x-aether-signature` (same formula as the control plane)."""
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


def load_state(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {"applied": {}}


def apply_once(path, action):
    """The side effect: apply one `actionId` at most once."""
    with _lock:
        state = load_state(path)
        action_id = action.get("actionId", "")
        if not action_id:
            return "missing-action-id"
        if action_id in state["applied"]:
            return "already-applied"
        state["applied"][action_id] = action
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(state, fh, indent=2)
        return "applied"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep stdout clean
        return

    def do_POST(self):
        length = int(self.headers.get("content-length", "0"))
        body = self.rfile.read(length).decode("utf-8")
        if not verify_signature(
            SECRET,
            self.headers.get("x-aether-timestamp"),
            body,
            self.headers.get("x-aether-signature"),
        ):
            return self._send(401, {"error": "invalid signature"})
        try:
            action = json.loads(body)
        except ValueError:
            return self._send(400, {"error": "bad json"})
        if action.get("action") not in ACTIONS:
            return self._send(400, {"error": "action not allowed"})
        result = apply_once(STATE_PATH, action)
        return self._send(200, {"result": result, "actionId": action.get("actionId")})

    def _send(self, code, payload):
        data = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def main():
    host, _, port = _ADDR.partition(":")
    print("connector on http://%s (secret %s)" % (_ADDR, "set" if SECRET else "NOT set"))
    ThreadingHTTPServer((host, int(port)), Handler).serve_forever()


if __name__ == "__main__":
    main()
