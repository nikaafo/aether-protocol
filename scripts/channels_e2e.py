#!/usr/bin/env python3
"""Every entry channel ends in the same verifiable receipt.

The product claims "any initiator, one receipt". This script proves the two
channels a buyer reaches **without** the SDK both produce a receipt that verifies
offline with an independent implementation (sdk/python):

    channel A  POST /v1/actions   (SDK / two HTTP calls)
    channel B  POST /v1/guard     (no-code: Zapier / Make / n8n)

MCP (examples/mcp-guard, 25 tests), AuthZEN (tests/authzen.rs, 13 tests) and the
webhook connector (tests/connector.rs) have their own crate tests; this is the
end-to-end path a stranger can run.

    python3 scripts/channels_e2e.py            # boots its own control plane
    python3 scripts/channels_e2e.py --keep     # leave it running
"""

import argparse
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BINARY = ROOT / "target" / "debug" / "aether-control"
SDK_PY = ROOT / "sdk" / "python"

ORG = "org_acme"
KEY = "sk-control-channels-0123456789"
SIGNING_SEED = hashlib.sha256(b"aether-channels-e2e-key-v1").hexdigest()
SIGNING_KEY_ID = "channels-e2e-2026"

OK = "ok  "
BAD = "FAIL"


def http(base, method, path, body=None, key=None, timeout=10):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    if key:
        headers["Authorization"] = "Bearer " + key
    req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as exc:
        return exc.code, None


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_health(base, seconds=15.0):
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            if http(base, "GET", "/health", timeout=1)[0] == 200:
                return True
        except (urllib.error.URLError, OSError):
            pass
        time.sleep(0.1)
    return False


class Report:
    def __init__(self):
        self.passed = self.failed = 0
        self.failures = []

    def act(self, title):
        print("\n\u2500\u2500 " + title + " " + "\u2500" * max(0, 62 - len(title)))

    def check(self, label, ok, detail=""):
        if ok:
            self.passed += 1
            print("  %s %s%s" % (OK, label, ("  \u00b7 " + detail) if detail else ""))
        else:
            self.failed += 1
            self.failures.append(label)
            print("  %s %s%s" % (BAD, label, ("  \u00b7 " + detail) if detail else ""))

    def expect(self, label, actual, expected, detail=""):
        self.check(label, actual == expected, detail or "got: %r" % (actual,))


def verify_offline(receipt):
    if str(SDK_PY) not in sys.path:
        sys.path.insert(0, str(SDK_PY))
    from aether_sdk import ed25519
    from aether_sdk.receipt import verify_receipt

    public = ed25519.public_key_from_seed(bytes.fromhex(SIGNING_SEED)).hex()
    return verify_receipt(receipt, require_signature=True, public_key=public)


def same_why(receipt, report, channel):
    policy = receipt.get("policy") or {}
    report.check("%s receipt names the rule" % channel, bool(policy.get("rule")), str(policy.get("rule"))[:50])
    report.check("%s receipt names the policy version" % channel, bool(policy.get("version")), str(policy.get("version")))


def channel_actions(base, report, stamp):
    report.act("Channel A \u00b7 SDK / two HTTP calls: POST /v1/actions")
    body = {"agent": "sdk-agent", "workflow": "Refunds & credits", "action": "issue_credit",
            "target": "order-a-" + stamp, "amountCents": 12000, "effect": "irreversible",
            "basis": ["ticket:TCK-A"], "idempotencyKey": "key-a-" + stamp}
    status, action = http(base, "POST", "/v1/actions", body, KEY)
    action = action or {}
    report.expect("declare -> 201", status, 201)
    report.expect("verdict = allow", action.get("verdict"), "allow", str(action.get("rule"))[:50])
    action_id = action.get("id")
    report.expect("execute -> 200", http(base, "POST", "/v1/actions/%s/execute" % action_id, {}, KEY)[0], 200)
    status, receipt = http(base, "GET", "/v1/actions/%s/receipt" % action_id, None, KEY)
    receipt = receipt or {}
    report.expect("receipt -> 200", status, 200)
    problems = verify_offline(receipt)
    report.check("receipt verifies offline (sdk/python)", problems == [], "problems: %d" % len(problems))
    same_why(receipt, report, "channel A")


def channel_guard(base, report, stamp):
    report.act("Channel B \u00b7 no-code: POST /v1/guard")
    body = {"agent": "zapier-refunds", "workflow": "Refunds & credits", "action": "issue_credit",
            "target": "order-b-" + stamp, "amountCents": 12000, "effect": "irreversible",
            "basis": ["ticket:TCK-B"], "idempotencyKey": "key-b-" + stamp}
    status, decision = http(base, "POST", "/v1/guard", body, KEY)
    decision = decision or {}
    report.expect("guard -> 201", status, 201)
    report.expect("verdict = allow", decision.get("verdict"), "allow", str(decision.get("rule"))[:50])
    action_id = decision.get("actionId")
    report.check("guard returns an actionId (not the whole object)", bool(action_id))
    report.check("guard does not leak the journal", decision.get("journal") is None)
    status, executed = http(base, "POST", "/v1/guard/%s/execute" % action_id, {}, KEY)
    executed = executed or {}
    report.expect("guard execute -> 200", status, 200)
    report.expect("status = executed", executed.get("status"), "executed")
    report.check("digest is sha256 (64 hex)", len(str(executed.get("digest"))) == 64)
    status, receipt = http(base, "GET", "/v1/actions/%s/receipt" % action_id, None, KEY)
    receipt = receipt or {}
    report.expect("receipt -> 200", status, 200)
    problems = verify_offline(receipt)
    report.check("receipt verifies offline (sdk/python)", problems == [], "problems: %d" % len(problems))
    same_why(receipt, report, "channel B")


def boot():
    port = free_port()
    log = Path(tempfile.mkdtemp(prefix="channels-e2e-")) / "control.log"
    env = dict(os.environ)
    env.update({"CONTROL_ADDR": "127.0.0.1:%d" % port, "CONTROL_AUTH_MODE": "apikey",
                "CONTROL_API_KEYS": json.dumps({KEY: ORG}), "CONTROL_RATE_LIMIT": "600",
                "CONTROL_RECEIPT_SIGNING_KEY": SIGNING_SEED,
                "CONTROL_RECEIPT_SIGNING_KEY_ID": SIGNING_KEY_ID,
                "CONTROL_DEMO_PLAN": "growth", "RUST_LOG": "warn"})
    handle = open(str(log), "w")
    proc = subprocess.Popen([str(BINARY)], env=env, stdout=handle, stderr=subprocess.STDOUT)
    base = "http://127.0.0.1:%d" % port
    if not wait_health(base):
        handle.close()
        sys.stderr.write("control plane did not start, log: %s\n" % log)
        sys.stderr.write(log.read_text()[-1500:])
        proc.kill()
        raise SystemExit(2)
    return {"proc": proc, "handle": handle, "base": base, "log": log}


def main():
    parser = argparse.ArgumentParser(description="Every entry channel ends in a verified receipt")
    parser.add_argument("--keep", action="store_true")
    args = parser.parse_args()
    if not BINARY.exists():
        sys.stderr.write("no binary at %s - build it: cargo build -p aether-control\n" % BINARY)
        return 2
    report = Report()
    stamp = str(int(time.time() * 1000))
    srv = boot()
    print("control plane: %s (local, same binary as CI)" % srv["base"])
    try:
        channel_actions(srv["base"], report, stamp)
        channel_guard(srv["base"], report, stamp)
    finally:
        if args.keep:
            print("\nleft running: %s (pid %d, key %s)" % (srv["base"], srv["proc"].pid, KEY))
        else:
            srv["proc"].terminate()
            try:
                srv["proc"].wait(timeout=5)
            except subprocess.TimeoutExpired:
                srv["proc"].kill()
            srv["handle"].close()
    total = report.passed + report.failed
    print("\n" + "=" * 68)
    if report.failed == 0:
        print("PASS - %d/%d assertions" % (report.passed, total))
        print("Two different entry channels, one receipt format, verified offline.")
        return 0
    print("FAIL - %d of %d did not match:" % (report.failed, total))
    for label in report.failures:
        print("  - " + label)
    return 1


if __name__ == "__main__":
    sys.exit(main())
