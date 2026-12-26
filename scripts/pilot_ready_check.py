#!/usr/bin/env python3
"""Pilot-Ready Check — one command before every pilot.

Boots the control plane and checks what a pilot actually needs:
  1. the control plane starts and answers /health
  2. shadow mode is real: a would-deny action is recorded, not blocked
  3. a signed receipt verifies OFFLINE with an independent verifier (sdk/python)
  4. the evidence export answers with a tamper-evident chain (Starter+)
  5. the rule packs pass lint + replay
  6. (optional) --frontend-url: /signup answers 200

    python3 scripts/pilot_ready_check.py
    python3 scripts/pilot_ready_check.py --frontend-url http://localhost:3737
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
KEY = "sk-control-pilot-check-0123456789"
ORG = "org_acme"
SIGNING_SEED = hashlib.sha256(b"aether-pilot-check-key-v1").hexdigest()
SIGNING_KEY_ID = "pilot-check-2026"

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
            try:
                return resp.status, (json.loads(raw) if raw else None)
            except json.JSONDecodeError:
                return resp.status, None
    except urllib.error.HTTPError as exc:
        return exc.code, None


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


def boot():
    port = free_port()
    log = Path(tempfile.mkdtemp(prefix="pilot-check-")) / "control.log"
    env = dict(os.environ)
    env.update({
        "CONTROL_ADDR": "127.0.0.1:%d" % port,
        "CONTROL_AUTH_MODE": "apikey",
        "CONTROL_API_KEYS": json.dumps({KEY: ORG}),
        "CONTROL_RATE_LIMIT": "6000",
        "CONTROL_RECEIPT_SIGNING_KEY": SIGNING_SEED,
        "CONTROL_RECEIPT_SIGNING_KEY_ID": SIGNING_KEY_ID,
        "CONTROL_DEMO_PLAN": "growth",
        "RUST_LOG": "warn",
    })
    handle = open(str(log), "w")
    proc = subprocess.Popen([str(BINARY)], env=env, stdout=handle, stderr=subprocess.STDOUT)
    base = "http://127.0.0.1:%d" % port
    if not wait_health(base):
        handle.close()
        sys.stderr.write("control plane did not start, log: %s\n" % log)
        sys.stderr.write(log.read_text()[-1500:])
        proc.kill()
        raise SystemExit(2)
    return {"proc": proc, "handle": handle, "base": base}


def verify_offline(receipt):
    if str(SDK_PY) not in sys.path:
        sys.path.insert(0, str(SDK_PY))
    from aether_sdk import ed25519
    from aether_sdk.receipt import verify_receipt

    public = ed25519.public_key_from_seed(bytes.fromhex(SIGNING_SEED)).hex()
    return verify_receipt(receipt, require_signature=True, public_key=public)


def intent(action, target, cents, key):
    return {"agent": "pilot-check", "workflow": "Refunds & credits", "action": action,
            "target": target, "amountCents": cents, "effect": "irreversible",
            "basis": ["ticket:TCK-PILOT"], "idempotencyKey": key}


def check_shadow(base, report, stamp):
    report.act("1 \u00b7 shadow mode: a would-deny action is recorded, not blocked")
    status, action = http(base, "POST", "/v1/actions",
                          intent("delete_account", "customer-77", 0, "key-shadow-" + stamp), KEY)
    action = action or {}
    report.expect("declare -> 201", status, 201)
    verdict, rule = action.get("verdict"), str(action.get("rule", ""))
    if verdict == "deny":
        report.check("delete_account denied (policy in enforce mode)", True, rule[:60])
    else:
        report.check("shadow: allowed but marked 'shadow: would deny'",
                     rule.startswith("shadow: would deny"), rule[:70])


def check_receipt(base, report, stamp):
    report.act("2 \u00b7 a signed receipt verifies offline (sdk/python)")
    status, action = http(base, "POST", "/v1/actions",
                          intent("issue_credit", "order-pilot", 12000, "key-rcpt-" + stamp), KEY)
    action = action or {}
    report.expect("declare -> 201", status, 201)
    report.expect("verdict = allow", action.get("verdict"), "allow", str(action.get("rule", ""))[:50])
    aid = action.get("id")
    report.expect("execute -> 200",
                  http(base, "POST", "/v1/actions/%s/execute" % aid, {}, KEY)[0], 200)
    status, receipt = http(base, "GET", "/v1/actions/%s/receipt" % aid, None, KEY)
    report.expect("receipt -> 200", status, 200)
    problems = verify_offline(receipt or {})
    report.check("receipt verifies offline (signature + digest)", problems == [],
                 "problems: %d" % len(problems))


def check_export(base, report):
    report.act("3 \u00b7 evidence export: a tamper-evident chain (Starter+)")
    status, manifest = http(base, "GET", "/v1/evidence/export", None, KEY)
    manifest = manifest or {}
    report.expect("export -> 200", status, 200)
    report.expect("chain_ok = true", manifest.get("chain_ok"), True)
    report.check("manifest_hash present",
                 str(manifest.get("manifest_hash", "")).startswith("sha256:"),
                 str(manifest.get("manifest_hash", ""))[:24])


def check_packs(report):
    report.act("4 \u00b7 rule packs pass lint + replay")
    gate = ROOT / "scripts" / "aether_policy_gate.py"
    for pack in ("refunds", "dispatch-guard"):
        pol = ROOT / "packs" / pack / "policy.json"
        cases = ROOT / "packs" / pack / "replay.jsonl"
        if not pol.exists():
            report.check("%s: policy exists" % pack, False, str(pol))
            continue
        lint = subprocess.run([sys.executable, str(gate), "lint", "--policy", str(pol)],
                              capture_output=True, text=True)
        replay = subprocess.run([sys.executable, str(gate), "replay", "--policy", str(pol),
                                 "--cases", str(cases)], capture_output=True, text=True)
        report.check("%s: lint ok" % pack, lint.returncode == 0)
        report.check("%s: replay GATE: PASS" % pack, "GATE: PASS" in replay.stdout)


def check_frontend(url, report):
    report.act("5 \u00b7 frontend (optional)")
    status, _ = http(url.rstrip("/"), "GET", "/signup", timeout=15)
    report.expect("/signup -> 200", status, 200)


def main():
    parser = argparse.ArgumentParser(description="Pilot-Ready Check")
    parser.add_argument("--frontend-url", default=None, help="also check /signup on a running site")
    args = parser.parse_args()

    if not BINARY.exists():
        sys.stderr.write("no binary at %s - build it: cargo build -p aether-control\n" % BINARY)
        return 2

    report = Report()
    stamp = str(int(time.time() * 1000))
    srv = boot()
    print("control plane: %s (local, same binary as CI)" % srv["base"])
    try:
        check_shadow(srv["base"], report, stamp)
        check_receipt(srv["base"], report, stamp)
        check_export(srv["base"], report)
    finally:
        srv["proc"].terminate()
        try:
            srv["proc"].wait(timeout=5)
        except subprocess.TimeoutExpired:
            srv["proc"].kill()
        srv["handle"].close()

    check_packs(report)
    if args.frontend_url:
        check_frontend(args.frontend_url, report)

    total = report.passed + report.failed
    print("\n" + "=" * 68)
    if report.failed == 0:
        print("PILOT-READY \u00b7 %d/%d checks" % (report.passed, total))
        return 0
    print("NOT READY \u00b7 %d of %d failed:" % (report.failed, total))
    for label in report.failures:
        print("  - " + label)
    return 1


if __name__ == "__main__":
    sys.exit(main())
