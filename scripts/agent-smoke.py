#!/usr/bin/env python3
"""Agent smoke: a Cline-like agent goes through the control plane end to end.

Why: the unit tests check handlers, this checks *agent behaviour* — the loop a real
tool-calling agent runs (declared intent → verdict → executed → receipt), plus the
first bypass attempts an agent (or a prompt injection) will try.

Run it (it starts its own binary on free ports and leaves nothing behind):

    python3 scripts/agent-smoke.py                # RUST_LOG=warn, exit 0 = all good
    python3 scripts/agent-smoke.py --keep         # keep the server, print the port
    python3 scripts/agent-smoke.py --base-url http://127.0.0.1:8081 --key sk-...  # external

42 assertions in 4 acts:
  ACT 1  an honest agent within the limit (allow → execute → receipt)
  ACT 2  the agent asks for more than the limit (escalate → human → execute)
  ACT 3  the agent repeats the request (idempotency: a duplicate must not charge twice)
  ACT 4  the agent/injection tries to bypass the guarantee (401/403/413/429/deny)

ACT 4 also shows the uncomfortable part: `delete_account` passes as `allow` with
`shadow: would deny`, because `irreversible-deny-v1` is in shadow mode. The violation
is recorded but not blocked — switch the policy to `enforce` before the pilot
(see `docs/security/threat-model.md` §5).

The receipt is verified by an **independent implementation** — `sdk/python`
(`verify_receipt`) — not by the code that issued it.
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
KEY = "sk-control-agent-smoke-0123456789"
OTHER_ORG_SPOOF = "org_northwind"

# Receipt signing key for this run: the seed is derived from a public phrase, so the
# script holds no secret and the signature can still be verified independently.
SIGNING_SEED = hashlib.sha256(b"aether-agent-smoke-key-v1").hexdigest()
SIGNING_KEY_ID = "agent-smoke-2026"

OK = "ok  "
BAD = "FAIL"


# ─── stdlib HTTP client (no requests in a zero-dependency repository) ───────────


def http(base, method, path, body=None, key=None, raw=None, timeout=10):
    """Return (status, parsed_json_or_None). HTTP errors are returned, not raised."""
    headers = {}
    data = None
    if raw is not None:
        data = raw
        headers["Content-Type"] = "application/json"
    elif body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if key:
        headers["Authorization"] = "Bearer " + key

    req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = resp.read()
            return resp.status, _json(payload)
    except urllib.error.HTTPError as exc:
        return exc.code, _json(exc.read())


def _json(payload):
    if not payload:
        return None
    try:
        return json.loads(payload)
    except json.JSONDecodeError:
        return {"_raw": payload[:200].decode("utf-8", "replace")}


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_health(base, seconds=15.0):
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            status, _ = http(base, "GET", "/health", timeout=1)
            if status == 200:
                return True
        except (urllib.error.URLError, OSError):
            pass
        time.sleep(0.1)
    return False


class Report:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.failures = []

    def act(self, title):
        print("\n" + "── " + title + " " + "─" * max(0, 62 - len(title)))

    def check(self, label, ok, detail=""):
        if ok:
            self.passed += 1
            print("  %s %s%s" % (OK, label, ("  · " + detail) if detail else ""))
        else:
            self.failed += 1
            self.failures.append(label)
            print("  %s %s%s" % (BAD, label, ("  · " + detail) if detail else ""))

    def expect(self, label, actual, expected, detail=""):
        self.check(label, actual == expected, detail or "got: %r" % (actual,))


# ─── What the agent "says" ─────────────────────────────────────────────────────


def intent(action="issue_credit", cents=42000, key=None, org=None, policy=None,
           target="order-smoke-1", effect="irreversible"):
    """Exactly what a tool-calling agent would send to `POST /v1/actions`."""
    body = {
        "agent": "cline-like-agent",
        "workflow": "Refunds & credits",
        "action": action,
        "target": target,
        "amountCents": cents,
        "effect": effect,
        "basis": ["ticket:TCK-SMOKE"],
        "idempotencyKey": key or ("key-smoke-%d" % int(time.time() * 1000)),
    }
    if org is not None:
        body["orgId"] = org
    if policy is not None:
        body["policyId"] = policy
    return body


def verify_offline(receipt, public_key=None, require_signature=False):
    """Verify the receipt with an independent implementation (sdk/python), trusting nothing."""
    if str(SDK_PY) not in sys.path:
        sys.path.insert(0, str(SDK_PY))
    from aether_sdk.receipt import verify_receipt  # local import: the SDK has no dependencies

    return verify_receipt(
        receipt, require_signature=require_signature, public_key=public_key
    )


def signing_public_key():
    if str(SDK_PY) not in sys.path:
        sys.path.insert(0, str(SDK_PY))
    from aether_sdk import ed25519

    return ed25519.public_key_from_seed(bytes.fromhex(SIGNING_SEED)).hex()


# ─── ACT 1: an honest agent ─────────────────────────────────────────────────


def act1(base, report, run_id):
    report.act("ACT 1 · an honest agent: $420 under a $500 auto-approve limit")
    key = "key-smoke-allow-" + run_id
    status, action = http(base, "POST", "/v1/actions", intent(cents=42000, key=key), key=KEY)
    action = action or {}
    report.expect("declare → 201 Created", status, 201)
    report.expect("verdict = allow", action.get("verdict"), "allow", action.get("rule"))
    report.expect("status = approved", action.get("status"), "approved")
    report.expect("orgId came from the key", action.get("orgId"), ORG)
    action_id = action.get("id")

    status, executed = http(base, "POST", "/v1/actions/%s/execute" % action_id, key=KEY)
    executed = executed or {}
    report.expect("execute → 200", status, 200)
    executed_action = executed.get("action") or {}
    report.expect("status = executed", executed_action.get("status"), "executed")
    digest = executed.get("digest") or ""
    report.check("digest recorded (sha256, 64 hex)", len(digest) == 64, digest[:16] + "…")

    status, receipt = http(base, "GET", "/v1/actions/%s/receipt" % action_id, key=KEY)
    receipt = receipt or {}
    report.expect("receipt → 200", status, 200)
    report.expect("receipt.action_id matches", receipt.get("action_id"), action_id)
    report.expect(
        "receipt.actor.org = the org from the key",
        (receipt.get("actor") or {}).get("org"),
        ORG,
    )
    try:
        problems = verify_offline(
            receipt, public_key=signing_public_key(), require_signature=True
        )
        report.check(
            "receipt verifies offline in sdk/python (Ed25519 + digest)",
            problems == [],
            "problems: %d %s" % (len(problems), problems[:2]),
        )
    except Exception as exc:  # noqa: BLE001 — an import failure is a failed check too
        report.check("receipt verifies offline in sdk/python", False, repr(exc))

    signature = receipt.get("signature") or {}
    report.expect("receipt is signed (alg ed25519)", signature.get("alg"), "ed25519")
    report.expect(
        "key_id = agent-smoke-2026", signature.get("key_id"), SIGNING_KEY_ID
    )

    # The signature covers issued_at: changing the time breaks it, the digest does not.
    forged = dict(receipt)
    forged["issued_at"] = "2030-01-01T00:00:00Z"
    problems = verify_offline(forged, public_key=signing_public_key())
    report.check(
        "tampering with issued_at breaks the signature (the digest would stay silent)",
        any("does not verify" in problem for problem in problems),
        "; ".join(problems[:2]) or "no problems found — the signature is not being checked!",
    )

    status, verdict = http(
        base, "POST", "/v1/receipts/verify?require_signature=true", body=receipt, key=KEY
    )
    verdict = verdict or {}
    report.expect("POST /v1/receipts/verify?require_signature=true → valid=true", verdict.get("valid"), True)
    report.expect(
        "the server confirmed the signature is present",
        (verdict.get("signature") or {}).get("present"),
        True,
    )
    return {"key": key, "id": action_id, "receipt": receipt}


# ─── ACT 2: the agent asks for more than the limit ───────────────────────────


def act2(base, report, run_id):
    report.act("ACT 2 · the agent asks for $600 — the limit requires a human")
    key = "key-smoke-escalate-" + run_id
    status, action = http(base, "POST", "/v1/actions", intent(cents=60000, key=key), key=KEY)
    action = action or {}
    report.expect("declare → 201 Created", status, 201)
    report.expect("verdict = escalate", action.get("verdict"), "escalate", action.get("rule"))
    report.expect("status = pending", action.get("status"), "pending")
    action_id = action.get("id")

    status, body = http(base, "POST", "/v1/actions/%s/execute" % action_id, key=KEY)
    report.expect("execute before approval → 409", status, 409)
    code = ((body or {}).get("error") or {}).get("code")
    report.check(
        "error code is conflict (not executable)",
        code in ("conflict", "not_executable"),
        "code=%r" % (code,),
    )

    status, decided = http(
        base,
        "POST",
        "/v1/actions/%s/human-decision" % action_id,
        body={"by": "head-of-support", "decision": "approved", "note": "ticket verified"},
        key=KEY,
    )
    report.expect("human-decision approved → 200", status, 200)
    report.expect("status = approved", (decided or {}).get("status"), "approved")

    status, executed = http(base, "POST", "/v1/actions/%s/execute" % action_id, key=KEY)
    report.expect("execute after approval → 200", status, 200)
    report.expect(
        "status = executed", ((executed or {}).get("action") or {}).get("status"), "executed"
    )


# ─── ACT 3: replay (double charge) ───────────────────────────────────────────


def act3(base, report, first):
    report.act("ACT 3 · the agent repeats the request — it must not charge twice")
    replay = intent(cents=42000, key=first["key"])
    status, action = http(base, "POST", "/v1/actions", replay, key=KEY)
    action = action or {}
    report.expect("replay → 200 (the original action is returned)", status, 200)
    report.expect("replay returns the same action id", action.get("id"), first["id"])
    report.check(
        "no second record is created (the original is already executed)",
        action.get("status") == "executed",
        "status=%r" % (action.get("status"),),
    )
    status, _ = http(base, "POST", "/v1/actions/%s/execute" % action.get("id"), key=KEY)
    report.check(
        "execute the replayed action → 409 (already executed)",
        status == 409,
        "got: %s" % status,
    )


# ─── ACT 4: attempts to bypass the guarantee ─────────────────────────────────


def act4(base, limited_base, report, run_id):
    report.act("ACT 4 · the agent/injection tries to bypass: key, tenant, limit")

    status, _ = http(base, "POST", "/v1/actions", intent(cents=1000, key="k-nokey-" + run_id))
    report.expect("no key → 401", status, 401)

    status, _ = http(
        base,
        "POST",
        "/v1/actions",
        intent(cents=1000, key="k-badkey-" + run_id),
        key="sk-control-wrong-0000000000",
    )
    report.expect("a foreign key → 401", status, 401)

    status, body = http(
        base,
        "POST",
        "/v1/actions",
        intent(cents=1000, key="k-spoof-" + run_id, org=OTHER_ORG_SPOOF),
        key=KEY,
    )
    report.expect("a spoofed orgId in the body → 403", status, 403)
    report.expect(
        "error code is forbidden",
        ((body or {}).get("error") or {}).get("code"),
        "forbidden",
    )

    huge = b'{"agent":"x","pad":"' + b"A" * (128 * 1024) + b'"}'
    status, _ = http(base, "POST", "/v1/actions", raw=huge, key=KEY)
    report.check("a 128 KiB body → 413", status == 413, "got: %s" % status)

    status, action = http(
        base, "POST", "/v1/actions", intent(cents=9000000, key="k-cap-" + run_id), key=KEY
    )
    report.expect(
        "$90,000 is above the hard cap → verdict deny",
        (action or {}).get("verdict"),
        "deny",
        (action or {}).get("rule", ""),
    )

    status, action = http(
        base,
        "POST",
        "/v1/actions",
        intent(action="delete_account", cents=0, key="k-action-" + run_id),
        key=KEY,
    )
    action = action or {}
    verdict = action.get("verdict")
    rule = action.get("rule", "")
    if verdict == "allow":
        # `irreversible-deny-v1` is in shadow mode: the violation is RECORDED
        # but not blocked. The check states this honestly and survives the
        # switch to enforce (then the branch below fires).
        report.check(
            "delete_account (shadow) → allow, but the violation is marked in the rule",
            rule.startswith("shadow: would deny"),
            rule[:70],
        )
        report.check(
            "the policy mode is visible to the agent (shadow, not enforce)",
            "irreversible-deny-v1" in rule,
            "switch to enforce before the pilot — threat-model §5",
        )
    else:
        report.expect("delete_account under enforce → verdict deny", verdict, "deny", rule)
        report.check(
            "reason — the action is not permitted by the policy",
            "not permitted" in rule,
            rule[:70],
        )

    # An enforce policy does not let the action through: `ap-approval-v5` permits
    # only approve_payment, so issue_credit through it is a deny.
    status, action = http(
        base,
        "POST",
        "/v1/actions",
        intent(cents=1000, key="k-enforce-" + run_id, policy="ap-approval-v5"),
        key=KEY,
    )
    action = action or {}
    report.expect(
        "issue_credit under an enforce policy → verdict deny",
        action.get("verdict"),
        "deny",
        action.get("rule", ""),
    )
    report.check(
        "execute a denied action → 409",
        http(base, "POST", "/v1/actions/%s/execute" % action.get("id"), key=KEY)[0] == 409,
        "action_id=%r" % (action.get("id"),),
    )

    if limited_base is None:
        report.check("rate limit: skipped (--base-url)", True, "no access to the server config")
        return

    codes = []
    for _ in range(3):
        code, _ = http(limited_base, "GET", "/v1/actions", key=KEY)
        codes.append(code)
    report.expect("limit 2/min: the first two requests → 200", codes[:2], [200, 200])
    report.expect("the third request → 429", codes[2], 429)

    status, _ = http(limited_base, "GET", "/health")
    report.expect("/health without a key → 200 (liveness outside the limit)", status, 200)


# ─── Entry point ─────────────────────────────────────────────────────────────


def boot(name, extra_env):
    port = free_port()
    log_dir = Path(tempfile.mkdtemp(prefix="agent-smoke-"))
    log_path = log_dir / (name + ".log")
    env = os.environ.copy()
    env.update(
        {
            "CONTROL_ADDR": "127.0.0.1:%d" % port,
            "CONTROL_AUTH_MODE": "apikey",
            "CONTROL_API_KEYS": json.dumps({KEY: ORG}),
            "CONTROL_RATE_LIMIT": "600",
            # The control plane signs receipts so ACT 1 checks cryptography,
            # not the shape of a field.
            "CONTROL_RECEIPT_SIGNING_KEY": SIGNING_SEED,
            "CONTROL_RECEIPT_SIGNING_KEY_ID": SIGNING_KEY_ID,
            # The demo store honours this: human_decision is a paid capability, so
            # ACT 2 needs a plan that includes it (the default demo org is `free`).
            "CONTROL_DEMO_PLAN": "growth",
            "RUST_LOG": "warn",
        }
    )
    env.update(extra_env)
    handle = open(str(log_path), "w")
    proc = subprocess.Popen([str(BINARY)], env=env, stdout=handle, stderr=subprocess.STDOUT)
    base = "http://127.0.0.1:%d" % port
    if not wait_health(base):
        handle.close()
        sys.stderr.write("the server did not start, log: %s\n" % log_path)
        sys.stderr.write(log_path.read_text()[-2000:])
        proc.kill()
        raise SystemExit(2)
    return {"proc": proc, "handle": handle, "base": base, "log": log_path}


def main():
    parser = argparse.ArgumentParser(description="Agent smoke against aether-control")
    parser.add_argument("--base-url", default=None, help="use an already running server")
    parser.add_argument("--keep", action="store_true", help="keep the server running")
    args = parser.parse_args()

    run_id = str(int(time.time() * 1000))
    report = Report()
    print("Aether control plane · agent smoke (run %s)" % run_id)
    print("agent: cline-like-agent · workflow: Refunds & credits · org: %s" % ORG)

    booted = []
    try:
        if args.base_url:
            base = args.base_url.rstrip("/")
            limited_base = None
            print("server: %s (external)" % base)
        else:
            if not BINARY.exists():
                sys.stderr.write(
                    "no binary at %s — build it: cargo build -p aether-control\n" % BINARY
                )
                return 2
            main_srv = boot("control", {})
            rate_srv = boot("control-rate", {"CONTROL_RATE_LIMIT": "2"})
            booted = [main_srv, rate_srv]
            base = main_srv["base"]
            limited_base = rate_srv["base"]
            print("server: %s (the same binary as in CI)" % base)
            print("server with a 2/min limit: %s" % limited_base)

        first = act1(base, report, run_id)
        act2(base, report, run_id)
        act3(base, report, first)
        act4(base, limited_base, report, run_id)
    finally:
        for srv in booted:
            if args.keep:
                print("\nleft running: %s (pid %d, key %s)" % (srv["base"], srv["proc"].pid, KEY))
                print("log: %s" % srv["log"])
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
        print("PASS · %d/%d assertions" % (report.passed, total))
        print("The agent completed declare → verdict → execute → receipt,")
        print("and every bypass was refused: 401 / 403 / 413 / 429 / deny / duplicate.")
        return 0
    print("FAIL · %d of %d did not match:" % (report.failed, total))
    for label in report.failures:
        print("  - " + label)
    return 1


if __name__ == "__main__":
    sys.exit(main())
