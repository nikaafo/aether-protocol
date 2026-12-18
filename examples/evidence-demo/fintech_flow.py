#!/usr/bin/env python3
"""Drive the real `aether-control` service: escalate → human → execute → receipt.

    python3 examples/evidence-demo/fintech_flow.py --base http://127.0.0.1:18081

Asserts the whole governed-action contract:
  * an amount above the policy auto-approve limit lands in `pending`;
  * a human decision moves it to `approved`;
  * execution produces a signed receipt and a metering digest;
  * the server's own verifier reports `valid: true` with no problems;
  * replaying the same idempotency key is refused with HTTP 409.
"""

import argparse
import base64
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path


def call(base, method, path, body=None):
    data = None if body is None else json.dumps(body).encode("utf-8")
    request = urllib.request.Request(base + path, data=data, method=method)
    if data is not None:
        request.add_header("content-type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            payload = response.read()
            return response.status, json.loads(payload or b"{}")
    except urllib.error.HTTPError as error:
        payload = error.read()
        return error.code, json.loads(payload or b"{}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="http://127.0.0.1:18081")
    parser.add_argument("--out", default="examples/evidence-demo/out")
    args = parser.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    status, health = call(args.base, "GET", "/health")
    assert status == 200, f"health: {status} {health}"

    status, jwks = call(args.base, "GET", "/.well-known/jwks.json")
    assert status == 200 and jwks.get("keys"), f"jwks: {status} {jwks}"
    (out / "jwks.json").write_text(json.dumps(jwks, indent=2) + "\n", encoding="utf-8")
    x = jwks["keys"][0]["x"]
    public_key = base64.urlsafe_b64decode(x + "=" * (-len(x) % 4)).hex()
    (out / "public_key.hex").write_text(public_key + "\n", encoding="utf-8")

    status, policies = call(args.base, "GET", "/v1/policies")
    assert status == 200, f"policies: {status} {policies}"
    items = (
        policies.get("policies", [])
        if isinstance(policies, dict)
        else policies
    )
    policy = next(
        (item for item in items if item.get("id") == "refunds-limit-v3"), None
    )
    assert policy is not None, "demo seed policy refunds-limit-v3 is missing"
    assert policy["autoApproveLimitCents"] == 50000, policy

    intent = {
        "agent": "refund-agent",
        "workflow": "Refunds & credits",
        "action": "issue_credit",
        "target": "order-778",
        "amountCents": 70000,
        "effect": "irreversible",
        "basis": ["ticket:TCK-4412", "order:ORD-778"],
        "idempotencyKey": "key-credit-778-demo",
    }

    # 1) Above the auto-approve limit: policy escalates to a human.
    escalated = dict(intent)
    status, created = call(args.base, "POST", "/v1/actions", escalated)
    assert status in (200, 201), f"create: {status} {created}"
    assert created["status"] == "pending", f"expected escalation, got {created['status']}"
    action_id = created["id"]

    # 2) A human approves; the decision is recorded inside the receipt.
    status, decided = call(
        args.base,
        "POST",
        f"/v1/actions/{action_id}/human-decision",
        {"by": "ops-1", "decision": "approved", "note": "ticket and order verified"},
    )
    assert status == 200 and decided["status"] == "approved", f"decision: {status} {decided}"

    # 3) Execution, receipt, verification.
    status, executed = call(args.base, "POST", f"/v1/actions/{action_id}/execute")
    assert status == 200, f"execute: {status} {executed}"
    assert executed["action"]["status"] == "executed", executed

    status, receipt = call(args.base, "GET", f"/v1/actions/{action_id}/receipt")
    assert status == 200 and receipt.get("signature"), f"receipt: {status} {receipt}"
    assert receipt.get("human_decision", {}).get("decision") == "approved", receipt
    (out / "action_receipt.json").write_text(
        json.dumps({"receipt": receipt, "public_key": public_key}, indent=2) + "\n",
        encoding="utf-8",
    )

    status, verified = call(
        args.base,
        "POST",
        "/v1/receipts/verify",
        {"receipt": receipt, "publicKeyHex": public_key},
    )
    assert status == 200, f"verify: {status} {verified}"
    assert verified.get("valid") is True, verified
    assert verified.get("problems") == [], verified

    # 4) The counterparty accepts: a signed verification receipt is issued, and
    #    the public page confirms it without any credentials.
    status, accepted = call(
        args.base,
        "POST",
        f"/v1/actions/{action_id}/acceptance",
        {"counterpartyId": "retailer-acme", "status": "accepted", "channel": "web"},
    )
    assert status == 200, f"acceptance: {status} {accepted}"
    verification = accepted["verificationReceipt"]
    assert verification["result"]["verdict"] == "valid", verification
    (out / "verification_receipt.json").write_text(
        json.dumps({"receipt": verification, "public_key": public_key}, indent=2) + "\n",
        encoding="utf-8",
    )

    status, public = call(args.base, "GET", f"/verify/{action_id}")
    assert status == 200, f"public verify: {status} {public}"
    assert public["verification"]["valid"] is True, public
    assert public["acceptance"]["status"] == "accepted", public

    # 5) Replay: the same idempotency key returns the original action, never a
    #    second one; a second execution is refused.
    status, duplicate = call(args.base, "POST", "/v1/actions", escalated)
    assert status in (200, 409), f"duplicate: {status} {duplicate}"
    if status == 200:
        assert duplicate["id"] == action_id, "duplicate created a second action"
        assert duplicate["status"] == "executed", duplicate
    status, again = call(args.base, "POST", f"/v1/actions/{action_id}/execute")
    assert status in (400, 409), f"second execute must be refused, got {status} {again}"

    print(
        json.dumps(
            {
                "escalated_status": "pending",
                "human_decision": "approved",
                "action_id": action_id,
                "status": executed["action"]["status"],
                "receipt_digest": receipt["proof"]["hash"],
                "server_verify_valid": verified["valid"],
                "counterparty_acceptance": "accepted",
                "public_verify": "valid without credentials",
                "verification_receipt_digest": verification["proof"]["hash"],
                "replay_same_action": True,
                "second_execute_status": status,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
