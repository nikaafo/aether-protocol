#!/usr/bin/env bash
# Ask before, execute once, prove after.
#
#   cargo run --bin aether-control      # 127.0.0.1:8081, in-memory store, auth=none on loopback
#   ./examples/quickstart/ask.sh
set -euo pipefail

CONTROL="${CONTROL:-http://127.0.0.1:8081}"
KEY="demo-$(date +%s)-$$"
BODY="{\"agentId\":\"refund-agent\",\"action\":\"issue_credit\",\"target\":\"order-778\",\"amountCents\":42000,\"effect\":\"irreversible\",\"basis\":[\"ticket:TCK-4412\"],\"idempotencyKey\":\"$KEY\"}"

echo "— 1. the question: POST /v1/actions —"
declared="$(curl -sS -X POST "$CONTROL/v1/actions" -H 'content-type: application/json' -d "$BODY")"
printf '%s\n' "$declared" | python3 -c '
import json, sys
d = json.load(sys.stdin)
print("id:", d["id"])
print("verdict:", d["verdict"], "| status:", d["status"])
print("rule:", d["rule"], "| policy:", d["policyVersion"])
'
id="$(printf '%s' "$declared" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

echo
echo "— 2. the action: POST /v1/actions/$id/execute (exactly once) —"
curl -sS -X POST "$CONTROL/v1/actions/$id/execute" | python3 -c '
import json, sys
d = json.load(sys.stdin)
if "error" in d:
    print("already executed:", d["error"]["message"])
else:
    print("status:", d["action"]["status"], "| receipt:", d["receiptId"])
    print("digest:", d["digest"])
'

echo
echo "— 3. execute the same action again —"
again="$(mktemp)"
trap 'rm -f "$again"' EXIT
code="$(curl -sS -o "$again" -w '%{http_code}' -X POST "$CONTROL/v1/actions/$id/execute")"
python3 -c 'import json,sys; print("HTTP", sys.argv[1], "—", json.load(open(sys.argv[2]))["error"]["message"])' "$code" "$again"

echo
echo "— 4. ask again with the same idempotency key —"
replay="$(mktemp)"
code="$(curl -sS -o "$replay" -w '%{http_code}' -X POST "$CONTROL/v1/actions" -H 'content-type: application/json' -d "$BODY")"
python3 -c 'import json,sys; d=json.load(open(sys.argv[2])); print("HTTP", sys.argv[1], "— same action", d.get("id"), "in status", d.get("status"), "(replay, not a second execution)")' "$code" "$replay"

echo
echo "— 5. prove it: the receipt, verified offline —"
curl -sS "$CONTROL/v1/actions/$id/receipt" > "$replay.receipt.json"
python3 sdk/python/verify.py --receipt "$replay.receipt.json"
echo "receipt: $CONTROL/v1/actions/$id/receipt"

