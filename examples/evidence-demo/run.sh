#!/usr/bin/env bash
# End-to-end demo: three sellable scenarios on real code paths.
#
#   bash examples/evidence-demo/run.sh           # demos + agent smoke
#   bash examples/evidence-demo/run.sh --full    # also cargo tests + python vectors
#
# Exit codes: 0 — every check passed, 1 — a check failed.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT" || exit 1

OUT="$ROOT/examples/evidence-demo/out"
PORT="${AETHER_DEMO_PORT:-18081}"
BASE="http://127.0.0.1:$PORT"
FULL=0
[ "${1:-}" = "--full" ] && FULL=1

mkdir -p "$OUT"
rm -f "$OUT"/*.json "$OUT"/*.hex "$OUT"/*.log 2>/dev/null

fail=0
pass() { printf 'PASS  %s\n' "$*"; }
bad()  { printf 'FAIL  %s\n' "$*"; fail=1; }

pubkey_of() {
  python3 - "$1" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
print(doc.get("public_key") or doc.get("receipt", {}).get("public_key") or "")
PY
}

echo "== build examples =="
if cargo build -q -p evidence-core --examples 2>"$OUT/build.log"; then
  pass "evidence-core examples build"
else
  bad "build failed (see $OUT/build.log)"; tail -20 "$OUT/build.log"; exit 1
fi

echo "== demo 1: developer / usage receipt =="
cargo run -q -p evidence-core --example usage_receipt >"$OUT/usage.json" 2>>"$OUT/build.log" \
  && pass "usage receipt generated" || bad "usage receipt generation"
PUB_USAGE="$(pubkey_of "$OUT/usage.json")"
python3 examples/evidence-demo/verify.py "$OUT/usage.json" --public-key "$PUB_USAGE" >"$OUT/verify-usage.log" \
  && pass "usage receipt verifies offline" || { bad "usage receipt verification"; cat "$OUT/verify-usage.log"; }
python3 examples/evidence-demo/verify.py "$OUT/usage.json" --public-key "$PUB_USAGE" --tamper >"$OUT/tamper-usage.log" \
  && pass "usage tampering detected" || { bad "usage tampering undetected"; cat "$OUT/tamper-usage.log"; }

echo "== demo 2: fintech / real aether-control =="
CONTROL_ADDR="127.0.0.1:$PORT" \
CONTROL_AUTH_MODE=none \
CONTROL_DEMO_PLAN=growth \
CONTROL_RECEIPT_SIGNING_KEY="$(openssl rand -hex 32)" \
  cargo run -q -p aether-control --bin aether-control >"$OUT/control.log" 2>&1 &
SERVER=$!
trap 'kill $SERVER 2>/dev/null || true' EXIT

ready=0
for _ in $(seq 1 150); do
  if curl -sf "$BASE/health" >/dev/null 2>&1; then ready=1; break; fi
  sleep 0.2
done
if [ "$ready" -eq 1 ]; then
  pass "aether-control started on $BASE"
else
  bad "aether-control did not start (see $OUT/control.log)"; tail -20 "$OUT/control.log"
fi

if [ "$ready" -eq 1 ]; then
  if python3 examples/evidence-demo/fintech_flow.py --base "$BASE" --out "$OUT" >"$OUT/fintech.log" 2>&1; then
    pass "fintech: escalate -> human -> execute -> receipt -> acceptance"
    pass "server verifier: valid=true"
    pass "duplicate idempotency key refused (409)"
  else
    bad "fintech flow (see $OUT/fintech.log)"; tail -15 "$OUT/fintech.log"
  fi
  PUB_ACTION="$(cat "$OUT/public_key.hex" 2>/dev/null || true)"
  if [ -n "$PUB_ACTION" ] && python3 examples/evidence-demo/verify.py "$OUT/action_receipt.json" --public-key "$PUB_ACTION" >"$OUT/verify-action.log" 2>&1; then
    pass "action receipt verifies offline (independent Python)"
  else
    bad "action receipt offline verification"; cat "$OUT/verify-action.log" 2>/dev/null
  fi
  if [ -n "$PUB_ACTION" ] && python3 examples/evidence-demo/verify.py "$OUT/verification_receipt.json" --public-key "$PUB_ACTION" >"$OUT/verify-verification.log" 2>&1; then
    pass "verification receipt verifies offline (counterparty acceptance)"
  else
    bad "verification receipt offline verification"; cat "$OUT/verify-verification.log" 2>/dev/null
  fi
fi

echo "== demo 3: telecom / dispute packet =="
cargo run -q -p evidence-core --example telco_packet >"$OUT/telco.json" 2>>"$OUT/build.log" \
  && pass "telco packet generated" || bad "telco packet generation"
PUB_TELCO="$(pubkey_of "$OUT/telco.json")"
python3 examples/evidence-demo/verify.py "$OUT/telco.json" --public-key "$PUB_TELCO" >"$OUT/verify-telco.log" \
  && pass "telco packet verifies offline" || { bad "telco packet verification"; cat "$OUT/verify-telco.log"; }
python3 examples/evidence-demo/verify.py "$OUT/telco.json" --public-key "$PUB_TELCO" --tamper >"$OUT/tamper-telco.log" \
  && pass "telco tampering detected" || { bad "telco tampering undetected"; cat "$OUT/tamper-telco.log"; }

echo "== demo 4: scripted agent through the control plane =="
if python3 scripts/agent-smoke.py >"$OUT/agent-smoke.log" 2>&1; then
  pass "agent smoke (42 assertions, 4 acts)"
else
  bad "agent smoke (see $OUT/agent-smoke.log)"; tail -15 "$OUT/agent-smoke.log"
fi

if [ "$FULL" -eq 1 ]; then
  echo "== full test suite =="
  if cargo test -q -p evidence-core >"$OUT/cargo-test.log" 2>&1; then
    pass "cargo test -p evidence-core"
  else
    bad "cargo test -p evidence-core (see $OUT/cargo-test.log)"
  fi
  if python3 sdk/python/tests/test_usage_vectors.py >"$OUT/py-vectors.log" 2>&1; then
    pass "python usage vectors (second implementation)"
  else
    bad "python usage vectors (see $OUT/py-vectors.log)"
  fi
fi

echo
if [ "$fail" -eq 0 ]; then
  echo "ALL DEMOS PASS  (artifacts in examples/evidence-demo/out/)"
  exit 0
fi
echo "DEMO FAILURES — see examples/evidence-demo/out/*.log"
exit 1
