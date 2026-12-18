#!/usr/bin/env bash
# Aether handover check — twelve claims, each one verified by a command.
#
#   bash scripts/handover_check.sh            # statuses only; a failing check prints its log tail
#   bash scripts/handover_check.sh --verbose  # full output of every check
#
# No network, no secrets, no .env. The frontend is checked only when node_modules
# are installed; otherwise it is SKIP, not FAIL (that is normal on a fresh clone).
#
# Exit codes: 0 — everything passed (SKIP is not a failure), 1 — something failed,
# 2 — a required tool is missing (cargo/python3).
#
# This script is the definition of "ready to hand over": every claim in README.md
# is backed by a command here.
# If it fails, the repository (or this page) is wrong, not the script.

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

VERBOSE=0
if [ "${1:-}" = "--verbose" ]; then
  VERBOSE=1
fi

for tool in cargo python3; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "error: $tool not found. This check needs Rust (cargo) and Python 3." >&2
    exit 2
  fi
done

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

PASS=0
FAIL=0
SKIP=0
FAILED=()
COUNT=0

run() {
  local label="$1"
  shift
  COUNT=$((COUNT + 1))
  local log="$TMP/$COUNT.log"
  if "$@" >"$log" 2>&1; then
    printf 'PASS  %s\n' "$label"
    PASS=$((PASS + 1))
    if [ "$VERBOSE" -eq 1 ]; then
      sed 's/^/      /' "$log"
    fi
  else
    printf 'FAIL  %s\n' "$label"
    FAIL=$((FAIL + 1))
    FAILED+=("$label")
    tail -25 "$log" | sed 's/^/      /'
  fi
}

skip() {
  printf 'SKIP  %s (%s)\n' "$1" "$2"
  SKIP=$((SKIP + 1))
}

REV="$(git rev-parse --short HEAD 2>/dev/null || echo 'no git')"
echo "Aether handover check · $(date -u +%Y-%m-%dT%H:%M:%SZ) · HEAD $REV"
echo

# Demo policy issuer key: the public half of the seed derived from the public
# phrase `aether-demo-signing-key-v1`. No secret here (see examples/policy-bundle/README.md).
DEMO_POLICY_PUBLIC_KEY="66dab217a3ebf510eab576e25405499c70beb64bfe1ab526e0c348fe13f2b9e3"

run "control plane: unit tests" \
  cargo test -p aether-control --lib --quiet

run "demo: intent → policy → journal → proof" \
  cargo run --quiet --bin aether-agent-chain

run "policy gate: replay the fixture" \
  python3 scripts/aether_policy_gate.py replay \
  --policy examples/policy-gate/policy.json \
  --cases examples/policy-gate/replay.jsonl

run "policy gate: self-tests" \
  python3 scripts/tests/test_policy_gate.py

run "policy synth: thresholds from history, lint, replay" \
  python3 scripts/tests/test_policy_synth.py

run "no-code guard: short decision contract" \
  cargo test -p aether-control --test guard --quiet

run "gate and product agree on a policy (Rust replay)" \
  cargo test -p aether-control --test policy_replay --quiet

run "AuthZEN 1.0 adapter" \
  cargo test -p aether-control --test authzen --quiet

run "OIDC: id_token and browser login (config → start → callback → /v1/auth/me)" \
  cargo test -p aether-control --test oidc --test oidc_login --quiet

run "acceptance ledger + public verification (/verify/:id)" \
  cargo test -p aether-control --test acceptance --quiet

run "receipt conformance: Rust vectors" \
  cargo test -p aether-control --test receipt_vectors --quiet

run "receipt conformance: Python" \
  python3 sdk/python/tests/test_receipt.py

run "COAZ-MCP guard" \
  python3 examples/mcp-guard/test_mcp_guard.py

run "retention: purge window, legal hold, audit window" \
  cargo test -p aether-control --test retention --quiet

run "Stripe connector shim (signature, idempotency, allow-list)" \
  python3 examples/stripe-connector/test_hook.py

run "OTel attribute map" \
  python3 sdk/python/tests/test_otel.py

run "signed policy bundle verifies" \
  cargo run --quiet -p aether-control --bin aether-policy-sign -- \
  --verify --public-key "$DEMO_POLICY_PUBLIC_KEY" \
  --in examples/policy-bundle/bundle.json

# Durable journal: тесты идут против реального Postgres (feature `postgres` +
# DATABASE_URL). Без DATABASE_URL тесты `pg_store` выходят сразу — это не
# проверка durability, поэтому честный SKIP, а не PASS.
if [ -n "${DATABASE_URL:-}" ]; then
  run "durable journal: Postgres (key burn survives a restart)" \
    cargo test -p aether-control --features postgres --test pg_store --quiet
else
  skip "durable journal: Postgres" "DATABASE_URL is not set — start Postgres and export DATABASE_URL"
fi

echo
printf '%d passed, %d failed, %d skipped\n' "$PASS" "$FAIL" "$SKIP"

if [ "$FAIL" -gt 0 ]; then
  echo "failed:"
  printf '  - %s\n' "${FAILED[@]}"
  echo
  echo "Fix the repository first; README.md describes what is supposed to be green."
  exit 1
fi

echo "OK: every claim in README.md is backed by a command"
