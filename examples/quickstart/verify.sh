#!/usr/bin/env bash
# Verify the sample receipt with every verifier that is installed.
# No network, no account. A valid receipt must be ACCEPTED by all of them.
set -uo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"

receipt="examples/sample-receipt/receipt.json"
key="66dab217a3ebf510eab576e25405499c70beb64bfe1ab526e0c348fe13f2b9e3"

ok=0
fail=0
accept() { # $1=label $2..=command
  local label="$1"; shift
  if "$@" >/dev/null 2>&1; then
    echo "ok    $label accepted"
    ok=$((ok + 1))
  else
    echo "FAIL  $label did not accept a valid receipt" >&2
    fail=$((fail + 1))
  fi
}

command -v cargo   >/dev/null 2>&1 && accept "rust"       cargo run -q -p evidence-core --bin evidence-verify -- --receipt "$receipt" --key "$key"
command -v python3 >/dev/null 2>&1 && accept "python"     python3 sdk/python/verify.py --receipt "$receipt" --public-key "$key"
command -v node    >/dev/null 2>&1 && accept "typescript" node --experimental-strip-types sdk/typescript/examples/verify.ts "$receipt" "$key"

if [[ $((ok + fail)) -eq 0 ]]; then
  echo "no verifier installed (need cargo, python3 or node)" >&2
  exit 2
fi
echo "---"
echo "accepted: $ok  failed: $fail"
[[ $fail -eq 0 ]]
