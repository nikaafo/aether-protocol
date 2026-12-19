#!/usr/bin/env bash
# Verify a receipt offline: no network, no account, no Aether process.
#
#   ./examples/sample-receipt/verify.sh
#
# One receipt verifies; the deliberately tampered one must fail. Exit code 0
# means the check behaved as expected, not that the action was wise.
set -euo pipefail
cd "$(dirname "$0")/../.."

PUB="$(cat examples/sample-receipt/public_key.txt)"

echo "— valid receipt —"
python3 sdk/python/verify.py \
  --receipt examples/sample-receipt/receipt.json \
  --public-key "$PUB" \
  --require-signature

echo "— tampered receipt (amount changed after signing) —"
if python3 sdk/python/verify.py \
  --receipt examples/sample-receipt/tampered.json \
  --public-key "$PUB" \
  --require-signature; then
  echo "FAIL: the tampered receipt verified" >&2
  exit 1
fi

echo "OK: one verifies, one does not — and nothing touched the network."
