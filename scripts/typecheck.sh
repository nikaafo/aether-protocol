#!/usr/bin/env bash
# Строгий typecheck + тесты TypeScript SDK (receipt-векторы и SSE-клиент).
#
#   scripts/typecheck.sh            # typecheck + тесты
#   scripts/typecheck.sh --no-test  # только tsc --noEmit
#
# Ищет рабочий node сам (см. scripts/node-bin.sh), поэтому запускается и на
# машинах со сломанным /usr/local/bin/node.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
bin="$("$root/scripts/node-bin.sh")"
export PATH="$bin:$PATH"

if ! command -v npm >/dev/null 2>&1; then
  echo "npm не найден рядом с node ($bin) — этот скрипт требует полноценную установку Node" >&2
  echo "нулевой вариант: scripts/node-run.sh --test sdk/typescript/src/receipt.test.ts" >&2
  exit 1
fi

cd "$root/sdk/typescript"
if [ ! -d node_modules ]; then
  echo "== npm install (первый прогон) =="
  npm install --no-audit --no-fund
fi

if [ "${1:-}" = "--no-test" ]; then
  npm run typecheck
  exit 0
fi

npm run verify
