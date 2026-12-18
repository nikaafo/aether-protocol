#!/usr/bin/env bash
# Запускает node-скрипт ЛЮБЫМ доступным рантаймом (нулевая установка).
#
# Если нормального node нет, используется node, встроенный в VS Code
# (`ELECTRON_RUN_AS_NODE=1 "/Applications/Visual Studio Code.app/.../Code"`).
# Это настоящий Node 24 — typecheck и тесты на нём проходят; npm не нужен.
#
#   scripts/node-run.sh --test sdk/typescript/src/receipt.test.ts
#   scripts/node-run.sh sdk/typescript/src/streaming.ts
#
# Всё, что после `--test`/пути, передаётся в node как есть.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if bin="$("$root/scripts/node-bin.sh" 2>/dev/null)"; then
  exec "$bin/node" "$@"
fi

code_bin="/Applications/Visual Studio Code.app/Contents/MacOS/Code"
if [ -x "$code_bin" ] && ELECTRON_RUN_AS_NODE=1 "$code_bin" --version >/dev/null 2>&1; then
  echo "node не найден — работаю на рантайме VS Code ($(ELECTRON_RUN_AS_NODE=1 "$code_bin" --version))" >&2
  exec env ELECTRON_RUN_AS_NODE=1 "$code_bin" "$@"
fi

echo "рабочий node не найден: установите Node 22 LTS (scripts/install-node-local.sh)" >&2
exit 1
