#!/usr/bin/env bash
# Резолвит каталог bin с РАБОЧИМ `node` (и `npm`, если он рядом).
#
# Зачем: на некоторых машинах `/usr/local/bin/node` — битый симлинк в
# несуществующий `node-v20.x-darwin-x64`. `command -v node` в такой ситуации
# ничего не находит, и локальные прогоны TS-верификатора молча не запускаются
# («проверено в CI» вместо «проверено здесь»).
#
# Порядок поиска:
#   1. $AETHER_NODE_BIN (явное переопределение)
#   2. node из PATH (только если бинарь реально исполним — битый симлинк не -x)
#   3. ~/.local/node-current/bin  — установка scripts/install-node-local.sh
#   4. nvm: старшая версия в ~/.nvm/versions/node/*/bin
#
# Печатает путь к каталогу bin в stdout, диагностику — в stderr.
# Если node нет совсем — exit 1 с инструкцией (для нулевых установок есть
# scripts/node-run.sh: гоняет TS через node из VS Code).
set -euo pipefail

usable() {
  # Есть, исполним и запускается (защита от битых симлинков и чужой арки).
  [ -n "${1:-}" ] && [ -x "$1" ] || return 1
  "$1" --version >/dev/null 2>&1
}

emit() {
  printf '%s\n' "$1"
  exit 0
}

# 1. Явное переопределение.
if [ -n "${AETHER_NODE_BIN:-}" ]; then
  usable "$AETHER_NODE_BIN/node" && emit "$AETHER_NODE_BIN"
  echo "AETHER_NODE_BIN=$AETHER_NODE_BIN не содержит рабочего node" >&2
  exit 1
fi

# 2. PATH.
if found="$(command -v node 2>/dev/null)" && usable "$found"; then
  emit "$(cd "$(dirname "$found")" && pwd)"
fi

# 3. Локальная установка в домашний каталог.
for candidate in "$HOME/.local/node-current/bin" "$HOME/.local/node/bin"; do
  usable "$candidate/node" && emit "$candidate"
done

# 4. nvm — старшая версия по semver.
if [ -d "$HOME/.nvm/versions/node" ]; then
  latest="$(ls -1 "$HOME/.nvm/versions/node" 2>/dev/null | sort -V | tail -n 1 || true)"
  if [ -n "$latest" ] && usable "$HOME/.nvm/versions/node/$latest/bin/node"; then
    emit "$HOME/.nvm/versions/node/$latest/bin"
  fi
fi

cat >&2 <<'EOF'
node не найден: ни в PATH, ни в ~/.local/node-current, ни в nvm.

Вариант 1 — локально, без sudo (~50 МБ, Node 22 LTS):
  scripts/install-node-local.sh

Вариант 2 — системно (нужен sudo/инсталлятор):
  https://nodejs.org/en/download  →  Node 22 LTS (>=22.6)

Вариант 3 — нулевая установка (только typecheck/тесты, npm не будет):
  scripts/node-run.sh --test sdk/typescript/src/receipt.test.ts
EOF
exit 1
