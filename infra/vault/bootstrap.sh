#!/usr/bin/env bash
# Вootstrap секретов edge в HashiCorp Vault.
#
# Создаёт KV-секреты для edge (P1/P4/P5), политику edge-app (read-only)
# и AppRole. Значения берёт из env (CI/оператор), НЕ из git.
#
# Запуск (dev):
#   ./infra/vault/bootstrap.sh
#
# Требует: vault CLI, VAULT_ADDR=http://127.0.0.1:8200 (или env).
# В проде: роль/политика создаются Terraform'ом (infra/terraform/vault.tf),
# этот скрипт — локальный эквивалент для разработки и CI-демо.
set -euo pipefail

VAULT_ADDR="${VAULT_ADDR:-http://127.0.0.1:8200}"
export VAULT_ADDR

# --- 0. Проверка tools/доступа -------------------------------
command -v vault >/dev/null || { echo "vault CLI not found"; exit 1; }
if ! vault token lookup >/dev/null 2>&1; then
  echo "Vault не отвечает или нет token. Запустите dev-сервер:"
  echo "  vault server -config=infra/vault/vault-config.hcl &"
  echo "  export VAULT_ADDR=http://127.0.0.1:8200"
  echo "  vault operator init && vault operator unseal ... (unseal x3, root token)"
  exit 1
fi

# --- 1. Секреты из окружения (без значений по умолчанию в git) --
# P4: клиентская auth. Пустая строка = auth выключен (dev).
EDGE_API_KEYS="${EDGE_API_KEYS:-}"
# P5: стабильный Ed25519 signer. Пусто = эфемерный ключ (warning в edge).
EDGE_SIGNING_KEY="${EDGE_SIGNING_KEY:-}"
# P1: TLS сертификат/ключ (base64 PEM). Опционально в dev.
EDGE_TLS_SERVER_CRT="${EDGE_TLS_SERVER_CRT:-}"
EDGE_TLS_SERVER_KEY="${EDGE_TLS_SERVER_KEY:-}"

# --- 2. Проверка: если задано менее одного секрета — подсказка ---
if [[ -z "$EDGE_API_KEYS$EDGE_SIGNING_KEY$EDGE_TLS_SERVER_CRT" ]]; then
  echo "Предупреждение: ни один секрет не задан. Запишутся пустые значения."
  echo "Пример с реальными значениями (через env):"
  echo "  EDGE_API_KEYS='[\"sk-edge-1\"]' EDGE_SIGNING_KEY=<hex-32-bytes> \\"
  echo "    ./infra/vault/bootstrap.sh"
fi

# --- 3. KV mount (v2), секреты edge ---------------------------
vault kv list secret >/dev/null 2>&1 || vault secrets enable -path=secret kv-v2

vault kv put secret/edge/EDGE_API_KEYS    value="$EDGE_API_KEYS"
vault kv put secret/edge/EDGE_SIGNING_KEY value="$EDGE_SIGNING_KEY"
vault kv put secret/edge/server_crt       value="$EDGE_TLS_SERVER_CRT"
vault kv put secret/edge/server_key       value="$EDGE_TLS_SERVER_KEY"

# --- 4. Политика edge-app: read-only --------------------------
# Переписываем из файла (tracked в git) — политика декларативна.
vault policy write edge-app infra/vault/edge-policy.hcl

# --- 5. AppRole для edge --------------------------------------
# Роль edge-app с политикой read-only; identity/secret_id выдаются подам
# через kubernetes-auth в проде. Здесь — создание роли (идемпотентно).
if ! vault read "auth/approle/role/edge" >/dev/null 2>&1; then
  vault policy write edge-app infra/vault/edge-policy.hcl
  vault write auth/approle/role/edge \
    policies="edge-app" \
    secret_id_ttl="0" \
    token_ttl="1h" \
    token_max_ttl="24h"
fi

echo
echo "✔ Vault bootstrap завершён: secret/edge/* read-only для role=edge."
echo "  Роль:     auth/approle/role/edge (policy: edge-app)"
echo "  Секреты:  secret/edge/{EDGE_API_KEYS,EDGE_SIGNING_KEY,server_crt,server_key}"
echo "  В K8s используйте kubernetes-auth → vault kv get secret/edge/..."
echo "  (реальные значения — только в Vault, не в git.)"