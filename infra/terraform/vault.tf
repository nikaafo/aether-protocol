# Vault: bootstrap секретов edge.
#
# Vault как единый источник секретов для Kubernetes: создаёт KV-секреты
# (secret/edge/*), политику edge-app (read-only) и роль AppRole edge.
# Реальные значения НЕ лежат в репозитории: оператор/CI передаёт их как
# input-переменные (sensitive) — через `TF_VAR_*` или `-var`:
#   TF_VAR_EDGE_API_KEYS='["sk-edge-1"]' terraform apply
#
# Провайдер vault настроен в providers.tf (address = var.vault_addr).

# Секреты edge как input-переменные (sensitive → не логируются, не в state).
# Ключи соответствуют K8s Secret/ConfigMap edge (edge-secret.example.yaml).
variable "EDGE_API_KEYS" {
  type        = string
  description = "JSON-массив клиентских ключей (P4). Пусто → auth выключен (dev)."
  sensitive   = true
}

variable "EDGE_SIGNING_KEY" {
  type        = string
  description = "hex seed ed25519 (P5). Не задан → эфемерный ключ на старте."
  sensitive   = true
}

variable "EDGE_TLS_SERVER_CRT" {
  type        = string
  description = "TLS PEM server.crt (P1), base64/multiline."
  sensitive   = true
  default     = ""
}

variable "EDGE_TLS_SERVER_KEY" {
  type        = string
  description = "TLS PEM server.key (P1), base64/multiline."
  sensitive   = true
  default     = ""
}

# Mount KV (идемпотентно: готовая policy/mount не пересоздаётся).
resource "vault_mount" "kv" {
  path    = "secret"
  type    = "kv"
  options = { version = "2" }
}

# KV-v2 секреты (записывает оператор/CI при bootstrap).
# ВАЖНО: mount создан как KV-v2 → используем `vault_kv_secret_v2`
# (аргументы `mount` + `name`), а НЕ `vault_kv_secret` (тот — для KV-v1,
# аргумент `path`). Провайдер hashicorp/vault ≥4.x.
resource "vault_kv_secret_v2" "edge_api_keys" {
  mount     = vault_mount.kv.path
  name      = "edge/EDGE_API_KEYS"
  data_json = jsonencode({ value = var.EDGE_API_KEYS })
}

resource "vault_kv_secret_v2" "edge_signing_key" {
  mount     = vault_mount.kv.path
  name      = "edge/EDGE_SIGNING_KEY"
  data_json = jsonencode({ value = var.EDGE_SIGNING_KEY })
}

resource "vault_kv_secret_v2" "edge_tls_crt" {
  mount     = vault_mount.kv.path
  name      = "edge/server_crt"
  data_json = jsonencode({ value = var.EDGE_TLS_SERVER_CRT })
}

resource "vault_kv_secret_v2" "edge_tls_key" {
  mount     = vault_mount.kv.path
  name      = "edge/server_key"
  data_json = jsonencode({ value = var.EDGE_TLS_SERVER_KEY })
}

# Политика edge-app: read-only для секретов edge, никаких write/delete.
resource "vault_policy" "edge_app" {
  depends_on = [vault_mount.kv]
  name       = "edge-app"
  policy     = <<-EOT
    path "secret/edge/*" {
      capabilities = ["read", "list"]
    }
    path "secret/edge" {
      capabilities = ["list", "read"]
    }
  EOT
}

# AppRole для edge-подов (через vault kubernetes auth в проде).
# Сначала включаем auth-бэкенд approle, затем создаём роль edge с политикой.
resource "vault_auth_backend" "approle" {
  type = "approle"
}

resource "vault_approle_auth_backend_role" "edge" {
  backend        = vault_auth_backend.approle.path
  role_name      = "edge"
  token_policies = ["edge-app"]
}