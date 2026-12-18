# Политика Vault для edge-приложения: ТОЛЬКО чтение секретов secret/edge/*.
# Никаких write/delete/update с этого контекста (принцип наименьших привилегий).
# Применяется к AppRole/kubernetes-auth роли edge (см. terraform/vault.tf).
path "secret/edge/*" {
  capabilities = ["read", "list"]
}

path "secret/edge" {
  capabilities = ["list", "read"]
}