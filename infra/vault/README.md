# Aether edge — секреты через HashiCorp Vault

Единый источник секретов для edge в production: `EDGE_API_KEYS` (P4),
`EDGE_SIGNING_KEY` (P5), TLS-сертификат/ключ (P1). Значения — **только** в
Vault/CI env, не в git.

```bash
# 1. Dev-сервер Vault (локально, для разработки/CI-демо)
vault server -config=infra/vault/vault-config.hcl &   # :8200, storage file
export VAULT_ADDR=http://127.0.0.1:8200
# init/unseal (первично):
#   vault operator init                # 5 unseal keys + root token
#   vault operator unseal <key1..3>    # x3

# 2. Bootstrap (создаёт KV + policy + AppRole)
EDGE_API_KEYS='["sk-edge-1","sk-edge-2"]' \
EDGE_SIGNING_KEY=<hex-32-bytes> \
  ./infra/vault/bootstrap.sh

# 3. Проверка
vault kv get secret/edge/EDGE_SIGNING_KEY
vault read auth/approle/role/edge
```

## Что создаётся

| Артефакт | Назначение |
|---|---|
| `vault-config.hcl` | Dev-конфиг (storage file, :8200, без TLS — только dev) |
| `edge-policy.hcl` | Read-only политика `edge-app` для `secret/edge/*` |
| `bootstrap.sh` | Идемпотентный bootstrap: KV v2 + секреты + policy + AppRole |
| `terraform/vault.tf` | То же в Terraform для production (Consul/HA + kubernetes-auth) |

## Принципы

- **Least privilege**: edge-app умеет только `read`/`list` своих секретов.
- **No secrets in git**: значения приходят из env оператора/CI.
- **AppRole/kubernetes-auth**: поды получают `secret_id` через Vault kubernetes
  auth (или Helm-chart vault-agent), не через git/config.
- **Ротация**: обновил секрет → `vault kv put ...` + rolling-deploy edge
  (см. `infra/k8s/README.md`). Новые поды читают актуальное значение.

## Kubernetes-интеграция

1. Vault bootstrap создаёт секреты и роль.
2. K8s Deployments (`infra/k8s/edge-deployment.yaml`) читают секреты как
   K8s-Secret (`edge-secret`), который наполняется из Vault (Vault Agent /
   CI-шаг). Альтернатива: кастомный init-контейнер `vault kv get` → env.
3. `EDGE_SIGNING_KEY` должен быть **стабильным** между рестартами (P5),
   иначе SLA/Usage-квитанции не верифицируемы клиентом после перезапуска edge.