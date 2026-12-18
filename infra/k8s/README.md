# Aether — Kubernetes production deployment

Самодостаточный деплой в Kubernetes: control plane (`cloud`) + web (`frontend`)
+ опционально self-hosted Postgres, плюс открытый edge (тот же `infra/Dockerfile`,
что и в `docker-compose`): 2+ реплики, liveness/readiness-пробы, graceful
shutdown (P6), секреты через Vault/K8s Secret, Prometheus ServiceMonitor.

Пошаговый разбор SaaS-пути — `docs/DEPLOY_CLOUD.md`.

## Состав

| Файл | Что делает |
|---|---|
| `namespace.yaml` | Namespace `aether` |
| `edge-configmap.yaml` | Не-секретная конфигурация edge (модели, budget, silence) |
| `edge-secret.example.yaml` | Схема секретов edge (НЕ значения) |
| `edge-deployment.yaml` | Edge Deployment: 2 реплики, rolling, probes, SIGTERM |
| `edge-service.yaml` | ClusterIP Service: `:9000` внутри кластера |
| `cloud-configmap.yaml` | Не-секретная конфигурация control plane |
| `cloud-secret.example.yaml` | Схема секретов cloud (пароль БД, подписант, admin-ключ) |
| `cloud-deployment.yaml` | Cloud Deployment: 2 реплики, non-root, RO-rootfs, probes `/health` |
| `cloud-service.yaml` | ClusterIP Service: `:8080` |
| `frontend-deployment.yaml` | Frontend (Next.js standalone) + Service `:3000` |
| `postgres-statefulset.yaml` | Self-hosted Postgres + PVC (или managed-PG — см. ниже) |
| `prometheus-servicemonitor.yaml` | ServiceMonitor для кластерного Prometheus |

## Быстрый старт

```bash
cd infra/k8s
kubectl apply -f namespace.yaml

# 1. Секреты control plane (в проде — Vault/external-secrets).
kubectl -n aether create secret generic cloud-secret \
  --from-literal=AETHER_CLOUD_PGPASSWORD="$(openssl rand -hex 16)" \
  --from-literal=AETHER_CLOUD_SIGNING_KEY="$(openssl rand -hex 32)" \
  --from-literal=AETHER_CLOUD_ADMIN_KEY="$(openssl rand -hex 24)"

# 2. Конфигурация + БД.
kubectl apply -f cloud-configmap.yaml
kubectl apply -f postgres-statefulset.yaml   # ПРОПУСТИТЕ при managed-PG

# 3. Сервисы и поды.
kubectl apply -f cloud-service.yaml
kubectl apply -f cloud-deployment.yaml
kubectl apply -f frontend-deployment.yaml

# 4. Edge (открытый LLM-шлюз).
kubectl apply -f edge-configmap.yaml
kubectl apply -f edge-service.yaml
kubectl apply -f edge-deployment.yaml
kubectl apply -f prometheus-servicemonitor.yaml

# Проверка
kubectl get pods -n aether
kubectl exec -n aether deploy/cloud -- wget -qO- http://127.0.0.1:8080/health
kubectl exec -n aether deploy/cloud -- wget -qO- http://127.0.0.1:8080/metrics | head
```

**Managed Postgres вместо StatefulSet.** Не применяйте
`postgres-statefulset.yaml`; в `cloud-configmap.yaml` укажите хост инстанса
(`AETHER_CLOUD_PGHOST`) — для внешней БД удобнее полный URL с TLS, тогда
понадобится отдельный Secret-ключ с URL (см. `cloud-secret.example.yaml`).

**TLS/Ingress.** Терминируйте TLS перед сервисами: `/` → `frontend:3000`,
`/v1/*` и `/health` → `cloud:8080`, SSE-чат → `edge:9000`.

## Секреты

- `EDGE_API_KEYS` — JSON-массив клиентских ключей (P4). Пусто → auth выключен (dev).
- `EDGE_SIGNING_KEY` — hex-ed25519 seed (P5). Не задан → эфемерный ключ на старте
  (квитанции не верифицируемы между рестартами).
- `server.crt` / `server.key` — TLS PEM (P1), монтируются в `/etc/aether/tls`.

Реальные значения — через `infra/vault/` (bootstrap создаёт KV + policy)
или K8s Secret + Sealed Secrets. В git — только схема (`edge-secret.example.yaml`).

> НЕ храните реальные ключи в этом репозитории. `.gitignore` уже исключает
> `edge-secret.yaml` (по маске `.env.*`), но политика: секреты — в Vault.

## Graceful shutdown (P6)

Deployment задаёт `terminationGracePeriodSeconds: 20` — при rolling-деплое
`kubectl` шлёт SIGTERM, edge дожимает in-flight SSE-ответы
(`EDGE_SHUTDOWN_GRACE_MS`, default 5000 мс) и выходит чисто. Без обрывов
ответов на полуслове при деплое.

## Monitoring

- `livenessProbe` → `GET /health` (проверка живости пода).
- `readinessProbe` → `GET /metrics` (Prometheus-text; метрики доступны сразу).
- ServiceMonitor собирает `/metrics` в кластерный Prometheus. Те же метрики
  и алерты, что в compose (`infra/monitoring/alert-rules.yml`):
  `aether_edge_ttft_milliseconds`, `aether_edge_token_latency_milliseconds`,
  `aether_edge_tokens_evicted_total`, `aether_edge_silent_timeouts_total`,
  `aether_edge_uptime_seconds`, `aether_edge_tokens_total`.

## TLS / ingress

В K8s терминация TLS обычно на ingress (L7). Входящий TLS внутри edge (P1)
можно включить: секрет `edge-secret` содержит `server.crt`/`server.key`,
которые монтируются как том в `/etc/aether/tls` (см. `edge-deployment.yaml`),
а `EDGE_TLS_CERT`/`EDGE_TLS_KEY` берутся из ConfigMap. Для внешнего HTTPS
достаточно Ingress → Service `:9000`; тогда `EDGE_TLS_*` не нужны.