# Stripe connector (example shim) — BACKLOG #8

Generic-webhook коннектор №1: после **реального** исполнения `aether-control`
делает `POST` на `policy.connector_url`, а этот shim вызывает Stripe test-mode
`POST /v1/refunds`. Deny, duplicate и shadow до shim не доходят — Aether не
вызывает коннектор в этих случаях (см. `docs/CONNECTOR.md`).

```
Aether control ──POST /hook──▶ hook.py ──POST /v1/refunds──▶ Stripe (test mode)
                 x-aether-signature        Idempotency-Key = actionId
```

## Запуск

```bash
STRIPE_TEST_KEY=sk_test_… \
CONNECTOR_SHARED_SECRET=<то же, что CONTROL_WEBHOOK_SECRET на control plane> \
python3 examples/stripe-connector/hook.py          # http://127.0.0.1:8099/hook
```

Политика в Aether:

```json
{ "connectorUrl": "http://127.0.0.1:8099/hook" }
```

(`POST/PUT /v1/policies` — `connectorUrl`/`connector_url` в `Policy`.)

## Что гарантирует shim

| Что | Как |
|---|---|
| Подпись | `x-aether-signature = hex(HMAC-SHA256(secret, "{x-aether-timestamp}.{body}"))`; без секрета заголовок не проверяется, с секретом — чужой/неподписанный запрос получает `401` и до Stripe не доходит |
| Идемпотентность | Stripe `Idempotency-Key` = Aether `actionId` — повторная доставка того же действия не вернёт деньги дважды |
| Allow-list | только `CONNECTOR_ACTIONS` (default `issue_credit`); остальные действия → `400` до Stripe |
| Куда возвращать | `target` вида `pi_…`/`ch_…` → `payment_intent`; иначе `CONNECTOR_PAYMENT_INTENT` (удобно для пилота с одним PI) |

Переменные: `STRIPE_TEST_KEY` (обязательно), `CONNECTOR_SHARED_SECRET`,
`CONNECTOR_ACTIONS`, `CONNECTOR_PAYMENT_INTENT`, `STRIPE_API_BASE` (override в
тестах), `CONNECTOR_ADDR` (default `127.0.0.1:8099`), `CONNECTOR_VERBOSE=1`.

## Тесты

```bash
python3 examples/stripe-connector/test_hook.py     # 4 теста, stdlib only
```

Проверяют: подписанный запрос → 1 вызов Stripe с нужным `Idempotency-Key` и
`amount`; подделка/без подписи → `401` и 0 вызовов Stripe; запрещённое действие
и неизвестный target → `400` и 0 вызовов; ретрай → тот же `Idempotency-Key`.
