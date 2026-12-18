# Connectors (Aether)

> Status: working doc · 2026-12
> **Где реализовано:** generic-webhook коннектор (`policy.connector_url` → POST на
> execute, не в shadow; запись `status="connector"` в журнал; результат не входит в
> подписанное решение) — в ядре `aether-control` (`Policy.connector_url`, миграция
> `0005_policy_connector.sql`, вызов после `execute` в `http.rs`: `run_connector` /
> `post_webhook`; запись в журнал `status="connector"` + аудит-событие `connector`;
> подпись `x-aether-signature` = HMAC-SHA256 по `CONTROL_WEBHOOK_SECRET`, если задан).
> В `aether-control` receipt запечатывается в момент `execute` (до вызова коннектора),
> поэтому результат коннектора лежит в журнале и аудите, а не в подписанном receipt.
> Тесты: `aether-control/tests/connector.rs` (execute → 1 вызов; deny/duplicate/shadow → 0).
> Осталось: коннектор №1 — Stripe refunds — `docs/BACKLOG.md` #8.

A connector is what actually performs the external side effect after Aether decides **allow**.
Two patterns:

## 1. Agent-side (default, no connector)
The agent already holds the tool (Stripe SDK / ERP API / SaaS API). It calls us first
(`POST /v1/actions` → `POST /v1/actions/:id/execute`), then calls its own tool on **allow**.
We never touch the external system. Best for pilots (no integrations, data stays put).

## 2. Aether-side (generic webhook)
Set `policy.connector_url`. On execute (and **not** in shadow, and only on real execution),
Aether POSTs the action to that URL and records the result:
- response stored in the receipt (`connector.status`);
- an `action_journal` entry `status="connector"`, `reason="POST <url> -> <code>"`;
- `deny` / duplicate → the connector is **not called**.

## Stripe (test mode) via a shim
Aether's webhook is plain HTTP (no TLS client), so point `connector_url` at a tiny shim that
calls Stripe. Working example: [`examples/stripe-connector/`](../examples/stripe-connector/README.md)
(`hook.py` + `test_hook.py`):
```bash
STRIPE_TEST_KEY=sk_test_… CONNECTOR_SHARED_SECRET=<CONTROL_WEBHOOK_SECRET> \
  python3 examples/stripe-connector/hook.py          # http://127.0.0.1:8099/hook
```
Shim guarantees: `x-aether-signature` checked (чужой/неподписанный → 401, до Stripe не доходит),
Stripe `Idempotency-Key` = Aether `actionId` (ретрай не вернёт деньги дважды), allow-list по
действию (`CONNECTOR_ACTIONS`, default `issue_credit`), `target` вида `pi_…`/`ch_…` → `payment_intent`
(иначе `CONNECTOR_PAYMENT_INTENT`).
So: `policy.connector_url = "http://your-shim:8099/hook"`. The shim holds the Stripe test key;
Aether keeps only the decision + proof. This keeps the **decision deterministic** and the
**side effect** outside the proof. Тесты: `python3 examples/stripe-connector/test_hook.py`
(входит в `handover_check.sh`).

## MCP
`POST /mcp` (JSON-RPC) exists as a skeleton: `initialize`, `tools/list`, and a working
`verify_receipt` tool. `create_action` / `execute_action` remain on REST for now.

## Rules
- Deny/duplicate never calls the connector.
- Shadow never calls the connector (observed only).
- The connector result is recorded but **not** part of the signed decision.
- Idempotency is enforced before any external call.
