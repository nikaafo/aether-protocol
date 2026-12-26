# Connector contract — how to plug your own system of record

> Status: binding contract · 2026-12 · one page.
> Reference connectors: `examples/stripe-connector/` (Stripe) and
> `examples/connector-reference/` (a generic JSON store). Related: `docs/CONNECTOR.md`.

## 1. When the connector is called

`policy.connector_url` is POSTed **only on a real execution**:

| Situation | Connector called? |
|---|---|
| verdict `allow`, action executed | ✅ **yes, exactly once** |
| verdict `deny` | ❌ never |
| duplicate (burned idempotency key) | ❌ never |
| policy `mode: shadow` | ❌ never (observed only) |
| `connector_url` empty or not `http(s)` | ❌ never |

The receipt is **sealed before** the connector is called, so the connector result goes to the
journal and the audit trail, not inside the signed receipt.

## 2. The request (exactly this)

```
POST <policy.connector_url>
content-type: application/json
x-aether-timestamp: <unix seconds>
x-aether-signature: <hex HMAC-SHA256(secret, "<timestamp>.<raw body>")>   # if CONTROL_WEBHOOK_SECRET is set

{"actionId":"act-…","action":"issue_credit","target":"order-778","amountCents":42000,"orgId":"org_acme"}
```

The signature covers `<timestamp>.<raw body>`. Verify it **before** any side effect with a
constant-time compare; a missing or invalid signature is **401** and nothing happens.

## 3. What the connector must return and do

- Return **2xx** on success. The status is recorded in the journal
  (`status="connector"`, `reason="POST <url> -> <code>"`) and the audit trail.
- **Be idempotent on `actionId`** — pass it as the downstream `Idempotency-Key`
  (`examples/stripe-connector` does). A retried delivery must not apply twice.
- **Allow-list the action** (`action`) — refuse anything else before the side effect.
- A non-2xx / network error is recorded as the connector result; the decision and the
  receipt are unchanged.

## 4. MUST NOT

- Do not re-decide policy — the verdict is already made; the connector executes `allow` only.
- Do not fake a call for `deny` / `shadow` — it will not happen.
- Do not store the Aether signing keys; the connector needs only the shared webhook secret.

## 5. Reference connectors

| Example | What it shows |
|---|---|
| [`examples/stripe-connector/`](../examples/stripe-connector/) | Stripe refunds: signature → allow-list → `Idempotency-Key=actionId` → refund |
| [`examples/connector-reference/`](../examples/connector-reference/) | A generic JSON "system of record": signature → allow-list → apply-once |

Run the generic one and point a policy at it:

```bash
CONNECTOR_SHARED_SECRET=<CONTROL_WEBHOOK_SECRET> python3 examples/connector-reference/connector.py
# policy.connector_url = http://127.0.0.1:8098/apply
```
