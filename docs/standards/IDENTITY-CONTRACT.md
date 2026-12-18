# Identity contract — one principal for Aether

Status: binding for `platform-identity` consumers · owner: platform · 2026-11

`platform-identity` is the only service that owns organisations, users, sessions,
API keys, the Stripe customer and subscriptions. A product keeps its own domain
data, but it does not keep a second password store, a second API-key table or a
second Stripe client.

## 1. Wire forms

| Concept | Wire value | Notes |
|---|---|---|
| Product | `aether`, `deductiondesk`, `proof` | `saas_core::Product::parse` also accepts `dd`, `deduction_desk`, `proof-registry` |
| Org | `org_<hex>` | One Stripe customer per org, shared by every product |
| Subscription | `(org_id, product)` | One row per product; a plan code is product-scoped |
| API key | `pl_<hex>` | Hash only at rest; the raw key is shown once |
| Scope | `<product>:<verb>` | `aether:read`, `dd:write`, `proof:*`; `*` = every product |

A key without a product prefix (`*`) is accepted by every product. A key with
`proof:*` is rejected by Aether.

## 2. Role mapping

Products keep their own role names in their own database; the mapping is fixed
and checked by a contract test, not by prose alone.

| platform-identity | aether-control | Proof Registry |
|---|---|---|---|
| `owner` | `owner` | `owner` | `owner` |
| `admin` | `admin` | `admin` | `admin` |
| `member` | `developer` | `analyst` | `developer` |
| `viewer` | `viewer` | `viewer` | `viewer` |

Rules:

- `owner` and `admin` may manage billing, members and keys.
- `member`/`developer`/`analyst` may write domain objects but not billing.
- `viewer` is read-only everywhere.
- A product must never widen a role: `viewer` in identity cannot become
  `developer` in a product because a local row says so.

## 3. Authentication paths

| Caller | Mechanism | Verification |
|---|---|---|
| Browser | `Authorization: Bearer sess_...` | `POST /v1/auth/introspect` or a short-lived JWT (phase 1b) |
| Machine | `Authorization: Bearer pl_...` | `POST /v1/auth/introspect` with a 60 s local cache |
| Offline/CI | static product key | only when `*_IDENTITY_MODE=local`; never in production |

Introspection returns:

```json
{
  "org_id": "org_...",
  "user_id": "usr_..." ,
  "role": "member",
  "scopes": ["proof:*"],
  "products": ["proof"]
}
```

`user_id` is `null` for a machine key. `products` is derived from the scopes, so
a product can fail fast without a second call.

## 4. Billing boundary

- Checkout, Customer Portal and the Stripe webhook exist **only** in
  `platform-identity`. A product that needs an upgrade link calls
  `POST /v1/billing/checkout {product, plan_code}`.
- One Stripe customer per org. A second checkout for another product reuses the
  same `cus_...`; the webhook creates a second *subscription*, not a customer.
- A product reads its entitlement from `GET /v1/entitlements?product=...` (or
  computes it from the returned `plan_code` with `saas_core::entitlements`). It
  does not read the Stripe price or the subscription status directly.
- Invoices stay in the product that issues them; the Stripe subscription id is
  the join key.

## 5. Failure rules

1. Identity unreachable and `*_IDENTITY_MODE=identity` → **fail closed** (503),
   never fall back to an anonymous principal.
2. Identity unreachable and `*_IDENTITY_MODE=dual` → fall back to the local
   session/key, and emit an audit line.
3. Unknown plan code → free plan, never an unlocked capability.
4. Unknown Stripe `price_id` → the webhook is acknowledged (200) but the
   subscription is not changed; an audit row names the price. Stripe must not
   retry forever on our configuration mistake.
5. A reused Stripe `event.id` is a no-op.

## 6. Migration

`identity_org_links(product, product_org_id, identity_org_id)` maps an existing
product org to the shared one. Existing `org_...` ids are not renamed. Products
add `identity_org_id` / `identity_user_id` columns and provision a mirror row on
first login (JIT). The link is audited.
