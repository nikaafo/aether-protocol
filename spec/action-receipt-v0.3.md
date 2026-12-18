# Action receipt v0.3 (legacy)

Status: legacy · 2026-11 · superseded by [`action-receipt-v1.0.md`](action-receipt-v1.0.md); still valid and verifiable forever

v0.1 and v0.2 stay valid forever. v0.3 adds two optional `ext` blocks that answer
the questions an auditor asks after "was this allowed": what did the run consume,
and what business outcome did it produce.

Schema: [`schema/action-receipt-0.3.json`](schema/action-receipt-0.3.json).
Vectors: `spec/vectors/action-receipt/v0_3_cost.json`,
`v0_3_outcome.json`.

## 1. Envelope

The top-level schema is the v0.2 schema plus no new required members:

```
spec, task_id, action_id, actor, intent, policy, journal, issued_at,
proof?, human_decision?, evidence_refs?, signature?, ext?
```

`spec` is `aether-action-receipt/0.3`. A verifier MUST accept `0.1`, `0.2` and
`0.3`. A producer MUST NOT rewrite an existing `0.1` or `0.2` receipt.

Closed schema: unknown top-level members are invalid. Profile-specific data goes
inside `ext`.

## 2. `ext.cost`

Optional. When present, it is inside both the digest and the signature.

| Field | Type | Meaning |
|---|---|---|
| `tokens.input` | integer ≥ 0 | prompt tokens billed as input |
| `tokens.output` | integer ≥ 0 | completion tokens billed as output |
| `tokens.cached_input` | integer ≥ 0 | prompt tokens served from cache, if reported separately |
| `tokens.reasoning` | integer ≥ 0 | reasoning/thinking tokens, if reported separately |
| `prices.in_1m_cents` | integer ≥ 0 | price per 1M input tokens, cents |
| `prices.out_1m_cents` | integer ≥ 0 | price per 1M output tokens, cents |
| `prices.declared_1m_cents` | integer ≥ 0 | the unit price the agent declared in `ext.routing.cost_1m_cents` |
| `computed_cents` | integer ≥ 0 | cost of this run, computed by the rule below |
| `invoice_cents` | integer ≥ 0 | amount on the provider invoice; only with `source=provider_invoice` |
| `variance_cents` | integer | `computed_cents − invoice_cents`; MAY be negative; only with `source=provider_invoice` |
| `currency` | string | ISO-4217, uppercase, e.g. `USD` |
| `source` | enum | `agent_declared` \| `gateway_metered` \| `provider_invoice` |
| `invoice_ref` | string | `sha256:<64 lowercase hex>` over the invoice line; required with `source=provider_invoice` |

### Cost rule

```
computed_cents = round_half_up(
    (tokens.input + tokens.cached_input) * prices.in_1m_cents / 1_000_000
  + (tokens.output + tokens.reasoning) * prices.out_1m_cents / 1_000_000
)
```

Integers only. A provider that prices an atomic unit (image, second, request)
declares it as `prices.out_1m_cents` with the corresponding `tokens.output`
count and documents the conversion in its own profile note.

### Source semantics

| `source` | Who observed it | `cost_verified` | Extra required members |
|---|---|---|---|
| `agent_declared` | the agent itself | `false` | none |
| `gateway_metered` | a metering gateway on the request path | `true` when the gateway key signed the receipt | none |
| `provider_invoice` | the model provider's invoice, imported and matched | `true` | `invoice_ref`, `invoice_cents`, `variance_cents` |

A verifier MUST NOT report `cost_verified = true` for `agent_declared`: a number
the agent wrote about itself is a claim, not evidence.

## 3. `ext.outcome`

Optional. Business result of the action, not its cost.

| Field | Type | Meaning |
|---|---|---|
| `id` | string | outcome identifier in the customer's system, e.g. `TCK-4412` |
| `kind` | string | free-form; recommended `resolved`, `refunded`, `converted`, `failed`, `escalated` |
| `attributed_to` | string | opaque attribution, recommended `customer:<id>` |
| `value_cents` | integer ≥ 0 | business value of the outcome, cents |

`outcome` is what turns a cost ledger into a **cost per outcome** ledger:
`sum(cost.computed_cents) / count(distinct outcome.id)`.

## 4. Validation rules

1. Money and counters are integers; floats are invalid (enforced by canonicalisation).
2. `currency` matches `^[A-Z]{3}$`.
3. `invoice_ref` is required if and only if `source = provider_invoice`.
4. `variance_cents` is computed by the producer; a client-supplied value MUST be ignored.
5. `outcome`, when present, requires all four fields.
6. Unknown members are invalid (closed schema).
7. `ext.cost` and `ext.outcome` are independent: a receipt may carry either, both, or neither.

## 5. Canonical bytes and digest

Identical to v0.1 and v0.2:

1. remove top-level `issued_at`, `proof`, `signature`;
2. sort object keys, no whitespace, arrays keep order;
3. integers only for money and counters;
4. `proof = { "alg": "sha256", "hash": "<64 lowercase hex>" }`.

`ext` is inside the digest, so a cost, a variance or an outcome cannot be
changed without breaking the hash.

## 6. Signature

Ed25519 over the canonical **full** receipt minus `signature` only —
`issued_at`, `proof` and `ext` are signed. Wire value is base64; verifiers also
accept `ed25519:<hex>` and bare hex.

## 7. Verification result

For a v0.3 receipt a verifier SHOULD return:

```json
{ "verified": true, "cost_verified": true, "outcome_present": true, "digest": "<hex>" }
```

`cost_verified` derives from `ext.cost.source` per §2. `outcome_present` is
`true` iff `ext.outcome` is present.

## 8. Backward compatibility

- v0.1 and v0.2 digests are unchanged; `evidence-core/tests/vectors.rs` is the regression gate.
- A v0.3 receipt without `ext.cost` and without `ext.outcome` is valid.
- Consumers that do not know v0.3 must treat it as an unknown profile and refuse to
  claim verification — never as v0.2.

## 9. Conformance vectors

| Vector | Covers | SHA-256 |
|---|---|---|
| `v0_3_cost` | invoice-sourced cost, negative variance | `ad618ca1358ebcdb2ea21faf2eb413d125f44a3f3aa8cca634e659c43e244c44` |
| `v0_3_outcome` | gateway-metered cost + business outcome | `8ff7555b8d90ea0c732e750313239400e43f53035bd9801bc41803fa22a156d1` |

Both are asserted in `evidence-core/tests/vectors_v03.rs`, including a tamper
test: changing `computed_cents` or `value_cents` must change the digest.

## 10. Out of scope

Billing provider integration, invoice import API, plan entitlements and
checkout are deliberately outside this profile. See
`docs/spec/TZ-usage-receipt-v0.3.md` §9.
