# Usage receipt v0.1

Status: new profile · 2026-11 · additive, obsoletes nothing

A usage receipt is the signed **fact of LLM consumption**: tokens, prices, money.
It is not a promise (`SlaObligation` covers promises) and not a policy decision
(`aether-action-receipt/*` covers decisions). The question it answers:

> did this call happen, how much did it consume, and what should it cost —
> provably, without trusting the vendor?

Schema: [`schema/usage-receipt-0.1.json`](schema/usage-receipt-0.1.json).
Vectors: `spec/vectors/usage-receipt/v0_1_gateway.json`,
`v0_1_invoice.json` (asserted by `evidence-core/tests/vectors_usage.rs`).

## 1. Envelope

```
spec, receipt_id, tenant, request_id, model, provider, tokens, prices,
computed_cents, source, invoice?, legacy?, issued_at, proof?, signature?
```

`spec` is `aether-usage-receipt/0.1`. The schema is closed: unknown top-level
members are invalid.

## 2. Canonical form and digest

- drop only `proof` and `signature`;
- **`issued_at` is inside the digest** — a cost fact without time is
  meaningless, and the receipt is signed once at issuance, so there is no
  post-signing workflow to preserve;
- sorted keys, no whitespace, integers only (no floats anywhere);
- digest = SHA-256 over the canonical UTF-8 bytes.

Action receipts v0.1–v0.3 keep their historical rule (they exclude
`issued_at`); this profile does not change them.

## 3. Money rules

- all money is integer cents; floats are rejected by `validate`;
- `computed_cents` is integer arithmetic with a **ceiling**:

```
computed_cents = ceil((input * in_1m_cents
                     + output * out_1m_cents
                     + cached_input * cached_1m_cents
                     + reasoning * out_1m_cents) / 1_000_000)
```

- reasoning tokens are billed at the output price;
- ceiling, not half-up rounding: a non-zero consumption never prices to zero.

## 4. `source` and what it lets a verifier claim

| `source` | meaning | `cost_verified` |
|---|---|---|
| `gateway_metered` | measured by the gateway that carried the traffic | `true` for consumption |
| `provider_invoice` | reconciled against the provider invoice | `true` for billing |
| `self_reported` | signed by the same party that consumed | `false` |

`invoice` is required exactly when `source = provider_invoice` and forbidden
otherwise:

```
invoice: { ref, cents, variance_cents }
variance_cents = computed_cents - invoice.cents   (MAY be negative)
```

An invoice is an aggregate for a billing period, so `variance_cents` is a
statement about the reconciled period, not about a single call. Say that out
loud to buyers.

## 5. `legacy` — commitment to the binary canon

`aether-edge` already signs the binary `UsageV0.1` canon (prefix + raw bytes,
u64 big-endian). Those bytes are **never rewritten**. A JSON receipt therefore
*commits* to the binary fact instead of replacing it:

```
legacy: { canon: "UsageV0.1", sha256: "<hex of the binary payload>" }
```

`legacy.sha256` is inside the digest, so swapping the committed payload is
detectable. Receipts produced without an edge (plain API metering by an SDK)
omit `legacy` and must be issued with `source = self_reported`.

## 6. What this profile does not do

- It does not claim savings. A saving is a counterfactual and cannot be signed;
  a receipt proves what was spent, and any "we saved you X" is a report computed
  over signed facts.
- It does not prove the prompt content; a `prompt_sha256` extension is future
  work (privacy-preserving audit).
- It does not replace a billing engine (Stripe/Metronome/Orb/OpenMeter); it
  makes their numbers portable and verifiable by a third party.

## 7. Versioning

Never change the bytes of an existing profile. A new field is a new profile
(`aether-usage-receipt/0.2`), the old verifier path stays, new vectors are
published, and old receipts verify forever.
