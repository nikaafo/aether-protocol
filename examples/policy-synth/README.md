# Synthetic export — 90 days of refunds, 300 actions

> Status: fixture · 2026-11 · owner: founders
> Input for `policy-from-replay` (`--history`, `--mapping`, `--outcomes`).
> Deterministic and self-checking: `generate.py --check` fails if the committed files drift from the
> generator, so this directory cannot rot while the README keeps promising what is in it.

## Why it looks like a customer, not like us

A real pilot starts with a customer's export, not with our internal model. So the field names are
theirs (`type`, `object_id`, `amount` in minor units, `metadata.idempotency_key`), reversals live in a
separate file — the action log never learns that money came back — and `mapping.json` is the small
translation layer the synthesizer has to consume. A tool that can only read our own shape is not a
pilot tool.

## Files

| File | What it is |
|---|---|
| `history.jsonl` | 300 actions, 2026-08-13 … 2026-11-10 |
| `outcomes.jsonl` | 7 rows: 6 reversals and 1 duplicate |
| `mapping.json` | field mapping from the customer shape to the intent shape |
| `generate.py` | the generator; `--check` verifies the three files |

```bash
python3 examples/policy-synth/generate.py           # rewrite
python3 examples/policy-synth/generate.py --check   # CI: must print OK
```

## The story (asserted, not decorative)

| What | Where | Numbers |
|---|---|---|
| Reversals | 6 actions | $420, $520, $600, $1,200, $2,100, $2,500 |
| A duplicate execution | rows 41 and 42 | the same idempotency key, twice |
| A forbidden model | rows 61 and 62 | `gpt-4o`, while the policy allows `claude-sonnet-4` |
| An approved escalation | row 81 | $600 above a $500 limit, approved by a human |
| A large credit that was correct | row 124 | $1,800 — must not be blocked |
| Everything else | 289 rows | $5–$400, no reversal |

That shape is deliberate: small refunds almost never come back, large ones sometimes do. It is what
makes a threshold search meaningful instead of arbitrary.

## What a correct synthesizer must find

1. **300 actions, 2 types, 0 unusable rows** — the mapping covers every required field.
2. **6 bad actions, all at or above $420** — so an auto-approve limit just below $420 keeps every
   known bad action above the line (zero bad auto-approved).
3. **One duplicate key** — `forbidDuplicates: true`, with the pair named as evidence.
4. **Two route violations** — `allowedModels: ["claude-sonnet-4"]`.
5. **A hard cap near $2,000** — keeps the $1,800 credit, denies the $2,500 reversal.
6. **No leakage across the time split** — the duplicate pair sits before the holdout, so a key that
   appears in training never reappears in the held-out window.

These six statements become the golden test for `policy_synth` v0.1. Until then, `generate.py --check`
is the only consumer — on purpose: the fixture is the specification of the tool, written first.

## What is deliberately absent

No names, no emails, no prompt text, no card data. Amounts are minor units; `effect` is a constant in
the mapping because a refund is irreversible by nature — the mapping says so explicitly instead of
pretending to infer it from a field that does not exist.
