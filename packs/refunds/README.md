# Pack — refunds and credits

A rule set for a customer-ops refund agent: which actions are permitted, how much
may be paid without a human, what is refused outright, and which model may make
the call.

## The knobs

| Field | Meaning | Example |
|---|---|---|
| `allowedActions` | actions this policy governs | `issue_credit`, `issue_store_credit` |
| `autoApproveLimitCents` | above this a human must approve | `50000` ($500) |
| `hardCapCents` | above this the action is denied | `200000` ($2000) |
| `forbidDuplicates` | a burned idempotency key cannot run twice | `true` |
| `forbidIrreversible` | deny every irreversible effect | `false` |
| `allowedModels` | which models may decide this workflow | `claude-sonnet-4` |
| `maxCost1mTokensCents` | cost ceiling per 1M tokens | `1000` ($10) |
| `maxLatencyBudgetMs` | latency ceiling for the route | `800` |

## Run it

```bash
python3 scripts/aether_policy_gate.py lint   --policy packs/refunds/policy.json
python3 scripts/aether_policy_gate.py replay --policy packs/refunds/policy.json \
                                             --cases  packs/refunds/replay.jsonl
```

Expected: `GATE: PASS`, `history preserved: 10/10`. `replay.jsonl` is synthetic —
no customer data — and covers allow, escalate, hard cap, duplicate, forbidden
action, forbidden model, cost cap, latency cap and an approved action.

## Adapt it to your history

Replace the numbers with thresholds derived from your own reversals and
duplicates (`examples/policy-synth/`), then replay your history again before you
enforce. Changing a limit is a new policy version, not a new calculation.
