# Pack — field-service dispatch

A rule set for a dispatch agent: technician dispatches and work-order reassigns,
with a dispatcher approval threshold, a hard ceiling and duplicate protection.

## The knobs

| Field | Meaning | Example |
|---|---|---|
| `allowedActions` | actions this policy governs | `dispatch_technician`, `reassign_work_order` |
| `autoApproveLimitCents` | above this a dispatcher must approve | `100000` ($1000) |
| `hardCapCents` | above this the dispatch is denied | `500000` ($5000) |
| `forbidDuplicates` | a dispatched work order cannot be dispatched again | `true` |
| `forbidIrreversible` | deny every irreversible effect | `false` |

No `allowedModels` / `requireRoute`: this workflow has no model in the decision
path, which is the point — the decision is deterministic.

## Run it

```bash
python3 scripts/aether_policy_gate.py lint   --policy packs/dispatch-guard/policy.json
python3 scripts/aether_policy_gate.py replay --policy packs/dispatch-guard/policy.json \
                                             --cases  packs/dispatch-guard/replay.jsonl
```

Expected: `GATE: PASS`, `history preserved: 6/6`.
