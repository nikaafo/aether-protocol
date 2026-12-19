# Rule packs

A pack is a ready-to-adapt rule set for one workflow: a policy document, a replay
fixture that pins its behaviour, and a short guide. Packs are the part of this
repository a process owner can read without writing code.

| Pack | Workflow | What it decides |
|---|---|---|
| [`refunds/`](refunds/) | refunds and credits | amount cap, approval threshold, duplicates, model allow-list |
| [`dispatch-guard/`](dispatch-guard/) | field-service dispatch | dispatch ceiling, dispatcher approval, duplicate work orders |

## Use a pack

```bash
# validate the policy document
python3 scripts/aether_policy_gate.py lint --policy packs/refunds/policy.json

# replay your own history against it (no server, no account)
python3 scripts/aether_policy_gate.py replay \
  --policy packs/refunds/policy.json \
  --cases  packs/refunds/replay.jsonl
```

Every pack in this directory is linted and replayed in CI, so a pack that does not
pass its own fixture cannot be merged.

## A pack is a draft, not a product

The numbers are examples. The point of a pilot is to derive **your** thresholds
from **your** history: a limit just below the smallest reversal, a cap that keeps
the known-bad actions out. A pack is the shape you fill in — see
[`examples/policy-synth/`](../examples/policy-synth/).
