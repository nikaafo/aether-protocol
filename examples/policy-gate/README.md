# Policy gate example — policy as code for agent actions

This directory is a working fixture for the CI/CD gate: one policy, ten historical actions, three
action receipts. Everything here is referenced by tests in CI, so the files cannot rot.

```
policy.json                 candidate policy (aether-control `Policy` shape)
replay.jsonl                14 historical actions with observed and expected verdicts
receipts/act-5001..5003.json sealed **and Ed25519-signed** action receipts issued under that policy
```

The receipts are signed with the demo key (no secret in git — the seed is derived from the public
phrase `aether-demo-signing-key-v1`), because a receipt that is only a hash proves the data did not
change, not who issued it:

```
seed       = sha256("aether-demo-signing-key-v1")
key_id     = "aether-demo-2026"
public key = 66dab217a3ebf510eab576e25405499c70beb64bfe1ab526e0c348fe13f2b9e3
```

## 1. Run it

```bash
# policy lint (no toolchain, no dependencies)
python3 scripts/aether_policy_gate.py lint --policy examples/policy-gate/policy.json

# replay history against the candidate rules
python3 scripts/aether_policy_gate.py replay \
  --policy examples/policy-gate/policy.json \
  --cases examples/policy-gate/replay.jsonl

# verify the evidence the pipeline produced — signature included
python3 scripts/aether_policy_gate.py receipts \
  --receipts examples/policy-gate/receipts \
  --policy examples/policy-gate/policy.json \
  --require-signature \
  --public-key 66dab217a3ebf510eab576e25405499c70beb64bfe1ab526e0c348fe13f2b9e3
```

`--require-signature` without `--public-key` is an error: a gate that cannot check a signature proves
nothing, and a structurally valid signature made of zero bytes used to pass. What the signature
covers is defined in `spec/action-receipt-v0.1.md` §3.2.

Expected output of the replay (14 cases):

```
verdicts: allow=7, deny=6, escalate=1
history preserved: 6/14 · changed: 8 · breaking: 0 · waived: 6
GATE: PASS
```

`--no-exceptions` drops the waivers and the same fixture fails with
`breaking: 6`, `exposure at risk: $2350.00`. A gate that cannot fail is decoration; the CI
workflow (`policy-gate.yml`) asserts exactly this.

## 2. In a pipeline

```yaml
jobs:
  aether:
    uses: nikaafo/aether-protocol/.github/workflows/policy-gate.yml@v0.1
    with:
      policy: policies/refunds.json
      cases: policies/replay/refunds.jsonl
      receipts: artifacts/receipts
```

Or one step, if the repository already has Python:

```yaml
- uses: nikaafo/aether-protocol/.github/actions/policy-gate@v0.1
  with:
    policy: policies/refunds.json
    cases: policies/replay/refunds.jsonl
    receipts: artifacts/receipts
    shadow: "true"   # first two weeks: report only
```

Exit codes: `0` pass (or report-only), `1` gate failure, `2` usage error. Findings are also
emitted as GitHub annotations and appended to the job summary, and the JSON report is uploaded as
an artifact.

## 3. Case format

One JSON object per line. Case-level fields are camelCase; the `intent` is exactly the
`aether-control` intent shape.

```json
{
  "id": "r-003",
  "workflow": "refunds",
  "observed": { "at": "2026-10-05T15:40:00Z", "policy": "refunds-limit-v3",
                "verdict": "allow", "executed": true },
  "intent": { "action": "issue_credit", "target": "order-1067", "amountCents": 42000,
              "effect": "irreversible", "basis": ["ticket:TCK-8854"],
              "idempotencyKey": "key-1067" },
  "priorExecuted": ["key-already-burned"],
  "executedAction": "act-1041",
  "approvedBy": ["key-1067"],
  "expect": { "verdict": "escalate", "ruleContains": "above the auto-approve limit" },
  "breakingOk": { "reason": "approval threshold lowered from $500 to $300 after pilot review" }
}
```

| Field | Meaning |
|---|---|
| `observed` | what actually happened in production, from the journal or receipt |
| `intent` | the action as the agent declared it |
| `priorExecuted` / `executedAction` | idempotency keys burned before this action |
| `approvedBy` | idempotency keys a human approved after escalation |
| `expect` | golden expectation for the candidate policy — a mismatch fails the gate |
| `breakingOk.reason` | a documented, deliberate behaviour change; a reason is mandatory |

A **breaking change** is a historically executed action that the candidate policy would now block
or escalate. Unwaived breaking changes fail the gate. Waived ones are printed, annotated as
warnings, and counted — so a release review sees them without the gate becoming noise.

## 4. Why the numbers are trustworthy

The policy ladder is implemented twice: in Rust (`aether-control/src/engine.rs`, the product) and
in Python (`scripts/aether_policy_gate.py`, for pipelines without a Rust toolchain). Both are
pinned to this fixture:

- `cargo test -p aether-control --test policy_replay` — Rust verdicts, rule text, totals
- `python3 scripts/tests/test_policy_gate.py` — the Python gate, including the negative cases

Change one implementation without the other and the build goes red.

## 5. What this replaces

This is the "eval" for a control product: we do not measure the model, we measure the policy.
A model eval tells you whether an answer is good. A policy replay tells you which historical
actions change state when the rules change — which is the question a support, risk or field-ops
owner actually asks before signing off an enforcement switch.
