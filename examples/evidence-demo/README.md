# Evidence demo — three sellable scenarios on real code paths

This is not a mock-up. The demo starts the **real** `aether-control` service,
signs artifacts with the **real** `evidence-core` primitives, and verifies them
with an **independent** Python implementation (`sdk/python` + this folder's
`verify.py`).

```bash
bash examples/evidence-demo/run.sh           # demos + scripted agent
bash examples/evidence-demo/run.sh --full    # also cargo tests + python vectors
```

Expected tail:

```
ALL DEMOS PASS  (artifacts in examples/evidence-demo/out/)
```

## What each scenario proves

| # | Scenario | Buyer | Proves |
|---|---|---|---|
| 1 | `usage_receipt` → `verify.py` | developer, fintech | a signed fact of LLM consumption: tokens, prices, money, and a commitment to the binary `UsageV0.1` canon of `aether-edge` |
| 2 | `aether-control` (demo org on the `growth` plan): policy → **pending** above the $500 auto-approve limit → **human decision** → executed once → signed receipt with the approval inside → **counterparty acceptance** → signed `verification-receipt` → public `GET /verify/:id` without a key | fintech, bank | an irreversible action cannot execute before a human approves it, a replay creates no second record, a second execution is refused with `409`, the receipt and the acceptance both verify offline, and the counterparty's check is a measurable fact (`aether_acceptance_total`, `aether_acceptance_rate`) |
| 3 | `telco_packet` → `verify.py` | telecom, bank | a dispute packet where the *rule* and the *amounts* are inside the digest: the counterparty checks why money is claimed, not just that a PDF exists |
| 4 | `scripts/agent-smoke.py` | all | a Cline-like agent loop end to end: allow, escalate → human → execute, replay (no second charge), bypass (42 assertions, 4 acts) |

Every scenario also runs a **tamper test**: flipping one integer member must
break the digest. If it does not, the run fails.

## Files

```
evidence-core/examples/usage_receipt.rs   generator: usage receipt (signed)
evidence-core/examples/telco_packet.rs    generator: dispute packet (signed)
examples/evidence-demo/verify.py          independent verifier (digest + Ed25519)
examples/evidence-demo/fintech_flow.py    HTTP driver for the real control plane
examples/evidence-demo/run.sh             orchestrator with hard PASS/FAIL checks
examples/evidence-demo/out/               artifacts + logs (git-ignored)
```

## What is real and what is not

- **Real:** `aether-control` binary, policy evaluation, idempotency, human
  decision, receipt signing, JWKS, server-side verification, and the Python
  verifier. No network, no API keys, no LLM.
- **Not real yet:** the dispute packet uses the demo profile
  `telco-claim-packet/0.1`; production moves it into `dispute-core`. The control
  plane runs with `CONTROL_AUTH_MODE=none`, which is accepted **only on
  loopback** (fail-closed by design).
- **Not covered:** Postgres store, SSO, hosted deployment, billing checkout.

## Why the counterparty can check it

`verify.py` needs only the artifact and the issuer's public key. It does not
call an Aether service. That property — verification moves to the counterparty —
is the thing the product sells; everything else is workflow around it.
