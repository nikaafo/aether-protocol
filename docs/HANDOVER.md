# HANDOVER — what you need to know to take over this repository

> Status: technical partner onboarding · 2026-11 · owner: founders
> Read START-HERE first (the map: what works, what is frozen, what is only written
> down). This page is what the map does not contain: invariants, decisions and landmines.
> Verify every claim with `bash scripts/handover_check.sh`.

## 1. What is the product and what is legacy

```
frontend/            landing, /pricing, /pilot. Sells the pilot; there is no billing.
aether-control/      THE PRODUCT. Policy → journal → receipt → AuthZEN PDP. The money is here.
sdk/python, sdk/typescript  receipt verifier. Free forever; it is the trust artifact.
scripts/             policy gate (CI), agent smoke, handover check. Internal tools.
examples/            policy-gate (the gate fixture), policy-bundle (signing), mcp-guard (a PEP).
spec/                action-receipt (sold), transport/reliability/transfer/edge (frozen).
docs/                business/, product/, standards/, security/. The map is in START-HERE.
archive/             legacy notes. Not part of the product; do not read.
```

Rule of thumb: if a file is not in `aether-control/`, `spec/action-receipt-v1.0.md`, `sdk/`,
`scripts/` or `frontend/`, it is probably legacy. Do not invest in it until a buyer asks.

## 2. Architecture in ten lines

1. An agent declares an intent: `POST /v1/actions` (agent, action, target, amount, effect, key).
2. `engine.rs` decides deterministically: `deny` → `escalate` → `allow`. No network, no model, <20 ms.
3. The decision and the rule that produced it go into an append-only journal.
4. `escalate` waits for a human; the approval is bound to the idempotency key.
5. Execution burns the key: a replay is `409` / `deny`.
6. The receipt is built from the action: canonical JSON → sha256 → Ed25519 (optional).
7. The receipt verifies offline in any of three implementations (Rust/Python/TS), without Aether.
8. Policy is loaded only from a signed bundle (`CONTROL_POLICY_BUNDLE`); otherwise startup is refused.
9. The tenant comes from the API key, never from the body; `/v1/*` without a key is `401`.
10. `POST /access/v1/evaluation` answers the same question in AuthZEN 1.0 shape for stacks we do not
    control.

`aether-core` (the L4 transport) is not in this chain: it is frozen and lives only in the edge option.

## 3. Six invariants that must not break

Each one has a test that goes red if the behaviour is removed. If the test is deleted, the invariant
no longer exists.

| # | Invariant | Why | Test |
|---|---|---|---|
| 1 | **A forbidden model is denied before money.** Routing never widens the action allow-list | A routing mistake is not a pricing question; rule order is fixed | `engine::tests::denies_a_model_outside_the_allow_list`, `routing_never_overrides_the_allow_list`, `http::tests::forbidden_model_is_denied_before_the_money_check` |
| 2 | **A burned idempotency key never passes twice** | Double charging is the buyer's first fear | `http::tests::duplicate_is_denied`, `tests/authzen.rs::a_burned_idempotency_key_is_denied_without_recording`, `scripts/agent-smoke.py` ACT 3 |
| 3 | **The receipt digest is byte-identical in all three implementations** | Otherwise "verify it yourself" is a lie | `cargo test --test receipt_vectors`, `sdk/python/tests/test_receipt.py`, the TS test; 4 vectors |
| 4 | **The tenant comes from the key, not from the body** | Otherwise one customer reads another customer's journal | `http::tests::org_id_comes_from_the_key_not_the_body`, `anonymous_requests_are_rejected_when_auth_is_enabled` |
| 5 | **Policy is loaded only when signed** | A swapped bundle means an agent without limits and a green journal | `tests/policy_bundle_gate.rs::unsigned_bundle_is_refused_at_startup`, `tampered_bundle_is_refused_at_startup`, `bundle_without_public_key_is_refused_at_startup` |
| 6 | **Shadow never blocks; enforce is a signed decision** | False blocks kill adoption | `engine::tests::shadow_records_without_blocking`, `tests/authzen.rs::a_shadow_decision_allows_and_names_the_would_be_verdict`; `/v1/policies` has no write path |

Also: `aether-control` builds with `#![forbid(unsafe_code)]`. Do not remove it without a discussion —
it is part of the promise that provability beats features.

## 4. Five decisions we do not reopen

| Decision | Why | Recorded in |
|---|---|---|
| **Open core**: protocol and verifier Apache-2.0, control plane commercial | Evidence that only the vendor can verify is worthless; a free verifier is the trust artifact and the distribution | `docs/adr/ADR-001-open-core-boundary.md`, `business-model.md` §1 |
| **A profile, not a new standard** | Distribution through stacks we do not control (AuthZEN 1.0, RFC 9943, VC 2.0, COAZ-MCP). A new format needs a coalition we do not have | `standards/glue-not-a-standard.md` |
| **One public price until three logos** | $30k was 42% of the $72k internal ACV and anchored every quote downwards; an unvalidated number is a liability, not a strategy | `business/pricing-tiers.md` §0 |
| **No LLM in the decision path** — including tools that write policies | Determinism, <20 ms, reproducible evidence. A model in the path makes the receipt unfalsifiable | `engine.rs` header, `financial-model.md` §3.1, START-HERE §8 |
| **Shadow before enforce**, and enforce is a signed human decision | False blocks kill adoption; the pilot's value is the measured would-block list | `pilot-playbook.md` §2, `policy_bundle.rs` |

If you disagree with one, argue with the recorded reason, not with the code. Changing a decision is
allowed — changing it silently is not.

## 5. What I cannot review (and what I can)

I am not a programmer. That is not a secret and it is not going to change in the first months. Be
explicit about which side of this line a change falls on.

**You own, and I cannot review:**
- Rust ownership, lifetimes, concurrency, panics under load, memory growth.
- Cryptography beyond "the vectors pass": canonicalisation edge cases, key handling, signature scope.
- Frontend accessibility, performance, browser quirks.
- Supply chain and CI security: action pinning, token scopes, dependency updates.

**I can review, and I will:**
- Product behaviour through the CLI and the tests (the demo either runs or it does not).
- Every claim in a document, because each one has a command behind it.
- The numbers: pricing, pilot economics, the synth report's arithmetic.
- Customer artifacts: SOW, pilot reports, the website copy.
- Whether a test actually fails when the behaviour is removed. That is the whole review method.

**What I will ask of you:** explain in plain language, show the test that fails without the change,
and do not add an abstraction I cannot check with a command.

## 6. Landmines: where the repository is stale or misleading

| Path | What is wrong | What to do |
|---|---|---|
| `docs/ARCHITECTURE.md` | A transport-era map: it does not mention `aether-control` even once | Banner added at the top; use `HANDOVER.md` and `START-HERE.md` instead |
| `spec/aether-v0.1.md`, `aether-edge-v0.1.md`, `aether-reliability-v0.1.md`, `aether-transfer-v0.1.md` | Frozen, long, detailed | Do not extend. They are a binding for the edge option, not the product |
| `archive/` | Legacy notes and old audits | Do not read; not part of the product |
| `aether-cloud/src/billing` | Stripe code without plans, customers or a decision | Do not wire billing before three logos (`pricing-tiers.md` §0) |
| `frontend/src/lib/cabinet-data.ts` | Fixture data; the cabinet is a prototype | Do not treat it as product state |
| `aether-control/src/auth.rs` | Fail-closed by design: `auth=none` is refused outside loopback | Do not relax it; a quiet change here removes the guarantee the product sells |
| `examples/policy-gate/receipts` | Signed with a demo seed derived from a public phrase | Never reuse that seed for real receipts |
| `CHANGELOG.md` | Recent entries are Russian (the founder's working language), older ones English | Not a bug; new entries may be English |
| `docs/business/*` | Working documents with opinions, not forecasts | Treat the numbers as hypotheses until `pricing-evidence.md` is filled by real conversations |

## 7. Your first week: three goals

| Day | Goal | Done when |
|---|---|---|
| 1 | See it work and make the map yours | `bash scripts/handover_check.sh` is green; you have read this file and START-HERE; you have written down every question instead of guessing |
| 2–4 | Ship `policy-from-replay` v0 (START-HERE §8) | The three acceptance commands print zeros, and `report.md` explains its own numbers |
| 5 | Demo it to the founder, then take the top of `BACKLOG.md` | A customer-visible change, not a refactor |

Do not start with the transport, the specs, or a refactor. The first change you make must be something
a buyer could see.

## 8. How to run it

```bash
# 1. The whole test suite for the product
cargo test -p aether-control

# 2. The end-to-end story: declare → verdict → execute → receipt, plus six bypass attempts.
#    The script starts its own binary on a free port and shuts it down.
python3 scripts/agent-smoke.py

# 3. The CI gate on the fixture policy
python3 scripts/aether_policy_gate.py replay \
  --policy examples/policy-gate/policy.json --cases examples/policy-gate/replay.jsonl

# 4. The AuthZEN surface (same engine, different shape)
cargo test -p aether-control --test authzen

# 5. Everything at once
bash scripts/handover_check.sh
```

A control plane with auth, if you want to poke it by hand:

```bash
CONTROL_ADDR=127.0.0.1:8081 CONTROL_AUTH_MODE=apikey \
CONTROL_API_KEYS='{"sk-local-demo-key-0001":"org_acme"}' \
  cargo run -p aether-control --bin aether-control
```

## 9. 30 / 60 / 90

| By | Target | How we know |
|---|---|---|
| Day 30 | First paid pilot signed; synth v0 has run on one real export; six pricing interviews done | signed SOW, one `report.md`, six rows in `pricing-evidence.md` |
| Day 60 | 2–3 pilots in shadow; false-positive rate ≤3% measured; one non-Aether consumer (MCP gateway or an AuthZEN PEP) in a partner's stack | pilot reports, `report.json`, a partner's traffic on `/access/v1/evaluation` |
| Day 90 | First annual contract signed, or the kill criteria in `pilot-playbook.md` §8 are hit; decide bootstrap vs raise | a signed contract or a written stop decision |

## 10. Working agreement

1. **A claim without a command is an opinion.** This applies to documents, PR descriptions and my own
   messages.
2. **One owner per artifact** — recorded in the document header and in START-HERE §6.
3. **No new spec without a customer ask.** We already have more specification than customers.
4. **No merge without a test that fails when the behaviour is removed.**
5. **Shadow before enforce, always.** Enforce is a signed decision, not a setting.
6. **Measure instead of arguing.** If we disagree about behaviour, the receipt and the replay decide.
7. **Split the authority:** product, pricing and customer decisions are mine; engineering decisions
   are yours, with §3 as the boundary. If a change touches an invariant, we decide together.

Questions are cheaper than assumptions. Write them down as you go; a list of ten real questions is a
better first-week artifact than ten small commits.


