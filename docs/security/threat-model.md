# Threat model — Aether control plane, edge and receipts

> Scope: `aether-control` (policy → execution → journal → receipt), `aether-edge` (inference
> proxy), `aether-cloud` (licences/quotas) and the SDK verifiers.
> Document version: 2026-11. Review on any trust-boundary change, after an incident, and at least
> once a quarter.

## 1. What we protect (assets)

| # | Asset | Why it matters | Where it lives |
| --- | --- | --- | --- |
| A1 | **Policy bundle** (rules, limits, enforce/shadow) | A swapped bundle means the agent runs without limits while the report stays green | `aether-control` (seed/store), edge cache, git |
| A2 | **Action journal** (append-only) | It is the proof of "what happened"; forgery makes the product worthless | store (`ControlState.journal`), database/backups |
| A3 | **Receipt and signing keys** | An external auditor verifies against them; the key is the right to attest | `spec/action-receipt-v1.0.md`, the customer's KMS/HSM |
| A4 | **API keys and agent credentials** | Compromise means the right to declare and execute actions | `CONTROL_API_KEYS`, `.env`, CI secrets |
| A5 | **Tenant data** (prompts, amounts, counterparties) | A leak harms the customer; GDPR/DPA exposure | process memory, logs, database |
| A6 | **Build and release artifacts** | A poisoned image is full control at the customer | GHCR, CI, `Cargo.lock`/`package-lock.json` |

## 2. Trust boundaries

1. **TB1 — agent → control plane (HTTP).** Untrusted: any process on the customer's network. Inside:
   policy, execution, journal.
2. **TB2 — control plane → system of record** (Stripe/ERP/ticketing through a connector). Untrusted:
   the external system's *answer* and its availability; SSRF and "execute on a foreign answer" risk.
3. **TB3 — edge/branch ↔ cloud.** Untrusted: the branch network and the edge node's disk (policy
   bundle cache, store-and-forward journal).
4. **TB4 — operator/CI → repository and release.** Untrusted: a developer token, a third-party GitHub
   Action, a dependency from a registry.

## 3. Scenarios (most likely first)

| # | Scenario | Control today | Residual risk |
| --- | --- | --- | --- |
| **S1** | **Swapping the policy bundle** (edit a file or the edge cache → the agent exceeds its limits) | **Closed in code:** the bundle loads only with a valid Ed25519 signature (`aether-control/src/policy_bundle.rs`); unsigned, foreign-signed or a changed limit means **startup is refused** (`tests/policy_bundle_gate.rs` against the real binary). The signature covers the canonical JSON of the whole bundle without `signature`. The policy lands in the receipt (`policy.id` + `version`), and the replay gate compares Python with Rust | The policy cache on the **edge node** has no loader yet (see the gap below): "swap a file on the operator's laptop" is closed, "swap the cache on the edge" is not |
| **S2** | **Replay / double execution** (the agent repeats a request to charge twice) | The idempotency key is burned on execution (`executed_keys`), a duplicate becomes `deny`, test `duplicate_is_denied`; the receipt records `idempotency_key` | Keys live in process memory; without a database the "burned" history is lost on restart |
| **S3** | **Stolen branch/agent key** (`.env`, laptop, CI) | The key maps to exactly one tenant (scope from `org_id` in the key; test `org_id_comes_from_the_key_not_the_body`); per-tenant rate limit; secret scanning (gitleaks: history + pre-commit) | No scheduled rotation and no key TTL. **Gap:** a rotation procedure and a TTL |
| **S4** | **SSRF/injection through a connector** | An action executes only after the engine's `allow` verdict; the request shape is closed (`model.rs`); connector endpoints are static | No egress allowlist and no connector-level timeouts |
| **S5** | **"Just take a look" deployment** (`CONTROL_ADDR=0.0.0.0`) | **Fail-closed:** `auth=none` does not start outside loopback (`disabled_mode_is_not_bindable_outside_loopback` plus a CI step against the real binary); in apikey mode an anonymous request is `401` | An operator can issue one shared key for everyone. Named users come from OIDC (`id_token` by JWKS; browser login `/v1/auth/oidc/*`). **Gap:** mTLS for multi-tenant |
| **S6** | **Insider in the control plane** (an admin edits the journal or a receipt) | Outside the digest there are only `issued_at`/`proof`/`signature`; any other change breaks the sha256 ("tampering is detected" in all three implementations) | The journal is in memory: the process can rewrite history before signing. **Gap:** append-only WORM or a transparency log |

## 4. Invariants already enforced by tests

These are not declarations — every item has a gate in CI:

- **An anonymous caller cannot declare or execute an action**: `aether-control` →
  `anonymous_requests_are_rejected_when_auth_is_enabled` (401 without a key).
- **The organisation comes from the key, not the body**: `org_id_comes_from_the_key_not_the_body`
  (403 on a spoofed `orgId`, auto-filled from the key).
- **Fail-closed on a public address**: `disabled_mode_is_not_bindable_outside_loopback` plus the CI
  step "Control plane fail-closed (auth=none is refused on 0.0.0.0)".
- **Wildcard CORS is refused in apikey mode**: `wildcard_cors_is_rejected`.
- **The limit is per tenant, not global**: `rate_limit_rejects_excess_requests` (429 +
  `Retry-After`, a neighbouring tenant is unaffected).
- **A receipt cannot be forged silently**: `receipt_vectors` (Rust), `test_receipt.py` (Python),
  `receipt.test.ts` (TypeScript) — one sha256 over the same vectors.
- **Secrets do not reach git**: gitleaks over history + GitHub push protection + the local
  `.githooks/pre-commit`.
- **An agent completes the loop and cannot bypass the guarantee**: `scripts/agent-smoke.py`
  (42 assertions against a live binary: allow → execute → receipt, escalate → human, duplicate →
  deny, 401/403/413/429/deny). The receipt is verified by `sdk/python` **with a key**: Ed25519, not
  the shape of a field. CI job `test`.
- **The receipt signature is verified cryptographically in all three implementations**: Rust
  `receipt::verify_signature`, Python `aether_sdk.ed25519` (checked against the RFC 8032 §7.1
  vectors), TypeScript `node:crypto`. Cross-tests: Python→Rust (`tests/signed_receipts.rs`),
  Python→TypeScript (`receipt.test.ts`) — they agree not only on "valid/invalid" but on the
  **signature bytes**.
- **A policy bundle without a signature is not loaded**: `tests/policy_bundle_gate.rs` (unsigned /
  tampered / no key → startup refused against the real binary).

## 5. Deliberately not covered (and how production closes it)

| Gap | Why not now | How to close it |
| --- | --- | --- |
| Journal in memory, not WORM | Demo store without a database | Postgres + an append-only table with a hash chain |
| No mTLS between services | Single-tenant pilot | Service mesh or mTLS on the control plane (OIDC is already in `aether-control`: `tests/oidc.rs`, `tests/oidc_login.rs`) |
| No key rotation or TTL | Needs a secret store | KMS/Vault + the procedure in `incident-response.md` |
| No egress allowlist for connectors | Connectors are static | An explicit domain allowlist + timeouts |
| The policy bundle cache on the **edge node** is not verified | `aether-edge` has no policy loader | The same `PolicyBundle::verify` on cache load; the signature is mandatory, as in the control plane |
| `irreversible-deny-v1` in the demo seed is **shadow**: `delete_account` is journaled but still executes | The demo shows "what would have been blocked" | **The pilot gate:** load policy from a signed bundle where the policy is `enforce` — that is what `examples/policy-bundle/bundle.json` does. `scripts/agent-smoke.py` (ACT 4) prints the actual mode and passes in both cases |

## 6. Quick answers to pilot questions

> "What happens if the control plane port ends up on the network?"
> — The service does not start: `auth=none` is allowed only on loopback, and in apikey mode an
> anonymous request gets 401. Verified in CI against the real binary, not in a unit mock.

> "What happens if an agent key leaks?"
> — It grants access only to its own organisation and is rate-limited; that organisation's actions
> stay in the journal and in the receipts. Rotation follows the runbook (S3).

> "How do we know you did not switch off your own gate?"
> — `cargo test -p aether-control --test receipt_vectors` plus the Python and TypeScript verifiers in
> one CI job, `conformance`. The sample receipts are **signed**, and the gate runs with
> `--require-signature --public-key <hex>`: it does not pass if the signature does not match
> (verified against an "all zeros" signature).

