# Aether Action Receipt v1.0 — frozen profile

> **Status:** **frozen** · `aether-action-receipt/1.0` · freeze date 2026-12-16
> **Profile of:** RFC 9943 (SCITT Architecture, IETF Standards Track, June 2026); expressible
> without change as a W3C Verifiable Credential 2.0.
> **Envelope:** `COSE_Sign1` (SCITT Signed Statement) is implemented in `evidence-core/src/cose.rs`.
> **Companion:** `spec/draft-fomicheva-aether-action-receipt-00.xml` (individual draft).
> **Predecessors:** v0.1, v0.2, v0.3, v0.4 — all four stay valid and verifiable forever.
> **Freeze rules:** [`FREEZE-POLICY.md`](FREEZE-POLICY.md). **Patents:** [`PATENT-POLICY.md`](PATENT-POLICY.md).
> **Errors:** [`errors-v1.md`](errors-v1.md). **Conformance:** [`conformance-v1.md`](conformance-v1.md).
> **Canonicalisation:** [`evidence-canon-v1.md`](evidence-canon-v1.md).
> **Schema:** [`schema/action-receipt-1.0.json`](schema/action-receipt-1.0.json).

## 0. What "frozen" means here

From this version on, the **member set and the byte-level rules of this profile do not change**.

- No member is ever removed, renamed or retyped.
- New needs are carried by `ext`, or by a **new optional member in a minor version** that changes
  no existing byte.
- A receipt issued under v1.0 verifies under every later 1.x verifier, forever.

The reason is not sentiment. In the protocol families that became standards, the **format was the
part that stayed still** while everything around it was rebuilt: Ethernet's packet format is the
one thing that survived forty years of change. A format that keeps moving cannot be carried by a
third party, and a format that is not carried by a third party is not a standard.

## 1. Purpose

An action receipt lets a third party verify, **without access to Aether**:

1. what the actor intended to do, and on what basis;
2. **which policy, which version of it, and which rule** produced the verdict;
3. what actually happened, per agent, in order;
4. that the receipt was not altered after issuance.

The receipt is the portable half of the product: the control plane decides, the receipt proves.
Three independent implementations (Rust, Python, TypeScript) already produce byte-identical
digests for the same action — see §7.

## 2. Envelope

```json
{
  "spec": "aether-action-receipt/1.0",
  "task_id": 42,
  "action_id": "act-1042",
  "actor": {
    "agent": "refund-agent",
    "org": "acme",
    "agent_id": "did:key:z6Mk…",
    "agent_id_method": "did:key"
  },
  "intent": {
    "action": "issue_credit",
    "target": "order-778",
    "amount_cents": 42000,
    "effect": "irreversible",
    "basis": ["ticket:TCK-4412", "order:ORD-778"],
    "idempotency_key_sha256": "9f22…"
  },
  "policy": {
    "id": "refunds-limit-v3",
    "version": "v3",
    "verdict": "allow",
    "rule": "within auto-approve limit $500.00",
    "rule_id": "auto_approve_limit",
    "rule_text_sha256": "51d7…"
  },
  "journal": [
    { "agent": 0, "attempt": 1, "status": "Sent", "reason": "decision=Keep, channel loss 0%" },
    { "agent": 1, "attempt": 1, "status": "Acknowledged", "reason": "received from agent 0" },
    { "agent": 2, "attempt": 2, "status": "Executed", "reason": "credit issued in Stripe" }
  ],
  "links": { "delegation_sha256": "b17a…" },
  "issued_at": "2026-12-16T09:41:03Z",
  "proof": { "alg": "sha256", "canon": "evidence-core/1", "hash": "<64 hex digits>" },
  "signature": { "alg": "ed25519", "key_id": "…", "sig": "…" }
}
```

### 2.1 Required members

| Member | Type | Meaning |
|---|---|---|
| `spec` | string | Always `aether-action-receipt/1.0` |
| `task_id` | integer | Customer-side task identifier |
| `action_id` | string | Unique action identifier within the issuing organisation |
| `actor` | object | `{ agent, org }` — who requested the action (see §3.2) |
| `intent` | object | `action`, `target`, `amount_cents`, `effect`, `basis`, and the idempotency reference (see §3.3) |
| `policy` | object | `id`, `version`, `verdict` (`allow`/`deny`/`escalate`), `rule` text (see §3.1) |
| `journal` | array | Ordered entries: `agent`, `attempt`, `status`, `reason` |

`journal[].status` is one of `Sent`, `Acknowledged`, `Executed`, `Failed`, `Recovered`,
`Escalated`, `Denied`. The last entry MUST be terminal (`Executed`, `Denied`, `Escalated`,
`Failed`, `Recovered`) — an in-flight receipt is not evidence yet.

### 2.2 Optional members

| Member | Covered by `proof.hash` | Notes |
|---|---|---|
| `issued_at` | no (excluded) | RFC 3339, seconds precision, `Z` |
| `proof` | — | digest; `proof.canon` is **required** in v1.0 |
| `signature` | no (excluded) | Ed25519 over the receipt minus `signature` |
| `human_decision` | yes | `{ by, at, decision, note? }` for escalations |
| `evidence_refs` | yes | external document IDs (tickets, invoices, photos) |
| `links` | yes | cross-artifact hash linkage (§3.4) |
| `ext` | yes | profile extensions; must not alter core semantics |

## 3. What v1.0 adds to v0.4

Four members, all **optional**, so no v0.4 receipt changes meaning and no v0.4 digest changes.

### 3.1 `policy.rule_id`, `policy.rule_text_sha256`

`policy.rule` already carries the **customer's** rule text. These two members bind that text to
the policy document it came from, so a verifier can answer "the same rule, or a different one?"
without trusting the issuer's copy:

- `rule_id` — the identifier of the rule inside the policy document;
- `rule_text_sha256` — SHA-256 over the rule text as published in that policy version.

This is the member pair no other action-control profile carries: a receipt that names the rule
**and its version**, not only the outcome.

### 3.2 `actor.agent_id`, `actor.agent_id_method`

`actor.agent` stays a human-readable name. Identity moves into a URI:

- `agent_id` — a URI identifying the agent. `did:key` is the **recommended** form; any URI
  scheme that can be resolved to a verification key is permitted, and the method is named in
  `agent_id_method`. The profile deliberately does **not** freeze one DID method: a frozen
  method would date the format.
- When `agent_id` is present, the signing key MUST be resolvable from it, and a verifier that
  cannot resolve the method MUST refuse with `E_ACTOR_METHOD_UNSUPPORTED`.

### 3.3 `intent.idempotency_key_sha256`

The idempotency key is a **deduplication** device, not a disclosure device, and it often encodes
business identifiers (`key-credit-778`). A portable artifact that third parties hold should not
carry it in the clear.

- In v1.0 at least one of `idempotency_key` or `idempotency_key_sha256` MUST be present
  (`E_INTENT_KEY_MISSING` otherwise), and the hash MUST be 64 hex digits
  (`E_INTENT_KEY_HASH` otherwise).
- A producer that stores the key elsewhere SHOULD emit only the hash.
- A receipt that carries the hash still proves a duplicate: the verifier recomputes the hash of
  the retried key and compares.

### 3.4 `links`

Optional cross-artifact hash linkage, so a bundle can be checked as a chain rather than as
unrelated documents:

| Member | Meaning |
|---|---|
| `links.delegation_sha256` | digest of the authorisation credential (who empowered this actor) |
| `links.approval_sha256` | digest of the human-approval artifact, when `human_decision` is present |
| `links.execution_sha256` | digest of the execution artifact, when the system of record emits one |

Each value is a 64-hex-digit digest of the referenced artifact's canonical form. A verifier that
is given the referenced artifacts MUST recompute and compare; a mismatch is
`E_LINKS_MISMATCH`.

## 4. Verifier rules (normative)

v1.0 inherits every rule of v0.4 and adds seven.

| Rule | Code |
|---|---|
| `spec` absent | `E_SPEC_MISSING` |
| `spec` not implemented | `E_SPEC_UNSUPPORTED` |
| `proof.canon` absent or not `evidence-core/1` | `E_PROOF_CANON` |
| `proof.alg` not `sha256` | `E_PROOF_ALG` |
| integer outside ±(2^53 − 1) | `E_CANON_INT_RANGE` |
| duplicate object key | `E_CANON_DUPLICATE_KEY` |
| nesting deeper than 64 / document larger than 4 MiB | `E_LIMIT_DEPTH` / `E_LIMIT_SIZE` |
| signature present, no issuer key configured | `E_KEY_UNKNOWN` |
| **`policy.rule_text_sha256` not 64 hex digits** | `E_POLICY_RULE_HASH` |
| **`actor.agent_id` present but not a URI** | `E_ACTOR_ID` |
| **`actor.agent_id_method` not resolvable by this verifier** | `E_ACTOR_METHOD_UNSUPPORTED` |
| **neither `intent.idempotency_key` nor its hash present** | `E_INTENT_KEY_MISSING` |
| **`intent.idempotency_key_sha256` present and not 64 hex digits** | `E_INTENT_KEY_HASH` |
| **a member the profile does not define, at the top level or inside a defined object** | `E_MEMBER_UNKNOWN` |
| **a `links` digest is not 64 hex digits, or does not match the referenced artifact** | `E_LINKS_MISMATCH` |

The seven new codes are additions to [`errors-v1.md`](errors-v1.md); that file is updated in the
same change as this profile, not afterwards.

## 5. Canonicalisation

`proof.canon` is **required** in v1.0 and is `"evidence-core/1"` today. A receipt without
`canon` is treated as `evidence-core/1` (the pre-v0.4 behaviour), and rewriting an old receipt to
add it is forbidden.

`proof.canon` exists so that when a later canonicalisation changes any byte-level rule, an old
receipt still verifies **and** the verifier knows which rules produced its digest. The rule set is
selected by name; an unknown name is refused, never guessed.

### 5.1 What the digest covers

The digest is SHA-256 over the canonical form of **the document minus the members in the
profile's digest scope** — for action receipts, `issued_at`, `proof` and `signature`.

It is **not** computed over a projection onto a subset of the schema. A member that is present and
defined by the profile is covered, and no implementation may silently drop one while digesting.

A member the profile does **not** define — at the top level, or inside `actor`, `intent`, `policy`,
`journal[]`, `human_decision` or `links` — makes the document **invalid**: the code is
`E_MEMBER_UNKNOWN` and a verifier MUST refuse the document rather than digest it.

**Why this paragraph exists.** Two implementations of v0.1 disagreed here: one digested the
document, the other projected it onto the closed schema first. The same receipt with one extra
member therefore produced two different digests, and they agreed on every published vector only
because no vector carried an extra member. A digest that depends on which implementation computed
it is not evidence, so the rule is now explicit and the vectors cover it.

## 6. Versioning and the freeze

| Version | State |
|---|---|
| `aether-action-receipt/0.1` … `/0.4` | legacy — valid and verifiable forever, never rewritten |
| **`aether-action-receipt/1.0`** | **current, frozen** |
| `aether-action-receipt/1.x` | additive only: new **optional** members, no byte of 1.0 changes |
| `aether-action-receipt/2.0` | would require a new profile document and a new `canon`; not planned |

The freeze rule, in one sentence: **a v1.0 receipt verifies under every later 1.x verifier, and
no member of v1.0 is ever removed, renamed or retyped.**

## 7. Conformance

| Vector set | Covers |
|---|---|
| `spec/vectors/action-receipt/v0_1…v0_3` | positive digests, unchanged since issuance |
| `spec/vectors/action-receipt/v1_0_*` | **new**: the four v1.0 member groups, positive |
| `spec/vectors/negative/*` | foreign canon, integer range, duplicate key, unknown spec, plus **new**: rule-hash, actor-id, missing idempotency reference, links mismatch |

Pass criteria: [`conformance-v1.md`](conformance-v1.md) §5. The freeze gate is met when **two
implementations produce byte-identical canonical bytes and identical verdicts on every vector**.

## 8. Out of scope

Billing, policy language, key distribution, storage and retention are out of scope. This profile
defines **bytes and verdicts only**.

## Annex A — change log v0.1 → v1.0

| Version | Added | Breaking |
|---|---|---|
| 0.1 | envelope: `spec`, `task_id`, `action_id`, `actor`, `intent`, `policy`, `journal`, `issued_at`, `proof`, `signature`, `human_decision`, `evidence_refs`, `ext` | — |
| 0.2 | `ext.execution`, `ext.duplicates`, `ext.approval` | no |
| 0.3 | `ext.cost`, `ext.outcome` | no |
| 0.4 | `proof.canon`; normative verifier rules; integer bounds for browser portability | no |
| **1.0** | `policy.rule_id`, `policy.rule_text_sha256`, `actor.agent_id`, `actor.agent_id_method`, `intent.idempotency_key_sha256`, `links` | no |

## Annex B — implementation notes (informative)

Two drifts between the specification and the reference implementation must be closed **as part of
this freeze**, not after it:

1. `ReceiptProof` in `aether-control` carries `{ alg, hash }` while v0.4 and v1.0 require
   `canon`. A producer that omits `canon` emits a receipt whose canonicalisation its own verifier
   selects by convention rather than by declaration.
2. `ReceiptActor` carries `{ agent, org }` only; the two `agent_id*` members are not emitted, and
   `ReceiptPolicy` does not emit `rule_id` / `rule_text_sha256`.

Neither drift changes an existing digest, so both are additive code changes. The backend work is
tracked in `docs/TZ-BACKEND.md`.
