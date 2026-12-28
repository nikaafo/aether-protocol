# Aether Action Receipt v0.1

> **Status:** draft profile · 2026-11 · `aether-action-receipt/0.1`
> **Profile of:** RFC 9943 (SCITT Architecture, IETF Standards Track, June 2026), expressible
> without change as a W3C Verifiable Credential 2.0. §5.1.1 states which parts of the binding are
> implemented today.
> **Companion:** the individual IETF draft is `spec/draft-fomicheva-aether-action-receipt-00.xml`.
> **Scope:** the minimal portable evidence artifact for a governed agent action — not a wire
> protocol, not an identity system, not a workflow engine.

## 1. Purpose

An action receipt lets a third party verify, without access to Aether:

1. what the agent intended to do, and on what basis;
2. which policy version and rule produced the decision;
3. what actually happened, per agent, in order;
4. that the receipt was not altered after issuance.

The receipt is the portable half of the product: the control plane decides, the receipt proves.
Three independent implementations (Rust, Python, TypeScript) already produce byte-identical
digests for the same action — see §6.

## 2. Structure

```json
{
  "spec": "aether-action-receipt/0.1",
  "task_id": 42,
  "action_id": "act-1042",
  "actor": { "agent": "refund-agent", "org": "acme" },
  "intent": {
    "action": "issue_credit",
    "target": "order-778",
    "amount_cents": 42000,
    "effect": "irreversible",
    "basis": ["ticket:TCK-4412", "order:ORD-778"],
    "idempotency_key": "key-credit-778"
  },
  "policy": {
    "id": "refunds-limit-v3",
    "version": "v3",
    "verdict": "allow",
    "rule": "within auto-approve limit $500.00"
  },
  "journal": [
    { "agent": 0, "attempt": 1, "status": "Sent", "reason": "decision=Keep, channel loss 0%" },
    { "agent": 1, "attempt": 1, "status": "Acknowledged", "reason": "received from agent 0" },
    { "agent": 2, "attempt": 2, "status": "Executed", "reason": "credit issued in Stripe" }
  ],
  "issued_at": "2026-11-09T09:41:03Z",
  "proof": { "alg": "sha256", "hash": "<64 hex digits>" }
}
```

### 2.1 Required members

| Member | Type | Meaning |
|---|---|---|
| `spec` | string | Always `aether-action-receipt/0.1` |
| `task_id` | integer | Customer-side task identifier |
| `action_id` | string | Unique action identifier within the issuing organisation |
| `actor` | object | `{ agent, org }` that requested the action |
| `intent` | object | `action`, `target`, `amount_cents`, `effect`, `basis`, `idempotency_key` |
| `policy` | object | `id`, `version`, `verdict` (`allow`/`deny`/`escalate`), `rule` text |
| `journal` | array | Ordered entries: `agent`, `attempt`, `status`, `reason` |

`journal[].status` is one of `Sent`, `Acknowledged`, `Executed`, `Failed`, `Recovered`,
`Escalated`, `Denied`. The last entry MUST be terminal (`Executed`, `Denied`, `Escalated`,
`Failed`, `Recovered`) — an in-flight receipt is not evidence yet.

### 2.2 Optional members

| Member | Meaning | Covered by `proof.hash` |
|---|---|---|
| `issued_at` | RFC 3339 timestamp | no (excluded, see §3.1) |
| `proof` | integrity digest | — |
| `signature` | issuer signature over the full receipt | no (excluded) |
| `human_decision` | `{ by, at, decision }` for escalations | yes |
| `evidence_refs` | external document IDs (tickets, invoices, photos) | yes |
| `ext` | profile/vendor extension object (see §2.2.1) | yes |

`signature` is `{ "alg": "ed25519", "key_id": "<published key id>", "value": "<base64 of 64 bytes>" }`.

#### 2.2.1 `ext.routing` — why the request went where it did

Policy answers *may this action happen*. The routing block answers the next question: *and why did
it go to this model*. When an agent's action was executed through a specific model or upstream, the
issuer sets:

```json
"ext": {
  "routing": {
    "model": "claude-sonnet-4",
    "provider": "bedrock-eu",
    "cos": "agentic",
    "budget_ms": 800,
    "cost_1m_cents": 900,
    "rule": "model 'claude-sonnet-4' is allowed by ap-approval-v5 (v5); cost $9.00 within the $10.00 cap"
  }
}
```

| Member | Type | Meaning |
|---|---|---|
| `model` | string | model the request was executed with |
| `provider` | string | upstream route (`""` if the issuer does not distinguish) |
| `cos` | string | class of service: `interactive` / `agentic` / `bulk` |
| `budget_ms` | integer | latency budget the route claimed per token (0 = none) |
| `cost_1m_cents` | integer | model price per 1M tokens, minor units (0 = unknown or free) |
| `rule` | string | policy rule that permitted this route |

Rules:

- The block lives in `ext` because the v0.1 member set is closed; `ext` is inside both the digest
  (§3.1) and the signature (§3.2), so the route is integrity-protected like any required member.
- Only strings and integers: §2.1 forbids floating point, so price is minor units, not `$9.00`.
- Absent `ext.routing` means the issuer did not route the action through a model — it is not a claim
  that no model was involved.
- A route the policy forbids makes the action `deny`; the receipt then carries the denying rule in
  `policy.rule` and no `routing` block, because nothing was executed on that route.

### 2.3 Schema constraints

These exist so that independent implementations converge on the same bytes:

- **No floating point numbers.** Only integers, strings, booleans, arrays and objects. Money is
  integer minor units (`amount_cents`).
- **Integers fit in ±(2^53 − 1).** Beyond that, JavaScript cannot parse a value exactly and the
  digest stops being portable.
- **Member names are ASCII.** Non-ASCII keys are outside this profile (key ordering across
  Unicode planes differs between languages).
- **The schema is closed for the digest.** Verifiers compute the digest over exactly the members
  in §2.1 and §2.2. Unknown members are ignored and are *not* integrity-protected; extension data
  that must be protected goes inside `ext`.
- Receipts MUST NOT contain secrets, access tokens or full payment instrument numbers.

## 3. Canonicalization

1. Drop `issued_at`, `proof` and `signature`.
2. Serialize the remaining object as JSON with **sorted keys**, no whitespace, UTF-8, integers
   unquoted.
3. Compute `sha256` over those UTF-8 bytes.
4. Store as `proof = { "alg": "sha256", "hash": "<64 lowercase hex digits>" }`.

A `0x` prefix on `proof.hash` MAY appear and MUST be ignored when comparing.

Language examples: `JSON.stringify(obj, Object.keys(obj).sort())` is **not** sufficient — nested
objects are not sorted by that expression. Use the reference implementations or a canonical JSON
library.

### 3.1 Digest scope

| Member | In the digest |
|---|---|
| `spec`, `task_id`, `action_id`, `actor`, `intent`, `policy`, `journal` | yes |
| `human_decision`, `evidence_refs`, `ext` | yes |
| `issued_at` | no — the same action always produces the same digest |
| `proof` | no — it *is* the digest |
| `signature` | no — it covers the digest |
| any other member | no — outside the closed schema (§2.3) |

### 3.2 Signature scope

`signature` is Ed25519 over the **canonical full receipt minus `signature`**:

1. Take the receipt as serialised in §2.1–§2.3 (the closed schema), keeping `issued_at` and `proof`.
2. Drop `signature`.
3. Serialize exactly as in §3 (sorted keys, no whitespace, UTF-8).
4. Sign those UTF-8 bytes with Ed25519 (RFC 8032); store `base64` of the 64-byte signature.

Consequence, and the reason it differs from the digest: `issued_at` and `proof` **are** covered by
the signature. Without that, a receipt could be moved in time or re-pointed at another digest with
the signature still valid. The digest stays reproducible; the signature is what makes the timestamp
and the digest authentic.

`signature.key_id` is a **label, not signed data** — it is part of `signature` and therefore
excluded. A verifier that resolves keys by `key_id` MUST compare it against the expected issuer id
(after verifying, so an attacker cannot relabel a receipt into a different issuer's slot).

`alg` values other than `ed25519` are outside this profile.

## 4. Verification

1. Check `spec` is a version the verifier implements.
2. Check the closed schema: required members, types, verdict and status vocabularies, terminal
   journal entry, `amount_cents >= 0`.
3. Recompute the digest (§3) and compare with `proof.hash`.
4. If `signature` is present, verify Ed25519 over the **canonical full receipt** — the same
   canonicalization including `issued_at` and `proof`, with `signature` removed — using the key
   named by `signature.key_id`.
5. A digest mismatch means the receipt changed after issuance. A signature failure means the
   receipt was not issued by the holder of that key.

Steps 1–3 need no keys and no network: that is the point. Step 4 needs the issuer's published key.

**What a receipt does not prove:** that the action was correct, that the policy was good, or that
the underlying system of record agreed. It proves that a documented policy produced a documented
decision and that a documented execution followed.

## 5. Profile binding (SCITT / VC)

The receipt is a payload format. It is carried by existing standards rather than replacing them.

### 5.1 SCITT signed statement

| Receipt | SCITT |
|---|---|
| payload | the canonical receipt bytes of §3 |
| content type | `application/aether-action-receipt+json` — proposed in §9 of the companion draft, **not registered**; the envelope itself is `application/scitt-statement+cose` (RFC 9943 §10.1) |
| issuer | `COSE_Sign1` protected header `kid` / `x5chain`, plus CWT claims `iss` (org) and `sub` (`action_id`) |
| signature | `COSE_Sign1` with `alg = EdDSA` (Ed25519) |
| registration | the transparency service's registration policy decides which receipts are anchored |
| transparency receipt | inclusion proof returned by the service, transported **outside** this object so the digest stays stable |

Rules:

- The statement payload is exactly the canonical bytes; a transparency service MUST NOT
  re-serialize it.
- Transparency receipts and registration policies are properties of the service, not of the
  receipt. Keeping them out of the object is what makes the digest reproducible offline.
- `deny` and `escalate` receipts SHOULD be registered; `allow` receipts MAY be registered by
  sampling, because volume is where the cost is.

### 5.1.1 Conformance status — what is and is not implemented

The JSON artifact in this document is **not** a SCITT Signed Statement by itself. RFC 9943 §6
requires a `COSE_Sign1` envelope (RFC 9052 §4.4); this repository implements Ed25519 over the
canonical JSON of §3.2 **and** a minimal `COSE_Sign1` encoder and verifier
(`evidence-core/src/cose.rs`).

| Capability | Status |
|---|---|
| Canonical JSON payload + SHA-256 digest | implemented — 4 vectors, 3 languages |
| Ed25519 signature over the canonical receipt (§3.2) | implemented (`aether-control/src/receipt.rs`) |
| `COSE_Sign1` envelope with CWT claims (`iss`, `sub`, `cty`, `iat`) | **implemented** — `evidence-core/src/cose.rs` signs and verifies a Signed Statement over the canonical bytes, with a dependency-free canonical CBOR encoder (`cargo test -p evidence-core --test cose`) |
| Transparency receipt (inclusion proof + signed checkpoint) | **implemented** — `proof-registry/src/transparency.rs` (issue + offline verify) over a signed checkpoint (`checkpoint.rs`); registration with a public transparency service is not built |

The envelope is additive: the payload stays byte-identical, so existing digests and signatures
remain valid. Until it exists, a SCITT-speaking verifier can carry the receipt as an opaque payload
but cannot validate our signature as a SCITT signature — and this document says so instead of
implying the binding is complete.

### 5.2 W3C Verifiable Credential 2.0

```json
{
  "@context": ["https://www.w3.org/ns/credentials/v2"],
  "type": ["VerifiableCredential", "AetherActionReceipt"],
  "issuer": "did:web:control.acme.example",
  "validFrom": "2026-11-09T09:41:03Z",
  "credentialSubject": {
    "id": "urn:aether:action:act-1042",
    "spec": "aether-action-receipt/0.1",
    "task_id": 42,
    "actor": { "agent": "refund-agent", "org": "acme" },
    "intent": { "action": "issue_credit", "target": "order-778", "amount_cents": 42000,
                "effect": "irreversible", "basis": ["ticket:TCK-4412"],
                "idempotency_key": "key-credit-778" },
    "policy": { "id": "refunds-limit-v3", "version": "v3", "verdict": "allow",
                "rule": "within auto-approve limit $500.00" },
    "journal": [ { "agent": 2, "attempt": 2, "status": "Executed",
                   "reason": "credit issued in Stripe" } ],
    "proof": { "alg": "sha256", "hash": "<64 hex digits>" }
  },
  "credentialSchema": {
    "id": "https://github.com/nikaafo/aether-protocol/blob/main/spec/action-receipt-v0.1.md",
    "type": "JsonSchema"
  }
}
```

Rules:

- The whole receipt lives under `credentialSubject`, so the receipt's `proof` never collides with
  the credential's own `proof` (Data Integrity).
- `issuer` is the DID or HTTPS URL of the control plane that issued the receipt; `validFrom`
  mirrors `issued_at`; `credentialSubject.id` is derived from `action_id`.
- When a verifier speaks only VC, the credential is the document. When the digest matters, the
  receipt is the document and the credential is a wrapper — never re-digest a wrapped form.

### 5.3 Field mapping

| Receipt | SCITT | W3C VC 2.0 |
|---|---|---|
| `action_id` | CWT `sub` | `credentialSubject.id` |
| `actor.org` | CWT `iss` | `issuer` |
| `issued_at` | CWT `iat` | `validFrom` |
| `proof.hash` | payload digest | `credentialSubject.proof` |

## 6. Conformance

### 6.1 Vectors

`spec/vectors/action-receipt/` holds one JSON file per vector. Each file contains the receipt, its
exact canonical string, and the expected digest:

| Vector | Exercises |
|---|---|
| `v0_1.json` | refund allowed, three agents, `Sent → Acknowledged → Executed` |
| `v0_1_dispatch.json` | irreversible dispatch escalated to a human, then executed |
| `v0_1_edge_recovery.json` | branch node loses its uplink, stores, recovers, forwards; `ext` member |
| `v0_1_routing.json` | payment whose *model* was governed: `ext.routing` records the allowed route and the rule that permitted it |

```
v0_1.json               sha256 = 51d7f93065673a98f7125eab44ff9fca521473ed74ff8255e83b2304e439b6c0
v0_1_dispatch.json      sha256 = a9ed54d71fb7155aaa6a5ca6972f461a06003c62d39b25f32e01902ac6bee0a2
v0_1_edge_recovery.json sha256 = 0d8755964f839d2025f3eab49f60e7d1d3a334a9312c7901d7941d61e85a09d9
v0_1_routing.json       sha256 = f7f4420691854900fb9559bffa595225685da85e869216ee9d46fd1ccc97351b
```

Any implementation claiming compatibility MUST reproduce every canonical string and every digest
byte-for-byte.

### 6.2 Implementations

| Implementation | Code | Conformance check |
|---|---|---|
| Rust (reference, product) | `aether-control/src/receipt.rs` | `cargo test -p aether-control --test receipt_vectors` |
| Python (SDK, zero dependencies) | `sdk/python/aether_sdk/receipt.py` | `python3 sdk/python/tests/test_receipt.py` |
| TypeScript (SDK, zero dependencies) | `sdk/typescript/src/receipt.ts` | `node --experimental-strip-types --test sdk/typescript/src/receipt.test.ts` |

All three run in CI (`.github/workflows/ci.yml`, job `conformance`). The Python verifier is also
the receipt check inside the CI/CD gate (`scripts/aether_policy_gate.py receipts`), so a pipeline
verifies evidence with the same code an auditor would run offline.

## 7. Privacy

- Receipts may contain personal data in `basis` and `reason`. Support redaction profiles:
  `redact.basis`, `redact.reason`, `redact.actor` with a verifiable hash of the original.
- Never put secrets, tokens or full card numbers in a receipt.
- Retention is a policy decision; the format does not mandate a duration.

## 8. Relationship to other standards

| Standard | Relationship |
|---|---|
| IETF SCITT | Receipt is the statement payload; transparency-log anchoring is optional (§5.1) |
| W3C VC 2.0 | Receipt is wrapped as a credential without changing it (§5.2) |
| RFC 8785 (JCS) | Canonicalization follows JCS for the restricted value space of §2.3 |
| OpenTelemetry GenAI | `action_id` correlates with spans/traces |
| MCP | Tool calls can emit receipts at the boundary |
| EU AI Act Art. 12/14/19 | Fields map to logging, oversight and retention |

## 9. Versioning

- Any change to required members or canonicalization requires a new `spec` value and new vectors.
- Additive optional members do not break v0.1; verifiers MUST ignore unknown members and MUST NOT
  include them in the digest (this is what keeps old digests stable).
- A future revision may adopt plain RFC 8785 over the whole document; that is a `0.2` value, not
  an edit to `0.1`.

## 10. Status and next steps

1. Publish `draft-fomicheva-aether-action-receipt-00` as an individual IETF draft — a profile of
   RFC 9943. Publish only after the `COSE_Sign1` envelope (§5.1.1) exists, so the draft does not
   imply a binding it cannot demonstrate.
2. Three implementations pass the vectors in CI; keep an external implementation in the matrix
   once one exists.
3. Anchor periodic Merkle roots in a transparency log (optional Enterprise feature; §5.1).
4. Move governance to a neutral foundation once 3 external contributors exist.

Related: [standards strategy](../docs/standards/strategy.md) ·
[regulatory crosswalk](../docs/standards/regulatory-crosswalk.md) ·
[CI/CD gate](../examples/policy-gate/README.md) ·
[edge/branch deployment](../docs/enterprise/edge-branch-deployment.md)

| `human_decision` | payload member | `credentialSubject.human_decision` |
