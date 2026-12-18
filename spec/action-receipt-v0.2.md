# Action receipt v0.2 (legacy)

Status: legacy · 2026-11 · superseded by [`action-receipt-v1.0.md`](action-receipt-v1.0.md); still valid and verifiable forever

v0.1 stays valid forever. v0.2 adds three optional `ext` blocks that answer the
questions an auditor asks after "was this allowed": what actually happened, was
it a duplicate, and who approved it.

## 1. Envelope

The top-level schema is the v0.1 schema plus no new required members:

```
spec, task_id, action_id, actor, intent, policy, journal, issued_at,
proof?, human_decision?, evidence_refs?, signature?, ext?
```

`spec` is `aether-action-receipt/0.2`. A verifier MUST accept both `0.1` and
`0.2`; a producer MUST NOT rewrite an existing `0.1` receipt.

Closed schema: unknown top-level members are invalid. Profile-specific data goes
inside `ext`.

## 2. `ext` members

All three blocks are optional, but when present they are covered by both the
digest and the signature.

### `ext.execution`

| Field | Type | Meaning |
|---|---|---|
| `attempts` | integer | highest attempt number in the journal |
| `idempotency_key` | string | the key that was burned for this action |
| `key_burned_at` | RFC 3339 string \| null | terminal `Executed` journal time |
| `duplicate_attempts_blocked` | integer | denied attempts with a duplicate reason |

### `ext.duplicates`

| Field | Type | Meaning |
|---|---|---|
| `blocked` | integer | same count as `execution.duplicate_attempts_blocked` |
| `original_action_id` | string \| null | the action that burned the key first |

### `ext.approval`

Present only when a human decision exists.

| Field | Type | Meaning |
|---|---|---|
| `required` | boolean | the policy verdict was `escalate` |
| `by` | string | approver identity |
| `at` | RFC 3339 string | decision time |
| `decision` | `approve` \| `reject` | normalized decision |
| `reason` | string | free-text note, may be empty |

## 3. Canonical bytes and digest

Identical to v0.1:

1. remove top-level `issued_at`, `proof`, `signature`;
2. sort object keys, no whitespace, arrays keep order;
3. integers only for numbers that are money or counters;
4. `proof = { "alg": "sha256", "hash": "<64 lowercase hex>" }`.

`ext` is inside the digest, so a route, an approval or a duplicate count cannot
be changed without breaking the hash.

## 4. Signature

Ed25519 over the canonical **full** receipt minus `signature` only —
`issued_at`, `proof` and `ext` are signed. Wire value is base64; verifiers also
accept `ed25519:<hex>` and bare hex.

`key_id` names the issuer key and is not signed; a verifier checks it after the
signature and selects that public key from JWKS.

## 5. Profile selection

| Producer setting | Result |
|---|---|
| `CONTROL_RECEIPT_PROFILE=0.2` | new receipts use v0.2 |
| unset / `0.1` / unknown | new receipts use v0.1 (fail safe) |
| existing receipts | never re-created or re-signed |

The verifier reports the profile from `spec`; it does not need the producer
setting.

## 6. Compatibility rules

- v0.1 verifies with v0.1 rules forever.
- v0.2 verifies with the same canonical/digest/signature rules; only `spec` and
  the optional `ext` blocks differ.
- Adding a new `ext` member is a new profile version, not a silent change.
- Conformance vectors are additive: `v0_1*.json` are never edited; `v0_2*.json`
  are new files.

## 7. Conformance vectors

| File | Content |
|---|---|
| `vectors/action-receipt/v0_2.json` | executed action, execution + duplicates ext |
| `vectors/action-receipt/v0_2_approval.json` | escalated action, approval ext |

Each vector carries `receipt`, `canonical` and `sha256`; tests compare both
byte-for-byte.
