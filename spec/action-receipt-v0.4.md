# Action receipt v0.4 (legacy)

Status: legacy · 2026-11 · superseded by [`action-receipt-v1.0.md`](action-receipt-v1.0.md); still valid and verifiable forever

v0.1–v0.3 stay valid forever. v0.4 changes no field of a v0.3 receipt. It does
two things a third-party implementer needs and the earlier profiles left to
convention:

1. names the canonicalisation inside the document (`proof.canon`);
2. makes the verifier rules normative: unknown profile, integer range, duplicate
   keys, limits.

Together with [`errors-v1.md`](errors-v1.md), [`conformance-v1.md`](conformance-v1.md)
and [`evidence-canon-v1.md`](evidence-canon-v1.md), v0.4 is the first profile a
stranger can implement without reading anyone's code.

Schema: [`schema/action-receipt-0.4.json`](schema/action-receipt-0.4.json).

## 1. Envelope

The top-level schema is the v0.3 schema with two edits:

```
spec, task_id, action_id, actor, intent, policy, journal, issued_at,
proof? {alg, canon?, hash}, human_decision?, evidence_refs?, signature?, ext?
```

- `spec` is `aether-action-receipt/0.4`;
- `proof.canon` is an optional string, currently only `"evidence-core/1"`;
- every integer carries `maximum: 9007199254740991`.

The schema stays closed: an unknown top-level member is invalid.

## 2. Verifier rules (normative)

A verifier MUST apply these to v0.4 and SHOULD apply the same code to earlier
profiles, so one implementation does not accept what another rejects.

| Rule | Code |
|---|---|
| `spec` absent | `E_SPEC_MISSING` |
| `spec` not implemented | `E_SPEC_UNSUPPORTED` — never a generic-JSON success |
| `proof.canon` present and not `evidence-core/1` | `E_PROOF_CANON` |
| `proof.alg` not `sha256` | `E_PROOF_ALG` |
| integer outside ±(2^53 − 1) | `E_CANON_INT_RANGE` |
| duplicate object key | `E_CANON_DUPLICATE_KEY` |
| nesting deeper than 64 / document larger than 4 MiB | `E_LIMIT_DEPTH` / `E_LIMIT_SIZE` |
| signature present, no issuer key configured | `E_KEY_UNKNOWN` |

Full list and semantics: [`errors-v1.md`](errors-v1.md).

## 3. `proof.canon`

```json
"proof": {
  "alg": "sha256",
  "canon": "evidence-core/1",
  "hash": "51d7f93065673a98f7125eab44ff9fca521473ed74ff8255e83b2304e439b6c0"
}
```

`proof` is outside the digest, so adding `canon` does not change any existing
digest or signature. A receipt without `canon` is `evidence-core/1`: that is what
every verifier shipped before v0.4 did, and rewriting old receipts is forbidden.

Why it matters: when `evidence-core/2` changes any byte-level rule, an old receipt
must still verify **and** the verifier must know which rules produced its digest.
Without `canon` that is unknowable; with it, the verifier selects the rule set by
name and refuses what it does not implement (`E_PROOF_CANON`).

## 4. Integers

Money is integer cents and never approaches the bound. Counters that might
(tokens, nanoseconds, row counts) are encoded as decimal strings:

```json
{ "tokens": { "input": 1500, "output": 250 },
  "row_count": "18446744073709551615" }
```

The reason is not taste: JavaScript's `JSON.parse` rounds above 2^53 − 1, so a
larger integer cannot be verified in a browser. A receipt that only verifies in
Rust is not portable evidence.

## 5. Backward compatibility

- v0.1–v0.3 digests are unchanged; `evidence-core/tests/vectors*.rs` is the
  regression gate.
- A v0.4 receipt without `proof.canon` is valid and means `evidence-core/1`.
- A producer MUST NOT rewrite a v0.3 receipt into v0.4 to add `canon`: a new
  version of the document is a new receipt.
- Consumers that do not know v0.4 MUST refuse it with `E_SPEC_UNSUPPORTED` and
  mark the conformance cell `unsupported`; treating it as v0.3 is a defect.

## 6. Conformance

| Vector | Covers |
|---|---|
| `spec/vectors/action-receipt/v0_1…v0_3` | positive digests, unchanged |
| `spec/vectors/negative/neg_proof_canon` | foreign canonicalisation |
| `spec/vectors/negative/neg_int_range` | integer above 2^53 − 1 |
| `spec/vectors/negative/neg_duplicate_key` | duplicate key in raw bytes |
| `spec/vectors/negative/neg_spec_unknown` | unknown profile refused |

Pass criteria: [`conformance-v1.md`](conformance-v1.md) §5.

## 7. Out of scope

Billing, policy semantics, key distribution and the storage of receipts are out of
scope. v0.4 defines bytes and verdicts only.
