# Evidence canonical form v1

Status: normative · 2026-11 · `evidence-core/1`

This document defines the bytes a digest and a signature cover. Two
implementations that disagree here produce receipts that verify in one place and
fail in another, which is worse than no evidence at all.

## 1. Scope

Applies to every profile that names `proof.canon = "evidence-core/1"` (see
`spec/action-receipt-v0.4.md`). Documents without `proof.canon` are treated as
`evidence-core/1`, because that is what every verifier shipped before v0.4 did.

## 2. Canonicalisation

1. Remove the members named by the profile's digest scope (§5). Removal is
   **top-level only**; nested members are never dropped.
2. Object keys are sorted by their UTF-8 bytes. Keys MUST be ASCII, so this is
   also the RFC 8785 order for the documents this format allows.
3. No whitespace: `,` and `:` only.
4. Arrays keep their order. A set is an array the producer sorts.
5. Strings are JSON strings: `"` and `\` escaped, control characters as `\u00XX`
   with lowercase hex. Non-ASCII characters are emitted as UTF-8, not escaped.
6. Numbers are integers only (see §3). `true`, `false`, `null` as in JSON.
7. Digest = SHA-256 over the UTF-8 bytes, lowercase hex.

## 3. Numbers

- **Floats are invalid anywhere** (`E_CANON_FLOAT`). Money is integer minor
  units; a percentage is an integer in basis points.
- **Integers MUST be within ±(2^53 − 1)** (`E_CANON_INT_RANGE`). Above that,
  JavaScript's `JSON.parse` loses precision and a browser cannot reproduce the
  digest. Larger values are encoded as decimal strings and parsed by the consumer.
- Leading `+`, leading zeros and `-0` are not produced. A verifier rejects a
  document only through the digest: it does not re-normalise numbers.

## 4. Duplicate keys

An object with the same key twice (`E_CANON_DUPLICATE_KEY`) is invalid, because
two parsers may keep different occurrences and produce different bytes from the
same file.

Duplicate detection is on the raw bytes and compares keys as written:
`"\u0061"` and `"a"` are different at that layer. Therefore producers MUST NOT
escape ASCII characters in keys.

## 5. Digest scope by profile

| Profile | Members removed before hashing |
|---|---|
| `aether-action-receipt/0.1` … `/0.4` | `issued_at`, `proof`, `signature` |
| `aether-usage-receipt/0.1` | `proof`, `signature` (the timestamp is covered) |
| `aether-verification-receipt/0.1` | `proof`, `signature` (the timestamp is covered) |

The signature always covers the canonical full document minus `signature` only:
`proof`, `issued_at` and `ext` are signed.

## 6. `proof.canon`

```json
"proof": { "alg": "sha256", "canon": "evidence-core/1", "hash": "<64 hex>" }
```

A receipt sealed under another canonicalisation MUST fail with `E_PROOF_CANON`.
This is what makes a future `evidence-core/2` possible without invalidating old
receipts: the old bytes keep verifying, and the new verifier knows which rules to
apply.

## 7. Limits

| Limit | Value | Code |
|---|---|---|
| Nesting depth | 64 | `E_LIMIT_DEPTH` |
| Document size | 4 MiB | `E_LIMIT_SIZE` |

Limits exist because the public verifier takes untrusted input. They are part of
the format, not an implementation detail: a document that passes one verifier and
is refused by another is not portable evidence.

## 8. Known deviations from RFC 8785

This is a profile, not full JCS. Two deviations are deliberate:

1. Non-ASCII object keys are forbidden, so the UTF-8 vs UTF-16 key order question
   cannot arise.
2. Number formatting is integer-only; the ECMAScript number-to-string algorithm
   is never exercised.

`canonical_jcs` in `evidence-core` is a separate, non-normative helper for
documents with floats. It is not part of this profile and MUST NOT be used to
seal a receipt.
