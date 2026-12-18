# Implementers guide

Status: informative · 2026-11 · read with `evidence-canon-v1.md` (bytes),
`errors-v1.md` (codes) and `conformance-v1.md` (proof of correctness)

A conformant verifier is ~200 lines in any language with SHA-256 and Ed25519.
This guide is the checklist; the vectors are the acceptance test.

## 1. The six steps

```
1. parse      reject duplicate keys and > 4 MiB before anything else
2. canonical  drop the profile's scope, sort keys, no whitespace, integers only
3. hash       SHA-256 of the canonical UTF-8 bytes
4. proof      alg == "sha256", canon == "evidence-core/1", hash == step 3
5. profile    spec must be in your list; unknown => E_SPEC_UNSUPPORTED
6. signature  alg == "ed25519", verify over canonical bytes minus `signature`
```

Steps 1 and 2 are where implementations disagree. Steps 4–6 are arithmetic.

## 2. What you MUST check, and what you must not

| MUST | Why |
|---|---|
| duplicate keys, before parsing | two parsers, two documents, one signature |
| floats anywhere | money is cents; `1.5` must never be signable |
| non-ASCII **keys** (values are fine) | key order becomes ambiguous |
| integers within ±(2^53 − 1) | browsers lose precision above it |
| depth ≤ 64 and size ≤ 4 MiB | public verifiers take untrusted input |
| `spec` implemented | otherwise you verify a document you do not understand |
| `proof.canon` when present | a different canonicalisation means a different digest |
| signature against a configured key | an unchecked signature is not authenticity |

| MUST NOT | Why |
|---|---|
| fall back to generic JSON for an unknown `spec` | the most dangerous failure mode: a confident "valid" on an unknown format |
| report a signature as valid without a key | `E_KEY_UNKNOWN` is a defect |
| rewrite `issued_at` or re-seal an old receipt | old bytes verify forever; a new document is a new receipt |
| trust `proof.hash` you did not compute | that is the attack |
| compare digests case-sensitively or without `0x` handling | interoperability noise, not evidence |

## 3. Worked example

Input (abridged):

```json
{ "spec": "aether-action-receipt/0.4",
  "intent": { "amount_cents": 42000 },
  "journal": [ { "status": "Executed" } ],
  "issued_at": "2026-11-09T09:41:03Z",
  "proof": { "alg": "sha256", "canon": "evidence-core/1", "hash": "51d7…b6c0" },
  "signature": { "alg": "ed25519", "key_id": "k1", "value": "9dw0…" } }
```

1. No duplicate keys, 900 bytes, depth 3 — pass.
2. Scope for action receipts is `issued_at`, `proof`, `signature`. Canonical
   bytes begin `{"action_id":…` and end `…"task_id":42}`.
3. `sha256(canonical)` must equal `51d7…b6c0`.
4. `proof.alg` is `sha256`, `proof.canon` is `evidence-core/1` — pass.
5. `spec` is known — pass.
6. Canonical bytes minus `signature` (so `proof` **and** `issued_at` are covered)
   verified with the issuer key for `key_id = k1` — pass.

If step 6 is skipped because no key is configured, the verdict is
`E_KEY_UNKNOWN`, not "valid".

## 4. The five mistakes that actually happen

1. **Hashing the file, not the canonical form.** Pretty-printed JSON with the
   same content produces another digest. Always re-serialise.
2. **Signing the hash instead of the document.** Action receipts are signed over
   the canonical full receipt minus `signature`. Signing `proof.hash` produces
   receipts that verify nowhere else.
3. **Letting the parser normalise numbers.** `1e3` and `1000` are different
   bytes; a float is invalid rather than "converted to int".
4. **Keeping the first duplicate key instead of refusing.** Refuse.
5. **Treating `spec` as decoration.** It selects the digest scope. The wrong
   profile silently produces the wrong digest scope.

## 5. First test to write

```bash
cargo run -q -p evidence-core --example conformance -- spec/vectors
```

Then add your implementation to `scripts/conformance/run.sh`. A matrix cell is
`pass` only when every positive vector reproduces the canonical bytes and every
negative vector is refused with its code. "My verifier accepts our receipts" is
not a test: it only proves the producer and the verifier share the same bug.

## 6. Profiles and scope

| Profile | Removed before hashing | Timestamp covered |
|---|---|---|
| `aether-action-receipt/0.1`–`1.0` | `issued_at`, `proof`, `signature` | no |
| `aether-usage-receipt/0.1` | `proof`, `signature` | yes |
| `aether-verification-receipt/0.1` | `proof`, `signature` | yes |

The asymmetry is historical for action receipts: the document is sealed before
the time is known. Do not "fix" it by rewriting receipts; a new profile can cover
the time (see `spec/action-receipt-v0.4.md` §7).

`aether-action-receipt/1.0` is the **frozen** current profile
([`action-receipt-v1.0.md`](action-receipt-v1.0.md)). Its member set and its canonicalisation do
not change again: a new need goes into `ext`, or into a new **optional** member in a 1.x minor.
The rules that make that promise enforceable are in [`FREEZE-POLICY.md`](FREEZE-POLICY.md), and the
patent position is in [`PATENT-POLICY.md`](PATENT-POLICY.md).

## 7. Where to ask

Open an issue with: your implementation, the vector name, the bytes you produced
and the codes you returned. A disagreement about bytes is a specification bug —
it is fixed in the spec, not in one implementation's code.
