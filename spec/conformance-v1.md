# Conformance v1

Status: normative · 2026-11 · how an implementation proves it implements the format

A vector is a JSON file. It is normative: an implementation is conformant for a
profile when it produces the documented outcome for every vector of that profile,
positive and negative. Prose in a README is not conformance.

## 1. Where vectors live

```
spec/vectors/
  action-receipt/     v0_1…v0_3, positive digest vectors
  usage-receipt/      positive digest vectors
  verification-receipt/
  negative/           one defect per file, see §3
  manifest.json       sha256 of every vector, generated
```

`evidence-core/vectors` is a symlink to this directory: the spec is the single
source, not a copy of the crate's fixtures.

## 2. Positive vector

```json
{
  "description": "canonical form and sha256 over the receipt without issued_at",
  "receipt": { "...": "..." },
  "canonical": "{\"action_id\":\"act-1042\",...}",
  "sha256": "51d7f93065673a98f7125eab44ff9fca521473ed74ff8255e83b2304e439b6c0"
}
```

A conformant implementation MUST reproduce `canonical` byte for byte and
`sha256` exactly. The `description` is free text.

## 3. Negative vector

```json
{
  "vector": "neg_digest_mismatch",
  "profile": "aether-action-receipt/0.1",
  "description": "A single changed byte must break the digest.",
  "options": { "require_proof": true, "public_key": "d04a…8737" },
  "receipt": { "...": "..." },
  "expect": { "accepted": false, "errors": ["E_DIGEST_MISMATCH"] }
}
```

| Member | Rule |
|---|---|
| `vector` | unique id, equal to the file stem |
| `profile` | the `spec` the vector exercises, or `jcs-generic` / `unknown` |
| `options` | optional: `require_proof` (default `true`), `require_signature` (default `false`), `public_key` (hex), `expected_key_id` |
| `receipt` | the document to check, **or** `raw` (a string) when the defect is only visible in bytes |
| `expect.accepted` | must equal `report.ok()` |
| `expect.errors` | **every** listed code must be present; additional codes are allowed |

`errors` is a subset, not an equality: a document may legitimately have several
defects and an implementation may detect them in a different order. Report the
codes from `spec/errors-v1.md`.

## 4. Report

```json
{
  "implementation": "evidence-core",
  "version": "0.2.0",
  "profiles": ["aether-action-receipt/1.0", "aether-action-receipt/0.1", "..."],
  "vectors": { "total": 30, "passed": 30, "failed": 0 },
  "results": [
    { "vector": "neg_float_amount", "accepted": false, "codes": ["E_CANON_FLOAT"], "result": "pass" }
  ]
}
```

`implementation` and `version` identify the binary, not the person. A matrix row
is one implementation; a cell is one profile with `pass`, `fail` or
`unsupported` — never blank.

## 5. Pass criteria

1. **100% of negative vectors** produce `accepted:false` and every documented
   code.
2. **100% of positive vectors** reproduce the canonical bytes and digest.
3. **Unsupported profile is explicit.** An implementation that does not implement
   `aether-action-receipt/0.3` MUST report `E_SPEC_UNSUPPORTED` for it and mark
   the matrix cell `unsupported`. Reporting success, or silently verifying it as
   generic JSON, fails conformance.
4. **No vector is skipped silently.** Coverage is reported per profile.

A matrix cell is `pass` only when 1 and 2 hold for that profile; `fail` otherwise.

## 6. Adding a vector

1. Add one file to `spec/vectors/negative/` with one defect.
2. Add the code to `spec/errors-v1.md` if it is new.
3. Regenerate `manifest.json` (`scripts/release-evidence.sh --manifest`).
4. Run `bash scripts/conformance/run.sh`; every implementation must agree.

A vector without a code, or a code without a vector, is a documentation bug.

## 7. What conformance does not prove

It does not prove the implementation is free of bugs, that it stores evidence
immutably, or that a signature was made by the right human. It proves the bytes
and the verdicts are the same everywhere — which is the only thing a third party
can check without trusting the vendor.
