# Verification errors v1

Status: normative · 2026-12 · applies to every receipt profile and every implementation

The `members` stage below was added for `aether-action-receipt/1.0` (2026-12-16). The eighteen
codes above it are unchanged; codes are additive, and removing or renaming one needs a new version
of this document.

A verifier reports **codes**, not prose. The sentence next to a code may be
translated, shortened or reworded; the code MUST NOT change. The list below is
the complete set: `evidence-core/src/error.rs` is the reference, and
`all_codes()` returns it so a test can prove the documentation and the code agree.

## 1. Codes

| Code | Stage | Meaning | Producer fix |
|---|---|---|---|
| `E_CANON_FLOAT` | canonical | A floating point number where an integer is required | money is integer cents; counters are integers |
| `E_CANON_NON_ASCII` | canonical | A non-ASCII object key | move the text into a value; keys are ASCII |
| `E_CANON_DUPLICATE_KEY` | canonical | The same key appears twice in one object | emit each key once |
| `E_CANON_INT_RANGE` | canonical | Integer outside ±(2^53 − 1) | encode as a decimal string |
| `E_LIMIT_DEPTH` | limits | Nesting deeper than 64 levels | flatten the document |
| `E_LIMIT_SIZE` | limits | Document larger than 4 MiB | split the evidence, not the receipt |
| `E_JSON_INVALID` | parse | Bytes are not JSON | — |
| `E_SPEC_MISSING` | profile | `spec` is absent | a receipt always names its profile |
| `E_SPEC_UNSUPPORTED` | profile | `spec` is not implemented by this verifier | upgrade the verifier; never fall back to generic JSON |
| `E_PROOF_MISSING` | proof | `proof` is absent or not an object | executed actions carry a proof |
| `E_PROOF_ALG` | proof | `proof.alg` is not `sha256` | — |
| `E_PROOF_CANON` | proof | `proof.canon` names another canonicalisation | re-seal under `evidence-core/1` |
| `E_PROOF_HASH` | proof | `proof.hash` is absent or is not 64 hex characters | — |
| `E_DIGEST_MISMATCH` | proof | `proof.hash` does not match the canonical form | the document changed after sealing |
| `E_SIG_ALG` | signature | `signature.alg` is not `ed25519` | — |
| `E_SIG_MISSING` | signature | A signature is required by policy and absent | sign, or stop requiring it |
| `E_SIG_INVALID` | signature | The signature does not decode or does not verify | — |
| `E_KEY_UNKNOWN` | signature | A signature is present and no issuer key is configured | configure the issuer key |
| `E_KEY_MISMATCH` | signature | `signature.key_id` is not the expected issuer | — |
| `E_POLICY_RULE_HASH` | members | `policy.rule_text_sha256` is present and is not 64 hex characters | emit the SHA-256 of the published rule text |
| `E_ACTOR_ID` | members | `actor.agent_id` is present and is not a URI | use a URI; `did:key` is the recommended form |
| `E_ACTOR_METHOD_UNSUPPORTED` | members | `actor.agent_id_method` names a method this verifier cannot resolve | upgrade the verifier; never guess a method |
| `E_INTENT_KEY_MISSING` | members | neither `intent.idempotency_key` nor its hash is present | emit one of the two |
| `E_INTENT_KEY_HASH` | members | `intent.idempotency_key_sha256` is present and is not 64 hex characters | emit the SHA-256 of the key |
| `E_LINKS_MISMATCH` | members | a `links` digest is not 64 hex characters, or does not match the artifact it references | the artifact or the link changed after sealing |
| `E_MEMBER_UNKNOWN` | members | a member the profile does not define, at the top level or inside a defined object | move it into `ext` |

## 2. Rules

1. **A verifier MUST report every defect it finds**, not only the first one, so a
   producer fixes a document once. `E_JSON_INVALID` is the exception: there is
   nothing to inspect after a parse failure.
2. **`E_KEY_UNKNOWN` is a defect, not a pass.** A verifier that cannot check a
   signature MUST NOT claim the document is authentic.
3. **An unknown `spec` is `E_SPEC_UNSUPPORTED`,** never a generic-JSON success.
   Forward compatibility is "refuse and say which profiles you know", not
   "guess".
4. **Codes are additive.** Removing or renaming a code is a breaking change and
   needs a new version of this document; adding a code does not.
5. **Exit codes (CLI).** `0` no problems, `1` at least one problem, `2` usage
   error. Machine consumers read the codes, not the exit code.

## 3. Machine-readable form

```json
{
  "ok": false,
  "spec": "aether-action-receipt/0.1",
  "problems": [
    { "code": "E_DIGEST_MISMATCH", "message": "proof.hash does not match the canonical form" },
    { "code": "E_KEY_UNKNOWN", "path": "$", "message": "no issuer public key is configured" }
  ]
}
```

`path` is optional and diagnostic only; a verifier MUST NOT be judged on its
format.
