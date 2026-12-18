# Changelog — evidence-core

Pre-1.0: a minor version may contain breaking changes. Every breaking change is
listed under `### Breaking`, and old receipt bytes are never rewritten — a new
byte-level rule is a new profile (`spec/evidence-canon-v1.md` §6).

## 0.2.0 — 2026-11-26

First release with a normative verifier. The crate now answers "may I accept
this document", not only "what are the bytes".

### Added

- `check_value` / `check_json` — one entry point for every verifier, returning
  `CheckReport` with stable codes.
- `error::ProblemCode` (19 codes, wire-stable) and `error::Problem`; documented in
  `spec/errors-v1.md`.
- Limits as part of the format: `MAX_DEPTH` (64), `MAX_BYTES` (4 MiB),
  `MAX_SAFE_INTEGER` (2^53 − 1).
- Duplicate-key detection over raw bytes (`find_duplicate_key`): one file must
  not mean two documents.
- `CheckOptions` — issuer key, expected `key_id`, `require_proof`,
  `require_signature`, limits.
- Profile detection for `aether-action-receipt/0.4` (additive: `proof.canon`).
- `examples/conformance.rs` — runs every vector and prints a report;
  `examples/seal_vector.rs` — seals a receipt reproducibly.
- `spec/vectors/negative/` (18 vectors), `spec/errors-v1.md`,
  `spec/conformance-v1.md`, `spec/evidence-canon-v1.md`,
  `spec/action-receipt-v0.4.md`, `spec/schema/action-receipt-0.4.json`.

### Changed

- `evidence-core/vectors` is now a symlink to `spec/vectors`: the specification is
  the single source, and the crate cannot drift from it.
- An unknown `spec` is reported as `E_SPEC_UNSUPPORTED` by `check_*`. The legacy
  `detect_profile` still returns `JcsGeneric` and is no longer what a verifier
  should base a verdict on.

### Breaking

- `Profile` gained a variant (`ActionReceiptV04`). An exhaustive `match` on it
  must add an arm.

### Deprecated

- `verify::problems` — kept for existing callers (it has no codes). New code uses
  `check_value`. Removal is planned for 0.3.0 together with `digest` → `Result`.

## 0.1.0 — 2026-11-15

- Canonical JSON (sorted keys, no whitespace, integers only), SHA-256 digest,
  Ed25519 sign/verify, profile detection, `problems` diagnostics.
- Profiles: action receipt v0.1–v0.3, usage receipt v0.1, verification receipt
  v0.1, dispute packet v1.0/v1.1.
