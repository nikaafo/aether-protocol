# evidence-core

Canonical JSON → SHA-256 → Ed25519 → **a verdict you can defend**. The crate is
the reference implementation of the evidence format: the bytes are defined by
`spec/evidence-canon-v1.md`, the verdicts by `spec/errors-v1.md`, and correctness
by `spec/conformance-v1.md`.

| Consumer | Uses it for |
|---|---|
| `aether-control` (Action Ledger) | signed action receipts v0.1/v0.2 |
| `deductiondesk-api` (DeductionDesk) | signed dispute packets |
| `proof-registry` | artifacts, attestations, RFC 3161 timestamps |
| `aether-edge` (gateway) | signed usage receipts — profile defined, edge wiring in progress |

## Two questions, two APIs

| Question | Function |
|---|---|
| What are the bytes? | `canonical_string` / `canonical_bytes` / `digest` |
| May I accept this document? | `check_value` / `check_json` → `CheckReport` |

`check_*` applies the normative rules in one pass: duplicate keys and size
(raw bytes), depth, integer range, floats, non-ASCII keys, known `spec`, proof
`alg` / `canon` / `hash`, digest, signature algorithm, issuer key, `key_id` and
the cryptographic check. Every defect is reported as a code, not as prose.

```rust
use evidence_core::{check_json, CheckOptions};

let report = check_json(&bytes, &CheckOptions::with_key(&issuer_hex));
if !report.ok() {
    for problem in &report.problems {
        eprintln!("{}", problem); // E_DIGEST_MISMATCH at $: ...
    }
}
```

## What it guarantees

- **Reproducible digest** — the same document always hashes to the same value.
- **Portable bytes** — sorted keys, no floats, ASCII names, integers ≤ 2^53 − 1.
- **Authentic timestamp** — the signature covers `issued_at` and the digest.
- **Offline verification** — no network, no account, no vendor.
- **A definite answer** — an unknown profile or a signature without a key is a
  defect (`E_SPEC_UNSUPPORTED`, `E_KEY_UNKNOWN`), never a silent pass.

## Conformance

```bash
cargo test -p evidence-core                      # unit + every vector
cargo run -q -p evidence-core --example conformance -- spec/vectors
bash scripts/conformance/run.sh                  # matrix: Rust, Python, TypeScript
cargo run -q -p evidence-core --bin evidence-verify -- \
    --receipt receipt.json --key <64 hex>        # exit 0 accepted / 1 refused / 2 usage
```

Vectors live in `spec/vectors` and are the single source; `evidence-core/vectors`
is a symlink so the crate cannot drift from the specification.

## Boundaries

The crate knows the bytes and the verdicts, not the product: no policy engine, no
tenant model, no storage, no billing. Product profiles (`DisputePacket*`) are
detected for its consumers, but their rules live in the products.

## Versioning

Pre-1.0: a minor version may break. `CHANGELOG.md` lists every breaking change,
and old receipt bytes verify forever — a new byte-level rule is a new profile.
