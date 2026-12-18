# `@aether/sdk` (TypeScript) — receipt verifier, plans, streaming

Zero-dependency TypeScript port of the Action Receipt verifier
(`spec/action-receipt-v0.1.md`), plus the plan/quota helper and a small SSE client.
Same canonical form and same sha256 as the Rust (`aether-control`) and Python
(`sdk/python`) implementations — all three run on the same vectors in CI
(job `conformance`).

## Requirements

**Node.js >= 22.6** (type stripping via `--experimental-strip-types`). `engines`
pins this: Node 20 does not work, and silently isn't the same runtime.

## Run

```bash
cd sdk/typescript
npm ci                 # typescript + @types/node, from package-lock.json
npm run typecheck      # tsc --noEmit, strict
npm test               # receipt vectors + SSE regression tests
npm run verify         # typecheck && test
```

From the repo root, the same thing without touching `PATH`:

```bash
scripts/typecheck.sh            # resolves a working node, then verify
scripts/node-run.sh --test sdk/typescript/src/receipt.test.ts   # zero-install
```

`scripts/node-bin.sh` exists because a broken `/usr/local/bin/node` symlink makes
`command -v node` fail silently and turns "we ran it locally" into "CI said so".

## Typecheck is a gate, not a formality

`tsconfig.json` is deliberately narrow:

| Option | Why |
| --- | --- |
| `strict` + `noImplicitOverride` | the baseline; the verifier handles untrusted JSON |
| `module`/`moduleResolution: NodeNext` | matches what `--experimental-strip-types` actually runs |
| `allowImportingTsExtensions` | type stripping requires `./receipt.ts`, not `./receipt` |
| `erasableSyntaxOnly` | forbids `enum`/`namespace`/parameter properties — the exact things type stripping cannot execute |
| `verbatimModuleSyntax` | no import elision surprises with `isolatedModules` |
| `noEmit` + `types: ["node"]` | typecheck only; runtime is Node's own type stripping |

It already earned its keep: `tsc --noEmit` reported
`streaming.ts:49: Cannot find name 'chr'` — a line that typeset fine but threw
`ReferenceError` on the first SSE chunk. `src/streaming.test.ts` now reproduces
that path against a real `http.createServer`, so the fix is regression-tested.

## What is inside

| File | Purpose |
| --- | --- |
| `src/receipt.ts` | canonical JSON, digest, seal/verify, vector loader |
| `src/receipt.test.ts` | conformance vectors + tamper cases |
| `src/streaming.ts` | `streamChat()` SSE client (ttft, tokens, chars) |
| `src/streaming.test.ts` | SSE regression: two chunks, split frame, CRLF, non-2xx |
| `src/plans.ts` | `PlanManager` (quota arithmetic) |
| `examples/quota-enforcement.ts` | `typecheck`-checked example against `aether-cloud` |

## Limitations

- The `signature` member is verified **cryptographically** (Ed25519 via
  `node:crypto`) when `publicKey` is passed; without a key a signed receipt is
  reported as a problem rather than accepted, because a verifier cannot claim
  what it did not check. `keys` are raw 32 bytes or 64 hex chars; a `key_id`
  mismatch with the expected issuer must be checked by the caller
  (`signature.key_id` is a label, not signed data — spec §3.2).
- `streamChat()` counts tokens as SSE deltas, not model tokens: it is a latency
  probe, not a billing meter. Billing uses `aether-cloud` usage events.
