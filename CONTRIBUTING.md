# Contributing to Aether Protocol

Thanks for your interest in the protocol! The repository is young, so the process is
deliberately light.

## How to build and test

```bash
git clone <repo> && cd aether
cargo build --workspace
cargo test --workspace      # full run: unit + integration + doc tests
cargo fmt                   # formatting is mandatory
cargo clippy --workspace --all-targets -- -D warnings   # the CI gate
```

Requirements: Rust stable (see `rust-toolchain.toml`). The MSRV is pinned there too.

## TypeScript SDK (`sdk/typescript`)

```bash
scripts/typecheck.sh        # strict tsc --noEmit + tests (finds a working node itself)
scripts/node-run.sh --test sdk/typescript/src/receipt.test.ts   # no npm install required
```

`scripts/node-bin.sh` does not trust a broken `/usr/local/bin/node`: it checks that the binary it
found actually runs, otherwise it looks for node in `~/.local/node-current` and nvm, and only then
offers to install one (`scripts/install-node-local.sh`, no sudo). `npm run typecheck` is mandatory:
type checking catches what the tests do not cover.

## Local safeguards (once per clone)

```bash
git config core.hooksPath .githooks     # pre-commit: gitleaks --staged
```

## The "as an agent" check (a full cycle, not a unit test)

```bash
cargo build -p aether-control
python3 scripts/agent-smoke.py          # 39 assertions; exit 0 means the guarantee holds
```

The script starts the binary on free ports and plays the role of a tool-calling agent:
`declare → verdict → execute → receipt`, escalation to a human, a repeated request (idempotency),
and four attempts to bypass the guarantee (401/403/413/429/deny). The receipt is verified by an
independent implementation (`sdk/python`), not by the same code that issued it. `--base-url` runs
it against an already running server.

## Rules

1. **Every PR passes the CI gates**: fmt, clippy `-D warnings`, full `cargo test`.
2. **The spec is the source of truth.** A change to the wire format or the economics starts with a
   PR to `spec/`, then the code. The reverse order is not accepted.
3. **The core must not be weakened** (see `docs/OPEN_CORE.md`): cryptography, the wire format and
   the contractual economics (`SlaObligation`, reputation) change only through the RFC process
   (see `GOVERNANCE.md`).
4. **Interop vectors**: any change to the frame or hash format must update
   `aether-core/tests/interop_vectors.rs` and the vector files in the spec.
5. Commits: conventional prefix (`feat|fix|docs|style|refactor|test|chore`).
6. DCO sign-off: `git commit -s` (Signed-off-by). A pull request without a sign-off is not merged.

## Good first issues

- translations of the documentation into languages other than English;
- an interop implementation in another language from `spec/*.md`;
- data-plane benchmarks (`aether-core/benches/`);
- relay failure-mode tests.

## Reporting vulnerabilities

Do not open a public issue for a vulnerability — see `SECURITY.md`.
