# Implementations that pass the vectors

> Generated from `conformance/reports/*.json` by `scripts/build_implementations.py`. Do not edit by hand.

This page is the only claim about interoperability that counts. A format is carried by a third party when a third party's code passes the same vectors — not when a specification says it should.

## How to read a row

| Status | Meaning |
|---|---|
| `ok` | Every positive vector reproduced the canonical bytes and every negative vector was refused with the code in `errors-v1.md`. |
| `informational` | It runs, but it does not report the stable error codes, so a refusal cannot be compared. Counts toward nothing. |
| `unsupported` | The profile is not implemented. Refusing with `E_SPEC_UNSUPPORTED` is correct behaviour, not a failure. |

## Current run

| Implementation | Status | Passed | Failed | Profiles | Note |
|---|---|---|---|---|---|
| `evidence-core` | ok | 43 | 0 | aether-action-receipt/0.1, aether-action-receipt/0.2, aether-action-receipt/0.3, aether-action-receipt/0.4, aether-action-receipt/1.0, aether-usage-receipt/0.1, aether-verification-receipt/0.1 | — |
| `aether-sdk-python` | ok | 39 | 0 | aether-action-receipt/0.1, aether-action-receipt/0.2, aether-action-receipt/0.3, aether-action-receipt/0.4, aether-action-receipt/1.0 | — |
| `aether-sdk-typescript` | ok | 39 | 0 | aether-action-receipt/0.1, aether-action-receipt/0.2, aether-action-receipt/0.3, aether-action-receipt/0.4, aether-action-receipt/1.0 | — |

## The freeze gate

`spec/FREEZE-POLICY.md` §5 requires **two implementations** to pass every vector before a version may be called frozen, and the programme's success metric is **at least one implementation written outside the authors' repository**.

- Implementations passing `aether-action-receipt/1.0` today: **3** (`evidence-core`, `aether-sdk-python`, `aether-sdk-typescript`)
- Required: **2**, at least one external

**The gate is met.**

## How to be listed

1. Implement the verifier from `implementers-guide.md` alone.
2. Run the vectors and produce a report in the shape of `conformance-v1.md` §4.
3. Open an issue with the report, or send a pull request that adds it to `conformance/reports/`.
4. The maintainers re-run `scripts/conformance/run.sh` against your implementation. The row is added when the re-run agrees, not when the report arrives.

A refusal is not a failure: an implementation that does not know a profile MUST report `E_SPEC_UNSUPPORTED` and is listed as `unsupported`.

