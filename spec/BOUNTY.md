# Bounty — a second, independent implementation of `aether-action-receipt/1.0`

> **Status:** draft · 2026-12-16 · the amount and the payment channel are confirmed by the
> maintainers before this page is treated as an offer.
> **Context:** [`IMPLEMENTATIONS.md`](IMPLEMENTATIONS.md) · [`FREEZE-POLICY.md`](FREEZE-POLICY.md) §5

## Why this exists

A specification becomes a standard when **a second party's code passes the same vectors**. Until
then it is one implementation with a document attached, and the document is a promise about
interoperability that nobody has tested.

Today the vectors are passed by one implementation (`evidence-core`, Rust). The freeze gate needs
two. The programme's success metric is stronger still: at least one implementation written
**outside this repository**.

This page is how the second one gets funded.

## What is paid for

**A verifier for `aether-action-receipt/1.0`, in any language other than Rust, that passes every
vector in `spec/vectors/`.**

| Tier | Deliverable | Reward |
|---|---|---|
| **A — full pass** | All positive vectors reproduce the canonical bytes; all negative vectors are refused with the exact code from `errors-v1.md`, including the six `members` codes added for v1.0 | **USD 3,000** |
| **B — first external verifier with stable codes** | The existing `aether-action-receipt/0.1` vectors pass with the stable codes reported (this is what the Python SDK cannot do today) | **USD 1,000** |

Tier A includes tier B. One claim per tier.

## The deliverable, precisely

1. **Code**, public, under Apache-2.0 or MIT. A link to a repository, not a zip in an issue.
2. **A conformance report** in the shape of [`conformance-v1.md`](conformance-v1.md) §4, produced
   by running the vectors — the same shape `conformance/reports/*.json` uses.
3. **The runner integration**: a way for `scripts/conformance/run.sh` to invoke your verifier, or
   a documented command the maintainers can run.
4. **Written feedback on the specification**: which parts of
   [`implementers-guide.md`](implementers-guide.md) were ambiguous, and what you had to guess.
   This is not a formality. A specification that cannot be implemented from the document alone is
   not finished, and only the person implementing it can tell us where it fails.

## Independence

The implementation must be written from the specification, the vectors and
`implementers-guide.md` — **not** translated from the Rust implementation. If you have read the
Rust code, say so; the feedback in item 4 is then worth less, and the claim is judged on the
vectors alone.

## What is not paid for

- A copy or a mechanical translation of `evidence-core`.
- A verifier that handles the happy path only: the negative vectors are the point.
- A report the maintainers cannot reproduce. We re-run the vectors ourselves; the reward follows
  our run, not the submitted one.

## Licence and paperwork

- Contributions are licensed under Apache-2.0 (or MIT for an SDK-style package). **No copyright
  assignment, no contributor agreement, no signature** is required.
- The patent position is in [`PATENT-POLICY.md`](PATENT-POLICY.md): implementing the profile
  requires no permission and no fee from us, and this bounty changes nothing about that.

## How to claim

1. Open an issue titled `bounty: <language> conformance for aether-action-receipt/1.0`.
2. Link the repository and paste the conformance report.
3. The maintainers run `scripts/conformance/run.sh` against your implementation.
4. On agreement, your row is added to `IMPLEMENTATIONS.md` and the reward is paid.

## Honest blockers

- **The payment channel needs a legal entity.** As of 2026-12-16 the entity that can pay a bounty
  is being set up — see `docs/legal/ENTITIES.md`. Until it exists, this page is a **written
  commitment**, and a claimant may ask for payment through a third party or wait.
- The amount is a draft figure. It is deliberately public so that it cannot be negotiated
  differently with different people.
- The bounty stands until claimed or withdrawn **publicly** on this page. A private withdrawal is
  not a withdrawal.
