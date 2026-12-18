# Freeze policy — the Aether action receipt

> **Status:** binding for `aether-action-receipt/1.0` and every later 1.x · 2026-12-16
> **Applies to:** `spec/action-receipt-v1.0.md`, `spec/errors-v1.md`, `spec/conformance-v1.md`,
> `spec/evidence-canon-v1.md`, `spec/schema/`, `spec/vectors/`
> **Companion:** [`PATENT-POLICY.md`](PATENT-POLICY.md) · [`implementers-guide.md`](implementers-guide.md)

## 1. What is frozen, and what is not

| Frozen | Not frozen |
|---|---|
| The member set of `action-receipt/1.0` | The control plane, engine and product |
| The byte-level canonicalisation rules (`evidence-core/1`) | The policy language and rule syntax |
| The meaning of every error code in `errors-v1.md` | Key distribution and rotation |
| The verifier rules of §4 | Storage, retention, WORM, billing |
| The version string format | Everything outside `spec/` |

A receipt is evidence for ten years. The engine behind it will be rewritten several times in that
window. That asymmetry is the whole reason for this document.

## 2. The rules

1. **No member is ever removed, renamed or retyped.** A producer that emits a member today may
   emit it in 2036 and expect it to verify.
2. **New core members arrive only as optional members in a minor version** (`1.1`, `1.2`). A 1.0
   receipt is valid under every 1.x verifier, unchanged.
3. **Anything not in the core goes into `ext`.** `ext` is covered by the digest and may hold any
   JSON; it never changes the meaning of a core member.
4. **A breaking change requires a new major version and a new canonicalisation name.** `2.0` is
   not planned. If it ever happens, every 1.x receipt must still verify under a 1.x verifier, and
   the verifier must be able to select the rule set by name.
5. **Deprecation is allowed; deletion is not.** A deprecated member MUST still be accepted and
   still participate in the digest exactly as before.
6. **Rewriting an issued receipt is forbidden.** Adding a member to an old receipt creates a new
   document, not a migration. The old bytes stay valid.

## 3. The compatibility promise, and why

> A receipt issued under `action-receipt/1.0` verifies, byte for byte, under every later 1.x
> verifier — with no network access, no account, and no permission from us.

The promise exists because the only protocol families that became standards kept their **format**
still while everything else was rebuilt: Ethernet's packet format is the single thing that
survived four decades of change to its medium, speed and framing. A format that moves cannot be
carried by a third party; a format not carried by a third party is not a standard, however good
its specification is.

## 4. How a change is made

| Step | What | Who |
|---|---|---|
| 1 | A written proposal: which member, why, and what breaks without it | anyone |
| 2 | A conformance vector for the new behaviour, **before** the text | proposer |
| 3 | Two independent implementations produce identical bytes and verdicts on that vector | two maintainers, at least one outside the original author |
| 4 | Review and acceptance | the editor (§7) |
| 5 | The text, the schema and `errors-v1.md` change **in one commit** | editor |

No proposal is accepted on argument alone. A change without a vector is a wish.

## 5. The gate for calling a version frozen

A version may be declared frozen when **all** of these hold:

1. two implementations produce **byte-identical canonical bytes** on every vector;
2. the negative vectors all produce the **specified error code**, not merely a failure;
3. a reader who has never seen the implementation can produce a valid receipt from the document
   alone (`implementers-guide.md` is the test of that);
4. every earlier version's receipts still verify under the new verifier.

Gate 3 is the one that is usually skipped and the one that decides whether a stranger can carry
the format.

## 6. Money

> **The format is free, permanently.** No fee, royalty or permission is required to read,
> write, implement, ship or sell software that produces or verifies an action receipt — including
> a competing product.

This is not generosity; it is the mechanism. In February 1993 the University of Minnesota
announced that it would charge licensing fees for its Gopher server implementation. Users
immediately worried that fees might extend to **independent** implementations, and the Web —
released into the public domain by CERN two months later — took the field. The relicensing that
fixed it came seven years later, which is six years and ten months too late.

A single credible rumour of a future fee is enough to lose. This paragraph exists to make such a
rumour impossible.

## 7. Governance

| Role | Today | After transfer to a neutral body |
|---|---|---|
| Editor of the profile | the authors | **not** the authors — a named editor at the host body |
| Acceptance of changes | the authors | the host body's process |
| Repository of the spec, schema and vectors | this repository | a repository owned by the host body |
| Certification mark and its rules | the authors (rules published) | unchanged, or moved to a separate alliance |

The transfer is not a formality: it is the difference between a specification that a competitor
can adopt and one they must ask us about. Until the transfer, the repository is public, changes
are public, and no acceptance depends on a private conversation.

## 8. How you know the freeze is real

| Check | Command or artefact |
|---|---|
| Old receipts still verify | `spec/vectors/action-receipt/v0_1…v0_3` in the conformance run |
| Refusals are specific, not generic | `spec/vectors/negative/*` against `errors-v1.md` |
| A stranger can implement it | `implementers-guide.md` and the third-party report in `IMPLEMENTATIONS.md` |
| No fee is required | this section, and the absence of any registration step in the profile |

A freeze that cannot be checked by an outsider is a promise, not a policy.
