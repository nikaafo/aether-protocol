# Standards Strategy

> Status: working document · 2026-12-16
> Goal: make the action receipt the cheapest way to move a governed decision between stacks — a
> profile of standards that already exist, not a format anyone must adopt.
> The position and its falsification tests: [glue, not a new standard](glue-not-a-standard.md).

## 0. Status (2026-12-16)

**Frozen and passing.** `aether-action-receipt/1.0` is frozen under
[`FREEZE-POLICY.md`](../../spec/FREEZE-POLICY.md); the profile carries `actor.agent_id` (DID),
`links.delegation_sha256` and `policy.rule_text_sha256`. **34 conformance vectors** (7 positive,
27 negative) run against **three independent implementations** (Rust `evidence-core`, Python,
TypeScript) in CI, and all three report `ok` — see [`IMPLEMENTATIONS.md`](../../spec/IMPLEMENTATIONS.md).
Also done: AuthZEN 1.0 PDP (`/access/v1/evaluation`, 13 tests); COAZ-MCP enforcement point
(`examples/mcp-guard`, 25 tests); OTel attribute map; a royalty-free
[patent commitment](../../spec/PATENT-POLICY.md) and a [bounty](../../spec/BOUNTY.md) for a second,
external implementation.

Not built: **registration with a public transparency service** (the `COSE_Sign1` envelope and its
offline verify now exist — `evidence-core/src/cose.rs`, 6 tests; `proof-registry/src/transparency.rs`
issues a Merkle/checkpoint inclusion proof — but no live public log is connected), mapping of
`escalate` to AuthZEN Access Request & Approval 1.0, **any implementation outside this repository**,
and a home in a neutral foundation. Trademark
"Aether-verified" is not used until a third-party implementation passes the vectors.

**Read this before claiming anything:** two vendors already ship a portable action receipt
(AgentVeil, and Hush moving that way) — see [competitive landscape §1a](../business/competitive-landscape.md).
The format is not the moat; the **neutral interface + open profile + retention + distribution** is.

## 1. Realistic ambition

| Ambition | Status | Measured by |
|---|---|---|
| **A profile others can carry** (the goal) | in progress | 3 in-repo implementations pass (done); 1 external implementation; 1 non-Aether PDP or transparency service in the loop |
| De-facto format for action evidence in a niche | a consequence, not a plan | would show up as third-party implementations, which we do not control |
| Our own IETF standards-track document | not a plan | — |
| Replace TCP/QUIC | out of scope | — |

The previous version of this table put probabilities on "de-facto" and "IETF RFC". Those numbers
were unmeasurable and made the one measurable goal (a profile that composes) look optional. It is
the other way round: composition is the only part we can ship.

## 2. Venues to align with (do not reinvent)

| Venue | What it gives us | How to use it |
|---|---|---|
| **OpenID AuthZEN 1.0** (final, 2026-11) | The `subject × action × resource × context` question every PEP already asks | Answer `/access/v1/evaluation` instead of asking buyers to adopt our API |
| **AuthZEN Access Request & Approval 1.0** | Requestable denial → task → re-evaluation | Map our `escalate` to it; the receipt is the evidence that closes the loop |
| **RFC 9943 (SCITT)** | Signed statements, transparency receipts | Profile our action receipt as the statement payload |
| **W3C Verifiable Credentials 2.0** | Portable, verifiable claims | Receipt as a VC envelope |
| **OpenTelemetry GenAI** | Trace semantics | Correlate action IDs and receipt digests with spans |
| **COAZ-MCP Draft 1** | MCP `tools/call` → AuthZEN mapping | Ship a COAZ-MCP enforcement point, not a private MCP server |
| **IETF WIMSE / OAuth** | Agent identity and authorization | Align actor identity, do not invent |
| **IRTF** | Research home for transparency and agent-authorization work | Read and cite; revisit only with external co-authors |
| **IEEE 7009** | Fail-safe design of autonomous systems | Map controls, contribute requirements |

## 3. Phases

| Phase | Months | Deliverable | Success metric |
|---|---|---|---|
| 1. Profile | 0–18 | `action-receipt-v1.0` + SDK + 34 vectors (**done**) | 3 in-repo implementations pass (**done**); 1 external implementation |
| 2. Regulatory | 0–12 | crosswalk to AI Act / NIST / ISO 42001 | 2 customers cite it in procurement |
| 3. Formal (optional) | 12–36 | individual I-D profiling RFC 9943; W3C VC profile | a group adopts the profile — ours or an equivalent one |

## 4. Governance and IPR

- Move the spec to a neutral home. Named first target: the **Linux Foundation Agentic AI Foundation**
  (300+ participants, since 2026-10-22); a W3C Community Group is the fallback. The gate is
  unchanged: the profile lives in a neutral registry once it is carried by someone other than us.
- Publish a royalty-free patent commitment for the receipt format.
- Keep the hosted control plane commercial; keep the verifier free forever.
- Trademark “Aether-verified” only if a third-party implementation ever passes the vectors; until
  then the mark certifies nothing and we do not use it in sales material.

## 5. Conformance

- Vectors in `spec/vectors/` — **34 files** (7 positive `action-receipt`, 27 negative), each with the
  receipt, its exact canonical form, the expected digest and, for a negative, the expected error
  code. Run all of them with `bash scripts/conformance/run.sh --strict`.
- Implementations: Rust (`evidence-core`), Python (`sdk/python/aether_sdk/receipt.py`), TypeScript
  (`sdk/typescript/src/receipt.ts`). All three run in CI and report `ok` in
  `conformance/reports/latest.json`.
- The Python verifier is also the receipt check inside the CI/CD gate, so a pipeline and an
  auditor verify evidence with the same code.
- Public badge: "Aether-compatible" after the full vector suite passes **and** the implementation is
  not ours (§4). Certifying ourselves is not certification.
- Any change to the receipt format requires a new vector and a version bump.

Commands:

```bash
cargo test -p aether-control --test receipt_vectors
cargo test -p aether-control --test authzen
python3 sdk/python/tests/test_receipt.py
node --experimental-strip-types --test sdk/typescript/src/receipt.test.ts
```

## 6. Metrics

| Metric | Target |
|---|---|
| In-repo implementations passing | 3 (Rust, Python, TypeScript) — **done** |
| An implementation outside this repository passes the vectors | 1 by month 18 — bounty open (`spec/BOUNTY.md`) |
| Customers citing crosswalk in procurement | 2 by month 12 |
| External contributors to spec | 3 by month 18 |
| Profile accepted into a neutral home (LF Agentic AI Foundation / W3C CG) | application filed by month 6 |

## 7. Risks

- Hyperscalers set their own agent-governance format; mitigate by neutrality and portability.
- One-implementation standards are ignored; mitigate with SDKs and vectors.
- ISO is slow and expensive; do not start there.
- The transport layer (L4) invites scope creep; it is frozen and used only as an optional binding
  for the edge/branch option.

Related: [regulatory crosswalk](regulatory-crosswalk.md) ·
[action receipt v1.0](../../spec/action-receipt-v1.0.md) · [freeze policy](../../spec/FREEZE-POLICY.md) ·
[implementations](../../spec/IMPLEMENTATIONS.md) · [scope and metrics](../product/scope-and-metrics.md)
