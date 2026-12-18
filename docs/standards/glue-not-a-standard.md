# Glue, Not a New Standard

> Status: position paper · 2026-11 · owner: founders
> Claim: Aether is a profile that makes existing standards compose. Nobody has to implement
> Aether to get the value, and we ask for no registrations to deliver it.

## 1. The claim

A governed action needs three things that no single standard provides together: a decision with a
reason, an ordered record of what was attempted, and a portable proof that survives leaving the
vendor. Each piece already has a home. Aether is the small artifact that lets them meet:

| Standard | What it already decides | What Aether adds | What Aether refuses to define |
|---|---|---|---|
| **AuthZEN 1.0** (OpenID, final 2026-11-06) | how a PEP asks a PDP `subject × action × resource × context` | the `rule` text behind the verdict, and a stable `action_id` | PDP, PEP, policy language, subject/resource vocabularies |
| **Access Request & Approval 1.0** (AuthZEN profile) | how a denial becomes a requestable task and a re-evaluation | the evidence that the human actually approved, bound to the decision | approval UI, routing, SLAs |
| **RFC 9943** (SCITT architecture, Standards Track, 2026-06) | signed statements, transparency services, inclusion receipts | the statement payload: what was decided and what executed | transparency service, verifiable data structure, registration policy |
| **W3C VC 2.0** | portable credential envelope | the receipt under `credentialSubject`, unchanged | cryptography suites, DID methods, status lists |
| **COAZ-MCP Draft 1** (AuthZEN, 2026-02) | MCP `tools/call` → AuthZEN request mapping | fail-closed enforcement that records the decision | MCP transport, OAuth, tool schemas |
| **OpenTelemetry GenAI** | trace and span semantics | [attributes](otel-mapping.md) that point a trace at a receipt | semantic conventions, exporters, sampling |

## 2. What we register: nothing

| Artifact | Registrations we request |
|---|---|
| Media types | none — the envelope is `application/scitt-statement+cose` (RFC 9943 §10.1). The companion individual draft *proposes* `application/aether-action-receipt+json` as a payload type: unregistered, not required, and not a dependency of this profile |
| Well-known URIs | none — `/.well-known/authzen-configuration` is AuthZEN's |
| URN namespaces | none — `credentialSubject.id` is derived from `action_id`, the customer's own id |
| IANA registries | none |

Check it, do not trust it:

```bash
grep -n 'IANA' spec/action-receipt-v1.0.md                     # must be empty
grep -rn 'draft-ietf-scitt' spec/                              # must be empty: RFC 9943 replaced the draft
grep -n 'media type registered' spec/action-receipt-v1.0.md    # must be empty
```

## 3. How the claim is falsified

The position is wrong — and should be abandoned, not defended — if any of these becomes true:

1. A verifier needs an Aether process, SDK or network call to check a receipt.
2. A receipt cannot be carried inside a SCITT signed statement without changing its bytes.
3. A third-party PDP cannot answer the AuthZEN endpoint, or our adapter answers something that is
   not AuthZEN (a 4xx for a deny, a non-string error body, a missing `X-Request-ID` echo).
4. The conformance vectors only pass with our own code.

Each item is checkable, not aspirational:

| # | Evidence today |
|---|---|
| 1 | Offline verifier tests in Rust, Python and TypeScript (`receipt_vectors`, `test_receipt.py`, `receipt.test.ts`) — no process, no network |
| 2 | **Not true yet**: no `COSE_Sign1` encoder exists. `spec/action-receipt-v1.0.md` §5.1.1 says so instead of implying the binding is complete |
| 3 | Implemented: `/access/v1/evaluation`, `/access/v1/evaluations` and `/.well-known/authzen-configuration`. `cargo test -p aether-control --test authzen` asserts `deny → 200 {decision:false}`, string error bodies (including the 401 from the auth layer) and the `X-Request-ID` echo |
| 4 | Unproven until an implementation outside this repository passes the vectors — a metric in [strategy.md](strategy.md) §6 |

## 4. What this means commercially

The format is not the product. We sell the hosted control plane, connectors, retention and the
pilot that proves the exposure number. The verifier stays Apache-2.0 and free, because evidence only
we can check is not evidence. A competitor implementing the same profile is a distribution event,
not a loss.

Related: [standards strategy](strategy.md) · [action receipt spec](../../spec/action-receipt-v1.0.md) ·
scope and metrics
