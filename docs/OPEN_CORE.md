# Open-Core Model — Aether Protocol

Defines **the boundary between what is open and what is closed**. The code is open so the format can
become a standard; the *service*, the *prices* and the *operator's data* are closed so the company can
make money. The decision record is [ADR-001](adr/ADR-001-open-core-boundary.md).

## 1. What is open (Apache-2.0)

The code in this repository — including the code for billing and entitlements. Open source does not
mean "not a business": it means a competitor may read, build and run it.

| Component | Purpose | Status |
|---|---|---|
| `spec/` + `spec/vectors/` | the receipt format, its rules and conformance vectors | open |
| `evidence-core` | the reference verifier | open |
| `sdk/python`, `sdk/typescript` | receipt verifiers | open |
| `aether-control` | policy engine, journal, action receipts, AuthZEN 1.0 PDP, entitlement gates | open |
| `saas-core` | plan, entitlement, quota and Stripe-event primitives (the **model**, not the prices) | open |
| `proof-registry` | artifact / attestation registry | open |
| `scripts/aether_policy_gate.py`, `examples/` | CI gate, fixtures, COAZ-MCP guard | open |
| `aether-core`, `aether-relay`, `aether-transfer`, `aether-stream`, `aether-edge` | the frozen L4 transport and its bindings | open, **frozen** |
| `infra/` | deployment templates (compose, k8s) | open |

## 2. What is closed

Not the code — the things a repository cannot give away:

| Closed | Why |
|---|---|
| The **hosted service** | an operated, guaranteed deployment: on-call, SLA, upgrades, data residency |
| **Pricing and commercial documents** (`docs/business`, `docs/legal`) | the numbers are a decision, not an artifact |
| The **operator web app / cabinet** (`frontend/`) | the operator surface, not the format |
| **Customer data** and tenant content | never in a repository, never in a shared environment |
| **Signing keys, credentials, secrets** | issued per deployment; see `SECURITY.md` |

A competitor can read `saas-core` and build a billing system. What they cannot copy is the operated
service, the customer relationships, and the price you set.

## 3. Boundary rules

1. **The core cannot be weakened.** Any wrapper may add policy on top of the core, but must not change
   the cryptography, the canonical form or the protocol rules.
2. **The specification is always open.** The wire format and the receipt semantics live in `spec/`,
   available to every implementation.
3. **The format is never paywalled.** Reading, writing, implementing and verifying a receipt is free,
   forever, with no registration — including for a competitor.
4. **One direction of dependency.** The closed service depends on the open core; the open core never
   depends on a closed component. (The billing *primitives* in `saas-core` are open, so this holds.)
5. **Build isolation.** The open workspace builds and tests standalone: `cargo test --workspace` runs on
   the public code alone. The hosted deployment is assembled from it, not required by it.

## 4. Why this works commercially

- **Standard:** an open core buys trust, trust buys a network effect, and the network effect buys a
  share of the standard.
- **Money:** people pay for an operated service (guarantees, priority, compliance, retention) and for
  the price list, not for the code they can already read.
- **Neutrality:** the rules are open, not under NDA. A competitor implementing the same profile is
  distribution, not a loss.

## 5. What this file is not

It is not a claim that "everything is open": the service, the prices, the operator app and customer
data are closed, and this section names them. It is not a licence: the licence is
[`LICENSE`](../LICENSE) (Apache-2.0). If this file and the repository disagree, the repository is
right — fix this file.
