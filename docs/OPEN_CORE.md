# Open-Core Model — Aether Protocol

Defines **the boundary between open and closed code**. The core is open so the format can become a
standard; the hosted services are closed so the company can make money. The decision record with the
reasoning is [ADR-001](adr/ADR-001-open-core-boundary.md).

## 1. What is open (Apache-2.0)

| Component | Purpose | Status |
|---|---|---|
| `aether-control` | policy engine, journal, action receipts, AuthZEN 1.0 PDP | open |
| `spec/action-receipt-v1.0.md` + `spec/vectors/` | the receipt format and its conformance vectors | open |
| `sdk/python`, `sdk/typescript` | receipt verifiers (and the Python SDK) | open |
| `scripts/aether_policy_gate.py` | CI/CD gate: lint, replay, receipt verification | open |
| `examples/` | policy-gate fixture, signed bundle, COAZ-MCP guard | open |
| `aether-core`, `aether-relay`, `aether-transfer`, `aether-stream`, `aether-edge` | the frozen L4 transport and its bindings | open, **frozen** |

## 2. What is closed / optional (hosted, separate repository)

| Component | Purpose |
|---|---|
| Hosted control plane | policy distribution, evidence vault, analytics, human-in-the-loop routing |
| Connectors to systems of record | Stripe, ERP, ticketing, service management |
| SSO/SCIM, retention and WORM | the operational surface regulated buyers pay for |
| Future: paid SDK extensions, private deployment | Enterprise rails |

Status: **proprietary** — a separate repository, not in this workspace, not a dependency of anything
here.

## 3. Boundary rules

1. **The core cannot be weakened.** The hosted layer may wrap the core and offer policy, but it must
   not change the cryptography, the canonical form or the protocol rules.
2. **The specification is always open.** The wire format and the receipt semantics live in `spec/`,
   available to every implementation.
3. **Only the service wrapper is closed**: hosted reliability, operator policy, audit. Not a lock on
   the customer's own data.
4. **One direction of dependency.** The hosted layer depends on the open core; the open core never
   depends on the hosted layer, or it loses neutrality.
5. **Build isolation.** The hosted layer is a standalone package with its own workspace;
   `cargo test --workspace` and the open CI never depend on it.

## 4. Why this works commercially

- **Standard:** an open core buys trust, trust buys a network effect, and the network effect buys a
  share of the standard.
- **Money:** a mature operation (guarantees, priority, compliance, retention) is what people pay for.
- **Neutrality:** the rules are open, not under NDA. A competitor can implement the same profile —
  that is distribution, not a loss.
