# ADR-001: The open-core boundary (Apache-2.0 core / optional hosted layer)

Status: accepted · Date: 2026-08-26 · Updated: 2026-11-11 · Context: `docs/OPEN_CORE.md`

> The decision is unchanged; the boundary now names the control plane instead of the transport,
> because the product moved. The original wording listed `aether-core`, `aether-gateway`,
> `aether-relay`, `aether-transfer` and `demo` as "the core". Those crates are still Apache-2.0, but
> they are frozen and are no longer what a buyer pays for.

## Decision

Published under Apache-2.0: the protocol, the **action receipt** format and its verifier —
`spec/action-receipt-v1.0.md`, the receipt engine in `aether-control`, `sdk/python`,
`sdk/typescript`, the conformance vectors, and the policy gate in `scripts/`.

Commercial, and never a dependency of the open core: the hosted control plane — policy
distribution, connectors to systems of record, evidence retention, human-in-the-loop routing,
SSO/SCIM. It is not in this repository and never becomes required to verify anything.

## Reasons

1. A protocol becomes a standard only when the rules of the game are open.
2. Evidence must be verifiable by any party: trust comes from open code and public vectors, not from
   an NDA.
3. Monetisation comes from hosted operations and convenience, not from access.

## Boundary rules

- The dependency is strictly one-way: `hosted → core`. The core never knows the hosted layer exists.
- The hosted layer may wrap public APIs but must not change the cryptography, the canonical form or
  the receipt semantics.
- The spec is always open; the wire format cannot become proprietary.
- **Never paywall the verifier.** Evidence that only the vendor can check is not evidence.

## Consequences

- CI of the open repository does not depend on closed code.
- Every core feature must make sense without the hosted layer.
- The transport crates (`aether-core`, `aether-relay`, `aether-transfer`, `aether-stream`,
  `aether-edge`) stay Apache-2.0 and frozen. They are a binding for the edge option, not the product.
