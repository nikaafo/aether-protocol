# Security Policy — Aether Protocol

## Supported versions

| Version | Supported |
|---|---|
| `0.1.x` crates (current) | ✅ |
| Receipt profiles: `aether-action-receipt/0.1–1.0`, `aether-usage-receipt/0.1`, `aether-verification-receipt/0.1` | ✅ (old profiles verify forever; their bytes are never rewritten) |
| < 0.1.0 | ❌ |

## Reporting a vulnerability

**Do not open a public issue.** This protocol's value is trust and contractual delivery:
an exploit here undermines the network's trust and the reputation of its nodes.

1. **Primary channel (monitored):** GitHub private vulnerability reporting —
   [Security → Advisories → New draft advisory](https://github.com/nikaafo/aether-protocol/security/advisories/new).
   That is a private thread with the maintainers. We do not publish an email address while
   there is no mailbox we actually read.
2. In the report: what you attacked (profile, endpoint, binary), the version or commit,
   reproduction steps (a failing test or script is best), an impact assessment
   (forged evidence / double execution / tenant escape / key leak / DoS), and a PoC if you have one.
3. We respond within **72 hours**; the assessment and plan follow within **7 days**.
4. Coordinated disclosure: the public release of the fix is agreed with you, and credit is
   given by default unless you prefer otherwise.

## Scope (by priority)

- **Critical:** bypassing SLA guarantees (forging an `SlaObligation` signature, replaying
  obligations), compromising the handshake or the session keys.
- **High:** panics on network input (framing/handshake), counter overflows, damage to a
  node's reputation.
- **Medium:** metadata leaks, timing side channels.
- **Control plane:** anonymous action declaration or execution, `orgId` spoofing, bypassing
  `CONTROL_AUTH_MODE` — see the threat model below.
- **Evidence artefacts:** forging a `verification-receipt` (verdict, time, or someone else's
  `packet.digest`), inflating a `usage-receipt` (`computed_cents`, `invoice`), spoofing a
  counterparty acceptance, bypassing the public `/verify/:id`.

**Out of scope:** other people's deployments of this code (report those to their operators),
social engineering and physical access, and denial of service by raw traffic volume.

## Security documents

| Document | What is inside |
| --- | --- |
| [`docs/security/threat-model.md`](docs/security/threat-model.md) | assets, 4 trust boundaries, 6 scenarios, invariants with test names, residual risks |
| [`docs/security/incident-response.md`](docs/security/incident-response.md) | one page: classification, detect → contain → rotate → notify (72 h) → postmortem |
| [`docs/security/compliance-roadmap.md`](docs/security/compliance-roadmap.md) | SOC 2 and GDPR controls, and which ones the code already covers |
| [`docs/security/soc2-type1-readiness.md`](docs/security/soc2-type1-readiness.md) | TSC map → what exists in the repository, what does not, and the order to close it. **There is no certificate** — and the document says so plainly |
| [`docs/security/pentest-scope.md`](docs/security/pentest-scope.md) | brief for three vendors: goals, out of scope, access, finding format, fix SLA |

What CI **already** checks: API-key auth and tenant scoping in `aether-control`, fail-closed
startup without auth outside loopback, CORS without `*`, per-tenant rate limiting, three receipt
verifiers against the same vectors, `gitleaks` over history, `cargo audit` and `cargo deny`,
Dependabot, CodeQL (Rust + TypeScript).

## Safe harbour

We treat security research as good faith when it does not disrupt other nodes and discloses
data only to us.
