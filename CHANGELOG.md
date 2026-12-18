# Changelog

All notable changes to this project are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/), SemVer.

Earlier entries were written while the repository carried a different product (an L4 transport
and, briefly, invoice reconciliation) plus several unrelated product trees. Those are summarised
below; the code they describe is frozen or archived.

## [Unreleased]

### Added — Action Control (the current product)

- **Positioning:** one product — the decision and evidence layer for consequential actions.
  The initiator is an AI agent, a no-code automation or an approved human. Formula:
  *Learn from history. Decide before. Prove after.* Canon: `docs/POSITIONING.md`.
- **No-code guard:** `POST /v1/guard` and `/v1/guard/:id/execute` return a five-field response
  (`actionId`, `verdict`, `rule`, `policyVersion`, `receiptUrl`) for one HTTP step in
  Zapier / Make / n8n. Tests: `aether-control/tests/guard.rs`.
- **Browser OIDC login:** `/v1/auth/oidc/config|start|callback` plus `/v1/auth/me`
  (authorization code + PKCE S256, one-time state and nonce). The cabinet `/login` offers
  "Sign in with SSO" and completes `?token=`.
- **OIDC in the core:** an `id_token` validated against the IdP JWKS (RS256/ES256) maps to a
  named user; roles come from a claim.
- **Connector:** a generic webhook fires only on a real execution — deny, duplicate and shadow
  make zero calls — and the request carries an `x-aether-signature` HMAC. Example:
  `examples/stripe-connector/` (idempotency key = action id, action allow-list).
- **Retention:** a daily sweep purges actions, journal, receipts and usage events by plan
  window, with legal hold and a separate 12-month audit window
  (`aether-control/src/retention.rs`, migration `0006_retention.sql`).
- **`policy_synth` v0** (`scripts/policy_synth.py`): drafts a policy from the customer's own
  history — auto-approve limit, cap, duplicate rule, model allow-list — and emits
  `candidate.policy.json` (always `shadow`) plus `report.md`. An authoring aid only: the decision
  engine never reads history, it reads the published rule version.
- **Public verification:** `GET /verify/:id` resolves the organisation from `CONTROL_PUBLIC_ORG`
  (single tenant) or expects `POST /v1/receipts/verify` in multi-tenant deployments; the cabinet
  has a `/verify/[id]` page.
- **AuthZEN 1.0 PDP:** `/access/v1/evaluation`, `/evaluations`,
  `/.well-known/authzen-configuration`.

### Changed

- Invoice reconciliation was removed from the product; that code lives in the private archive.
- One source of truth for retention (`docs/RETENTION.md`): Free 30 days, Pilot 90, Annual 365,
  Enterprise by order; audit 12 months; backups 35 days.
- Repository split: the product tree only — no other products, no `archive/`, no `creative/`.
- The landing, the cabinet and the pitch deck describe one product with one paid number.

### Fixed

- `receipt_vectors` no longer feeds the frozen `1.0` vectors to the v0.x model.

## [0.1.0] - 2026-09-08

The first agreed Aether Protocol release (v0.2 core, v0.1.0 numbering).

### Added

- Governance pack: `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, `GOVERNANCE.md`,
  ADR-001, ADR-003.
- Hard CI gates: full workspace tests, `rustfmt` check, `clippy -D warnings`, spec XML lint.
- Hardening CI (`hardening.yml`): cargo-audit and cargo-deny, a `--locked --all-features`
  reproducible build, property tests, a nightly fuzz smoke.
- Realtime streams (v0.2): a partial-order, deadline-based transport class; frame types
  `StreamRealtimeOpen` (0x0A) and `StreamCancel` (0x0B); extension types `PathTelemetry` (0x06)
  and `LatencyBudget` (0x09); bounded out-of-order reassembly with deadline expiry (anti-HOL),
  cancel tokens and priority.
- Path telemetry make-before-break (v0.2): `Connection` sends `PathTelemetry` on routine pings and
  applies signal-based path updates before the current path degrades.
- CoS/SLA canonical versioning (v0.2): `SlaObligation` carries `canon`, `delivery_class` and
  `budget_ms` in the signed payload; legacy v0.1 payloads stay byte-identical.
- Latency budget enforcement (v0.2): stale segments are dropped, and a stream is auto-cancelled
  when the violation ratio exceeds 10% (anti-bufferbloat).
- Interop vector V8: a deterministic PQC hybrid handshake (ML-KEM-768 from seed + X25519 + HKDF
  domain separation).
- `aether-stream`: a realtime LLM-streaming SDK plus the `aether-streamd` daemon
  (`StreamingProfile`, `StreamPipeline`, telemetry snapshots). See `docs/STREAMING.md`.
- An OpenAI-compatible streaming `/chat/completions` client for `aether-stream`, with CI-safe mock
  tests and benchmark harnesses.

## [0.1.0] - 2026-08-26

### Added

- `aether-core`: the L4 transport — framing (16-byte header), X25519 + AES-256-GCM handshake,
  multiplexed streams, multipath, congestion control, erasure coding, discovery, and a
  self-sovereign Ed25519 identity.
- `aether-transfer`: `SlaObligation` lifecycle (Ed25519-signed), a client, integration tests.
- `aether-relay`: the operator daemon with a reputation engine (proof of delivery, live channel
  quality).
- `aether-gateway`: an L4 proxy from Aether to TCP.
- `aether-sdk`: identity vault and rotation, reputation/SLA helpers, monitoring helpers.
- Specs v0.1: reliability, transfer and the main protocol spec, plus IETF Internet-Draft XML.
- Interop vectors V1-V4 (framing, extension chains, erasure), deterministic.
- About 176 tests across the workspace.

[Unreleased]: https://github.com/nikaafo/aether/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/nikaafo/aether/releases/tag/v0.1.0
