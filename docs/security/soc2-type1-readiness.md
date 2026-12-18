# SOC 2 Type I — readiness pack (not a certificate)

> Status: working document · 2026-12 · owner: founders
> **We are not SOC 2 certified.** This file is what an auditor asks for before issuing a Type I
> report, mapped to what actually exists in this repository. Anything marked ❌ is a gap that must
> be closed (or explicitly excluded from scope) before the observation window starts.

## 0. What Type I actually is

A Type I report is an opinion on **the suitability of controls at a point in time**. It needs
(a) written policies, (b) proof the controls operated on the reporting date, (c) an independent
auditor (CPA firm). Cost is typically $15–40k and 6–12 weeks. Type II adds 3–12 months of evidence.

**You cannot self-certify, and a readiness pack is not a report.** What follows is the cheapest
credible path: close the gaps, run the controls for one month, then book the audit.

## 1. Trust Services Criteria → what we have

| TSC | Control | Where it lives now | Gap |
|---|---|---|---|
| **CC1** Control environment | Security ownership, policies, code of conduct | `docs/security/compliance-roadmap.md` | ❌ no signed policy set, no annual review log |
| **CC2** Communication | Internal/external commitments, incident contact | `SECURITY.md`, `docs/legal/INDEX.md` | 🟡 no employee acknowledgement records |
| **CC3** Risk assessment | Threat model, risk register, review cadence | `docs/security/threat-model.md` | ❌ no dated review |
| **CC4** Monitoring | Metrics, alerting, control monitoring | `/metrics`, `/v1/metrics/summary`, jobs sweep logs | ❌ no alert routing (who is paged) |
| **CC5** Control activities | Change management, SDLC, code review | git history, tests (220 web + 43 Rust), CI targets | ❌ no documented change-approval rule |
| **CC6** Logical access | AuthN/AuthZ, key lifecycle, least privilege | `auth.rs` (keys + sessions + MFA), `/v1/keys` list+revoke, last-owner-key guard, RLS policies | 🟡 no quarterly access review; ❌ no SCIM/deprovisioning |
| **CC7** System operations | Incident response, monitoring, backups | `docs/security/incident-response.md` | ❌ no backup restore test, no on-call rotation |
| **CC8** Change management | Tested changes, segregation of duties | tests + migrations + `DEV-QUICKSTART.md` | ❌ no release checklist with approvals |
| **CC9** Risk mitigation | Vendor management, insurance | `docs/legal/ledger/SUBPROCESSORS.md` | ❌ no vendor security reviews, no insurance |
| **A1** Availability | SLA, monitoring, capacity | `lib/legal.ts` SLA (99.9%, credits), `/metrics` | 🟡 not yet measured |
| **C1** Confidentiality | Encryption, retention, deletion | TLS in transit (`ureq` https now), `retention_days` + daily sweep | ❌ encryption at rest is provider-dependent |
| **PI1** Processing integrity | Deterministic decisions, signed evidence | `aispend.rs` (no LLM in path), `receipt.rs`, offline verify | ✅ strongest area |
| **P1–P8** Privacy | Notice, consent, rights, retention | `/legal` set, `legal_acceptance` (click-wrap with sha256 + version) | 🟡 DSR runbook missing |

## 2. Evidence to start collecting **now** (before the auditor asks)

| Evidence | How | Frequency |
|---|---|---|
| Access review | export `/v1/keys` per org, confirm each key still needed, revoke the rest | quarterly |
| Change log | `git log --since` per release + test results attached | per release |
| Incident log | even "no incidents" is a row | monthly |
| Restore drill | restore a `pg_dump` into a scratch DB, record time | quarterly |
| Dependency scan | `cargo audit`, `npm audit` output | monthly |
| Trial/retention sweep logs | already printed by the worker — ship them to a log sink | continuous |

## 3. Gap-closing order (cheapest first)

1. **Release checklist** with approval + test output (a markdown file, 1 hour).
2. **Access review runbook** + one real quarterly review performed (2 hours).
3. **Backup restore drill** + written RTO/RPO (half a day).
4. **Vendor reviews** for hosting/MoR/email (half a day).
5. **Alert routing** (who gets paged, where) — depends on ops tooling.
6. **Policies set** signed by both founders + acknowledgement log (needs a lawyer's template).
7. Book **Type I** with an auditor once 1–6 have run for a month.

## 4. What we can honestly say today

- ✅ deterministic decision path, signed evidence, offline verification by a third party
- ✅ click-wrap legal acceptance with version + SHA-256
- ✅ key lifecycle (create / list / revoke) with a last-owner guard
- ✅ retention enforced by code, deleting only what is past its window
- ❌ no certification, no pen-test report, no SOC 2 observation window
