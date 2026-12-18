# Security and Compliance Roadmap

> Status: working document · 2026-11 · not legal advice
> Rule: never claim a certification before the report exists. One false claim closes the
> enterprise pipeline permanently.

## 1. What buyers ask for, in order

| Ask | When it appears | Our answer now |
|---|---|---|
| Security questionnaire | first Team deal | pre-filled package + architecture |
| Pen test report | first Business deal | third-party test, refreshed yearly |
| SOC 2 Type I | first $50k+ deal | roadmap with date |
| SOC 2 Type II | $150k+ / regulated | after 3–6 month observation |
| ISO 27001 | EU enterprise, public sector | after SOC 2 |
| HIPAA BAA | healthcare | only with a dedicated environment |

## 2. Roadmap and cost

| Stage | Duration | Cost (range) | Prerequisite |
|---|---|---|---|
| Security package (policies, data flow, IR, DPA, subprocessors) | 2–4 weeks | $0–2k | product architecture stable |
| Pen test | 2–3 weeks | $3–8k | staging environment |
| **SOC 2 Type I** | 3–4 months | $10–20k | Vanta/Drata + auditor |
| **SOC 2 Type II** | +3–6 months observation | $15–35k total | 3–5 paying customers |
| ISO 27001 | 6–9 months | $20–40k | SOC 2 + ISMS owner |
| HIPAA-ready environment | 3–6 months | $15–30k | dedicated tenant, BAA |

Effort: ~0.2 FTE ongoing for compliance once tooling is in place.

## 3. Compensating controls before SOC 2

- Self-host / BYOC deployment; control plane in the customer VPC.
- Ciphertext-only relay buffer; no plaintext action payloads at rest.
- Customer-managed keys; per-tenant encryption.
- Read-only connectors by default; write scopes require explicit approval.
- No retention by default; retention is opt-in per tier.
- SSO, audit log, least-privilege API keys, rotation.
- Incident response runbook and a named security contact.

## 4. Data handling commitments

| Topic | Commitment |
|---|---|
| Training on customer data | Never |
| Subprocessors | Published list, 30-day notice of changes |
| Data residency | US/EU regions; on-prem option |
| Deletion | On request, within 30 days; certificates available |
| Retention | Per tier; WORM/legal hold for Enterprise |
| Breach notification | 72 hours |

## 5. Trust center

Publish: security posture, subprocessors, DPA, pen-test summary, status page, SOC 2 status
(“in progress” only when the audit is actually booked), vulnerability disclosure policy.

## 6. Claims discipline

| Do say | Do not say |
|---|---|
| “Designed to produce audit-grade evidence” | “AI Act compliant” |
| “SOC 2 Type I in progress, report under NDA when issued” | “SOC 2 certified” |
| “Encrypted in transit and at rest” | “Unhackable” |
| “Self-hostable in your VPC” | “Your data never leaves your network” (unless true) |

## 7. Security review playbook (for the call)

1. Architecture diagram + data flow (one page).
2. Where data lives, who can access it, how keys are managed.
3. What we log, what we do not log, retention defaults.
4. Incident response: detection, notification, postmortem.
5. Evidence: pen test, SOC 2 status, DPA, subprocessors.
6. Compensating controls if a certificate is missing.

Related: pricing · cabinet spec
