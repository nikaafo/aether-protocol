# Regulatory Crosswalk — AI Act / NIST / ISO / IEEE

> Status: working document · 2026-11 · not legal advice
> Purpose: give buyers and auditors a mapping from regulation to the fields Aether produces.

## 1. EU AI Act

| Requirement | Article | Aether artifact |
|---|---|---|
| Automatically generated logs over the lifetime | Art. 12 | `journal[]` with agent, attempt, status, reason; immutable append |
| Human oversight | Art. 14 | `verdict=escalate`, human decision with identity and timestamp |
| Log retention (at least 6 months for deployers) | Art. 19 | retention per tier (12/24 months, custom/WORM) |
| Deployer obligations, monitoring | Art. 26 | incidents module, channel health, recovery events |
| Transparency for certain systems | Art. 50 | journal records the model/agent and action basis |
| Record-keeping for high-risk | Annex III | policy version + rule + evidence references per action |

## 2. NIST AI RMF

| Function | Aether evidence |
|---|---|
| GOVERN | policy owner, version, approvals, change log |
| MAP | action catalogue, effect classes, workflows |
| MEASURE | false-positive rate, blocked/escalated counts, prevented exposure |
| MANAGE | human queue, incident records, recovery drill reports |

## 3. ISO/IEC 42001 (AI management system)

| Clause area | Aether evidence |
|---|---|
| Context and leadership | policy ownership and approval records |
| Risk assessment | effect classes, hard caps, escalation thresholds |
| Operational control | pre-execution decisions, journal, incidents |
| Performance evaluation | KPIs, false positives, recovery time |
| Improvement | policy version history and change rationale |

## 4. IEEE 7009 (fail-safe design)

| Principle | Implementation |
|---|---|
| Fail-safe defaults | deny for irreversible when no rule matches |
| Human override | escalate + human decision recorded |
| Traceability | journal + proof |
| Hazard analysis | effect class + cap per action |

## 5. How to use this in sales

1. Ask which obligation the buyer is accountable for (Art. 12, 14 or 19).
2. Show the exact field in the action receipt that satisfies it.
3. Export a redacted bundle and verify it together.
4. Never say “compliant”; say “produces the evidence required by”.

Related: [standards strategy](strategy.md) · [action receipt](../../spec/action-receipt-v1.0.md)
