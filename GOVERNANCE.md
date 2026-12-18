# Governance — Aether Protocol

## Current model (v0.1)

The project is early: it runs a **BDFL-light** model — final decisions on the spec and the core
are made by the repository maintainer. That is stated honestly rather than dressed up as a
"committee".

## What goes through an RFC

Any change touching the **wire format**, the **network economics** (contractual obligations
`SlaObligation`, reputation, pay-on-delivery) or **security** goes through an RFC:

1. An issue labelled `rfc` → problem statement, options, interoperability risks.
2. Discussion period ≥ 14 days.
3. The maintainer's decision is recorded in the issue plus an ADR in `docs/adr/`.
4. Update the spec (`spec/*.md`) → then the implementation and the interop vectors.

Everything else (bug fixes, docs, tooling, refactoring) is the ordinary PR process from
`CONTRIBUTING.md`.

## Roles

| Role | Who | Powers |
|---|---|---|
| Maintainer | repository owner | merge to main, releases, final RFC decision |
| Committers | appointed by the maintainer | review, merge non-network-critical PRs |
| Contributors | everyone | PRs and issues with a DCO sign-off |

## Changing this document

Governance itself changes through the same RFC process. As the community grows (more than 10
active committers) the model is revisited in favour of a technical committee.

## Related documents

`CONTRIBUTING.md` (PR process), `SECURITY.md` (vulnerability disclosure),
`docs/adr/` (decision archive), `docs/OPEN_CORE.md` (the open/closed boundary).
