# Patent and licensing policy — the Aether action receipt

> **Status:** draft for counsel review · 2026-12-16 · **not legal advice**
> **Covenanting party:** `[Intengince entity — see docs/legal/ENTITIES.md]` (the "Maintainers")
> **Applies to:** the profile `aether-action-receipt/1.0` and later 1.x, its schema, vectors and
> the documents in `spec/` listed in [`FREEZE-POLICY.md`](FREEZE-POLICY.md) §1.

## 1. Why this document exists

A corporate implementer's counsel asks one question before a team may ship an interoperability
format: *what will it cost us to be sued for implementing this?* A permissive code licence does
not answer it, because patents are a separate right from copyright. This policy answers it, so
that the answer does not have to be negotiated privately and cannot differ between companies.

## 2. Copyright

| Artefact | Licence |
|---|---|
| The specification text, the schema and the vectors in `spec/` | **Apache-2.0** |
| Reference implementations in this repository | **Apache-2.0** |
| The certification mark and the test suite | separate; see §6 |

Apache-2.0 already carries a patent grant from contributors to users. §3 extends it beyond the
authors' own code, because most implementers never touch our code — they write their own.

## 3. Patent covenant

The Maintainers covenant that they **will not assert any patent claim they own or control, now or
acquired later, that is necessarily infringed by implementing the profile** — against any person
or entity that:

1. implements, ships, uses, sells or distributes software that reads or writes a conforming
   action receipt, or
2. distributes the specification, the schema or the vectors.

The covenant is royalty-free, worldwide, irrevocable while its conditions in §4 are met, and it
does **not** require any registration, notice, fee or membership.

It covers the **normative** parts of the profile — the members, their types, the canonicalisation
and the verifier rules. It does not cover optional extensions defined outside the profile.

## 4. Termination

The covenant terminates, for the entity that does any of the following, from the date it does so:

1. asserts a patent claim against the Maintainers, or against any implementer, over a conforming
   implementation of the profile;
2. asserts a patent claim over a product or service that implements the profile, against another
   implementer's implementation of the same profile.

Termination is specific to that entity. It does not affect any other implementer, and it does not
retroactively invalidate receipts already issued.

This is the standard defensive-termination shape used by royalty-free standards policies: the
covenant holds for everyone who does not attack the format.

## 5. Contributions

By submitting a contribution to `spec/` you agree that:

- your contribution is licensed under Apache-2.0 (§2), and
- you grant the same patent covenant of §3 over your contribution, on the same conditions.

Inbound equals outbound. No contributor agreement, copyright assignment or corporate signature is
required to contribute a specification text, a vector or a clarification.

## 6. Trademark

This policy grants **no** rights in the names "Aether" or "Aether-verified" or in any logo.
The certification mark is governed by its own published rules, and those rules are deliberately
neutral: **the mark is available to any implementation that passes the published vectors**,
whether or not its authors have any relationship with the Maintainers.

The mark is not required to implement the profile. A conforming implementation that passes the
vectors may state that it conforms, and may use the mark once it has.

## 7. Patent statement

The Maintainers state that, to the best of their knowledge as of 2026-12-16, they own or control
**no patent** necessarily infringed by implementing the normative parts of the profile. This
statement is updated whenever that changes, and any change is published in this file rather than
communicated privately.

If you believe a claim is necessarily infringed, write to the address in §9 before asserting it.
The Maintainers' preference is to design around it and publish the change, not to litigate.

## 8. What this policy is not

- It is **not** a standards-body policy. When the profile is transferred to a neutral host
  (see `FREEZE-POLICY.md` §7), that host's patent policy supersedes this one for the transferred
  documents, and this file is retained only as the historical record of the terms under which the
  profile was first published.
- It provides **no warranty** of any kind, and **no** representation that implementing the profile
  avoids any third party's rights.
- It is **not legal advice** to you. This draft is submitted for review by counsel before it is
  relied upon; until then, treat it as the authors' stated intent rather than as a concluded
  licence.

## 9. Contact

Patent and licensing questions: **`[contact address — see docs/legal/ENTITIES.md]`**.
Security matters: see `SECURITY.md`. Conduct: see `CODE_OF_CONDUCT.md`.
