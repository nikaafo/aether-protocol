# Verification receipt v0.1

Status: new profile · 2026-11 · additive, obsoletes nothing

A verification receipt records that a **counterparty checked a packet** and what
it found. It is the network asset of the product: the claim "the retailer
verified our dispute packet" becomes a signed, offline-checkable fact instead of
a sentence in a sales deck.

Schema: [`schema/verification-receipt-0.1.json`](schema/verification-receipt-0.1.json).
Vectors: `spec/vectors/verification-receipt/v0_1_accepted.json`,
`v0_1_rejected.json` (asserted by `evidence-core/tests/vectors_verification.rs`).

## 1. Envelope

```
spec, receipt_id, packet, verifier, result, verified_at, proof?, signature?
```

`spec` is `aether-verification-receipt/0.1`. The schema is closed: unknown
top-level members are invalid.

```
packet:   { profile, digest, issuer_key_id }
verifier: { counterparty_id, channel, fingerprint_sha256 }
result:   { digest_ok, signature_ok, rule_checked, verdict }
```

- `packet.digest` is the digest the counterparty verified (hex SHA-256 of the
  packet's canonical form). Binding it means a verification cannot be replayed
  against a different packet.
- `verifier.channel` is `web` (public verifier page), `api` (machine check) or
  `manual` (a person recorded the outcome).
- `verifier.fingerprint_sha256` is a hash of client-specific context (for
  example IP + user agent). The raw values are never stored: the receipt proves
  *that* a verification happened, not who the person was.
- `result.verdict` is `valid` or `invalid` and MUST agree with the checks; the
  schema encodes the valid case, the vectors encode both.

## 2. Canonical form and digest

- drop only `proof` and `signature`;
- `verified_at` is inside the digest — a verification without a time is
  meaningless;
- sorted keys, no whitespace, integers only (booleans are fine);
- digest = SHA-256 over the canonical UTF-8 bytes.

## 3. What this profile is not

- It is not a substitute for the counterparty's own signature. If the
  counterparty is willing to sign, that is stronger; this profile covers the
  common case where it clicks "verify" and nothing more.
- It does not prove *which human* verified, by design (see the fingerprint).
- It does not assert that the packet was accepted commercially — only that it
  was checked and what the check said. Acceptance is a separate record
  (`acceptance` in the control plane) because "verified" and "paid" are
  different facts.

## 4. Versioning

Never change the bytes of this profile. A new field is a new profile
(`aether-verification-receipt/0.2`); old receipts verify forever.
