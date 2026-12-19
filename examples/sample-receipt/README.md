# A receipt, and a receipt that has been tampered with

Two files, one public key, one script:

| File | What it is |
|---|---|
| `receipt.json` | a signed `aether-action-receipt/1.0` — `issue_credit` of $420.00 on `order-778`, verdict `allow` under `refunds-limit-v3` |
| `tampered.json` | the same receipt with `amount_cents` changed from `42000` to `120000` after signing |
| `public_key.txt` | the Ed25519 issuer key, hex (a demo key; the seed is `00 01 02 … 1f`) |
| `verify.sh` | verifies the first, and requires the second to fail |

```bash
./examples/sample-receipt/verify.sh
```

No network call, no API key, no Aether process. The check is: canonical bytes →
SHA-256 → Ed25519 signature over the signable object.

## What this proves

That these exact bytes were signed by the holder of the private key, and that
nobody changed a field afterwards. It does not prove the credit was a good idea,
that the underlying invoice existed, or that the policy was fair — a receipt is a
record of a decision, not an opinion about it.

## Why two files

A verifier that only accepts good input has not been tested. Any implementation
that reports `valid` for `tampered.json` is broken, and every SDK in this
repository is checked against exactly this pair (`spec/conformance-v1.md`).
