# Quickstart — five minutes to a receipt you can verify offline

Two calls, one primitive:

```
POST /v1/actions               -> allow | deny | escalate + rule + policyVersion
POST /v1/actions/:id/execute   -> exactly once; the idempotency key is burned
verification                   -> offline: canonical JSON -> SHA-256 (-> Ed25519)
```

## 0. Run the control plane

```bash
cargo run --bin aether-control
# listens on 127.0.0.1:8081, in-memory store, auth=none (loopback only)
```

Optional: `CONTROL_RECEIPT_SIGNING_KEY=<64 hex>` makes receipts Ed25519-signed and
publishes the public key at `/.well-known/jwks.json`. Without it the receipt still
carries a digest, and the verifier still checks it.

## 1. Ask, execute once, prove

```bash
./examples/quickstart/ask.sh
```

What it prints, in order:

1. `verdict: allow | status: approved` — the decision, the rule text and the policy version.
2. `status: executed | receipt: rcpt_…` — the action ran once, a digest was produced.
3. `HTTP 409` — executing the same action again is refused; the key is burned.
4. `HTTP 200, same action act-… in status executed` — asking again with the same key is a **replay** of the recorded decision, not a second execution.
5. `receipt verifies` — the receipt checked offline, with no key and no network.

Same flow in a client:

```bash
python3 examples/quickstart/python_client.py
node examples/quickstart/node_client.mjs      # Node 18+
```

## 2. Verify a signed receipt

```bash
./examples/sample-receipt/verify.sh
```

One signed receipt verifies; the tampered copy must fail. No network call is made.

## What is deliberately missing here

There is no model in the decision path. The verdict is a deterministic function
of the request and the published policy version, which is what makes the receipt
reproducible: the same input and the same `policyVersion` produce the same bytes.

Thresholds, caps and the model allow-list are written by the process owner — a
draft can be derived once from your own history (`examples/policy-synth/`), but
the decision path never reads history.
