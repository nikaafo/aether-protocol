# Quickstart — 5 minutes

## Rust

```rust
use evidence_core::{canonical_string, digest, Signer};

let doc = serde_json::json!({"b": 2, "a": 1});
assert_eq!(canonical_string(&doc), r#"{"a":1,"b":2}"#);
let hash = digest(&doc);

let signer = Signer::from_hex_seed("demo-2026", &"11".repeat(32))?;
let signature = signer.sign_bytes(hash.as_bytes());
println!("{hash} {signature}");
```

## Python (verifier only)

```bash
python3 sdk/python/verify.py --receipt receipt.json --public-key <hex>
```

## TypeScript

```bash
node --experimental-strip-types sdk/typescript/examples/verify.ts receipt.json <public-key-hex>
```

## What to check

1. The same document in a different key order produces the same hash.
2. Changing one byte produces a different hash.
3. A signature made with one key fails against another key.
4. A receipt verifies on a machine with no network access.
