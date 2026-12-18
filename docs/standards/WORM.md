# WORM evidence storage

Status: implemented for `proof-registry` (S3 backend behind `--features s3`) ·
2026-11

## Two backends

| Backend | Selector | Guarantee |
|---|---|---|
| Local disk | `PLATFORM_WORM_DIR` | Create-once + read-only file. Dev/demo only: root can rewrite it. |
| S3 Object Lock | `PLATFORM_WORM_BUCKET` | Bucket default **COMPLIANCE** retention; the app writes with `PutMode::Create` and has no delete permission. |

A bucket configured in a binary built without `--features s3` is a startup
error, not a silent fallback to disk.

## Production rules (enforced by `proof-registry/src/main.rs`)

1. `PLATFORM_ENV=production` requires `PLATFORM_WORM_BUCKET`.
   `PLATFORM_ALLOW_LOCAL_WORM=1` is the explicit, auditable escape hatch for a
   single-tenant install that cannot use S3.
2. `PLATFORM_WORM_BUCKET` set without `--features s3` → exit.
3. `PLATFORM_IDENTITY_URL` must be HTTPS in production.

## Write path

`proof-registry` writes `proofs/<proof_id>.json` (prefix configurable via
`PLATFORM_WORM_PREFIX`) after the artifact row is inserted:

- local: `create_dir_all`, refuse if the path exists, write, `chmod` read-only;
- S3: `put_opts(..., PutMode::Create)`; an existing key returns
  `Error::AlreadyExists`, which the registry reports as
  `WORM object already exists`.

The key is validated: no empty key, no leading `/`, no `..`, no `\`.

## Retention

Retention is a **bucket default** set by `infra/terraform/s3-evidence`
(`COMPLIANCE`, 7 years by default). Per-object retention would require
`x-amz-object-lock-*` headers, which `object_store` does not expose; the bucket
default is therefore the guarantee. Raising retention on a bucket is possible;
shortening it is not.

## What WORM does not solve

- A compromised AWS root can replace a bucket policy. Use an SCP, CloudTrail
  data events and ideally a separate account (see the Terraform README).
- Local WORM is not evidence-grade. It exists so `cargo test` and demos do not
  require AWS.
- Raw non-receipt imports are intentionally **not** in the evidence bucket:
  they must be deletable by the customer's retention policy. Use the separate
  imports bucket.

## Verification

```bash
cargo test -p proof-registry --lib                 # local create-once/traversal
cargo check -p proof-registry --features s3       # S3 backend compiles
```

Live smoke: `infra/terraform/s3-evidence/README.md` (object lock config,
overwrite/delete must fail).
