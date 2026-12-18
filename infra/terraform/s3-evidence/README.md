# S3 evidence module — Object Lock (COMPLIANCE)

Creates two buckets:

| Bucket | Object Lock | Purpose |
|---|---|---|
| `<bucket_name>` | **COMPLIANCE**, default `retention_days` | Proof artifacts. Every new object is immutable for the retention period; the app can put/get but never delete. |
| `<bucket_name>-imports` (optional) | none | Raw DeductionDesk imports. They must obey the customer's retention policy, so they stay deletable and expire by lifecycle. |

## Usage

```hcl
module "evidence" {
  source = "./s3-evidence"

  bucket_name    = "acme-aether-evidence"
  region         = "eu-central-1"
  retention_days = 2555 # 7 years
  # kms_key_arn  = "arn:aws:kms:..."
  tags = { env = "prod", owner = "platform" }
}
```

Then configure the registry:

```dotenv
PLATFORM_WORM_BUCKET=acme-aether-evidence
PLATFORM_WORM_REGION=eu-central-1
PLATFORM_WORM_PREFIX=proofs
# Optional for S3-compatible endpoints (MinIO/R2):
# PLATFORM_WORM_ENDPOINT=https://s3.example.com
# PLATFORM_WORM_ACCESS_KEY=...
# PLATFORM_WORM_SECRET_KEY=...
```

## One-way switch

Object Lock **can only be enabled when the bucket is created**. Applying this
module to an existing mutable bucket either fails or locks it permanently.
Use a dedicated evidence bucket; do not reuse a bucket that holds anything you
may need to delete.

`retention_days` cannot be shortened after apply. Raising it is possible;
lowering it is not a supported operation.

## What the application guarantees

- `WormStore::put` uses S3 `PutMode::Create` (`If-None-Match: *`), so a second
  write to the same key fails with `AlreadyExists`.
- The IAM policy created by this module has **no** `s3:DeleteObject`,
  `s3:DeleteObjectVersion`, or `s3:BypassGovernanceRetention`.
- The bucket policy additionally denies deleting the bucket, deleting objects
  and bypassing governance. Retention may be **raised** (COMPLIANCE cannot be
  shortened); the policy does not block `PutBucketObjectLockConfiguration`.
- The registry refuses to start in `PLATFORM_ENV=production` without
  `PLATFORM_WORM_BUCKET` unless `PLATFORM_ALLOW_LOCAL_WORM=1` is set explicitly.

## Verify after apply

```bash
aws s3api get-object-lock-configuration --bucket "$BUCKET"
# Expected: ObjectLockEnabled=Enabled, Mode=COMPLIANCE, Days=N

KEY="_smoke/$(date +%s).json"
aws s3api put-object --bucket "$BUCKET" --key "$KEY" --body /dev/null
aws s3api put-object --bucket "$BUCKET" --key "$KEY" --body /dev/null   # must fail
aws s3api delete-object --bucket "$BUCKET" --key "$KEY"                 # must fail
aws s3api get-object-retention --bucket "$BUCKET" --key "$KEY" \
  --version-id "$(aws s3api head-object --bucket "$BUCKET" --key "$KEY" --query VersionId --output text)"
```

Run the smoke test against a staging bucket: the `_smoke` object is locked for
the full retention period and cannot be removed early.

## Root can still change the bucket policy

COMPLIANCE prevents deleting locked object versions, but an account root can
replace the bucket policy or delete the bucket policy. For a real audit, add:

- an SCP that denies `s3:PutBucketPolicy` / `s3:DeleteBucketPolicy` for the
  evidence bucket,
- CloudTrail data events on the bucket,
- a separate AWS account for evidence.
