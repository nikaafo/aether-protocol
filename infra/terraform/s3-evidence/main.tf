provider "aws" {
  region = var.region
}

locals {
  imports_bucket = coalesce(var.imports_bucket_name, "${var.bucket_name}-imports")
}

# ── Immutable evidence bucket ────────────────────────────────────────────────
# Object Lock can only be enabled at creation. Enabling it is one-way: never
# point this module at an existing bucket that must stay mutable.
resource "aws_s3_bucket" "evidence" {
  bucket              = var.bucket_name
  object_lock_enabled = true
  force_destroy       = false
  tags                = merge(var.tags, { purpose = "evidence-worm" })
}

resource "aws_s3_bucket_versioning" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_object_lock_configuration" "evidence" {
  bucket = aws_s3_bucket.evidence.id

  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = var.retention_days
    }
  }

  depends_on = [aws_s3_bucket_versioning.evidence]
}

resource "aws_s3_bucket_server_side_encryption_configuration" "evidence" {
  bucket = aws_s3_bucket.evidence.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = var.kms_key_arn == null ? "AES256" : "aws:kms"
      kms_master_key_id = var.kms_key_arn
    }
    bucket_key_enabled = var.kms_key_arn != null
  }
}

resource "aws_s3_bucket_public_access_block" "evidence" {
  bucket                  = aws_s3_bucket.evidence.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

# Object Lock already blocks deleting a locked version; this policy also denies
# weakening the bucket and the governance bypass. Retention extension stays
# allowed.
data "aws_iam_policy_document" "evidence" {
  statement {
    sid    = "DenyDestructiveEvidenceActions"
    effect = "Deny"
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    actions = [
      "s3:DeleteBucket",
      "s3:DeleteObject",
      "s3:DeleteObjectVersion",
      "s3:BypassGovernanceRetention",
    ]
    resources = [
      aws_s3_bucket.evidence.arn,
      "${aws_s3_bucket.evidence.arn}/*",
    ]
  }
}

resource "aws_s3_bucket_policy" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  policy = data.aws_iam_policy_document.evidence.json
}

# ── Deletable imports bucket (DeductionDesk) ─────────────────────────────────
# Raw remittances must obey the customer's retention policy, so they live in a
# separate bucket without Object Lock. The retention job may delete them.
resource "aws_s3_bucket" "imports" {
  count         = var.create_imports_bucket ? 1 : 0
  bucket        = local.imports_bucket
  force_destroy = false
  tags          = merge(var.tags, { purpose = "raw-imports" })
}

resource "aws_s3_bucket_public_access_block" "imports" {
  count                   = var.create_imports_bucket ? 1 : 0
  bucket                  = aws_s3_bucket.imports[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "imports" {
  count  = var.create_imports_bucket ? 1 : 0
  bucket = aws_s3_bucket.imports[0].id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = var.kms_key_arn == null ? "AES256" : "aws:kms"
      kms_master_key_id = var.kms_key_arn
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "imports" {
  count  = var.create_imports_bucket ? 1 : 0
  bucket = aws_s3_bucket.imports[0].id

  rule {
    id     = "expire-raw-imports"
    status = "Enabled"

    filter {}

    expiration {
      days = var.imports_expiration_days
    }
  }
}

# ── Application policy: put/get/list, never delete ───────────────────────────
data "aws_iam_policy_document" "app" {
  count = var.create_app_policy ? 1 : 0

  statement {
    sid    = "EvidenceReadWriteNoDelete"
    effect = "Allow"
    actions = [
      "s3:PutObject",
      "s3:GetObject",
      "s3:GetObjectVersion",
      "s3:GetBucketLocation",
      "s3:ListBucket",
    ]
    resources = [
      aws_s3_bucket.evidence.arn,
      "${aws_s3_bucket.evidence.arn}/*",
    ]
  }
}

resource "aws_iam_policy" "app" {
  count       = var.create_app_policy ? 1 : 0
  name        = "${var.bucket_name}-evidence-app"
  description = "Put/get evidence without delete; Object Lock enforces retention."
  policy      = data.aws_iam_policy_document.app[0].json
  tags        = var.tags
}

