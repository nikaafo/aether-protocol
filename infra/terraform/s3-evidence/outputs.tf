output "evidence_bucket" {
  description = "Bucket for proof artifacts with Object Lock COMPLIANCE."
  value       = aws_s3_bucket.evidence.bucket
}

output "evidence_bucket_arn" {
  value = aws_s3_bucket.evidence.arn
}

output "object_lock_mode" {
  description = "Default retention mode applied to every new object."
  value       = "COMPLIANCE"
}

output "retention_days" {
  value = var.retention_days
}

output "imports_bucket" {
  description = "Deletable bucket for raw imports, or null when disabled."
  value       = var.create_imports_bucket ? aws_s3_bucket.imports[0].bucket : null
}

output "app_policy_arn" {
  description = "IAM policy that allows put/get/list and no delete."
  value       = var.create_app_policy ? aws_iam_policy.app[0].arn : null
}
