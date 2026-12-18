variable "bucket_name" {
  description = "Globally unique name of the immutable evidence bucket."
  type        = string
}

variable "region" {
  description = "AWS region for both buckets."
  type        = string
  default     = "us-east-1"
}

variable "retention_days" {
  description = "Default COMPLIANCE retention for every evidence object. Cannot be shortened after apply."
  type        = number
  default     = 2555 # 7 years

  validation {
    condition     = var.retention_days >= 1
    error_message = "retention_days must be at least 1."
  }
}

variable "kms_key_arn" {
  description = "Optional KMS key. Empty uses SSE-S3 (AES256)."
  type        = string
  default     = null
}

variable "create_imports_bucket" {
  description = "Create a second, deletable bucket for DeductionDesk raw imports."
  type        = bool
  default     = true
}

variable "imports_bucket_name" {
  description = "Name of the deletable imports bucket. Defaults to <bucket_name>-imports."
  type        = string
  default     = null
}

variable "imports_expiration_days" {
  description = "Lifecycle expiration for raw imports (they must be deletable)."
  type        = number
  default     = 365
}

variable "create_app_policy" {
  description = "Create an IAM policy that allows put/get/list but never delete."
  type        = bool
  default     = true
}

variable "tags" {
  description = "Tags applied to every resource."
  type        = map(string)
  default     = {}
}
