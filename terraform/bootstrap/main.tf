# SPDX-License-Identifier: Apache-2.0
// One-shot bootstrap stack for Terraform remote state.
//
// This is the ONLY stack that uses local state — everyone else uses the S3 bucket created here.
// Apply once with `terraform apply` (local state); after that, just leave it alone.
//
// To migrate an existing stack to this backend:
//   1. Add the matching `backend "s3"` block to that stack's main.tf
//   2. cp terraform.tfstate terraform.tfstate.local-backup
//   3. terraform init -migrate-state
//   4. terraform plan  (should show no changes)

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.70" }
  }
}

provider "aws" {
  region = "us-east-1"
}

variable "resource_prefix" {
  type        = string
  description = "Prefix for the state infra. Set in terraform.tfvars (e.g. \"opsybots\"); must match the bucket/dynamodb_table in each stack's backend.hcl."
}

variable "state_access_log_expiration_days" {
  type        = number
  description = "Days the state bucket's S3 server access logs are kept before the lifecycle rule expires them."
  default     = 400
}

locals {
  state_bucket_name       = "${var.resource_prefix}-terraform-state"
  lock_table_name         = "${var.resource_prefix}-terraform-locks"
  access_log_bucket_name  = "${var.resource_prefix}-terraform-state-access-logs"
  state_access_log_prefix = "state/"
}

data "aws_caller_identity" "current" {}

# --- State bucket ---

resource "aws_s3_bucket" "state" {
  bucket = local.state_bucket_name

  // Defensive — Terraform should never destroy this bucket. Removing it would orphan all stack state.
  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_s3_bucket_public_access_block" "state" {
  bucket                  = aws_s3_bucket.state.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "state" {
  bucket = aws_s3_bucket.state.id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "state" {
  bucket = aws_s3_bucket.state.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "state" {
  bucket = aws_s3_bucket.state.id
  rule {
    id     = "expire-old-noncurrent-versions"
    status = "Enabled"
    filter {}
    noncurrent_version_expiration { noncurrent_days = 90 }
    abort_incomplete_multipart_upload { days_after_initiation = 7 }
  }
}

# S3 server access logging: a record of every request against the state bucket, readers included.
# State can hold secrets, so who read it matters as much as who wrote it. Server access logs rather
# than CloudTrail S3 data events: they need no trail in this stack and cost only their storage, and
# they are what the security scanner's sec-s3-no-access-logging reads. Delivery is best effort, as
# S3 documents for server access logging. Depends on the log bucket's policy so the first delivery
# is never refused.
resource "aws_s3_bucket_logging" "state" {
  bucket        = aws_s3_bucket.state.id
  target_bucket = aws_s3_bucket.access_logs.id
  target_prefix = local.state_access_log_prefix

  depends_on = [aws_s3_bucket_policy.access_logs]
}

# --- Access log bucket (the state bucket's server access logs) ---
#
# Not logged itself: a log target that logs its own requests writes a record for every record it
# receives, so the security scanner's sec-s3-no-access-logging names this bucket, and that is
# expected. Versioned because the security and reliability scanners both report an unversioned
# bucket, and so a log object cannot be silently overwritten; the lifecycle rule ages out every version.

resource "aws_s3_bucket" "access_logs" {
  bucket = local.access_log_bucket_name
}

# Pins the default. Under BucketOwnerEnforced, ACLs are off and the bucket policy below is what lets
# the logging service deliver, which is how AWS documents server access logging for a new bucket.
resource "aws_s3_bucket_ownership_controls" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "access_logs" {
  bucket                  = aws_s3_bucket.access_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id
  versioning_configuration { status = "Enabled" }
}

# SSE-S3 and not SSE-KMS: a server access log target accepts SSE-S3 as its default encryption only.
resource "aws_s3_bucket_server_side_encryption_configuration" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# Days on a versioned bucket also removes a delete marker once it is old enough, so no separate
# expired-delete-marker rule is needed.
resource "aws_s3_bucket_lifecycle_configuration" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id
  rule {
    id     = "expire-access-logs"
    status = "Enabled"
    filter {}
    expiration { days = var.state_access_log_expiration_days }
    noncurrent_version_expiration { noncurrent_days = 30 }
    abort_incomplete_multipart_upload { days_after_initiation = 7 }
  }
}

data "aws_iam_policy_document" "access_logs" {
  # AWS's documented grant for server access log delivery, scoped to this stack's state bucket and
  # this account, and to the prefix the logging configuration writes under.
  statement {
    sid       = "S3ServerAccessLogsDelivery"
    effect    = "Allow"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.access_logs.arn}/${local.state_access_log_prefix}*"]
    principals {
      type        = "Service"
      identifiers = ["logging.s3.amazonaws.com"]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = [aws_s3_bucket.state.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }

  statement {
    sid     = "DenyNonTLS"
    effect  = "Deny"
    actions = ["s3:*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    resources = [aws_s3_bucket.access_logs.arn, "${aws_s3_bucket.access_logs.arn}/*"]
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

# After the public access block: S3 can refuse two configuration writes to a new bucket at once
# (OperationAborted).
resource "aws_s3_bucket_policy" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id
  policy = data.aws_iam_policy_document.access_logs.json

  depends_on = [aws_s3_bucket_public_access_block.access_logs]
}

# --- Lock table ---

resource "aws_dynamodb_table" "locks" {
  name         = local.lock_table_name
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "LockID"

  attribute {
    name = "LockID"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }

  # prevent_destroy below stops only Terraform. Deletion protection stops every caller, the console
  # and the CLI included, and without this table no stack that locks here can plan or apply.
  deletion_protection_enabled = true

  lifecycle {
    prevent_destroy = true
  }
}

# --- Outputs ---

output "state_bucket_name" { value = aws_s3_bucket.state.id }
output "state_bucket_arn" { value = aws_s3_bucket.state.arn }
output "lock_table_name" { value = aws_dynamodb_table.locks.id }
output "lock_table_arn" { value = aws_dynamodb_table.locks.arn }
output "access_log_bucket_name" { value = aws_s3_bucket.access_logs.id }
