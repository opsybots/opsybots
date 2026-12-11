# SPDX-License-Identifier: BUSL-1.1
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

locals {
  state_bucket_name = "${var.resource_prefix}-terraform-state"
  lock_table_name   = "${var.resource_prefix}-terraform-locks"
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

  lifecycle {
    prevent_destroy = true
  }
}

# --- Outputs ---

output "state_bucket_name" { value = aws_s3_bucket.state.id }
output "state_bucket_arn" { value = aws_s3_bucket.state.arn }
output "lock_table_name" { value = aws_dynamodb_table.locks.id }
output "lock_table_arn" { value = aws_dynamodb_table.locks.arn }
