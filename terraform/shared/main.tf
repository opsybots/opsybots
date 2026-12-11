# SPDX-License-Identifier: BUSL-1.1
terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.70" }
  }
  backend "s3" {
    # bucket + dynamodb_table come from -backend-config (see terraform/backend.hcl.example):
    #   terraform init -backend-config=../backend.hcl
    key     = "shared/terraform.tfstate"
    region  = "us-east-1"
    encrypt = true
  }
}

provider "aws" {
  region = var.aws_region
}

variable "aws_region" {
  type    = string
  default = "us-east-1"
}

variable "resource_prefix" {
  type        = string
  description = "Prefix for all resource names. Set per-instance in terraform.tfvars (e.g. \"opsybots\")."
}

locals {
  # One knob rebrands everything: bucket + KMS alias + ECR repo + secret names all derive from it.
  findings_bucket_name = "${var.resource_prefix}-agent-findings"
}

variable "slack_webhook_url_cost_watchdog" {
  type        = string
  description = "Slack incoming webhook URL for the Cost Watchdog channel. Empty = no Slack secret (dashboard-only)."
  sensitive   = true
  default     = ""
}

variable "slack_webhook_url_iam_auditor" {
  type        = string
  description = "Slack incoming webhook URL for the IAM Auditor channel. Empty = no Slack secret (dashboard-only)."
  sensitive   = true
  default     = ""
}

variable "slack_webhook_url_security_scanner" {
  type        = string
  description = "Slack incoming webhook URL for the Guardrail Auditor channel. Empty = no Slack secret (dashboard-only)."
  sensitive   = true
  default     = ""
}

data "aws_caller_identity" "current" {}

# --- KMS key for findings ---

resource "aws_kms_key" "findings" {
  description             = "${var.resource_prefix} agent findings encryption"
  deletion_window_in_days = 30
  enable_key_rotation     = true
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "EnableRoot"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
        Action    = "kms:*"
        Resource  = "*"
      }
    ]
  })
}

resource "aws_kms_alias" "findings" {
  name          = "alias/${local.findings_bucket_name}"
  target_key_id = aws_kms_key.findings.key_id
}

# --- Findings S3 bucket ---

resource "aws_s3_bucket" "findings" {
  bucket = local.findings_bucket_name
}

resource "aws_s3_bucket_public_access_block" "findings" {
  bucket                  = aws_s3_bucket.findings.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "findings" {
  bucket = aws_s3_bucket.findings.id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "findings" {
  bucket = aws_s3_bucket.findings.id
  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.findings.arn
      sse_algorithm     = "aws:kms"
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "findings" {
  bucket = aws_s3_bucket.findings.id
  rule {
    id     = "expire-old-versions"
    status = "Enabled"
    filter {}
    noncurrent_version_expiration { noncurrent_days = 90 }
    abort_incomplete_multipart_upload { days_after_initiation = 7 }
  }
}

# --- ECR repo for agent container images ---

resource "aws_ecr_repository" "cost_watchdog" {
  name                 = "${var.resource_prefix}/cost-watchdog"
  image_tag_mutability = "MUTABLE"
  encryption_configuration {
    encryption_type = "AES256"
  }
  image_scanning_configuration { scan_on_push = true }
}

resource "aws_ecr_lifecycle_policy" "cost_watchdog" {
  repository = aws_ecr_repository.cost_watchdog.name
  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "Keep last 10 images"
      selection = {
        tagStatus   = "any"
        countType   = "imageCountMoreThan"
        countNumber = 10
      }
      action = { type = "expire" }
    }]
  })
}

# --- Slack webhooks in Secrets Manager (one per agent) ---

resource "aws_secretsmanager_secret" "slack_webhook_cost_watchdog" {
  count       = var.slack_webhook_url_cost_watchdog != "" ? 1 : 0
  name        = "${var.resource_prefix}/slack/cost-watchdog"
  description = "Slack incoming webhook for the cost-watchdog channel"
  kms_key_id  = aws_kms_key.findings.id
}

resource "aws_secretsmanager_secret_version" "slack_webhook_cost_watchdog" {
  count     = var.slack_webhook_url_cost_watchdog != "" ? 1 : 0
  secret_id = aws_secretsmanager_secret.slack_webhook_cost_watchdog[0].id
  secret_string = jsonencode({
    webhook_url = var.slack_webhook_url_cost_watchdog
  })
  // Once the URL is set, leave it in AWS. To rotate: pass a new tfvars value AND temporarily
  // remove this lifecycle block, OR run `aws secretsmanager put-secret-value` directly.
  lifecycle {
    ignore_changes = [secret_string]
  }
}

resource "aws_secretsmanager_secret" "slack_webhook_iam_auditor" {
  count       = var.slack_webhook_url_iam_auditor != "" ? 1 : 0
  name        = "${var.resource_prefix}/slack/iam-auditor"
  description = "Slack incoming webhook for the iam-auditor channel"
  kms_key_id  = aws_kms_key.findings.id
}

resource "aws_secretsmanager_secret_version" "slack_webhook_iam_auditor" {
  count     = var.slack_webhook_url_iam_auditor != "" ? 1 : 0
  secret_id = aws_secretsmanager_secret.slack_webhook_iam_auditor[0].id
  secret_string = jsonencode({
    webhook_url = var.slack_webhook_url_iam_auditor
  })
  lifecycle {
    ignore_changes = [secret_string]
  }
}

resource "aws_secretsmanager_secret" "slack_webhook_security_scanner" {
  count       = var.slack_webhook_url_security_scanner != "" ? 1 : 0
  name        = "${var.resource_prefix}/slack/security-scanner"
  description = "Slack incoming webhook for the security-scanner channel"
  kms_key_id  = aws_kms_key.findings.id
}

resource "aws_secretsmanager_secret_version" "slack_webhook_security_scanner" {
  count     = var.slack_webhook_url_security_scanner != "" ? 1 : 0
  secret_id = aws_secretsmanager_secret.slack_webhook_security_scanner[0].id
  secret_string = jsonencode({
    webhook_url = var.slack_webhook_url_security_scanner
  })
  lifecycle {
    ignore_changes = [secret_string]
  }
}

# --- Outputs ---

output "findings_bucket_name" { value = aws_s3_bucket.findings.id }
output "findings_bucket_arn" { value = aws_s3_bucket.findings.arn }
output "findings_kms_key_arn" { value = aws_kms_key.findings.arn }
output "findings_kms_key_id" { value = aws_kms_key.findings.key_id }
output "ecr_repository_url" { value = aws_ecr_repository.cost_watchdog.repository_url }
output "slack_webhook_secret_arn_cost_watchdog" {
  value = try(aws_secretsmanager_secret.slack_webhook_cost_watchdog[0].arn, "")
}
output "slack_webhook_secret_arn_iam_auditor" {
  value = try(aws_secretsmanager_secret.slack_webhook_iam_auditor[0].arn, "")
}
output "slack_webhook_secret_arn_security_scanner" {
  value = try(aws_secretsmanager_secret.slack_webhook_security_scanner[0].arn, "")
}
