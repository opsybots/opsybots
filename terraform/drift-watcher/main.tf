# SPDX-License-Identifier: BUSL-1.1
terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.70" }
  }
  backend "s3" {
    # bucket + dynamodb_table come from -backend-config (see terraform/backend.hcl.example):
    #   terraform init -backend-config=../backend.hcl
    key     = "drift-watcher/terraform.tfstate"
    region  = "us-east-1"
    encrypt = true
  }
}

variable "aws_region" {
  type        = string
  default     = "us-east-1"
  description = "Region this agent's Lambda runs in. drift-watcher has no LLM review, so no Bedrock geography follows from it."
}

provider "aws" {
  region = var.aws_region
}

variable "image_tag" {
  type        = string
  description = "ECR image tag for the Lambda container"
  default     = "latest"
}

variable "scanned_regions" {
  type    = list(string)
  default = ["us-east-1", "us-east-2", "sa-east-1"]
}

variable "schedule_expression" {
  type        = string
  description = "Daily drift-detection schedule"
  default     = "cron(0 13 ? * * *)" # Daily 13:00 UTC = 09:00 ET
}

variable "resource_prefix" {
  type        = string
  description = "Prefix for all resource names. Set per-instance in terraform.tfvars (e.g. \"opsybots\")."
}

locals {
  findings_bucket_name = "${var.resource_prefix}-agent-findings"
}

variable "findings_kms_key_arn" {
  type        = string
  description = "ARN of the findings KMS CMK (output from shared stack)"
}

variable "slack_webhook_secret_arn" {
  type        = string
  description = "Secrets Manager ARN of the Slack webhook (output from shared stack). Empty = no Slack (dashboard-only)."
  default     = ""
}

# --- Execution role ---

variable "dev_principal_arns" {
  type        = list(string)
  default     = []
  description = "IAM principal ARNs allowed to assume this role for local dev runs (mirrors the Lambda's scoped policy); empty = Lambda-only. e.g. [\"arn:aws:iam::<account-id>:user/<your-iam-username>\"]"
}

variable "permissions_boundary_arn" {
  description = "Optional IAM permissions boundary for this agent's execution role. Typically set by whatever automation provisions the execution role, so a compromised CI session cannot create a role with unlimited permissions. Leave unset for a self-managed deployment: null means no boundary, which is the pre-existing behavior."
  type        = string
  default     = null
}

data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
  # Optional: let configured dev principals assume the role for local runs (mirrors deploy creds).
  dynamic "statement" {
    for_each = length(var.dev_principal_arns) > 0 ? [1] : []
    content {
      actions = ["sts:AssumeRole"]
      principals {
        type        = "AWS"
        identifiers = var.dev_principal_arns
      }
    }
  }
}

resource "aws_iam_role" "drift_watcher" {
  name                 = "${var.resource_prefix}-drift-watcher"
  assume_role_policy   = data.aws_iam_policy_document.trust.json
  permissions_boundary = var.permissions_boundary_arn
}

resource "aws_iam_role_policy_attachment" "basic_execution" {
  role       = aws_iam_role.drift_watcher.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

data "aws_iam_policy_document" "drift_watcher" {
  statement {
    sid       = "ReadInventory"
    effect    = "Allow"
    resources = ["*"]
    actions   = ["tag:GetResources"]
  }

  statement {
    sid       = "STSGetCaller"
    effect    = "Allow"
    actions   = ["sts:GetCallerIdentity"]
    resources = ["*"]
  }

  statement {
    sid       = "WriteFindings"
    effect    = "Allow"
    actions   = ["s3:PutObject"]  # no PutObjectAcl (#477/#491): unused, and ACLs are disabled
    resources = ["arn:aws:s3:::${local.findings_bucket_name}/agent_id=drift-watcher/*"]
  }

  statement {
    sid       = "ReadWriteSnapshot"
    effect    = "Allow"
    actions   = ["s3:GetObject", "s3:PutObject"]
    resources = ["arn:aws:s3:::${local.findings_bucket_name}/_inventory/drift-watcher/*"]
  }

  # GetObject on a not-yet-existent snapshot returns 404 NoSuchKey (-> establish baseline)
  # instead of 403 AccessDenied (-> read error / partial run) ONLY when the role can
  # ListBucket. Without this the first run can never bootstrap a baseline. ListBucket is a
  # bucket-level action, so it targets the bucket ARN; it is left unconditioned because an
  # s3:prefix condition is not evaluated for a GetObject request and so would not restore the
  # 404 behavior.
  statement {
    sid       = "ListFindingsBucket"
    effect    = "Allow"
    actions   = ["s3:ListBucket"]
    resources = ["arn:aws:s3:::${local.findings_bucket_name}"]
  }

  statement {
    sid       = "ReadSuppressions"
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::${local.findings_bucket_name}/_config/drift-watcher/*"]
  }

  statement {
    sid       = "FindingsKMS"
    effect    = "Allow"
    actions   = ["kms:GenerateDataKey", "kms:Encrypt", "kms:Decrypt", "kms:DescribeKey"]
    resources = [var.findings_kms_key_arn]
  }

  # Slack webhook secret (only when Slack is configured)
  dynamic "statement" {
    for_each = var.slack_webhook_secret_arn != "" ? [1] : []
    content {
      sid       = "SlackWebhookSecret"
      effect    = "Allow"
      actions   = ["secretsmanager:GetSecretValue"]
      resources = [var.slack_webhook_secret_arn]
    }
  }
}

resource "aws_iam_role_policy" "drift_watcher" {
  name   = "${var.resource_prefix}-drift-watcher-policy"
  role   = aws_iam_role.drift_watcher.id
  policy = data.aws_iam_policy_document.drift_watcher.json
}

# --- ECR repo ---

resource "aws_ecr_repository" "drift_watcher" {
  name                 = "${var.resource_prefix}/drift-watcher"
  image_tag_mutability = "MUTABLE"
  encryption_configuration {
    encryption_type = "AES256"
  }
  image_scanning_configuration { scan_on_push = true }
}

resource "aws_ecr_lifecycle_policy" "drift_watcher" {
  repository = aws_ecr_repository.drift_watcher.name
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

# --- Lambda ---

resource "aws_cloudwatch_log_group" "lambda" {
  name              = "/aws/lambda/${var.resource_prefix}-drift-watcher"
  retention_in_days = 30
}

resource "aws_lambda_function" "drift_watcher" {
  function_name = "${var.resource_prefix}-drift-watcher"
  role          = aws_iam_role.drift_watcher.arn
  package_type  = "Image"
  image_uri     = "${aws_ecr_repository.drift_watcher.repository_url}:${var.image_tag}"
  timeout       = 300
  memory_size   = 512

  environment {
    variables = {
      FINDINGS_BUCKET     = local.findings_bucket_name
      FINDINGS_KMS_KEY_ID = var.findings_kms_key_arn
      SLACK_SECRET_ARN    = var.slack_webhook_secret_arn
      ENVIRONMENT         = "prod"
      AWS_RETRY_MODE      = "standard"
      AWS_MAX_ATTEMPTS    = "5"
      ARTIFACT_VERSION    = var.image_tag
    }
  }

  depends_on = [aws_cloudwatch_log_group.lambda]
}

# Runs are scheduled, so Lambda's default 2 async retries turn one timeout into duplicate
# partial runs and duplicate Bedrock spend. A miss is cheaper than a duplicate: the next
# scheduled run covers it, and the dashboard flags the agent stale meanwhile (#185).
resource "aws_lambda_function_event_invoke_config" "drift_watcher" {
  function_name          = aws_lambda_function.drift_watcher.function_name
  maximum_retry_attempts = 0
}

# --- EventBridge schedule (one rule per scanned region) ---

resource "aws_cloudwatch_event_rule" "daily" {
  for_each            = toset(var.scanned_regions)
  name                = "${var.resource_prefix}-drift-watcher-${each.key}"
  description         = "Daily Drift Watcher run for ${each.key}"
  schedule_expression = var.schedule_expression
}

resource "aws_cloudwatch_event_target" "daily" {
  for_each  = aws_cloudwatch_event_rule.daily
  rule      = each.value.name
  target_id = "lambda"
  arn       = aws_lambda_function.drift_watcher.arn
  input     = jsonencode({ region = each.key })
}

resource "aws_lambda_permission" "eventbridge" {
  for_each      = aws_cloudwatch_event_rule.daily
  statement_id  = "AllowEventBridge-${each.key}"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.drift_watcher.function_name
  principal     = "events.amazonaws.com"
  source_arn    = each.value.arn
}

# --- Outputs ---

output "lambda_arn" { value = aws_lambda_function.drift_watcher.arn }
output "lambda_role_arn" { value = aws_iam_role.drift_watcher.arn }
