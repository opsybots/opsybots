# SPDX-License-Identifier: BUSL-1.1
terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.70" }
  }
  backend "s3" {
    # bucket + dynamodb_table come from -backend-config (see terraform/backend.hcl.example):
    #   terraform init -backend-config=../backend.hcl
    key     = "security-scanner/terraform.tfstate"
    region  = "us-east-1"
    encrypt = true
  }
}

variable "aws_region" {
  type        = string
  default     = "us-east-1"
  description = "Region this agent's Lambda runs in. Also selects the Bedrock geography its LLM review runs in, so changing it moves where findings are processed."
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
  description = "EventBridge schedule expression"
  # DAILY, where every other agent is weekly, and that difference is the whole remaining
  # asymmetry of this agent (#359). It replaced a daily 10-check tier plus a weekly 17-check
  # one; a full pass is ~55s and ~$0.03 per region, so running the full plan daily costs about
  # $2/month (measured at 17 checks; the plan is 18 since #386 added a GuardDuty feature-coverage
  # check) and removes a schedule that could not be explained to a customer.
  default = "cron(0 13 ? * * *)" # Daily 13:00 UTC = 09:00 ET
}

variable "resource_prefix" {
  type        = string
  description = "Prefix for all resource names. Set per-instance in terraform.tfvars (e.g. \"opsybots\")."
}

locals {
  findings_bucket_name = "${var.resource_prefix}-agent-findings"
}

variable "org_context" {
  type        = string
  description = "Org being scanned, woven into agent LLM prompts via env ORG_CONTEXT (drives compliance-severity reasoning). Override per deployment, e.g. \"Acme Health — a HIPAA-regulated platform\"."
  default     = "an organization running on AWS"
}

variable "model_tier" {
  type        = string
  default     = "balanced"
  description = "Which Bedrock model reviews findings. Only \"balanced\" (Claude Sonnet 4.6) is offered: the economy tier was measured against the golden set on 2026-08-30 and did not hold the severity bands. inference.py still knows the tier, so `MODEL_TIER=economy make golden` can re-evaluate a future cheap model."
  validation {
    condition     = contains(["balanced"], var.model_tier)
    error_message = "model_tier must be \"balanced\"; the economy tier failed the golden severity gate."
  }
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

data "aws_caller_identity" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id

  # Geo-profile invocation. In-region is not available for these models, and `global.` routes
  # worldwide, so the geography is what bounds where a customer's findings can go.
  # ca-central-1 is deliberately absent: its only geo is `us`, which leaves Canada.
  region_to_geo = {
    "us-east-1"      = "us", "us-east-2" = "us", "us-west-1" = "us", "us-west-2" = "us",
    "eu-west-1"      = "eu", "eu-west-2" = "eu", "eu-west-3" = "eu", "eu-central-1" = "eu",
    "eu-central-2"   = "eu", "eu-north-1" = "eu", "eu-south-1" = "eu", "eu-south-2" = "eu",
    "ap-southeast-2" = "au", "ap-southeast-4" = "au", "ap-southeast-6" = "au",
    "ap-northeast-1" = "jp", "ap-northeast-3" = "jp",
  }
  # Bracket, not lookup(): a region absent from the map must abort the plan, not warn. Mirrors
  # UnsupportedRegionError in opsybots_agents/inference.py, which raises for the same reason.
  geo = local.region_to_geo[var.aws_region]

  # The profile ARNs are pinned to this account and Region, so this role cannot invoke another
  # geography's profile. That pinning is what makes the wildcard Region on the foundation-model
  # ARNs safe: the profile decides routing, and only these two profiles are reachable.
  bedrock_profile_arns = [
    "arn:aws:bedrock:${var.aws_region}:${local.account_id}:inference-profile/${local.geo}.anthropic.claude-sonnet-4-6",
    "arn:aws:bedrock:${var.aws_region}:${local.account_id}:inference-profile/${local.geo}.anthropic.claude-haiku-4-5-20251001-v1:0",
  ]
  bedrock_models_arns = [
    "arn:aws:bedrock:*::foundation-model/anthropic.claude-sonnet-4-6",
    "arn:aws:bedrock:*::foundation-model/anthropic.claude-haiku-4-5-20251001-v1:0",
  ]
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

resource "aws_iam_role" "security_scanner" {
  name                 = "${var.resource_prefix}-security-scanner"
  assume_role_policy   = data.aws_iam_policy_document.trust.json
  permissions_boundary = var.permissions_boundary_arn
}

resource "aws_iam_role_policy_attachment" "basic_execution" {
  role       = aws_iam_role.security_scanner.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

data "aws_iam_policy_document" "security_scanner" {
  # Read-only across the security/posture surface
  statement {
    sid       = "ReadDetection"
    effect    = "Allow"
    resources = ["*"]
    actions = [
      "cloudtrail:DescribeTrails",
      "cloudtrail:GetTrailStatus",
      "cloudtrail:GetEventSelectors",
      "cloudtrail:ListTrails",
      "guardduty:List*",
      "guardduty:Get*",
      "config:Describe*",
      "config:Get*",
      "config:List*",
      "access-analyzer:List*",
      "access-analyzer:Get*",
    ]
  }

  statement {
    sid       = "ReadInfra"
    effect    = "Allow"
    resources = ["*"]
    actions = [
      "ec2:Describe*",
      "rds:Describe*",
      "rds:ListTagsForResource",
      "elasticloadbalancing:Describe*",
      "kms:List*",
      "kms:Describe*",
      "kms:GetKeyRotationStatus",
      "kms:GetKeyPolicy",
      "ecr:Describe*",
      "ecr:List*",
      "ecr:GetRepositoryPolicy",
      # Registry-level scanning rules are what AWS now prefers over the per-repository
      # scanOnPush flag, and there is no ecr:Get* wildcard here on purpose (see the
      # lambda:GetFunction* note below for why this list is explicit).
      "ecr:GetRegistryScanningConfiguration",
      # NOT lambda:GetFunction* (#475/#491). It returns Environment.Variables in plaintext
      # for EVERY function in the account. Nothing calls it. Mirrors the customer template.
      "lambda:List*",
      "s3:GetBucket*",
      # NOT s3:ListBucket (#476/#491): object-KEY enumeration across every bucket. The
      # scanners only call list_buckets, which is ListAllMyBuckets below.
      "s3:ListAllMyBuckets",
      "s3:GetEncryptionConfiguration",
      "s3:GetBucketPolicyStatus",
      "s3:GetBucketAcl",
      "s3:GetBucketVersioning",
      "s3:GetBucketLogging",
      "tag:GetResources",
    ]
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
    resources = ["arn:aws:s3:::${local.findings_bucket_name}/agent_id=security-scanner/*"]
  }

  statement {
    sid       = "ReadSuppressions"
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::${local.findings_bucket_name}/_config/security-scanner/*"]
  }

  # Bucket-level LIST so S3 answers 404 rather than 403 for an absent suppressions key, and
  # suppressions treat a 403 as a real error (#200). This used to be satisfied incidentally by a
  # wildcard s3:ListBucket in the scan statement; removing that (#476/#491) made the dependency
  # explicit, which is where it belonged.
  statement {
    sid       = "ListFindingsBucket"
    effect    = "Allow"
    actions   = ["s3:ListBucket"]
    resources = ["arn:aws:s3:::${local.findings_bucket_name}"]
  }

  statement {
    sid       = "FindingsKMS"
    effect    = "Allow"
    actions   = ["kms:GenerateDataKey", "kms:Encrypt", "kms:Decrypt", "kms:DescribeKey"]
    resources = [var.findings_kms_key_arn]
  }

  statement {
    sid    = "BedrockInvoke"
    effect = "Allow"
    actions = [
      "bedrock:InvokeModel",
      "bedrock:InvokeModelWithResponseStream",
    ]
    resources = concat(local.bedrock_profile_arns, local.bedrock_models_arns)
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

resource "aws_iam_role_policy" "security_scanner" {
  name   = "${var.resource_prefix}-security-scanner-policy"
  role   = aws_iam_role.security_scanner.id
  policy = data.aws_iam_policy_document.security_scanner.json
}

# --- ECR repo ---

resource "aws_ecr_repository" "security_scanner" {
  name                 = "${var.resource_prefix}/security-scanner"
  image_tag_mutability = "MUTABLE"
  encryption_configuration {
    encryption_type = "AES256"
  }
  image_scanning_configuration { scan_on_push = true }
}

resource "aws_ecr_lifecycle_policy" "security_scanner" {
  repository = aws_ecr_repository.security_scanner.name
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
  name              = "/aws/lambda/${var.resource_prefix}-security-scanner"
  retention_in_days = 30
}

resource "aws_lambda_function" "security_scanner" {
  function_name = "${var.resource_prefix}-security-scanner"
  role          = aws_iam_role.security_scanner.arn
  package_type  = "Image"
  image_uri     = "${aws_ecr_repository.security_scanner.repository_url}:${var.image_tag}"
  timeout       = 600
  memory_size   = 1024

  environment {
    variables = {
      FINDINGS_BUCKET     = local.findings_bucket_name
      FINDINGS_KMS_KEY_ID = var.findings_kms_key_arn
      SLACK_SECRET_ARN    = var.slack_webhook_secret_arn
      ENVIRONMENT         = "prod"
      AWS_RETRY_MODE      = "standard"
      AWS_MAX_ATTEMPTS    = "5"
      ORG_CONTEXT         = var.org_context
      MODEL_TIER          = var.model_tier
      ARTIFACT_VERSION    = var.image_tag
    }
  }

  depends_on = [aws_cloudwatch_log_group.lambda]
}

# Runs are scheduled, so Lambda's default 2 async retries turn one timeout into duplicate
# partial runs and duplicate Bedrock spend. A miss is cheaper than a duplicate: the next
# scheduled run covers it, and the dashboard flags the agent stale meanwhile (#185).
resource "aws_lambda_function_event_invoke_config" "security_scanner" {
  function_name          = aws_lambda_function.security_scanner.function_name
  maximum_retry_attempts = 0
}

# --- EventBridge schedule ---
# ONE rule per region, invoking the one scan plan (#359). There were two, differing only by a
# `mode` in the invoke input, and the target input below carries no mode at all now: the handler
# ignores the key, so a stale rule left behind by a partial apply runs the full plan rather than
# an empty one. Renaming from `-tier1-`/`-full-` to the plain `<prefix>-<agent>-<region>` shape
# every other agent uses means an apply DESTROYS both old rules and creates these; that is the
# intended outcome, not drift to be preserved.

resource "aws_cloudwatch_event_rule" "daily" {
  for_each            = toset(var.scanned_regions)
  name                = "${var.resource_prefix}-security-scanner-${each.key}"
  description         = "Daily Guardrail Auditor run for ${each.key}"
  schedule_expression = var.schedule_expression
}

resource "aws_cloudwatch_event_target" "daily" {
  for_each  = aws_cloudwatch_event_rule.daily
  rule      = each.value.name
  target_id = "lambda"
  arn       = aws_lambda_function.security_scanner.arn
  input     = jsonencode({ region = each.key })
}

resource "aws_lambda_permission" "daily" {
  for_each      = aws_cloudwatch_event_rule.daily
  statement_id  = "AllowEventBridge-${each.key}"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.security_scanner.function_name
  principal     = "events.amazonaws.com"
  source_arn    = each.value.arn
}

# --- Outputs ---

output "lambda_arn" { value = aws_lambda_function.security_scanner.arn }
output "lambda_role_arn" { value = aws_iam_role.security_scanner.arn }
output "ecr_repository_url" { value = aws_ecr_repository.security_scanner.repository_url }
output "schedule_arns" { value = { for k, r in aws_cloudwatch_event_rule.daily : k => r.arn } }
