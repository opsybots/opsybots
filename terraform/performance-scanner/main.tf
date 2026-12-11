# SPDX-License-Identifier: BUSL-1.1
terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.70" }
  }
  backend "s3" {
    # bucket + dynamodb_table come from -backend-config (see terraform/backend.hcl.example):
    #   terraform init -backend-config=../backend.hcl
    key     = "performance-scanner/terraform.tfstate"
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

variable "full_schedule_expression" {
  type        = string
  description = "Weekly performance scan schedule"
  default     = "cron(0 15 ? * MON *)" # Mondays 15:00 UTC = 11:00 ET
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
  description = "Org being scanned, woven into agent LLM prompts via env ORG_CONTEXT (drives compliance-severity reasoning)."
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
  description = "IAM principal ARNs allowed to assume this role for local dev runs; empty = Lambda-only."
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

resource "aws_iam_role" "performance_scanner" {
  name                 = "${var.resource_prefix}-performance-scanner"
  assume_role_policy   = data.aws_iam_policy_document.trust.json
  permissions_boundary = var.permissions_boundary_arn
}

resource "aws_iam_role_policy_attachment" "basic_execution" {
  role       = aws_iam_role.performance_scanner.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

data "aws_iam_policy_document" "performance_scanner" {
  # Read-only performance surface: Describe*/List*/Get* + CloudWatch metric reads only.
  # (This block used to say bucket-level s3:ListBucket was unnecessary because
  #  suppressions.load treated AccessDenied as NoSuchKey and failed open. #200 changed that:
  #  a 403 is now a real error, so the grant IS required and lives in ListFindingsBucket
  #  below. Found live when v0.15.0 shipped and left this agent run_status=partial.)
  # Scoped to exactly the actions the 10 scanners call today. The v2 ALB-caching check will add
  # elasticloadbalancing:DescribeLoadBalancers when it ships.
  statement {
    sid       = "ReadPerformance"
    effect    = "Allow"
    resources = ["*"]
    actions = [
      "cloudwatch:GetMetricStatistics",
      "rds:DescribeDBInstances",
      "dynamodb:ListTables",
      "dynamodb:DescribeTable",
      "application-autoscaling:DescribeScalableTargets",
      "lambda:ListFunctions",
      "ec2:DescribeInstances",
      "ec2:DescribeInstanceCreditSpecifications",
      "sqs:ListQueues",
      # RedrivePolicy is the only reliable way to tell a dead-letter queue from a backed-up
      # one, and a DLQ holds its backlog by design.
      "sqs:GetQueueAttributes",
      "ecs:ListClusters",
      "ecs:ListServices",
      # schedulingStrategy, which says whether a service is DAEMON and therefore cannot use
      # Service Auto Scaling at all, is only on DescribeServices.
      "ecs:DescribeServices",
      "autoscaling:DescribeAutoScalingGroups",
      "autoscaling:DescribePolicies",
      # Scheduled scaling adds capacity without any scaling policy, so a schedule-only group
      # read as having no headroom.
      "autoscaling:DescribeScheduledActions",
      "cloudfront:ListDistributions",
      "apigateway:GET",
      "s3:ListAllMyBuckets",
      "s3:GetBucketWebsite",
      # --- Compute Optimizer prerequisites ---------------------------------------------
      # Every Get*Recommendations call resolves the underlying resource on the caller's
      # behalf, so each one needs that resource's own describe/list permission and fails
      # with AccessDenied naming the UNDERLYING action, not the compute-optimizer one.
      # This set is the non-compute-optimizer half of the AWS-managed
      # ComputeOptimizerReadOnlyAccess policy, minus organizations:* (that backs
      # GetEnrollmentStatusesForOrganization and cross-account rollups; this agent is
      # single-account). Keep it in step with that policy, and note the failure mode: the
      # run still completes as "partial", so a gap surfaces only in the per-scanner error.
      # tools/manifest/check_agents.py asserts this set is complete for every agent that
      # grants compute-optimizer, precisely because fixing these one symptom at a time
      # took three rounds. ec2:DescribeInstances, ecs:ListClusters/ListServices,
      # autoscaling:DescribeAutoScalingGroups and rds:DescribeDBInstances above are part
      # of the same set and were already present.
      "ec2:DescribeVolumes",
      "autoscaling:DescribeAutoScalingInstances",
      "lambda:ListProvisionedConcurrencyConfigs",
      "rds:DescribeDBClusters",
      "cloudwatch:GetMetricData",
      "compute-optimizer:GetEnrollmentStatus",
      "compute-optimizer:GetEC2InstanceRecommendations",
      "compute-optimizer:GetAutoScalingGroupRecommendations",
      "compute-optimizer:GetEBSVolumeRecommendations",
      "compute-optimizer:GetLambdaFunctionRecommendations",
      "compute-optimizer:GetECSServiceRecommendations",
      "compute-optimizer:GetRDSDatabaseRecommendations",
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
    resources = ["arn:aws:s3:::${local.findings_bucket_name}/agent_id=performance-scanner/*"]
  }

  statement {
    sid       = "ReadSuppressions"
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::${local.findings_bucket_name}/_config/performance-scanner/*"]
  }

  # GetObject on a not-yet-existent key returns 404 NoSuchKey instead of 403 AccessDenied
  # ONLY when the role can ListBucket. Suppressions treat a 403 as a real error (#200), so
  # without this a missing suppressions file reads as a permissions failure. ListBucket is a
  # bucket-level action, so it targets the bucket ARN; it is left unconditioned because an
  # s3:prefix condition is not evaluated for a GetObject request and so would not restore
  # the 404 behavior.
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

resource "aws_iam_role_policy" "performance_scanner" {
  name   = "${var.resource_prefix}-performance-scanner-policy"
  role   = aws_iam_role.performance_scanner.id
  policy = data.aws_iam_policy_document.performance_scanner.json
}

# --- ECR repo ---

resource "aws_ecr_repository" "performance_scanner" {
  name                 = "${var.resource_prefix}/performance-scanner"
  image_tag_mutability = "MUTABLE"
  encryption_configuration {
    encryption_type = "AES256"
  }
  image_scanning_configuration { scan_on_push = true }
}

resource "aws_ecr_lifecycle_policy" "performance_scanner" {
  repository = aws_ecr_repository.performance_scanner.name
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
  name              = "/aws/lambda/${var.resource_prefix}-performance-scanner"
  retention_in_days = 30
}

resource "aws_lambda_function" "performance_scanner" {
  function_name = "${var.resource_prefix}-performance-scanner"
  role          = aws_iam_role.performance_scanner.arn
  package_type  = "Image"
  image_uri     = "${aws_ecr_repository.performance_scanner.repository_url}:${var.image_tag}"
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
resource "aws_lambda_function_event_invoke_config" "performance_scanner" {
  function_name          = aws_lambda_function.performance_scanner.function_name
  maximum_retry_attempts = 0
}

# --- EventBridge weekly schedule (one rule per region) ---

resource "aws_cloudwatch_event_rule" "full_weekly" {
  for_each            = toset(var.scanned_regions)
  name                = "${var.resource_prefix}-performance-scanner-${each.key}"
  description         = "Weekly Performance Scanner pass for ${each.key}"
  schedule_expression = var.full_schedule_expression
}

resource "aws_cloudwatch_event_target" "full_weekly" {
  for_each  = aws_cloudwatch_event_rule.full_weekly
  rule      = each.value.name
  target_id = "lambda"
  arn       = aws_lambda_function.performance_scanner.arn
  input     = jsonencode({ region = each.key })
}

resource "aws_lambda_permission" "full_weekly" {
  for_each      = aws_cloudwatch_event_rule.full_weekly
  statement_id  = "AllowEventBridge-${each.key}"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.performance_scanner.function_name
  principal     = "events.amazonaws.com"
  source_arn    = each.value.arn
}

# --- Outputs ---

output "lambda_arn" { value = aws_lambda_function.performance_scanner.arn }
output "lambda_role_arn" { value = aws_iam_role.performance_scanner.arn }
output "ecr_repository_url" { value = aws_ecr_repository.performance_scanner.repository_url }
output "schedule_arns" { value = { for k, r in aws_cloudwatch_event_rule.full_weekly : k => r.arn } }
