# SPDX-License-Identifier: BUSL-1.1
terraform {
  required_version = ">= 1.6"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.70"
    }
  }
}

locals {
  bucket_arn = "arn:aws:s3:::${var.resource_prefix}-agent-findings"
}

data "aws_iam_policy_document" "trust" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = [var.hub_principal_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "sts:ExternalId"
      values   = [var.external_id]
    }
  }
}

data "aws_iam_policy_document" "reader" {
  statement {
    sid       = "ListFindingsBucket"
    effect    = "Allow"
    actions   = ["s3:ListBucket"]
    resources = [local.bucket_arn]
  }

  statement {
    sid       = "ReadFindings"
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["${local.bucket_arn}/*"]
  }

  # Narrow write: only the per-agent suppressions config file.
  statement {
    sid       = "WriteSuppressions"
    effect    = "Allow"
    actions   = ["s3:PutObject"]
    resources = ["${local.bucket_arn}/_config/*/suppressions.json"]
  }

  statement {
    sid       = "FindingsKms"
    effect    = "Allow"
    actions   = ["kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey", "kms:DescribeKey"]
    resources = [var.findings_kms_key_arn]
  }

  # Agent-status overlay. List* APIs do not support resource-level scoping, so
  # they require "*"; the resource-scopeable reads are pinned to the prefix.
  statement {
    sid       = "ListLambdaFunctions"
    effect    = "Allow"
    actions   = ["lambda:ListFunctions"]
    resources = ["*"]
  }

  statement {
    sid       = "GetAgentLambda"
    effect    = "Allow"
    actions   = ["lambda:GetFunction"]
    resources = ["arn:aws:lambda:*:*:function:${var.resource_prefix}-*"]
  }

  statement {
    sid       = "ListEventRules"
    effect    = "Allow"
    actions   = ["events:ListRules"]
    resources = ["*"]
  }
}

resource "aws_iam_role" "reader" {
  name               = var.role_name
  description        = "Read-only role assumed by the Opsybots dashboard to view findings in this account."
  assume_role_policy = data.aws_iam_policy_document.trust.json
}

resource "aws_iam_role_policy" "reader" {
  name   = "opsybots-dashboard-reader"
  role   = aws_iam_role.reader.id
  policy = data.aws_iam_policy_document.reader.json
}
