# SPDX-License-Identifier: Apache-2.0
# One public-read bucket per region. Defined six times (Terraform can't iterate providers);
# each block is identical except the provider alias + region key.
#
# A module taking a provider would collapse these to six calls, and was deliberately NOT done:
# moving aws_s3_bucket.use1 to module.use1.aws_s3_bucket.this is a state address change on
# buckets that hold published, immutable artifacts customers download at stack-launch time. The
# duplication is verbose but inert; a botched state move is not.
#
# State lives in the S3 backend (providers.tf). It ran on local state until customer-edition release
# engineering moved it, and the move is the only time a plan of this stack may be read against
# anything but the backend.
resource "aws_s3_bucket" "use1" {
  provider = aws.use1
  bucket   = "${var.artifacts_prefix}-us-east-1"
}
resource "aws_s3_bucket" "usw2" {
  provider = aws.usw2
  bucket   = "${var.artifacts_prefix}-us-west-2"
}
resource "aws_s3_bucket" "euw1" {
  provider = aws.euw1
  bucket   = "${var.artifacts_prefix}-eu-west-1"
}
resource "aws_s3_bucket" "euc1" {
  provider = aws.euc1
  bucket   = "${var.artifacts_prefix}-eu-central-1"
}
resource "aws_s3_bucket" "apse2" {
  provider = aws.apse2
  bucket   = "${var.artifacts_prefix}-ap-southeast-2"
}
resource "aws_s3_bucket" "apne1" {
  provider = aws.apne1
  bucket   = "${var.artifacts_prefix}-ap-northeast-1"
}

# Versioning (immutable history of published artifacts).
resource "aws_s3_bucket_versioning" "use1" {
  provider = aws.use1
  bucket   = aws_s3_bucket.use1.id
  versioning_configuration { status = "Enabled" }
}
resource "aws_s3_bucket_versioning" "usw2" {
  provider = aws.usw2
  bucket   = aws_s3_bucket.usw2.id
  versioning_configuration { status = "Enabled" }
}
resource "aws_s3_bucket_versioning" "euw1" {
  provider = aws.euw1
  bucket   = aws_s3_bucket.euw1.id
  versioning_configuration { status = "Enabled" }
}
resource "aws_s3_bucket_versioning" "euc1" {
  provider = aws.euc1
  bucket   = aws_s3_bucket.euc1.id
  versioning_configuration { status = "Enabled" }
}
resource "aws_s3_bucket_versioning" "apse2" {
  provider = aws.apse2
  bucket   = aws_s3_bucket.apse2.id
  versioning_configuration { status = "Enabled" }
}
resource "aws_s3_bucket_versioning" "apne1" {
  provider = aws.apne1
  bucket   = aws_s3_bucket.apne1.id
  versioning_configuration { status = "Enabled" }
}

# Allow public bucket POLICIES (we still block public ACLs).
resource "aws_s3_bucket_public_access_block" "use1" {
  provider                = aws.use1
  bucket                  = aws_s3_bucket.use1.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = false
  restrict_public_buckets = false
}
resource "aws_s3_bucket_public_access_block" "usw2" {
  provider                = aws.usw2
  bucket                  = aws_s3_bucket.usw2.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = false
  restrict_public_buckets = false
}
resource "aws_s3_bucket_public_access_block" "euw1" {
  provider                = aws.euw1
  bucket                  = aws_s3_bucket.euw1.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = false
  restrict_public_buckets = false
}
resource "aws_s3_bucket_public_access_block" "euc1" {
  provider                = aws.euc1
  bucket                  = aws_s3_bucket.euc1.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = false
  restrict_public_buckets = false
}
resource "aws_s3_bucket_public_access_block" "apse2" {
  provider                = aws.apse2
  bucket                  = aws_s3_bucket.apse2.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = false
  restrict_public_buckets = false
}
resource "aws_s3_bucket_public_access_block" "apne1" {
  provider                = aws.apne1
  bucket                  = aws_s3_bucket.apne1.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = false
  restrict_public_buckets = false
}

# The bucket policy and lifecycle, the same in every region, built once here and attached six times
# below (one resource per provider alias, as above).
locals {
  bucket_arns = {
    use1  = aws_s3_bucket.use1.arn
    usw2  = aws_s3_bucket.usw2.arn
    euw1  = aws_s3_bucket.euw1.arn
    euc1  = aws_s3_bucket.euc1.arn
    apse2 = aws_s3_bucket.apse2.arn
    apne1 = aws_s3_bucket.apne1.arn
  }

  # The two keys that change after they are written: the newest-version marker and the release
  # index. Every other key is written once (customer-edition release engineering spec 4.5). Each is
  # used below as a lifecycle PREFIX, not an exact key (S3 has no exact-key filter), so a future key
  # that begins with either would also lose its old versions after 90 days.
  mutable_keys = ["agents/latest", "releases/index.json"]

  #   PublicReadArtifacts     Public read of objects only: no listing, no writes. A missing key
  #       therefore answers 403, not 404.
  #   DenyNonTLS              TLS only.
  #   DenyDeletesExceptAdmin  If-None-Match stops an overwrite but not a delete, and on a versioned
  #       bucket a conditional write succeeds over a delete marker, so write-once holds only while
  #       nobody else can delete. The organization's release-signing SCP says the same.
  #   DenyReplicationWrites   ReplicateObject and ReplicateDelete add a current version or a delete
  #       marker without passing through the delete deny. Replication INTO these buckets is
  #       configured on some other source bucket, which the SCP's resource list does not reach, so
  #       only this statement blocks it. Replication configured ON these buckets, which would copy
  #       the artifacts out, is reserved to the admin role by the SCP (s3:PutReplicationConfiguration)
  #       and emailed by the release-signing alarm's bucket-changes rule. No replication is configured
  #       on or into these buckets, and none may be.
  #   DenyUnconditionalWrites Every object creation outside the two mutable keys must carry
  #       If-None-Match, for every principal, the admin included: an object that exists is never
  #       replaced. Added once v0.36.0 had shipped through release.yml (spec 4.5, rollout PR 5),
  #       because agents-publish wrote unconditionally. s3:ObjectCreationOperation leaves out the
  #       multipart calls that carry no conditional header (CreateMultipartUpload, UploadPart).
  bucket_policies = {
    for k, arn in local.bucket_arns : k => jsonencode({
      Version = "2012-10-17"
      Statement = [
        {
          Sid       = "PublicReadArtifacts"
          Effect    = "Allow"
          Principal = "*"
          Action    = "s3:GetObject"
          Resource  = "${arn}/*"
        },
        {
          Sid       = "DenyNonTLS"
          Effect    = "Deny"
          Principal = "*"
          Action    = "s3:*"
          Resource  = [arn, "${arn}/*"]
          Condition = { Bool = { "aws:SecureTransport" = "false" } }
        },
        {
          Sid       = "DenyDeletesExceptAdmin"
          Effect    = "Deny"
          Principal = "*"
          Action    = ["s3:DeleteObject", "s3:DeleteObjectVersion"]
          Resource  = "${arn}/*"
          Condition = { ArnNotLike = { "aws:PrincipalArn" = var.admin_role_arn_pattern } }
        },
        {
          Sid       = "DenyReplicationWrites"
          Effect    = "Deny"
          Principal = "*"
          Action    = ["s3:ReplicateObject", "s3:ReplicateDelete", "s3:ReplicateTags"]
          Resource  = "${arn}/*"
        },
        {
          Sid         = "DenyUnconditionalWrites"
          Effect      = "Deny"
          Principal   = "*"
          Action      = "s3:PutObject"
          NotResource = [for key in local.mutable_keys : "${arn}/${key}"]
          Condition = {
            Null = { "s3:if-none-match" = "true" }
            Bool = { "s3:ObjectCreationOperation" = "true" }
          }
        },
      ]
    })
  }
}

resource "aws_s3_bucket_policy" "use1" {
  provider   = aws.use1
  bucket     = aws_s3_bucket.use1.id
  policy     = local.bucket_policies["use1"]
  depends_on = [aws_s3_bucket_public_access_block.use1]
}
resource "aws_s3_bucket_policy" "usw2" {
  provider   = aws.usw2
  bucket     = aws_s3_bucket.usw2.id
  policy     = local.bucket_policies["usw2"]
  depends_on = [aws_s3_bucket_public_access_block.usw2]
}
resource "aws_s3_bucket_policy" "euw1" {
  provider   = aws.euw1
  bucket     = aws_s3_bucket.euw1.id
  policy     = local.bucket_policies["euw1"]
  depends_on = [aws_s3_bucket_public_access_block.euw1]
}
resource "aws_s3_bucket_policy" "euc1" {
  provider   = aws.euc1
  bucket     = aws_s3_bucket.euc1.id
  policy     = local.bucket_policies["euc1"]
  depends_on = [aws_s3_bucket_public_access_block.euc1]
}
resource "aws_s3_bucket_policy" "apse2" {
  provider   = aws.apse2
  bucket     = aws_s3_bucket.apse2.id
  policy     = local.bucket_policies["apse2"]
  depends_on = [aws_s3_bucket_public_access_block.apse2]
}
resource "aws_s3_bucket_policy" "apne1" {
  provider   = aws.apne1
  bucket     = aws_s3_bucket.apne1.id
  policy     = local.bucket_policies["apne1"]
  depends_on = [aws_s3_bucket_public_access_block.apne1]
}

# Old versions are expired only for the two mutable keys. Every other key is written once, so it has
# no older version to expire, and keeping the history of anything else is the point. The filters are
# prefixes (S3 has no exact-key filter): a future key beginning with agents/latest or
# releases/index.json would also lose its old versions after 90 days.
resource "aws_s3_bucket_lifecycle_configuration" "use1" {
  provider = aws.use1
  bucket   = aws_s3_bucket.use1.id
  rule {
    id     = "abort-incomplete-uploads"
    status = "Enabled"
    filter {}
    abort_incomplete_multipart_upload { days_after_initiation = 7 }
  }
  dynamic "rule" {
    for_each = local.mutable_keys
    content {
      id     = "expire-old-versions-${replace(rule.value, "/", "-")}"
      status = "Enabled"
      filter {
        prefix = rule.value
      }
      noncurrent_version_expiration { noncurrent_days = 90 }
    }
  }
}
resource "aws_s3_bucket_lifecycle_configuration" "usw2" {
  provider = aws.usw2
  bucket   = aws_s3_bucket.usw2.id
  rule {
    id     = "abort-incomplete-uploads"
    status = "Enabled"
    filter {}
    abort_incomplete_multipart_upload { days_after_initiation = 7 }
  }
  dynamic "rule" {
    for_each = local.mutable_keys
    content {
      id     = "expire-old-versions-${replace(rule.value, "/", "-")}"
      status = "Enabled"
      filter {
        prefix = rule.value
      }
      noncurrent_version_expiration { noncurrent_days = 90 }
    }
  }
}
resource "aws_s3_bucket_lifecycle_configuration" "euw1" {
  provider = aws.euw1
  bucket   = aws_s3_bucket.euw1.id
  rule {
    id     = "abort-incomplete-uploads"
    status = "Enabled"
    filter {}
    abort_incomplete_multipart_upload { days_after_initiation = 7 }
  }
  dynamic "rule" {
    for_each = local.mutable_keys
    content {
      id     = "expire-old-versions-${replace(rule.value, "/", "-")}"
      status = "Enabled"
      filter {
        prefix = rule.value
      }
      noncurrent_version_expiration { noncurrent_days = 90 }
    }
  }
}
resource "aws_s3_bucket_lifecycle_configuration" "euc1" {
  provider = aws.euc1
  bucket   = aws_s3_bucket.euc1.id
  rule {
    id     = "abort-incomplete-uploads"
    status = "Enabled"
    filter {}
    abort_incomplete_multipart_upload { days_after_initiation = 7 }
  }
  dynamic "rule" {
    for_each = local.mutable_keys
    content {
      id     = "expire-old-versions-${replace(rule.value, "/", "-")}"
      status = "Enabled"
      filter {
        prefix = rule.value
      }
      noncurrent_version_expiration { noncurrent_days = 90 }
    }
  }
}
resource "aws_s3_bucket_lifecycle_configuration" "apse2" {
  provider = aws.apse2
  bucket   = aws_s3_bucket.apse2.id
  rule {
    id     = "abort-incomplete-uploads"
    status = "Enabled"
    filter {}
    abort_incomplete_multipart_upload { days_after_initiation = 7 }
  }
  dynamic "rule" {
    for_each = local.mutable_keys
    content {
      id     = "expire-old-versions-${replace(rule.value, "/", "-")}"
      status = "Enabled"
      filter {
        prefix = rule.value
      }
      noncurrent_version_expiration { noncurrent_days = 90 }
    }
  }
}
resource "aws_s3_bucket_lifecycle_configuration" "apne1" {
  provider = aws.apne1
  bucket   = aws_s3_bucket.apne1.id
  rule {
    id     = "abort-incomplete-uploads"
    status = "Enabled"
    filter {}
    abort_incomplete_multipart_upload { days_after_initiation = 7 }
  }
  dynamic "rule" {
    for_each = local.mutable_keys
    content {
      id     = "expire-old-versions-${replace(rule.value, "/", "-")}"
      status = "Enabled"
      filter {
        prefix = rule.value
      }
      noncurrent_version_expiration { noncurrent_days = 90 }
    }
  }
}

# S3 sends each bucket's "Object Deleted" events to EventBridge, where the release-signing alarm
# (a private stack) emails every deletion made by a request.
resource "aws_s3_bucket_notification" "use1" {
  provider    = aws.use1
  bucket      = aws_s3_bucket.use1.id
  eventbridge = true
}
resource "aws_s3_bucket_notification" "usw2" {
  provider    = aws.usw2
  bucket      = aws_s3_bucket.usw2.id
  eventbridge = true
}
resource "aws_s3_bucket_notification" "euw1" {
  provider    = aws.euw1
  bucket      = aws_s3_bucket.euw1.id
  eventbridge = true
}
resource "aws_s3_bucket_notification" "euc1" {
  provider    = aws.euc1
  bucket      = aws_s3_bucket.euc1.id
  eventbridge = true
}
resource "aws_s3_bucket_notification" "apse2" {
  provider    = aws.apse2
  bucket      = aws_s3_bucket.apse2.id
  eventbridge = true
}
resource "aws_s3_bucket_notification" "apne1" {
  provider    = aws.apne1
  bucket      = aws_s3_bucket.apne1.id
  eventbridge = true
}
