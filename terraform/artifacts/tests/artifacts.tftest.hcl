# terraform/artifacts/tests/artifacts.tftest.hcl
#
# Assertions on the six public artifact buckets' policies, lifecycle and event notifications
# (customer-edition release engineering spec 4.5). Runs offline with mocked providers, and applies
# against the mocks so every computed ARN has a value:
#
#   cd terraform/artifacts
#   TF_DATA_DIR=.terraform/test terraform init -backend=false -input=false
#   env -u AWS_PROFILE -u AWS_ACCESS_KEY_ID -u AWS_SECRET_ACCESS_KEY -u AWS_SESSION_TOKEN \
#     AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true \
#     TF_DATA_DIR=.terraform/test terraform test

mock_provider "aws" {
  alias = "use1"
}

mock_provider "aws" {
  alias = "usw2"
}

mock_provider "aws" {
  alias = "euw1"
}

mock_provider "aws" {
  alias = "euc1"
}

mock_provider "aws" {
  alias = "apse2"
}

mock_provider "aws" {
  alias = "apne1"
}

variables {
  admin_role_arn_pattern = "arn:aws:iam::111122223333:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_AdministratorAccess_*"
}

run "every_bucket_reads_publicly_and_lets_only_the_admin_delete" {
  command = apply

  assert {
    condition = alltrue([for k, arn in local.bucket_arns :
      one([for s in jsondecode(local.bucket_policies[k]).Statement : s if s.Sid == "PublicReadArtifacts"]).Action == "s3:GetObject"
      && one([for s in jsondecode(local.bucket_policies[k]).Statement : s if s.Sid == "PublicReadArtifacts"]).Resource == "${arn}/*"
    ])
    error_message = "The public may read objects and do nothing else."
  }
  assert {
    condition = alltrue([for k, arn in local.bucket_arns :
      one([for s in jsondecode(local.bucket_policies[k]).Statement : s if s.Sid == "PublicReadArtifacts"]).Principal == "*"
      && !contains(keys(one([for s in jsondecode(local.bucket_policies[k]).Statement : s if s.Sid == "PublicReadArtifacts"])), "Condition")
    ])
    error_message = "The public read is for every principal and carries no Condition: a condition would break customers' stack launches, which fetch these objects anonymously."
  }
  assert {
    condition = alltrue([for k, arn in local.bucket_arns :
      toset(one([for s in jsondecode(local.bucket_policies[k]).Statement : s if s.Sid == "DenyDeletesExceptAdmin"]).Action) == toset(["s3:DeleteObject", "s3:DeleteObjectVersion"])
      && one([for s in jsondecode(local.bucket_policies[k]).Statement : s if s.Sid == "DenyDeletesExceptAdmin"]).Condition.ArnNotLike["aws:PrincipalArn"] == var.admin_role_arn_pattern
      && one([for s in jsondecode(local.bucket_policies[k]).Statement : s if s.Sid == "DenyDeletesExceptAdmin"]).Effect == "Deny"
    ])
    error_message = "Only the SSO admin role may delete an object or a version: a delete marker would let a conditional write replace a published artifact."
  }
  assert {
    condition = alltrue([for k, arn in local.bucket_arns :
      one([for s in jsondecode(local.bucket_policies[k]).Statement : s if s.Sid == "DenyDeletesExceptAdmin"]).Principal == "*"
      && one([for s in jsondecode(local.bucket_policies[k]).Statement : s if s.Sid == "DenyDeletesExceptAdmin"]).Resource == "${arn}/*"
      && keys(one([for s in jsondecode(local.bucket_policies[k]).Statement : s if s.Sid == "DenyDeletesExceptAdmin"]).Condition) == ["ArnNotLike"]
      && keys(one([for s in jsondecode(local.bucket_policies[k]).Statement : s if s.Sid == "DenyDeletesExceptAdmin"]).Condition.ArnNotLike) == ["aws:PrincipalArn"]
    ])
    error_message = "The delete deny applies to every caller and every object in the bucket (not a prefix, not the bucket ARN), and its only exemption is the admin principal ARN."
  }
  assert {
    condition = alltrue([for k, arn in local.bucket_arns :
      one([for s in jsondecode(local.bucket_policies[k]).Statement : s if s.Sid == "DenyNonTLS"]).Effect == "Deny"
      && one([for s in jsondecode(local.bucket_policies[k]).Statement : s if s.Sid == "DenyNonTLS"]).Principal == "*"
      && one([for s in jsondecode(local.bucket_policies[k]).Statement : s if s.Sid == "DenyNonTLS"]).Action == "s3:*"
      && length(one([for s in jsondecode(local.bucket_policies[k]).Statement : s if s.Sid == "DenyNonTLS"]).Resource) == 2
      && toset(one([for s in jsondecode(local.bucket_policies[k]).Statement : s if s.Sid == "DenyNonTLS"]).Resource) == toset([arn, "${arn}/*"])
      && one([for s in jsondecode(local.bucket_policies[k]).Statement : s if s.Sid == "DenyNonTLS"]).Condition == { Bool = { "aws:SecureTransport" = "false" } }
    ])
    error_message = "Every bucket denies every action on the bucket and its objects to any request that is not over TLS."
  }
  assert {
    condition = alltrue([for k, arn in local.bucket_arns :
      length(one([for s in jsondecode(local.bucket_policies[k]).Statement : s if s.Sid == "DenyReplicationWrites"]).Action) == 3
      && toset(one([for s in jsondecode(local.bucket_policies[k]).Statement : s if s.Sid == "DenyReplicationWrites"]).Action) == toset(["s3:ReplicateObject", "s3:ReplicateDelete", "s3:ReplicateTags"])
      && one([for s in jsondecode(local.bucket_policies[k]).Statement : s if s.Sid == "DenyReplicationWrites"]).Effect == "Deny"
      && one([for s in jsondecode(local.bucket_policies[k]).Statement : s if s.Sid == "DenyReplicationWrites"]).Principal == "*"
      && one([for s in jsondecode(local.bucket_policies[k]).Statement : s if s.Sid == "DenyReplicationWrites"]).Resource == "${arn}/*"
    ])
    error_message = "Replication writes add a current version or a delete marker without passing through the delete deny, so every bucket denies ReplicateObject, ReplicateDelete and ReplicateTags to every principal. No replication is configured on or into these buckets."
  }
  assert {
    condition     = alltrue([for k, arn in local.bucket_arns : length([for s in jsondecode(local.bucket_policies[k]).Statement : s if s.Effect == "Allow"]) == 1])
    error_message = "PublicReadArtifacts is the only Allow."
  }
  assert {
    condition = alltrue([
      aws_s3_bucket_policy.use1.policy == local.bucket_policies["use1"],
      aws_s3_bucket_policy.usw2.policy == local.bucket_policies["usw2"],
      aws_s3_bucket_policy.euw1.policy == local.bucket_policies["euw1"],
      aws_s3_bucket_policy.euc1.policy == local.bucket_policies["euc1"],
      aws_s3_bucket_policy.apse2.policy == local.bucket_policies["apse2"],
      aws_s3_bucket_policy.apne1.policy == local.bucket_policies["apne1"],
    ])
    error_message = "Every bucket carries its own region's policy."
  }
}

run "every_write_but_the_two_mutable_keys_must_be_conditional" {
  command = apply

  assert {
    condition = alltrue([for k, arn in local.bucket_arns :
      one([for s in jsondecode(local.bucket_policies[k]).Statement : s if s.Sid == "DenyUnconditionalWrites"]).Effect == "Deny"
      && one([for s in jsondecode(local.bucket_policies[k]).Statement : s if s.Sid == "DenyUnconditionalWrites"]).Principal == "*"
      && one([for s in jsondecode(local.bucket_policies[k]).Statement : s if s.Sid == "DenyUnconditionalWrites"]).Action == "s3:PutObject"
    ])
    error_message = "DenyUnconditionalWrites denies s3:PutObject to every principal."
  }
  assert {
    condition = alltrue([for k, arn in local.bucket_arns :
      toset(one([for s in jsondecode(local.bucket_policies[k]).Statement : s if s.Sid == "DenyUnconditionalWrites"]).NotResource) == toset(["${arn}/agents/latest", "${arn}/releases/index.json"])
    ])
    error_message = "Only agents/latest and releases/index.json may be written without If-None-Match."
  }
  assert {
    condition = alltrue([for k, arn in local.bucket_arns :
      one([for s in jsondecode(local.bucket_policies[k]).Statement : s if s.Sid == "DenyUnconditionalWrites"]).Condition == {
        Null = { "s3:if-none-match" = "true" }
        Bool = { "s3:ObjectCreationOperation" = "true" }
      }
    ])
    error_message = "The deny applies to object creations that carry no If-None-Match header, and its Condition is exactly those two keys: no exemption for any principal, no other header allowed to stand in for If-None-Match, no extra condition that could stop it from firing."
  }
}

run "old_versions_expire_only_for_the_mutable_keys" {
  command = apply

  assert {
    condition = alltrue([for l in [
      aws_s3_bucket_lifecycle_configuration.use1, aws_s3_bucket_lifecycle_configuration.usw2,
      aws_s3_bucket_lifecycle_configuration.euw1, aws_s3_bucket_lifecycle_configuration.euc1,
      aws_s3_bucket_lifecycle_configuration.apse2, aws_s3_bucket_lifecycle_configuration.apne1,
      ] : toset([for r in l.rule : r.filter[0].prefix if length(r.noncurrent_version_expiration) > 0]) == toset(["agents/latest", "releases/index.json"])
    ])
    error_message = "Noncurrent versions expire for agents/latest and releases/index.json, and nothing else."
  }
  assert {
    condition = alltrue([for l in [
      aws_s3_bucket_lifecycle_configuration.use1, aws_s3_bucket_lifecycle_configuration.usw2,
      aws_s3_bucket_lifecycle_configuration.euw1, aws_s3_bucket_lifecycle_configuration.euc1,
      aws_s3_bucket_lifecycle_configuration.apse2, aws_s3_bucket_lifecycle_configuration.apne1,
      ] : length([for r in l.rule : r if r.status == "Enabled" && length(r.abort_incomplete_multipart_upload) == 1 && one(r.abort_incomplete_multipart_upload).days_after_initiation == 7]) == 1
    ])
    error_message = "Every bucket aborts incomplete multipart uploads after 7 days, so abandoned parts do not accrue storage."
  }
  assert {
    condition = alltrue([for l in [
      aws_s3_bucket_lifecycle_configuration.use1, aws_s3_bucket_lifecycle_configuration.usw2,
      aws_s3_bucket_lifecycle_configuration.euw1, aws_s3_bucket_lifecycle_configuration.euc1,
      aws_s3_bucket_lifecycle_configuration.apse2, aws_s3_bucket_lifecycle_configuration.apne1,
    ] : alltrue([for r in l.rule : length(r.expiration) == 0])])
    error_message = "No rule expires a current object."
  }
}

run "every_bucket_sends_its_deletions_to_eventbridge" {
  command = apply

  assert {
    condition = alltrue([
      aws_s3_bucket_notification.use1.eventbridge, aws_s3_bucket_notification.usw2.eventbridge,
      aws_s3_bucket_notification.euw1.eventbridge, aws_s3_bucket_notification.euc1.eventbridge,
      aws_s3_bucket_notification.apse2.eventbridge, aws_s3_bucket_notification.apne1.eventbridge,
    ])
    error_message = "The release-signing alarm's deletion rule needs each bucket's Object Deleted events."
  }
}

run "admin_pattern_must_name_the_administrator_access_set" {
  command = plan

  variables {
    admin_role_arn_pattern = "arn:aws:iam::111122223333:role/*"
  }

  expect_failures = [var.admin_role_arn_pattern]
}
