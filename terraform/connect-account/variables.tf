# SPDX-License-Identifier: BUSL-1.1
variable "resource_prefix" {
  description = "Prefix naming the findings bucket, agent Lambdas, and EventBridge rules in THIS account (e.g. opsybots). The findings bucket is <prefix>-agent-findings."
  type        = string
}

variable "hub_principal_arn" {
  description = "ARN of the principal allowed to assume this role (e.g. an IAM user or role in a central account)."
  type        = string
}

variable "external_id" {
  description = "Shared secret the assuming principal must pass as sts:ExternalId (confused-deputy guard)."
  type        = string
}

variable "findings_kms_key_arn" {
  description = "ARN of the KMS CMK the findings bucket is encrypted with. Needed for Decrypt (reads) and Encrypt/GenerateDataKey (suppressions writes)."
  type        = string
}

variable "role_name" {
  description = "Name of the read-only role to create."
  type        = string
  default     = "opsybots-dashboard-reader"
}
