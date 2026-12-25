# SPDX-License-Identifier: Apache-2.0
variable "artifacts_prefix" {
  description = "Bucket name prefix; buckets are <prefix>-<region>."
  type        = string
  default     = "opsybots-artifacts"
}

variable "admin_role_arn_pattern" {
  description = "ArnLike pattern for the SSO admin role, the only principal that may delete an object or an object version. Example: arn:aws:iam::111122223333:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_AdministratorAccess_*"
  type        = string

  validation {
    condition     = can(regex("^arn:aws:iam::[0-9]{12}:role/aws-reserved/sso\\.amazonaws\\.com/.*AWSReservedSSO_AdministratorAccess_", var.admin_role_arn_pattern))
    error_message = "admin_role_arn_pattern must name the AdministratorAccess permission set under the SSO role path, for example arn:aws:iam::111122223333:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_AdministratorAccess_*."
  }
}
