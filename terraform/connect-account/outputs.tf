# SPDX-License-Identifier: BUSL-1.1
output "role_arn" {
  description = "The read-only role ARN for cross-account access."
  value       = aws_iam_role.reader.arn
}
