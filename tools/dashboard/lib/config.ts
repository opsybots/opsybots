// SPDX-License-Identifier: Apache-2.0
// Must match the agents stack's ResourcePrefix. Determines the
// Lambda / EventBridge names the dashboard discovers (`<prefix>-<agent>`) and the
// default findings bucket (`<prefix>-agent-findings`).
const resourcePrefix = process.env.OPSYBOTS_RESOURCE_PREFIX ?? "opsybots";

export const config = {
  resourcePrefix,
  bucket: process.env.OPSYBOTS_FINDINGS_BUCKET ?? `${resourcePrefix}-agent-findings`,
  region: process.env.AWS_REGION ?? "us-east-1",
  profile: process.env.AWS_PROFILE,
} as const;
