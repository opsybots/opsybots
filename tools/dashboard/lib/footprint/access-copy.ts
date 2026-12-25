// SPDX-License-Identifier: Apache-2.0
/**
 * Plain-English claim per principal: the top layer above the grouped actions and the verbatim
 * policy, both of which are generated and cannot go stale. This layer is hand-written, so
 * access-copy.test.ts gates it bidirectionally against TEMPLATE_ROLES.
 */
export interface AccessClaim {
  /** What this principal can do. One sentence. */
  claim: string;
  /** What it deliberately cannot do. One sentence. */
  limit: string;
}

const SCANNER_LIMIT =
  "It is read-only against everything it scans. Beyond its own log, its only write is the findings it produces, into the bucket this stack created in your account.";

export const ACCESS_COPY: Record<string, AccessClaim> = {
  ConnectAccountRole: {
    claim:
      "Reads your findings from the findings bucket, writes your suppression choices and weekly reports back to it, and calls Bedrock in your account so the weekly brief is generated on this account's own credentials. To show their status it lists every Lambda function and every EventBridge rule in the account, because AWS does not let those list calls be scoped to a name prefix, though the follow up read of a function's details is scoped to your OpsyBots prefix.",
    limit:
      "It cannot change, create or delete anything the agents scan. Its only writes are your own suppressions and reports, inside the bucket this stack created.",
  },
  ManagerRole: {
    claim:
      "Runs an agent on demand and pauses, resumes or retunes an agent's schedule, which is what the Run now and Schedule controls use.",
    limit:
      "It names the ten agent functions explicitly rather than matching a wildcard, so it cannot invoke any other function in your account, and it can reach no infrastructure or data.",
  },
  CostWatchdogRole: {
    claim:
      "Reads compute, storage, network and billing metadata (EC2, RDS, ECS, Lambda, S3, load balancers, CloudFront, WAF, Transfer, Amplify, DMS, Directory Service, QuickSight, Global Accelerator and ACM Private CA), CloudWatch metrics, Cost Explorer and Compute Optimizer recommendations, then calls Bedrock to review what it found.",
    limit: SCANNER_LIMIT,
  },
  IamAuditorRole: {
    claim:
      "Reads your identity configuration: IAM users, roles, policies and credential reports, Organizations structure, and Access Analyzer findings. It also simulates policy evaluation against your real policies and reads service last accessed data, then calls Bedrock to review what it found.",
    limit: SCANNER_LIMIT,
  },
  SecurityScannerRole: {
    claim:
      "Reads security posture and configuration: CloudTrail, Config, GuardDuty, Access Analyzer, and the settings of EC2, ECR, RDS, S3, Lambda, your load balancers, and your KMS keys, including their rotation status and key policies, then calls Bedrock to review what it found.",
    limit: SCANNER_LIMIT,
  },
  DriftWatcherRole: {
    claim:
      "Reads the Resource Groups Tagging inventory to list which resources exist, and keeps its own rolling snapshot in the findings bucket so it can diff one run against the last.",
    limit:
      "It is read-only against everything it scans, and it is the one agent that never calls a model: its comparison is entirely deterministic. Beyond its own log, its only writes are its snapshot and its findings, inside the bucket this stack created.",
  },
  ReliabilityScannerRole: {
    claim:
      "Reads resilience configuration: Auto Scaling groups, CloudFormation stacks, DynamoDB, EC2, ElastiCache, EFS, load balancers, Lambda, RDS, S3 bucket versioning and SQS, then calls Bedrock to review what it found.",
    limit: SCANNER_LIMIT,
  },
  ThreatScannerRole: {
    claim:
      "Reads the findings your managed detectors have already produced, from GuardDuty, Inspector and Security Hub, then calls Bedrock to review and prioritize them.",
    limit:
      "It reads detector findings only. It does not enable, configure or suppress anything in those services, and beyond its own log its only write is its own findings into the bucket this stack created.",
  },
  PerformanceScannerRole: {
    claim:
      "Reads performance signals: CloudWatch metrics and Compute Optimizer recommendations alongside API Gateway, Auto Scaling, Application Auto Scaling, CloudFront, DynamoDB, EC2, ECS, Lambda, RDS, S3 and SQS configuration, then calls Bedrock to review what it found.",
    limit:
      "It is read-only against everything it scans. Its API Gateway read is limited to your REST APIs, their stages and their methods, so it cannot read API key values. A method's definition can also hold fixed header values and mapping templates, and it keeps none of it. Beyond its own log, its only write is the findings it produces, into the bucket this stack created in your account.",
  },
  CommitmentScannerRole: {
    claim:
      "Reads your purchasing posture: Cost Explorer usage, Savings Plans, and RDS reserved instances, then calls Bedrock to review your commitment coverage.",
    limit:
      "It is read-only, and it can neither buy nor modify a Savings Plan or Reserved Instance. Beyond its own log, its only write is its findings into the bucket this stack created.",
  },
  SunsetScannerRole: {
    claim:
      "Reads what is approaching end of support: EC2, Lambda runtimes, EKS, ElastiCache, OpenSearch, MSK and RDS engine versions, plus your AWS Health events, then calls Bedrock to review what it found.",
    limit: SCANNER_LIMIT,
  },
  QuantumScannerRole: {
    claim:
      "Reads how your account negotiates and stores cryptography: the TLS security policies of load balancers, API Gateway, Transfer Family, OpenSearch and Cognito domains, VPN and database key exchange settings, KMS key specs, ACM certificates and Private CA certificate authorities, CloudFront distributions, Signer profiles and IoT domain configurations. It can also read your account's CloudTrail management-event history, the last 90 days, in each region it scans, and samples the most recent day of it. It then calls Bedrock to review what it found.",
    limit:
      "It is read-only against everything it scans. Its API Gateway read is limited to the API and domain listings, so it cannot read API key values. Of the VPN settings it reads, which also carry tunnel pre-shared keys, it keeps only the key exchange fields, and its CloudTrail read returns whole events, request parameters and source IP addresses included, of which it keeps only the calling principal, the SDK family and the key exchange. Beyond its own log, its only writes are its findings and its cryptographic inventory, inside the bucket this stack created.",
  },
  EmptyBucketRole: {
    claim:
      "Deletes every object version in the findings bucket, and nothing else. It exists so that deleting the stack leaves nothing behind in your account rather than stranding a bucket you have to empty by hand.",
    limit:
      "It is scoped to the findings bucket this stack created. It is also the reason the manager role names the ten agent functions explicitly instead of matching your prefix: a wildcard invoke grant would have reached this function too.",
  },
  FirstRunKickoffRole: {
    claim:
      "Invokes each agent you enabled exactly once when the stack is created, so your first findings arrive in minutes rather than waiting for the first scheduled run.",
    limit:
      "It can invoke the agent functions and write its own log, and do nothing else. It runs at stack creation and is not on any schedule.",
  },
};
