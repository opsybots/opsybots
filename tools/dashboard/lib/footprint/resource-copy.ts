// SPDX-License-Identifier: Apache-2.0
/**
 * What each resource IS, in one sentence, and which purpose group it belongs to.
 *
 * An explanation rather than a verdict per row: the reader role deliberately cannot read log groups,
 * invoke configs, resource policies or KMS, so about half the rows could only ever say "Cannot
 * confirm". Keyed by TYPE, so one sentence per type covers every row.
 *
 * Hand-written, so resource-copy.test.ts gates it bidirectionally against TEMPLATE_RESOURCES: a new
 * resource type with no copy fails the suite rather than rendering a blank line.
 */

export type FootprintGroupId = "storage" | "agents" | "access" | "cleanup";

/** By resource type. `{agent}` is the agent's display name, e.g. "Cost Watchdog". */
export const RESOURCE_COPY: Record<string, string> = {
  "AWS::S3::Bucket":
    "Your findings bucket. Every scan result OpsyBots produces is written here, in your own account.",
  "AWS::KMS::Key":
    "The key that encrypts everything in the findings bucket. It is created in your account and stays there.",
  "AWS::KMS::Alias":
    "A readable name for that key, so you can find it in the KMS console without knowing its id.",
  "AWS::Lambda::Function":
    "{agent} itself. It wakes on its schedule, reads your account, and writes what it found to the findings bucket.",
  "AWS::IAM::Role":
    "The identity {agent} runs as. It is read-only against everything it scans.",
  "AWS::Logs::LogGroup":
    "Where {agent}'s run logs go. They stay in your account and we hold no permission to read them.",
  "AWS::Events::Rule":
    "The schedule that wakes {agent}.",
  "AWS::Lambda::EventInvokeConfig":
    "How many times a failed {agent} run is retried before it is given up on.",
  "AWS::Lambda::Permission":
    "What lets that schedule invoke {agent}, and nothing else.",
  "AWS::SNS::Topic":
    "Where the warning goes if anyone schedules the findings key for deletion. Subscribe an email address to it to receive that warning.",
  "AWS::SNS::TopicPolicy":
    "What lets the findings key warning reach that topic, and nothing else publish to it.",
  "AWS::Lambda::CodeSigningConfig":
    "The rule that makes the functions in a current stack refuse code that OpsyBots, or a signing profile you add, did not sign. Lambda checks it each time the stack deploys code. The current template declares it; a stack from an earlier release does not have it until the stack is updated.",
};

/** By logical id, for the shared resources the type sentence cannot describe. Takes precedence. */
export const RESOURCE_COPY_BY_ID: Record<string, string> = {
  FindingsKeyDeletionRule:
    "Watches for anyone scheduling the findings key for deletion, and sends the warning while the deletion can still be cancelled.",
  ConnectAccountRole:
    "The role this dashboard assumes to reach your account. It reads your findings and your agents' status, and the only things it writes back are your own suppression choices and reports.",
  ManagerRole:
    "The role behind the Run now and Schedule controls. It can invoke and retune your agents, and reach nothing else.",
  EmptyBucketRole:
    "The identity used to empty the findings bucket, and only that bucket, if you ever delete the stack.",
  EmptyBucketFunction:
    "Empties the findings bucket when you delete the stack, so removing OpsyBots leaves nothing stranded in your account.",
  EmptyBucketLogGroup:
    "Where the bucket-emptying helper's logs go. They stay in your account and we hold no permission to read them.",
  FirstRunKickoffRole:
    "The identity used to start your agents once, at setup. It runs on no schedule.",
  FirstRunKickoffFunction:
    "Runs each agent you enabled exactly once when the stack is created, so your first findings arrive in minutes rather than waiting for the first scheduled run.",
  FirstRunKickoffLogGroup:
    "Where the first-run helper's logs go. They stay in your account and we hold no permission to read them.",
};

/** By logical id, for every resource that belongs to no agent. */
export const RESOURCE_GROUP_BY_ID: Record<string, FootprintGroupId> = {
  FindingsBucket: "storage",
  FindingsKey: "storage",
  FindingsKeyAlias: "storage",
  FindingsKeyAlertTopic: "storage",
  FindingsKeyAlertTopicPolicy: "storage",
  FindingsKeyDeletionRule: "storage",
  ConnectAccountRole: "access",
  ManagerRole: "access",
  CodeSigningConfig: "access",
  EmptyBucketRole: "cleanup",
  EmptyBucketFunction: "cleanup",
  EmptyBucketLogGroup: "cleanup",
  FirstRunKickoffRole: "cleanup",
  FirstRunKickoffFunction: "cleanup",
  FirstRunKickoffLogGroup: "cleanup",
};

/**
 * One sentence saying what this resource is for. Never a verdict.
 *
 * `agentName` is the DISPLAY name ("Guardrail Auditor"), not the id ("security-scanner"), because
 * this sentence is read by a customer who has only ever seen the display name.
 */
export function purposeFor(logicalId: string, type: string, agentName: string | null): string {
  const own = Object.hasOwn(RESOURCE_COPY_BY_ID, logicalId)
    ? RESOURCE_COPY_BY_ID[logicalId]
    : undefined;
  if (own) return own;
  // noUncheckedIndexedAccess makes this optional. The fallback is unreachable while
  // resource-copy.test.ts passes, and exists so a missing entry degrades rather than throws.
  const byType = (Object.hasOwn(RESOURCE_COPY, type) ? RESOURCE_COPY[type] : undefined) ??
    "Part of your OpsyBots deployment. Its purpose has not been described yet.";
  if (agentName !== null) return byType.split("{agent}").join(agentName);
  // "this agent" opens several of these sentences, and a substitution that ignores that renders
  // "this agent itself. It wakes on its schedule...". Reachable for a function under the prefix
  // that the template does not declare, which reconcile reports with no agent.
  const filled = byType.split("{agent}").join("this agent");
  return byType.startsWith("{agent}")
    ? `This agent${filled.slice("this agent".length)}`
    : filled;
}

/**
 * Group headings.
 *
 * These are as customer-facing as the row sentences, and they are read FIRST, so they live beside
 * them under the same copy gate rather than inline in the view.
 */
export const GROUP_HEADINGS: Record<FootprintGroupId, { title: string; blurb: string }> = {
  storage: {
    title: "Where your findings live",
    blurb:
      "One bucket in your account, the key that encrypts it, and a warning if anyone schedules that key for deletion.",
  },
  agents: {
    title: "The agents",
    blurb:
      "One function per agent, with the schedule that wakes it, the role it runs as, and the log group it writes to.",
  },
  access: {
    title: "What OpsyBots can reach",
    blurb:
      "The two roles this dashboard uses. Open one to read exactly what it grants, in plain English and as the policy itself.",
  },
  cleanup: {
    title: "Setup and teardown",
    blurb:
      "Two one-time helpers, each with the role it runs as and the log group it writes to. One starts your agents at setup; the other empties the findings bucket if you ever delete the stack.",
  },
};

/**
 * Which purpose group this row belongs under.
 *
 * The final fallback is "agents" rather than "storage": an unattributed row only arrives as a
 * function found under the OpsyBots prefix that the template does not declare, and that is
 * agent-shaped. Every resource the TEMPLATE declares with no agent is pinned explicitly in
 * RESOURCE_GROUP_BY_ID and gated by the test, so this never guesses for a declared row.
 */
export function groupFor(
  logicalId: string,
  type: string,
  agentId: string | null,
): FootprintGroupId {
  const pinned = Object.hasOwn(RESOURCE_GROUP_BY_ID, logicalId)
    ? RESOURCE_GROUP_BY_ID[logicalId]
    : undefined;
  if (pinned) return pinned;
  if (agentId !== null) return "agents";
  if (type === "AWS::S3::Bucket" || type === "AWS::KMS::Key" || type === "AWS::KMS::Alias") {
    return "storage";
  }
  return "agents";
}
