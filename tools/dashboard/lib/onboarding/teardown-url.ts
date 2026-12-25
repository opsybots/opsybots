// SPDX-License-Identifier: Apache-2.0
import type { ProbeState } from "./verify";

/** Deep-link to the CloudFormation console, stacks list filtered to this stack.
 *  CloudFormation has no one-click *delete* URL; this lands the user one click from Delete. */
export function buildTeardownConsoleUrl(region: string, stackName: string): string {
  return (
    `https://${region}.console.aws.amazon.com/cloudformation/home` +
    `?region=${region}#/stacks?filteringText=${encodeURIComponent(stackName)}`
  );
}

/** Copy-paste CLI fallback for deleting the stack with the customer's own creds. */
export function buildDeleteStackCli(region: string, stackName: string): string {
  return `aws cloudformation delete-stack --stack-name ${stackName} --region ${region}`;
}

export type TeardownOutcome = "torn_down" | "still_present";

/** Interpret a verify-probe result during teardown: an unassumable reader role
 *  (its stack was deleted) means torn down; anything else means agents remain. */
export function teardownOutcome(state: ProbeState): TeardownOutcome {
  return state === "awaiting_stack" ? "torn_down" : "still_present";
}
