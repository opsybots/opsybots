// SPDX-License-Identifier: Apache-2.0
import { ONBOARDING_AGENTS } from "@/lib/onboarding/agents";
import { expectedRoleArn } from "@/lib/onboarding/launch-url";
import type { StackManagedInput } from "@/lib/tenancy/accounts-repo";

/**
 * The Install custom resource's `ThisAccount` property: the dashboard stack's own account, whose
 * agents the nested agents stack creates. Absent when "Scan this account" is no.
 */
export interface ThisAccount {
  /** The nested agents stack's ARN. */
  stackId: string;
  resourcePrefix: string;
  externalId: string;
  regions: string[];
  /** The agents the stack deploys, in onboarding order. */
  agentIds: string[];
}

function nonEmpty(v: unknown): string | null {
  return typeof v === "string" && v.trim() !== "" ? v : null;
}

/** null when the key is absent, "invalid" when it is present and malformed. */
export function parseThisAccount(props: Record<string, unknown>): ThisAccount | null | "invalid" {
  const raw = props.ThisAccount;
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== "object" || Array.isArray(raw)) return "invalid";
  const o = raw as Record<string, unknown>;
  const stackId = nonEmpty(o.StackId);
  const resourcePrefix = nonEmpty(o.ResourcePrefix);
  const externalId = nonEmpty(o.ExternalId);
  const regionsRaw = o.Regions;
  const agents = o.Agents;
  if (!stackId || !resourcePrefix || !externalId) return "invalid";
  if (typeof regionsRaw !== "string") return "invalid";
  if (typeof agents !== "object" || agents === null || Array.isArray(agents)) return "invalid";
  const regions = regionsRaw
    .split(",")
    .map((r) => r.trim())
    .filter((r) => r !== "");
  if (regions.length === 0) return "invalid";
  const choices = agents as Record<string, unknown>;
  const agentIds = ONBOARDING_AGENTS.filter((a) => choices[a.cfnParam] === "yes").map((a) => a.id);
  return { stackId, resourcePrefix, externalId, regions, agentIds };
}

/** The name segment of `arn:aws:cloudformation:<region>:<account>:stack/<name>/<uuid>`. */
export function stackNameOf(stackArn: string): string {
  return stackArn.split("/")[1] ?? "";
}

/** The ARN's fifth colon-separated field. */
export function accountOfStackArn(stackArn: string): string {
  return stackArn.split(":")[4] ?? "";
}

export function registrationFor(
  t: ThisAccount,
  ctx: { region: string; dashboardStackId: string },
): StackManagedInput {
  const accountId = accountOfStackArn(ctx.dashboardStackId);
  return {
    accountId,
    stackName: stackNameOf(t.stackId),
    label: "This account",
    roleArn: expectedRoleArn(accountId, t.resourcePrefix),
    externalId: t.externalId,
    region: ctx.region,
    resourcePrefix: t.resourcePrefix,
    enabledAgents: t.agentIds,
    managedByStack: ctx.dashboardStackId,
  };
}
