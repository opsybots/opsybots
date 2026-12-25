// SPDX-License-Identifier: Apache-2.0
import "server-only";
import {
  ListRulesCommand,
  PutRuleCommand,
  EnableRuleCommand,
  DisableRuleCommand,
} from "@aws-sdk/client-eventbridge";
import { ambientContext, type AccountContext } from "./client";
export { AwsAccessError } from "./errors";
import { AwsAccessError } from "./errors";

export interface ScheduleRule {
  name: string;
  schedule_expression?: string;
  state?: "ENABLED" | "DISABLED" | string;
  description?: string;
}

export async function listAgentSchedules(
  agent_id: string,
  ctx: AccountContext = ambientContext(),
): Promise<ScheduleRule[]> {
  if (ctx.source) return ctx.source.listAgentSchedules(agent_id);
  const prefix = `${ctx.resourcePrefix}-${agent_id}`;
  const rules: ScheduleRule[] = [];
  let token: string | undefined;
  try {
    do {
      const out = await ctx.clients.eventbridge.send(
        new ListRulesCommand({ NamePrefix: prefix, NextToken: token }),
      );
      for (const r of out.Rules ?? []) {
        if (!r.Name) continue;
        // ListRules with NamePrefix is a substring match on prefix; filter
        // strictly to rules that begin with our agent prefix to avoid spillover
        // (e.g. "<prefix>-cost-watchdog-*" should not match a rule for an
        // unrelated agent).
        if (!r.Name.startsWith(prefix)) continue;
        // Skip the KMS deletion alert rule — it's not a schedule.
        if (!r.ScheduleExpression) continue;
        rules.push({
          name: r.Name,
          schedule_expression: r.ScheduleExpression,
          state: r.State,
          description: r.Description,
        });
      }
      token = out.NextToken;
    } while (token);
  } catch (err) {
    const e = err as { name?: string; message?: string };
    throw new AwsAccessError(
      `events:rules?prefix=${prefix}`,
      e.name ?? "UnknownError",
      e.message ?? String(err),
    );
  }
  rules.sort((a, b) => a.name.localeCompare(b.name));
  return rules;
}

/** Pause/resume a schedule rule. Requires the WRITE-scoped manager context. */
export async function setRuleEnabled(
  ruleName: string,
  enabled: boolean,
  ctx: AccountContext,
): Promise<void> {
  try {
    await ctx.clients.eventbridge.send(
      enabled ? new EnableRuleCommand({ Name: ruleName }) : new DisableRuleCommand({ Name: ruleName }),
    );
  } catch (err) {
    const e = err as { name?: string; message?: string };
    throw new AwsAccessError(`events:rule/${ruleName}`, e.name ?? "UnknownError", e.message ?? String(err));
  }
}

/** Retune a schedule rule's cadence in place. PutRule replaces the rule's own attributes only —
 *  targets (incl. the security-scanner mode Input) are untouched. `state` preserves enabled/disabled.
 *  Requires the WRITE-scoped manager context. */
export async function putRuleSchedule(
  ruleName: string,
  scheduleExpression: string,
  state: "ENABLED" | "DISABLED",
  ctx: AccountContext,
): Promise<void> {
  try {
    await ctx.clients.eventbridge.send(
      new PutRuleCommand({ Name: ruleName, ScheduleExpression: scheduleExpression, State: state }),
    );
  } catch (err) {
    const e = err as { name?: string; message?: string };
    throw new AwsAccessError(`events:rule/${ruleName}`, e.name ?? "UnknownError", e.message ?? String(err));
  }
}
