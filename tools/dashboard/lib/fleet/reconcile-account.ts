// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { getSchedulesRepo } from "@/lib/tenancy/schedules-repo";
import { diffSchedules } from "./reconcile";
import { applyReconcile } from "./reconcile-run";
import { listAgentSchedules, putRuleSchedule, setRuleEnabled } from "@/lib/aws/eventbridge";
import { contextForAccount } from "@/lib/multiaccount/context";
import { managerContextForAccount } from "@/lib/fleet/manager-context";
import type { Account } from "@/lib/multiaccount/registry";

/** Reconcile desired→live schedules for ONE tenant-scoped account. Returns the number of ops applied.
 *  Reads live rules with the reader role, writes with the manager role. Accounts with no desired rows
 *  are a no-op (never customized). Used by the background sweep (per active account) AND the immediate
 *  post-upgrade recheck — so neither path needs the cross-tenant listForSweep scan. */
export async function reconcileAccountSchedules(tenantId: string, account: Account): Promise<number> {
  const desired = await getSchedulesRepo().listForAccount(tenantId, account.accountId);
  if (desired.length === 0) return 0; // never customized → leave alone
  const agentIds = [...new Set(desired.map((d) => d.agentId))];
  const readCtx = contextForAccount(account);
  const live = (
    await Promise.all(agentIds.map((a) => listAgentSchedules(a, readCtx).catch(() => [])))
  ).flat();
  const ops = diffSchedules(desired, live);
  if (ops.length === 0) return 0;
  const mgr = managerContextForAccount(account);
  return applyReconcile(ops, {
    put: (rule, expr, state) => putRuleSchedule(rule, expr, state, mgr),
    enable: (rule) => setRuleEnabled(rule, true, mgr),
    disable: (rule) => setRuleEnabled(rule, false, mgr),
  });
}
