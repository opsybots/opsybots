// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { and, eq, notInArray } from "drizzle-orm";
import { agentSchedules } from "./schema";
import type { TenancyDb } from "./db";
import { getDb } from "./db";

export interface DesiredSchedule {
  agentId: string;
  ruleName: string;
  scheduleExpression: string;
  enabled: boolean;
}

export function makeSchedulesRepo(deps: { db: TenancyDb }) {
  const { db } = deps;
  return {
    /** Insert or update the desired state for one rule (idempotent on tenant+account+rule). */
    async upsert(
      tenantId: string,
      accountId: string,
      agentId: string,
      ruleName: string,
      desired: { scheduleExpression: string; enabled: boolean },
    ): Promise<void> {
      await db
        .insert(agentSchedules)
        .values({
          tenantId,
          accountId,
          agentId,
          ruleName,
          scheduleExpression: desired.scheduleExpression,
          enabled: desired.enabled,
        })
        .onConflictDoUpdate({
          target: [agentSchedules.tenantId, agentSchedules.accountId, agentSchedules.ruleName],
          set: { scheduleExpression: desired.scheduleExpression, enabled: desired.enabled },
        });
    },

    /** All desired rows for an account. Empty ⇒ "never customized" ⇒ reconcile leaves it alone. */
    async listForAccount(tenantId: string, accountId: string): Promise<DesiredSchedule[]> {
      const rows = await db
        .select()
        .from(agentSchedules)
        .where(and(eq(agentSchedules.tenantId, tenantId), eq(agentSchedules.accountId, accountId)));
      return rows.map((r) => ({
        agentId: r.agentId,
        ruleName: r.ruleName,
        scheduleExpression: r.scheduleExpression,
        enabled: r.enabled,
      }));
    },

    async deleteForAccount(tenantId: string, accountId: string): Promise<void> {
      await db
        .delete(agentSchedules)
        .where(and(eq(agentSchedules.tenantId, tenantId), eq(agentSchedules.accountId, accountId)));
    },

    /** Drop desired rows for agents no longer deployed (post-reconfigure cleanup). */
    async deleteForAgentsNotIn(
      tenantId: string,
      accountId: string,
      keepAgentIds: string[],
    ): Promise<void> {
      const base = and(
        eq(agentSchedules.tenantId, tenantId),
        eq(agentSchedules.accountId, accountId),
      );
      if (keepAgentIds.length === 0) {
        await db.delete(agentSchedules).where(base);
        return;
      }
      await db.delete(agentSchedules).where(and(base, notInArray(agentSchedules.agentId, keepAgentIds)));
    },
  };
}

export type SchedulesRepo = ReturnType<typeof makeSchedulesRepo>;

export function getSchedulesRepo(): SchedulesRepo {
  return makeSchedulesRepo({ db: getDb() });
}
