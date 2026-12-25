// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { and, eq } from "drizzle-orm";
import { reportDeliveries } from "./schema";
import { getDb, type TenancyDb } from "./db";

export function makeReportDeliveriesRepo(deps: { db: TenancyDb }) {
  const { db } = deps;
  return {
    async hasDelivered(
      tenantId: string,
      accountId: string,
      snapshotDate: string,
      channel: string,
    ): Promise<boolean> {
      const [r] = await db
        .select({ id: reportDeliveries.id })
        .from(reportDeliveries)
        .where(
          and(
            eq(reportDeliveries.tenantId, tenantId),
            eq(reportDeliveries.accountId, accountId),
            eq(reportDeliveries.snapshotDate, snapshotDate),
            eq(reportDeliveries.channel, channel),
          ),
        );
      return !!r;
    },

    /**
     * Whether this week's brief has gone out on ANY channel.
     *
     * Channel-agnostic on purpose, unlike hasDelivered above: the prewarm uses this to decide it
     * can stop regenerating, and "delivered by email but not Slack" is still delivered as far as
     * that decision goes. Delivery idempotency stays per-channel and keeps using hasDelivered.
     */
    async hasAnyDelivery(
      tenantId: string,
      accountId: string,
      snapshotDate: string,
    ): Promise<boolean> {
      const [r] = await db
        .select({ id: reportDeliveries.id })
        .from(reportDeliveries)
        .where(
          and(
            eq(reportDeliveries.tenantId, tenantId),
            eq(reportDeliveries.accountId, accountId),
            eq(reportDeliveries.snapshotDate, snapshotDate),
          ),
        )
        .limit(1);
      return !!r;
    },

    /** Every ledger row of this week, on all channels. */
    async listForWeek(
      tenantId: string,
      week: string,
    ): Promise<{ accountId: string; channel: string }[]> {
      return db
        .select({ accountId: reportDeliveries.accountId, channel: reportDeliveries.channel })
        .from(reportDeliveries)
        .where(
          and(eq(reportDeliveries.tenantId, tenantId), eq(reportDeliveries.snapshotDate, week)),
        );
    },

    async recordDelivery(
      tenantId: string,
      accountId: string,
      snapshotDate: string,
      channel: string,
      recipientCount: number,
    ): Promise<void> {
      await db
        .insert(reportDeliveries)
        .values({ tenantId, accountId, snapshotDate, channel, recipientCount })
        .onConflictDoNothing({
          target: [
            reportDeliveries.tenantId,
            reportDeliveries.accountId,
            reportDeliveries.snapshotDate,
            reportDeliveries.channel,
          ],
        });
    },
  };
}

export type ReportDeliveriesRepo = ReturnType<typeof makeReportDeliveriesRepo>;

export function getReportDeliveriesRepo(): ReportDeliveriesRepo {
  return makeReportDeliveriesRepo({ db: getDb() });
}
