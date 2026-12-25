// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { inArray, lt } from "drizzle-orm";
import { auditEvents } from "@/lib/tenancy/schema";
import { getPurgeDb, type TenancyDb } from "@/lib/tenancy/db";
import { WRITE_BATCH } from "@/lib/tenancy/dsql-limits";
import { AUDIT_PRUNE_CAP } from "./config";
import type { AuditPruneDeps } from "./prune";

/**
 * Real wiring for the audit retention prune.
 *
 * Four things here are load-bearing and each fails quietly if got wrong:
 *
 * 1. It runs on the PURGE database (getPurgeDb). audit_events is append-only through privileges
 *    (serverless Phase 1): the app role holds no DELETE on it, and the purge role holds only SELECT
 *    and DELETE on it. The same code on getDb() fails with a privilege error on DSQL, and the PGlite
 *    suite, which runs as the database owner, cannot see that.
 * 2. Each batch is ONE autocommit statement, DELETE ... WHERE id IN (SELECT id ... LIMIT n)
 *    RETURNING id, with no transaction around it: a single statement is already atomic. Aurora DSQL
 *    rejects a transaction that modifies more than 3,000 rows, so each batch deletes at most
 *    `limits.batch` rows, while the pass total is still bounded by `limits.cap` (AUDIT_PRUNE_CAP),
 *    so capHit keeps its meaning. A failed batch leaves the earlier ones committed, which is fine
 *    for a prune that resumes next pass.
 * 3. A batch that loses an optimistic-concurrency conflict (SQLSTATE 40001) is not retried here
 *    (spec finding F8). Rows past retention are never written by anyone else, so a conflict is not
 *    expected; if one happens the job fails loudly and the next pass resumes.
 * 4. The count comes from .returning() rather than a result rowCount. rowCount is a node-postgres
 *    shape; the PGlite driver the tests run on reports affectedRows instead, so reading rowCount
 *    here would return undefined under test, coerce to 0, and quietly report that nothing was
 *    pruned while rows were in fact deleted.
 */
export function makeAuditPruneDeps(
  now: Date,
  db?: TenancyDb,
  limits: { batch: number; cap: number } = { batch: WRITE_BATCH, cap: AUDIT_PRUNE_CAP },
): AuditPruneDeps {
  return {
    now,
    async deleteEventsBefore(cutoff: Date): Promise<number> {
      const target = db ?? getPurgeDb();
      let removed = 0;
      while (removed < limits.cap) {
        const want = Math.min(limits.batch, limits.cap - removed);
        const doomed = target
          .select({ id: auditEvents.id })
          .from(auditEvents)
          .where(lt(auditEvents.createdAt, cutoff))
          .limit(want);
        const rows = await target
          .delete(auditEvents)
          .where(inArray(auditEvents.id, doomed))
          .returning({ id: auditEvents.id });
        removed += rows.length;
        if (rows.length < want) break;
      }
      return removed;
    },
  };
}

export function liveAuditPruneDeps(now: Date): AuditPruneDeps {
  return makeAuditPruneDeps(now, getPurgeDb());
}
