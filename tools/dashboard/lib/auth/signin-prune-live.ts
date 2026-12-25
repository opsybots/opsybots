// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { inArray, lt } from "drizzle-orm";
import { getDb, type TenancyDb } from "@/lib/tenancy/db";
import { authAttempts } from "@/lib/tenancy/schema";
import { WRITE_BATCH } from "@/lib/tenancy/dsql-limits";
import { SIGNIN_PRUNE_CAP, type AuthPruneDeps } from "./signin-prune";

export function makeAuthPruneDeps(
  now: Date,
  db: TenancyDb,
  limits: { batch: number; cap: number } = { batch: WRITE_BATCH, cap: SIGNIN_PRUNE_CAP },
): AuthPruneDeps {
  return {
    now,
    async deleteAttemptsBefore(cutoff: Date): Promise<number> {
      let removed = 0;
      while (removed < limits.cap) {
        const want = Math.min(limits.batch, limits.cap - removed);
        const doomed = db
          .select({ id: authAttempts.id })
          .from(authAttempts)
          .where(lt(authAttempts.createdAt, cutoff))
          .limit(want);
        const rows = await db
          .delete(authAttempts)
          .where(inArray(authAttempts.id, doomed))
          .returning({ id: authAttempts.id });
        removed += rows.length;
        if (rows.length < want) break;
      }
      return removed;
    },
  };
}

export function liveAuthPruneDeps(now: Date): AuthPruneDeps {
  return makeAuthPruneDeps(now, getDb());
}
