// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { eq } from "drizzle-orm";
import { tenants } from "./schema";
import { getDb, type TenancyDb } from "./db";

/** Tenant-side writes made by the tenant's own admins. */
export function makeTenantRepo(deps: { db: TenancyDb }) {
  const { db } = deps;
  return {
    async rename(tenantId: string, name: string): Promise<void> {
      await db.update(tenants).set({ name }).where(eq(tenants.id, tenantId));
    },
  };
}

export type TenantRepo = ReturnType<typeof makeTenantRepo>;

export function getTenantRepo(): TenantRepo {
  return makeTenantRepo({ db: getDb() });
}
