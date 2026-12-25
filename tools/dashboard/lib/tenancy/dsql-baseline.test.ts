// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { getTableName, is } from "drizzle-orm";
import { PgTable } from "drizzle-orm/pg-core";
import { ROLES } from "@/lib/auth/roles";
import { makeTestDb, testPgClient } from "./test/db";
import * as schema from "./schema";
import { memberships, releaseCheck, tenants, users } from "./schema";
import { migrationFiles } from "./migrations-compat";

/**
 * The squashed DSQL baseline, as the PGlite suite sees it (serverless Phase 1).
 *
 * The harness seed is built by applyPostgresCompatible from drizzle/, so every makeTestDb() file
 * already runs on this baseline and the migrations after it; a statement PGlite rejects fails
 * globalSetup for the whole suite. These tests pin what the migrated schema must contain beyond "it
 * applies": the constraints Postgres enforces that a generated baseline once lost or never had
 * (spec 4.1, P4, P7). The third of them, the pending-invitation partial unique index (P8), went with
 * its table in migration 0003. The DSQL integration job asserts the same on real DSQL, from the
 * untransformed files.
 */
const DRIZZLE_DIR = fileURLToPath(new URL("../../drizzle", import.meta.url));

// drizzle-orm wraps every driver failure in a DrizzleQueryError; the SQLSTATE and constraint name
// survive on its `cause`, which is what distinguishes these rejections from any other error.
function rejectsWith(code: string, constraint: string) {
  return { cause: expect.objectContaining({ code, constraint }) };
}

async function seedTenantAndUser(db: Awaited<ReturnType<typeof makeTestDb>>) {
  const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
  const [u] = await db.insert(users).values({ cognitoSub: "sub-1", email: "a@example.com" }).returning();
  return { tenantId: t!.id, userId: u!.id };
}

describe("DSQL baseline", () => {
  it("lists the same migration files as the journal the DSQL migrator reads", () => {
    // The compat path applies every NNNN_*.sql in the folder; the adapter's migrate() applies the
    // journal's entries. If they diverged, PGlite would test a different schema than DSQL runs.
    const journal = JSON.parse(
      readFileSync(path.join(DRIZZLE_DIR, "meta", "_journal.json"), "utf8"),
    ) as { entries: Array<{ tag: string }> };
    expect(migrationFiles(DRIZZLE_DIR)).toEqual(journal.entries.map((e) => `${e.tag}.sql`));
    expect(migrationFiles(DRIZZLE_DIR)[0]).toBe("0000_dsql_baseline.sql");
  });

  it("creates exactly the tables schema.ts declares, with every foreign key and RESTRICT on audit rows", async () => {
    const client = await testPgClient();
    const { rows } = await client.query<{ tablename: string }>(
      "select tablename from pg_tables where schemaname = 'public' order by tablename",
    );
    const declared = Object.values(schema as Record<string, unknown>)
      .filter((value): value is PgTable => is(value, PgTable))
      .map((table) => getTableName(table))
      .sort();
    expect(rows.map((r) => r.tablename)).toEqual(declared);
    // Named as well as derived: the update check's cache table is part of the baseline's contract.
    expect(declared).toContain("release_check");

    const fks = await client.query<{ conname: string; confdeltype: string }>(
      "select conname, confdeltype from pg_constraint where contype = 'f' order by conname",
    );
    expect(fks.rows).toHaveLength(12);
    // 'r' is RESTRICT. A cascade here would let a tenant delete remove audit rows (P4).
    expect(fks.rows.find((r) => r.conname === "audit_events_tenant_id_tenants_id_fk")).toEqual({
      conname: "audit_events_tenant_id_tenants_id_fk",
      confdeltype: "r",
    });
  });

  it("rejects a role outside ROLES on memberships, and accepts every role in it", async () => {
    const db = await makeTestDb();
    const { tenantId, userId } = await seedTenantAndUser(db);
    // The cast is the point: TypeScript already refuses "superuser", and the CHECK is what stops
    // a value that arrives by any other route (P7).
    const bogus = "superuser" as (typeof ROLES)[number];

    await expect(
      db.insert(memberships).values({ userId, tenantId, role: bogus }),
    ).rejects.toMatchObject(rejectsWith("23514", "memberships_role_check"));

    // One membership per role: (user, tenant) is unique, so each role gets its own user.
    for (const role of ROLES) {
      const [user] = await db
        .insert(users)
        .values({ cognitoSub: `sub-${role}`, email: `${role}@example.com` })
        .returning();
      await db.insert(memberships).values({ userId: user!.id, tenantId, role });
    }
    expect(await db.select().from(memberships)).toHaveLength(ROLES.length);
  });

  it("keeps release_check to its one row: any id but 'install' is refused", async () => {
    const db = await makeTestDb();
    await db.insert(releaseCheck).values({ id: "install" });
    await expect(db.insert(releaseCheck).values({ id: "second" })).rejects.toMatchObject(
      rejectsWith("23514", "release_check_id_check"),
    );
    expect(await db.select().from(releaseCheck)).toHaveLength(1);
  });
});
