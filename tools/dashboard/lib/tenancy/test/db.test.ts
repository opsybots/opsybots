// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, beforeAll, vi } from "vitest";
import { AwsDsqlTransaction } from "@aws/aurora-dsql-drizzle";
import {
  makeTestDb,
  testPgClient,
  testBuildCount,
  testTruncateSql,
  testSeedRestoreCount,
} from "./db";
import { tenants } from "../schema";
import { withTx } from "../db";

describe("makeTestDb", () => {
  it("hands out a migrated database that accepts writes", async () => {
    const db = await makeTestDb();
    await db.insert(tenants).values({ name: "Acme" });
    expect(await db.select().from(tenants)).toHaveLength(1);
  });

  // Two tests, both asserting exactly one construction. Order-independent on purpose: whichever
  // runs second is the one that fails if the instance is rebuilt per call, so a revert to
  // per-call construction cannot silently undo this change.
  it("constructs at most one instance for the whole file (a)", async () => {
    await makeTestDb();
    expect(testBuildCount()).toBe(1);
  });

  it("constructs at most one instance for the whole file (b)", async () => {
    await makeTestDb();
    expect(testBuildCount()).toBe(1);
  });

  // #416. The fallback in open() is deliberate but must never be the normal path: on a fresh
  // initdb this file passes every other assertion here and just gets slower, until the suite
  // starts timing out under parallel load again. Nothing else would notice, so assert it.
  it("restores from the pre-migrated seed rather than running initdb", async () => {
    await makeTestDb();
    expect(testBuildCount()).toBe(1);
    expect(testSeedRestoreCount()).toBe(1);
  });

  // The seed is a dumped data directory built by applyPostgresCompatible without tracking
  // (serverless Phase 1), so it holds the schema and no migration bookkeeping. A tracking table in
  // public would be swept into the truncate statement below, and drizzle's own bookkeeping would
  // mean the harness went back to drizzle's migrator, which cannot apply DSQL-form migrations.
  it("carries the applied schema and no migration bookkeeping", async () => {
    await makeTestDb();
    const client = await testPgClient();
    const { rows } = await client.query<{ tenants: string | null; drizzle: string | null; compat: string | null }>(
      "select to_regclass('public.tenants')::text as tenants, " +
        "to_regclass('drizzle.__drizzle_migrations')::text as drizzle, " +
        "to_regclass('public.__compat_migrations')::text as compat",
    );
    expect(rows).toEqual([{ tenants: "tenants", drizzle: null, compat: null }]);
  });

  // The truncate statement is derived from pg_tables, so assert against that same catalog rather
  // than a hardcoded list: a table the derivation omitted would still read zero rows below simply
  // because nothing put rows in it, which is why this is a separate test from the one below rather
  // than folded into it.
  it("names every public-schema table in the truncate statement", async () => {
    const truncateSql = await testTruncateSql();
    const client = await testPgClient();
    const { rows } = await client.query<{ tablename: string }>(
      "select tablename from pg_tables where schemaname = 'public'",
    );
    expect(rows.length).toBeGreaterThan(0);
    for (const { tablename } of rows) {
      expect(truncateSql, `truncate statement should name "${tablename}"`).toContain(
        `"${tablename}"`,
      );
    }
  });

  it("empties tables that actually have rows in them, not just ones that started empty", async () => {
    // Seeded via the raw client, which deliberately does not set the acquire flag, so the rows
    // survive until makeTestDb() below empties them. tenants and auth_attempts have no foreign
    // key between them, so both can be seeded directly with no setup ordering to get right.
    const client = await testPgClient();
    await client.query(`insert into tenants (name) values ('Acme')`);
    await client.query(`insert into auth_attempts (ip) values ('127.0.0.1')`);

    await makeTestDb();

    const { rows: tenantRows } = await client.query<{ n: number }>(
      "select count(*)::int as n from tenants",
    );
    const { rows: authRows } = await client.query<{ n: number }>(
      "select count(*)::int as n from auth_attempts",
    );
    expect(tenantRows[0]!.n).toBe(0);
    expect(authRows[0]!.n).toBe(0);
  });

  it("throws on a second acquire in one test, instead of wiping the rows just seeded", async () => {
    const db = await makeTestDb();
    await db.insert(tenants).values({ name: "Acme" });

    // Caught by hand rather than with `rejects.toThrow`. When the guard is REMOVED the promise
    // resolves to a live Drizzle handle, and vitest's pretty-formatter exhausts the heap trying to
    // serialize it, so the regression reports as an out-of-memory crash instead of a failed
    // assertion. Removing the guard to watch this test go red is the documented way to verify it
    // still has teeth, so that path has to stay readable.
    let caught: unknown;
    try {
      await makeTestDb();
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeInstanceOf(Error);
    expect((caught as Error | undefined)?.message).toMatch(/called twice in one test/);

    // The guard has to refuse BEFORE truncating, or it would cause the very data loss it exists to
    // prevent while also reporting an error.
    expect(await db.select().from(tenants)).toHaveLength(1);
  });
});

// Production's Aurora DSQL adapter rejects a nested transaction outright, while PGlite on its own
// turns one into a SAVEPOINT and passes. Without these, a withTx nested inside another withTx
// passes every unit test and fails only on DSQL.
describe("makeTestDb: flat transactions, as on Aurora DSQL", () => {
  it("rejects a withTx nested inside another withTx", async () => {
    const db = await makeTestDb();

    await expect(
      withTx(async (tx) => withTx(async () => "never reached", tx), db),
    ).rejects.toThrow(/keeps transactions flat/);
  });

  it("rolls the outer transaction back when the nested one is refused", async () => {
    const db = await makeTestDb();

    await expect(
      withTx(async (tx) => {
        await tx.insert(tenants).values({ name: "Written before the nested call" });
        return withTx(async () => undefined, tx);
      }, db),
    ).rejects.toThrow(/keeps transactions flat/);

    expect(await db.select().from(tenants)).toEqual([]);
  });

  it("still runs a single transaction on the root db, and commits it", async () => {
    const db = await makeTestDb();

    const result = await withTx(async (tx) => {
      await tx.insert(tenants).values({ name: "Acme" });
      return "committed";
    }, db);

    expect(result).toBe("committed");
    expect(await db.select().from(tenants)).toHaveLength(1);
  });

  it("runs a second, sequential transaction on the root db after the first", async () => {
    const db = await makeTestDb();

    await withTx(async (tx) => tx.insert(tenants).values({ name: "First" }), db);
    await withTx(async (tx) => tx.insert(tenants).values({ name: "Second" }), db);

    expect(await db.select().from(tenants)).toHaveLength(2);
  });

  // The harness copies the adapter's refusal rather than importing it, so that the ~110ms the
  // adapter costs to load is not added to every file that acquires a test db. This pins the copy
  // to the pinned adapter version, so an adapter upgrade that rewords it fails here rather than
  // leaving the harness quietly out of date. Compared by name, not instanceof: the adapter is
  // CommonJS and loads drizzle-orm's .cjs build, the harness loads its ESM build, and each build
  // has its own DrizzleError class.
  it("throws the same error the adapter's transaction handle throws", async () => {
    const adapterError = captureThrow(() =>
      AwsDsqlTransaction.prototype.transaction.call(null, async () => undefined),
    ) as Error;

    const db = await makeTestDb();
    let harnessError: Error | undefined;
    await db.transaction(async (tx) => {
      harnessError = captureThrow(() => tx.transaction(async () => undefined)) as Error;
    });

    expect(adapterError.name).toBe("DrizzleError");
    expect(harnessError?.name).toBe(adapterError.name);
    expect(harnessError?.message).toBe(adapterError.message);
  });
});

/** The error `fn` throws SYNCHRONOUSLY, which is how the adapter refuses (not a rejection). */
function captureThrow(fn: () => unknown): unknown {
  try {
    fn();
  } catch (e) {
    return e;
  }
  throw new Error("expected a synchronous throw, and nothing was thrown");
}

// Each nested describe below gets its own module instance via vi.resetModules() plus a dynamic
// import done during collection (the describe callback is async). That keeps these scenarios from
// disturbing the shared instance the rest of this file uses, and from disturbing each other:
// resetModules() only affects the NEXT dynamic import, not module namespace objects a describe
// already captured, so two describes here never share an "instance" or its flags.
describe("makeTestDb: acquired outside a test", () => {
  describe("beforeAll-only, nothing re-acquires", async () => {
    vi.resetModules();
    const fresh = await import("./db");

    // At this point in a describe callback we are in collection, before any of this describe's own
    // beforeEach has run, so fresh's inTest is still false here: the same shape as a real beforeAll.
    beforeAll(async () => {
      const db = await fresh.makeTestDb();
      await db.insert(tenants).values({ name: "Seeded in beforeAll" });
    });

    it("does not throw, and the beforeAll's row survives", async () => {
      const client = await fresh.testPgClient();
      const { rows } = await client.query<{ n: number }>(
        "select count(*)::int as n from tenants",
      );
      expect(rows[0]!.n).toBe(1);
    });
  });

  describe("beforeAll, then a test also acquires", async () => {
    vi.resetModules();
    const fresh = await import("./db");

    beforeAll(async () => {
      await fresh.makeTestDb();
    });

    it("throws, naming beforeAll / module scope as the cause", async () => {
      // Caught by hand rather than with `rejects.toThrow`, for the same reason as the sibling
      // "twice in one test" guard above: with the guard removed, this resolves to a live Drizzle
      // handle and vitest's formatter exhausts the heap trying to print it on a failed assertion,
      // so the regression reports as a crash instead of a readable red test.
      let caught: unknown;
      try {
        await fresh.makeTestDb();
      } catch (e) {
        caught = e;
      }
      expect(caught).toBeInstanceOf(Error);
      expect((caught as Error | undefined)?.message).toMatch(/acquired outside a test/);
    });
  });
});
