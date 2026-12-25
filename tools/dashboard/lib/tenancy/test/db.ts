// SPDX-License-Identifier: Apache-2.0
import { readFile } from "node:fs/promises";
import { PGlite } from "@electric-sql/pglite";
import { DrizzleError } from "drizzle-orm";
import { drizzle } from "drizzle-orm/pglite";
import { beforeEach, afterEach } from "vitest";
import * as schema from "../schema";
import { applyPostgresCompatible } from "../migrations-compat";
import { seedPath } from "./pglite-seed";
import type { TenancyDb } from "../db";
import type { SecretCrypto } from "../crypto";

interface Built {
  client: PGlite;
  db: TenancyDb;
  truncate: string;
}

// One PGlite instance per TEST FILE. Constructing one costs ~370ms and migrating it ~12ms, so the
// 196 DB-backed tests were spending 197.7s of the suite's 199.6s aggregate CPU building databases
// (#193). Vitest's default `isolate: true` resets the module registry per test file, so this
// module-level state is per-file by construction: a file pays ~382ms once and every later acquire
// is a ~3ms TRUNCATE.
let instance: Promise<Built> | null = null;
let builds = 0;
let fromSeed = 0;
let acquiredThisTest = false;
let inTest = false;
let acquiredOutsideTest = false;

// Registered at MODULE scope, so it applies to every test in whichever file imports this module,
// and runs before that file's own describe-scoped hooks. This is why the guard needs no entry in
// vitest.config.ts and no per-file wiring.
beforeEach(() => {
  inTest = true;
  acquiredThisTest = false;
});

afterEach(() => {
  inTest = false;
});

/** A migrated instance, restored from the seed globalSetup built.
 *
 *  `new PGlite()` runs initdb, which serialises under load and is what blew the 5s budget (#416):
 *  see pglite-seed.ts for the numbers. Restoring skips initdb and the migrations both.
 *
 *  The fallback is deliberate rather than defensive clutter: it keeps this helper working when
 *  vitest is driven without our globalSetup (an editor's test runner, a bisect on an older
 *  config), just slowly. It must never be the normal path, which is why buildsFromSeed is
 *  exported and asserted.
 */
async function open(): Promise<PGlite> {
  try {
    const bytes = await readFile(await seedPath());
    fromSeed += 1;
    return new PGlite({ loadDataDir: new Blob([bytes]) });
  } catch {
    const client = new PGlite();
    await applyPostgresCompatible(client, "drizzle");
    return client;
  }
}

async function build(): Promise<Built> {
  builds += 1;
  const client = await open();
  const db = drizzle(client, { schema });

  // Derived from the live catalog, never hardcoded. A public-schema table added by a future
  // migration has to be truncated too, or it silently leaks state between tests with no failure
  // pointing at the cause. This does not cover a pgSchema() table in another schema, or a
  // materialized view in any schema: pg_tables only lists ordinary tables in 'public'.
  const { rows } = await client.query<{ tablename: string }>(
    "select tablename from pg_tables where schemaname = 'public'",
  );
  const tables = rows.map((r) => r.tablename).map((t) => `"${t}"`);

  return {
    client,
    db: flatTransactions(db as unknown as TenancyDb),
    // RESTART IDENTITY so a reused instance cannot hand out drifting serial ids, CASCADE because
    // tenants, users and memberships are foreign-keyed to each other.
    truncate: `truncate table ${tables.join(", ")} restart identity cascade`,
  };
}

/** The Aurora DSQL adapter's refusal, word for word (`AwsDsqlTransaction.transaction` in
 *  @aws/aurora-dsql-drizzle). Copied rather than imported so this module does not load the adapter
 *  for every file that acquires a test db; db.test.ts pins the copy against the real one. */
const NESTED_TRANSACTION_MESSAGE =
  "This adapter keeps transactions flat: a nested db.transaction() is " +
  "rejected rather than silently committing the outer transaction. " +
  "Restructure your code to use a single transaction.";

type TransactionFn = (
  fn: (tx: TenancyDb) => Promise<unknown>,
  config?: unknown,
) => Promise<unknown>;

/** Makes the harness keep transactions flat, as production does.
 *
 *  On Aurora DSQL the root db runs a transaction and the handle it passes to the callback refuses
 *  to open another: the adapter's `AwsDsqlTransaction.transaction` throws, because DSQL has no
 *  SAVEPOINT. PGlite turns a nested `transaction()` into a SAVEPOINT and succeeds, so without this
 *  a `withTx` nested inside another (a repo method that opens its own `withTx`, handed a `tx`)
 *  passed every unit test and failed only on DSQL. `changeMemberRole` shipped exactly that.
 *
 *  The root db's `transaction` still works; only the handle it passes to the callback is wrapped,
 *  and that handle's `transaction` throws synchronously, as the adapter's does. Every other
 *  property of both passes straight through. */
function flatTransactions(db: TenancyDb): TenancyDb {
  return new Proxy(db as object, {
    get(target, prop, receiver) {
      if (prop === "transaction") {
        const transaction = Reflect.get(target, prop, receiver) as TransactionFn;
        return (fn: (tx: TenancyDb) => Promise<unknown>, config?: unknown) =>
          transaction.call(receiver, (tx) => fn(refuseNestedTransactions(tx)), config);
      }
      return Reflect.get(target, prop, receiver);
    },
  }) as TenancyDb;
}

function refuseNestedTransactions(tx: TenancyDb): TenancyDb {
  return new Proxy(tx as object, {
    get(target, prop, receiver) {
      if (prop === "transaction") {
        return () => {
          throw new DrizzleError({ message: NESTED_TRANSACTION_MESSAGE });
        };
      }
      return Reflect.get(target, prop, receiver);
    },
  }) as TenancyDb;
}

/** An empty in-process Postgres (pglite) with the real migrations applied.
 *
 *  Its transactions are flat, as on Aurora DSQL: a `transaction()` (so a `withTx`) opened on the
 *  handle a transaction callback receives throws "keeps transactions flat" instead of becoming a
 *  SAVEPOINT. See flatTransactions.
 *
 *  The instance is shared within a test file and emptied on every acquire, so the contract callers
 *  see is unchanged: await it, get an empty migrated database. Because the instance IS shared,
 *  acquiring twice inside one test would wipe the rows that test already seeded, so that throws.
 *  Acquiring once outside a test (beforeAll or module scope) and then again inside a test throws
 *  for the same reason: the outside acquire's rows would be wiped by the in-test call.
 *
 *  Do not use it.concurrent / describe.concurrent in a file that calls this. Concurrent tests would
 *  share the one instance and truncate each other's rows mid-test, with no guard to catch it. */
export async function makeTestDb(): Promise<TenancyDb> {
  if (acquiredThisTest) {
    throw new Error(
      "makeTestDb() was called twice in one test, or two concurrent tests in this file are " +
        "sharing it. It returns a per-file shared instance that is emptied on every call, so a " +
        "second call would wipe the rows the test just seeded. Acquire once and pass the db " +
        "around, or seed distinct tenants on the single instance.",
    );
  }
  if (inTest && acquiredOutsideTest) {
    throw new Error(
      "makeTestDb() was already acquired outside a test, in beforeAll or at module scope, before " +
        "this test acquired it too. The instance is shared, so this call would wipe whatever the " +
        "outside acquire seeded. Acquire it inside the tests that need it instead of in beforeAll, " +
        "or stop calling makeTestDb() again from within a test that relies on the beforeAll data.",
    );
  }
  if (inTest) {
    acquiredThisTest = true;
  } else {
    acquiredOutsideTest = true;
  }
  instance ??= build();
  const built = await instance;
  await built.client.query(built.truncate);
  return built.db;
}

/** Test-only raw handle, for asserting properties of the shared instance itself. */
export async function testPgClient(): Promise<PGlite> {
  instance ??= build();
  return (await instance).client;
}

/** Test-only. How many PGlite instances this file has constructed. Pins the performance property
 *  so a revert to per-call construction fails a test rather than silently undoing #193. */
export function testBuildCount(): number {
  return builds;
}

/** Test-only. How many of those came from the pre-migrated seed rather than a fresh initdb.
 *  Pins #416: if this drifts below testBuildCount the suite is back on the slow path that
 *  intermittently blew the 5s budget, and nothing else would say so. */
export function testSeedRestoreCount(): number {
  return fromSeed;
}

/** Test-only. The reset statement, so a test can assert it names every table rather than
 *  inferring truncation from tables that happen to be empty anyway. */
export async function testTruncateSql(): Promise<string> {
  instance ??= build();
  return (await instance).truncate;
}

/** Reversible stub crypto for repo tests, no KMS. */
export const stubCrypto: SecretCrypto = {
  encrypt: async (s) => Buffer.from(s, "utf8"),
  decrypt: async (b) => Buffer.from(b).toString("utf8"),
};
