// SPDX-License-Identifier: Apache-2.0
/**
 * A pre-migrated PGlite data directory, built once per suite and restored per test file (#416).
 *
 * The suite was intermittently red with `Test timed out in 5000ms`, always on a makeTestDb() file,
 * always its first test. The cause is not the migrations, which the old comment in db.ts already
 * measured at ~25ms. It is `new PGlite()` itself, which runs initdb to build a whole Postgres
 * cluster, and which SERIALISES under load. Measured on an 18-core machine, slowest instance:
 *
 *     concurrency   1     2      4      8      16      24
 *     fresh       548ms  773ms  1461ms 3426ms 6325ms  10208ms
 *     restored     --     --     --     548ms 1148ms  1737ms
 *
 * Vitest runs about one worker per core, so ~16 files hit initdb at once and the unlucky ones
 * cross 5000ms. Restoring a dumped data directory skips initdb AND the migrations, is roughly 5x
 * cheaper single-threaded (80ms vs 400ms), and stays well inside the budget at every concurrency
 * measured.
 *
 * The cache is keyed by a fingerprint of the migrations themselves, so it CANNOT go stale: change
 * a migration and the path changes with it. That is the whole staleness story; there is no
 * invalidation step to remember and no cache to clear by hand. The installed PGlite's version is part
 * of the fingerprint too, because a data directory is tied to the Postgres that wrote it: PGlite
 * 0.6.0 (PostgreSQL 19) cannot open 0.5.x's (PostgreSQL 17), and before the version was keyed, an
 * upgrade failed every makeTestDb() file with "PGlite failed to initialize properly" on any machine
 * that had run the suite before, while CI, which starts with no cache, passed.
 *
 * The migrations are written for Aurora DSQL (serverless Phase 1), so the seed applies them through
 * applyPostgresCompatible, which strips the DSQL-only ASYNC and NOT VALID keywords. The transform's
 * own source is part of the fingerprint too: a change to how statements are rewritten changes the
 * schema the seed holds just as surely as a change to a migration does.
 */
import { createHash } from "node:crypto";
import { mkdir, readFile, readdir, rename, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";

const MIGRATIONS_DIR = "drizzle";
const COMPAT_TRANSFORM = join("lib", "tenancy", "migrations-compat.ts");
const CACHE_DIR = join("node_modules", ".cache", "pglite-seed");
const PGLITE_PACKAGE = join("node_modules", "@electric-sql", "pglite", "package.json");

/** Hash of the installed PGlite's version, every migration, the journal that lists them, and the
 *  transform that applies them. */
async function migrationsFingerprint(): Promise<string> {
  const names = (await readdir(MIGRATIONS_DIR)).filter((n) => n.endsWith(".sql")).sort();
  const h = createHash("sha256");
  h.update(`pglite ${(JSON.parse(await readFile(PGLITE_PACKAGE, "utf8")) as { version: string }).version}\n`);
  h.update(names.join("\n"));
  for (const n of names) h.update(await readFile(join(MIGRATIONS_DIR, n)));
  h.update(await readFile(join(MIGRATIONS_DIR, "meta", "_journal.json")));
  h.update(await readFile(COMPAT_TRANSFORM));
  return h.digest("hex").slice(0, 16);
}

/** Where the seed for the CURRENT migrations lives. Deterministic, so globalSetup and the workers
 *  agree on it without passing anything between processes. */
export async function seedPath(): Promise<string> {
  return join(CACHE_DIR, `${await migrationsFingerprint()}.tar`);
}

/** Build the seed if this migration set has never been dumped. Called from globalSetup, so it
 *  happens ONCE before any worker starts rather than racing across workers. */
export async function ensureSeed(): Promise<string> {
  const path = await seedPath();
  try {
    await stat(path);
    return path;
  } catch {
    // not built yet
  }

  const [{ PGlite }, { applyPostgresCompatible }] = await Promise.all([
    import("@electric-sql/pglite"),
    import("../migrations-compat"),
  ]);
  const client = new PGlite();
  await client.waitReady;
  await applyPostgresCompatible(client, MIGRATIONS_DIR);
  const dump = await client.dumpDataDir("none");
  await client.close();

  await mkdir(CACHE_DIR, { recursive: true });
  // Write then rename, so a concurrent vitest invocation can never observe a half-written seed
  // and hand it to loadDataDir.
  const tmp = `${path}.${process.pid}.tmp`;
  await writeFile(tmp, Buffer.from(await dump.arrayBuffer()));
  await rename(tmp, path);
  return path;
}
