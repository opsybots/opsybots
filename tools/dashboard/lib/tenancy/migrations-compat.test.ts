// SPDX-License-Identifier: Apache-2.0
import { afterAll, describe, expect, it } from "vitest";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { PGlite } from "@electric-sql/pglite";
import {
  STATEMENT_BREAKPOINT,
  applyPostgresCompatible,
  migrationFiles,
  renameSchema,
  splitStatements,
  toPostgresCompatible,
} from "./migrations-compat";
import { seedPath } from "./test/pglite-seed";

// DSQL-form statements shaped exactly like `aurora-dsql-drizzle generate` output: a foreign key
// added NOT VALID, CREATE INDEX ASYNC, and a partial unique index on an expression.
const PARENT = `CREATE TABLE "compat_fx_parent" (
\t"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
\t"email" text NOT NULL,
\t"status" text DEFAULT 'pending' NOT NULL
);`;
const CHILD = `CREATE TABLE "compat_fx_child" (
\t"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
\t"parent_id" uuid NOT NULL
);`;
const FK = `ALTER TABLE "compat_fx_child" ADD CONSTRAINT "compat_fx_child_parent_id_fk" FOREIGN KEY ("parent_id") REFERENCES "public"."compat_fx_parent"("id") ON DELETE RESTRICT ON UPDATE NO ACTION NOT VALID;`;
const INDEX = `CREATE INDEX ASYNC "compat_fx_child_parent_idx" ON "compat_fx_child"("parent_id");`;
const PARTIAL = `CREATE UNIQUE INDEX ASYNC "compat_fx_parent_pending_email_uq" ON "compat_fx_parent"(lower("email")) WHERE "status" = 'pending';`;

const tmp = mkdtempSync(path.join(tmpdir(), "migrations-compat-"));
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

/** A migrations folder holding the given files, plus a meta dir and a stray file to be ignored. */
function folder(name: string, files: Record<string, string[]>): string {
  const dir = path.join(tmp, name);
  mkdirSync(path.join(dir, "meta"), { recursive: true });
  writeFileSync(path.join(dir, "meta", "_journal.json"), "{}");
  writeFileSync(path.join(dir, "README.md"), "not a migration");
  for (const [file, statements] of Object.entries(files)) {
    writeFileSync(path.join(dir, file), `${statements.join(`\n${STATEMENT_BREAKPOINT}\n`)}\n`);
  }
  return dir;
}

/** A PGlite restored from the suite's pre-migrated seed: no initdb, so no #416 timeout risk.
 *  The fixture objects are named compat_fx_*, which no migration uses. */
async function database(): Promise<PGlite> {
  return new PGlite({ loadDataDir: new Blob([readFileSync(await seedPath())]) });
}

describe("splitStatements", () => {
  it("splits on the breakpoint, trims, and drops empty chunks", () => {
    const text = `${PARENT}\n${STATEMENT_BREAKPOINT}\n${CHILD};${STATEMENT_BREAKPOINT}\n\n${STATEMENT_BREAKPOINT}\n`;
    expect(splitStatements(text)).toEqual([PARENT, `${CHILD};`]);
  });
});

describe("toPostgresCompatible", () => {
  it("strips ASYNC from CREATE INDEX and CREATE UNIQUE INDEX, in any case", () => {
    expect(toPostgresCompatible(INDEX)).toBe(
      `CREATE INDEX "compat_fx_child_parent_idx" ON "compat_fx_child"("parent_id");`,
    );
    expect(toPostgresCompatible(PARTIAL)).toBe(
      `CREATE UNIQUE INDEX "compat_fx_parent_pending_email_uq" ON "compat_fx_parent"(lower("email")) WHERE "status" = 'pending';`,
    );
    expect(toPostgresCompatible(`create unique index async "i" on "t"("c");`)).toBe(
      `create unique index "i" on "t"("c");`,
    );
  });

  it("strips NOT VALID from a constraint", () => {
    expect(toPostgresCompatible(FK)).toBe(
      `ALTER TABLE "compat_fx_child" ADD CONSTRAINT "compat_fx_child_parent_id_fk" FOREIGN KEY ("parent_id") REFERENCES "public"."compat_fx_parent"("id") ON DELETE RESTRICT ON UPDATE NO ACTION;`,
    );
  });

  it("leaves every other statement byte for byte", () => {
    const lookalike = `CREATE TABLE "async_jobs" ("async" text, "not_valid" boolean);`;
    expect(toPostgresCompatible(PARENT)).toBe(PARENT);
    expect(toPostgresCompatible(lookalike)).toBe(lookalike);
  });
});

describe("renameSchema", () => {
  it("rewrites every quoted schema qualifier and nothing else", () => {
    expect(renameSchema(FK, "public", "ci")).toBe(FK.replace(`"public"."compat_fx_parent"`, `"ci"."compat_fx_parent"`));
    const near = `SELECT 1 FROM "publication"."x", "public_old"."y"`;
    expect(renameSchema(near, "public", "ci")).toBe(near);
  });

  it("refuses a schema name that is not a plain identifier", () => {
    expect(() => renameSchema(FK, "public", `ci".x`)).toThrow(/unsafe schema name/);
    expect(() => renameSchema(FK, "Public", "ci")).toThrow(/unsafe schema name/);
  });
});

describe("migrationFiles", () => {
  it("returns only NNNN_*.sql basenames, sorted", () => {
    const dir = folder("listing", { "0001_b.sql": [CHILD], "0000_a.sql": [PARENT], "x_0002.sql": [INDEX] });
    expect(migrationFiles(dir)).toEqual(["0000_a.sql", "0001_b.sql"]);
  });
});

describe("applyPostgresCompatible", () => {
  it("applies DSQL-form migrations in order, with the constraint validated and the partial index enforced", async () => {
    const dir = folder("apply", { "0000_tables.sql": [PARENT, CHILD, FK, INDEX], "0001_partial.sql": [PARTIAL] });
    const client = await database();
    try {
      expect(await applyPostgresCompatible(client, dir)).toEqual({
        appliedFiles: ["0000_tables.sql", "0001_partial.sql"],
      });

      const fk = await client.query<{ convalidated: boolean; confdeltype: string }>(
        "select convalidated, confdeltype from pg_constraint where conname = 'compat_fx_child_parent_id_fk'",
      );
      expect(fk.rows).toEqual([{ convalidated: true, confdeltype: "r" }]);

      await client.query(`insert into compat_fx_parent (email) values ('A@example.com')`);
      await client.query(`insert into compat_fx_parent (email, status) values ('a@example.com', 'revoked')`);
      await expect(
        client.query(`insert into compat_fx_parent (email) values ('a@example.com')`),
      ).rejects.toMatchObject({ code: "23505" });

      // Untracked by default: nothing is recorded, so the harness's truncate never sees a tracking table.
      const tracking = await client.query<{ t: string | null }>(
        "select to_regclass('public.__compat_migrations')::text as t",
      );
      expect(tracking.rows).toEqual([{ t: null }]);
    } finally {
      await client.close();
    }
  });

  it("records applied files when tracking, so a re-run applies only new files", async () => {
    const dir = folder("tracked", { "0000_tables.sql": [PARENT, CHILD, FK, INDEX] });
    const client = await database();
    try {
      expect(await applyPostgresCompatible(client, dir, { track: true })).toEqual({
        appliedFiles: ["0000_tables.sql"],
      });
      expect(await applyPostgresCompatible(client, dir, { track: true })).toEqual({ appliedFiles: [] });

      writeFileSync(path.join(dir, "0001_partial.sql"), `${PARTIAL}\n`);
      expect(await applyPostgresCompatible(client, dir, { track: true })).toEqual({
        appliedFiles: ["0001_partial.sql"],
      });

      const recorded = await client.query<{ name: string }>(
        "select name from public.__compat_migrations order by name",
      );
      expect(recorded.rows.map((r) => r.name)).toEqual(["0000_tables.sql", "0001_partial.sql"]);
    } finally {
      await client.close();
    }
  });

  it("names the file and statement that failed, and records nothing for that file", async () => {
    const dir = folder("failing", { "0000_bad.sql": [PARENT, `ALTER TABLE "compat_fx_missing" ADD COLUMN "x" text;`] });
    const client = await database();
    try {
      await expect(applyPostgresCompatible(client, dir, { track: true })).rejects.toThrow(
        /0000_bad\.sql statement 2 of 2/,
      );
      const recorded = await client.query<{ n: number }>(
        "select count(*)::int as n from public.__compat_migrations",
      );
      expect(recorded.rows[0]!.n).toBe(0);
    } finally {
      await client.close();
    }
  });
});
