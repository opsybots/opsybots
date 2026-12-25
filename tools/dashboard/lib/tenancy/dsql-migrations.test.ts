// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, afterAll } from "vitest";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { is } from "drizzle-orm";
import { getTableConfig, PgTable } from "drizzle-orm/pg-core";
import * as schema from "./schema";

/**
 * Gate: every committed migration is already in Aurora DSQL form (serverless Phase 1, spec 5.2).
 *
 * db:migrate applies these files to DSQL untransformed, so this fails on EVERY dsql-lint finding,
 * not only `unfixable` as the Phase 0 gate did. `unfixable` means DSQL cannot run the statement at
 * all. `fixed` and `fixed_with_warning` mean dsql-lint would have to rewrite the file first (a
 * CREATE INDEX without ASYNC, a foreign key added without NOT VALID, a USING btree), and a migration
 * that needs rewriting is not the migration that will run. Local Postgres and PGlite apply the same
 * files through lib/tenancy/migrations-compat.ts, which strips ASYNC and NOT VALID.
 *
 * The partial unique index in the baseline (invitations_pending_email_uq) needs dsql-lint 0.2.20 or
 * later: 0.2.19 reports it as `index_partial` unfixable, which the live probe disproved (spec P8).
 */
const DRIZZLE_DIR = fileURLToPath(new URL("../../drizzle", import.meta.url));
const require = createRequire(import.meta.url);
const DSQL_LINT_BIN = require.resolve("@aws/dsql-lint/bin/dsql-lint");

const DSQL_FORM =
  "Write migrations for DSQL: CREATE INDEX ASYNC with no USING clause, foreign keys added with " +
  "ALTER TABLE ... ADD CONSTRAINT ... NOT VALID, one statement per --> statement-breakpoint. Aurora " +
  "DSQL cannot ADD COLUMN with an inline DEFAULT or NOT NULL. Instead: add the column nullable; ALTER " +
  "COLUMN ... SET DEFAULT; backfill in batches of at most 1,000 rows; ADD CONSTRAINT ... CHECK (col IS " +
  "NOT NULL) NOT VALID; then validate it.";

interface Diagnostic {
  rule: string;
  line: number;
  message: string;
  fix_result: { status: string; detail?: string };
}

interface LintedFile {
  file: string;
  diagnostics: Diagnostic[];
  error: string | null;
}

function lint(files: string[]): LintedFile[] {
  // dsql-lint exits non-zero on warnings as well as unfixable findings, so the exit status cannot
  // tell them apart; parse stdout instead.
  const res = spawnSync(process.execPath, [DSQL_LINT_BIN, "--format", "json", ...files], {
    encoding: "utf8",
  });
  if (res.error) throw res.error;
  if (!res.stdout) throw new Error(`dsql-lint produced no output (exit ${res.status}): ${res.stderr}`);
  return (JSON.parse(res.stdout) as { files: LintedFile[] }).files;
}

/** Every file error and every diagnostic, whatever its fix status. */
function problems(files: LintedFile[]): string[] {
  return files.flatMap((f) => [
    ...(f.error ? [`${path.basename(f.file)}: ${f.error}`] : []),
    ...f.diagnostics.map(
      (d) => `${path.basename(f.file)}:${d.line} ${d.rule} (${d.fix_result.status}): ${d.message}`,
    ),
  ]);
}

function migrations(): string[] {
  return readdirSync(DRIZZLE_DIR)
    .filter((f) => /^\d{4}_.+\.sql$/.test(f))
    .sort()
    .map((f) => path.join(DRIZZLE_DIR, f));
}

// Each case spawns dsql-lint synchronously, which measured over 9 s under a loaded parallel run
// against 0.6 s alone, so the budget is set here rather than inherited from the 5 s default.
describe("dsql-lint gate on every migration", { timeout: 60_000 }, () => {
  it("finds nothing dsql-lint would reject or rewrite in any migration", () => {
    const files = migrations();
    // 0000_dsql_baseline exists, so an empty list means the directory or filter broke, which would
    // make the gate pass vacuously.
    expect(files.length).toBeGreaterThan(0);
    const found = problems(lint(files));
    expect(found, `${found.join("\n")}\n\n${DSQL_FORM}`).toEqual([]);
  });

  describe("classification", () => {
    const tmp = mkdtempSync(path.join(tmpdir(), "dsql-lint-gate-"));
    afterAll(() => rmSync(tmp, { recursive: true, force: true }));
    const fixture = (name: string, body: string): string => {
      const p = path.join(tmp, name);
      writeFileSync(p, body);
      return p;
    };

    it("fails an ADD COLUMN with an inline DEFAULT and NOT NULL (unfixable)", () => {
      const f = fixture(
        "bad.sql",
        `ALTER TABLE "memberships" ADD COLUMN "scoped" boolean DEFAULT false NOT NULL;`,
      );
      expect(problems(lint([f]))).toEqual([expect.stringMatching(/add_column_constraint \(unfixable\)/)]);
    });

    it("fails a CREATE INDEX that dsql-lint would rewrite (no ASYNC, USING btree)", () => {
      const f = fixture(
        "rewrite.sql",
        `CREATE TABLE "t" ("id" uuid PRIMARY KEY NOT NULL, "n" text NOT NULL);\n` +
          `--> statement-breakpoint\n` +
          `CREATE INDEX "t_n_idx" ON "t" USING btree ("n");`,
      );
      const found = problems(lint([f]));
      expect(found).toHaveLength(2);
      expect(found.join("\n")).toMatch(/index_async \(fixed_with_warning\)/);
      expect(found.join("\n")).toMatch(/index_using \(fixed\)/);
    });

    it("fails a foreign key added without NOT VALID", () => {
      const f = fixture(
        "fk.sql",
        `ALTER TABLE "t" ADD CONSTRAINT "t_p_id_p_id_fk" FOREIGN KEY ("p_id") REFERENCES "public"."p"("id") ON DELETE RESTRICT ON UPDATE NO ACTION;`,
      );
      expect(problems(lint([f]))).toEqual([expect.stringMatching(/foreign_key_not_valid \(fixed_with_warning\)/)]);
    });

    it("passes the DSQL form the baseline uses, the partial unique index included", () => {
      const f = fixture(
        "dsql.sql",
        `CREATE TABLE "p" ("id" uuid PRIMARY KEY NOT NULL);\n` +
          `--> statement-breakpoint\n` +
          `CREATE TABLE "t" ("id" uuid PRIMARY KEY NOT NULL, "p_id" uuid NOT NULL, "n" text NOT NULL, "s" text NOT NULL);\n` +
          `--> statement-breakpoint\n` +
          `ALTER TABLE "t" ADD CONSTRAINT "t_p_id_p_id_fk" FOREIGN KEY ("p_id") REFERENCES "public"."p"("id") ON DELETE RESTRICT ON UPDATE NO ACTION NOT VALID;\n` +
          `--> statement-breakpoint\n` +
          `CREATE INDEX ASYNC "t_n_idx" ON "t"("n");\n` +
          `--> statement-breakpoint\n` +
          `CREATE UNIQUE INDEX ASYNC "t_pending_uq" ON "t"(lower("n"), "p_id") WHERE "t"."s" = 'pending';`,
      );
      expect(problems(lint([f]))).toEqual([]);
    });
  });
});

/**
 * The contract migration (customer-edition cutover, v0.41.0): the six tables and four columns that
 * nothing uses any more. A table goes one release after the code stops reading it and a column one
 * release after schema.ts stops declaring it (the four columns left schema.ts in v0.40.0), so a
 * failed update to v0.41.0 can run v0.40.0's code against the migrated database and find nothing it
 * reads missing. No statement uses CASCADE: no foreign key points into any of the six, and DSQL's
 * DDL table gives DROP TABLE no clauses.
 */
const DROPPED_TABLES = [
  "subscriptions",
  "invitations",
  "operator_actions",
  "legal_acceptances",
  "support_requests",
  "signup_attempts",
];
const DROPPED_COLUMNS: [string, string][] = [
  ["tenants", "status"],
  ["tenants", "demo_expires_at"],
  ["tenants", "wind_down_notified_at"],
  ["connected_accounts", "template_managed"],
];
const statements = (): string[] =>
  readFileSync(path.join(DRIZZLE_DIR, "0003_drop_hosted_tables.sql"), "utf8")
    .split("--> statement-breakpoint")
    .map((s) => s.trim())
    .filter(Boolean);

describe("0003_drop_hosted_tables", () => {
  it("drops exactly the six dead tables and the four dead columns, one statement each", () => {
    const all = statements();
    const tables = all.map((s) => /^DROP TABLE "(\w+)";$/.exec(s)?.[1]).filter(Boolean);
    const columns = all
      .map((s) => /^ALTER TABLE "(\w+)" DROP COLUMN "(\w+)";$/.exec(s))
      .filter((m): m is RegExpExecArray => m !== null)
      .map((m) => [m[1], m[2]]);
    expect(new Set(tables)).toEqual(new Set(DROPPED_TABLES));
    expect(new Set(columns.map((c) => c.join(".")))).toEqual(
      new Set(DROPPED_COLUMNS.map((c) => c.join("."))),
    );
    expect(all).toHaveLength(DROPPED_TABLES.length + DROPPED_COLUMNS.length);
  });

  it("no migration drops with CASCADE", () => {
    // A DROP statement only: the baseline's foreign keys say ON DELETE CASCADE, which is not a drop.
    for (const f of readdirSync(DRIZZLE_DIR).filter((n) => n.endsWith(".sql"))) {
      expect(readFileSync(path.join(DRIZZLE_DIR, f), "utf8"), f).not.toMatch(
        /\bDROP\s+[^;]*\bCASCADE\b/i,
      );
    }
  });

  it("schema.ts declares nothing 0003 drops", () => {
    const tables = Object.values(schema as Record<string, unknown>)
      .filter((v): v is PgTable => is(v, PgTable))
      .map((t) => getTableConfig(t));
    for (const name of DROPPED_TABLES) expect(tables.map((t) => t.name)).not.toContain(name);
    for (const [table, column] of DROPPED_COLUMNS) {
      expect(tables.find((t) => t.name === table)!.columns.map((c) => c.name)).not.toContain(column);
    }
  });
});

describe("the old Slack webhook column", () => {
  // Postgres makes COLUMN and IF EXISTS optional.
  const DROP = /drop\s+(column\s+)?(if\s+exists\s+)?"?slack_webhook_cipher/i;

  it.each([
    "DROP COLUMN slack_webhook_cipher",
    'DROP COLUMN "slack_webhook_cipher"',
    "drop slack_webhook_cipher",
    'DROP "slack_webhook_cipher"',
    "DROP COLUMN IF EXISTS slack_webhook_cipher",
    "DROP IF EXISTS slack_webhook_cipher",
    "DROP\nCOLUMN\n  slack_webhook_cipher",
  ])("catches %j", (clause) => {
    expect(`ALTER TABLE "tenants" ${clause};`).toMatch(DROP);
  });

  it("no migration drops tenants.slack_webhook_cipher while v1.7.0 can still run", () => {
    // Delete this test in the release that drops the column and raises OLDEST_UPDATE_SOURCE to v1.8.0.
    for (const f of migrations()) {
      expect(readFileSync(f, "utf8"), path.basename(f)).not.toMatch(DROP);
    }
  });
});
