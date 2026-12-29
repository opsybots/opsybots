// SPDX-License-Identifier: Apache-2.0
import { afterEach, describe, expect, it, vi } from "vitest";

// runMigrations' RESULT and its log lines, with every database edge mocked: the DSQL migrator, the
// node-postgres Pool, the compat transform and the grant block. migrate-runner.test.ts keeps the
// real modules for target selection and the pre-connect refusal; vi.mock is file-scoped, which is
// why this lives in its own file.
const { dsqlMigrate, applyPostgresCompatible, applyGrants, poolEnd, dsqlQuery } = vi.hoisted(() => ({
  dsqlMigrate: vi.fn(async (..._args: unknown[]) => ({
    success: true as const,
    appliedStatements: 3,
    totalStatements: 49,
    completedMigrations: 1,
    totalMigrations: 2,
  })),
  applyPostgresCompatible: vi.fn(async (..._args: unknown[]) => ({
    appliedFiles: ["0000_dsql_baseline.sql", "0001_installed_licenses.sql"],
  })),
  applyGrants: vi.fn(async (..._args: unknown[]) => {}),
  poolEnd: vi.fn(async () => {}),
  dsqlQuery: vi.fn(async (..._args: unknown[]) => ({ rows: [] as Record<string, unknown>[] })),
}));

vi.mock("@aws/aurora-dsql-drizzle", async (importOriginal) => ({
  // The adapter's own withRetry, so the retry tests below run the real one.
  ...(await importOriginal<typeof import("@aws/aurora-dsql-drizzle")>()),
  drizzle: vi.fn(() => ({ $client: { end: poolEnd, query: dsqlQuery } })),
  migrate: dsqlMigrate,
}));
vi.mock("pg", () => ({
  // A class, not vi.fn(arrow): runMigrations calls `new Pool(...)`, and an arrow is not constructible.
  Pool: class {
    end = poolEnd;
  },
}));
vi.mock("./migrations-compat", () => ({ applyPostgresCompatible }));
vi.mock("./app-role", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./app-role")>()),
  applyGrants,
}));

import type { SqlExecutor } from "./migrations-compat";
import { runMigrations } from "./migrate-runner";

const DSQL_ENV = {
  DSQL_ENDPOINT: "abc.dsql.us-east-1.on.aws",
  DATABASE_APP_IAM_ROLE_ARN: "arn:aws:iam::111122223333:role/opsybots-dashboard-task",
} as unknown as NodeJS.ProcessEnv;
const POSTGRES_ENV = { DATABASE_URL: "postgres://localhost:5432/opsybots" } as unknown as NodeJS.ProcessEnv;

afterEach(() => {
  vi.clearAllMocks();
  dsqlQuery.mockReset();
  dsqlQuery.mockResolvedValue({ rows: [] });
});

describe("runMigrations result", () => {
  it("returns the DSQL migrator's applied-statement count, and logs exactly what it logged before", async () => {
    const lines: string[] = [];
    const result = await runMigrations(DSQL_ENV, (m) => lines.push(m));
    expect(result).toEqual({ kind: "dsql", appliedStatements: 3 });
    expect(lines).toEqual([
      "migrations applied on DSQL (3 new statements)",
      "grants applied to opsybots_app and opsybots_purge",
    ]);
    expect(dsqlMigrate).toHaveBeenCalledWith(expect.anything(), { migrationsFolder: "drizzle" });
    expect(applyGrants).toHaveBeenCalledOnce();
    expect(poolEnd).toHaveBeenCalledOnce();
  });

  it("returns zero when nothing was pending, so the pipeline can tell a no-op from a migration", async () => {
    dsqlMigrate.mockResolvedValueOnce({
      success: true,
      appliedStatements: 0,
      totalStatements: 49,
      completedMigrations: 2,
      totalMigrations: 2,
    });
    const result = await runMigrations(DSQL_ENV, () => {});
    expect(result).toEqual({ kind: "dsql", appliedStatements: 0 });
  });

  it("returns the local Postgres applied-file count, and logs exactly what it logged before", async () => {
    const lines: string[] = [];
    const result = await runMigrations(POSTGRES_ENV, (m) => lines.push(m));
    expect(result).toEqual({ kind: "postgres", appliedFiles: 2 });
    expect(lines).toEqual([
      "migrations applied on Postgres (2 new files)",
      "grants applied to opsybots_app and opsybots_purge",
    ]);
    expect(poolEnd).toHaveBeenCalledOnce();
  });

  it("returns zero files when the local Postgres run had nothing pending, so the count is read and not fixed", async () => {
    applyPostgresCompatible.mockResolvedValueOnce({ appliedFiles: [] });
    const lines: string[] = [];
    const result = await runMigrations(POSTGRES_ENV, (m) => lines.push(m));
    expect(result).toEqual({ kind: "postgres", appliedFiles: 0 });
    expect(lines).toEqual([
      "migrations applied on Postgres (0 new files)",
      "grants applied to opsybots_app and opsybots_purge",
    ]);
  });

  it("rejects, applies no grants and returns nothing when the DSQL migrator reports a failure", async () => {
    dsqlMigrate.mockResolvedValueOnce({
      success: false,
      appliedStatements: 1,
      totalStatements: 49,
      completedMigrations: 0,
      totalMigrations: 2,
      error: { migrationName: "0001_installed_licenses", statementIndex: 0, message: "boom" },
    } as never);
    await expect(runMigrations(DSQL_ENV, () => {})).rejects.toThrow(
      "migration 0001_installed_licenses failed at statement 0: boom",
    );
    expect(applyGrants).not.toHaveBeenCalled();
    expect(poolEnd).toHaveBeenCalledOnce();
  });
});

/**
 * DSQL analyzes a table in the background after a write, and that job updates the same catalog rows
 * a GRANT does. Whichever commits second is refused with SQLSTATE 40001, having done nothing.
 */
describe("the grants on DSQL, when one is refused over a conflict", () => {
  const refused = (message: string) => Object.assign(new Error(message), { code: "40001" });
  const DATA_CONFLICT = "change conflicts with another transaction (OC000)";
  const SCHEMA_CONFLICT = "schema has been updated by another transaction (OC001)";
  /** What applyGrants does with the client it is handed, cut to one statement. */
  const oneStatement = () =>
    applyGrants.mockImplementationOnce(async (client) => {
      await (client as SqlExecutor).query("GRANT SELECT ON t TO r", ["p"]);
    });

  it.each([DATA_CONFLICT, SCHEMA_CONFLICT])("sends the refused statement again: %s", async (message) => {
    oneStatement();
    dsqlQuery.mockRejectedValueOnce(refused(message));
    await expect(runMigrations(DSQL_ENV, () => {})).resolves.toMatchObject({ kind: "dsql" });
    expect(dsqlQuery.mock.calls).toEqual([
      ["GRANT SELECT ON t TO r", ["p"]],
      ["GRANT SELECT ON t TO r", ["p"]],
    ]);
  });

  it("gives up on a statement that keeps being refused, and closes the connection", async () => {
    oneStatement();
    dsqlQuery.mockRejectedValue(refused(DATA_CONFLICT));
    await expect(runMigrations(DSQL_ENV, () => {})).rejects.toMatchObject({ cause: { code: "40001" } });
    expect(dsqlQuery).toHaveBeenCalledTimes(4);
    expect(poolEnd).toHaveBeenCalledOnce();
  });

  it("does not repeat a statement that failed for any other reason", async () => {
    oneStatement();
    dsqlQuery.mockRejectedValue(Object.assign(new Error("permission denied"), { code: "42501" }));
    await expect(runMigrations(DSQL_ENV, () => {})).rejects.toThrow("permission denied");
    expect(dsqlQuery).toHaveBeenCalledTimes(1);
  });
});
