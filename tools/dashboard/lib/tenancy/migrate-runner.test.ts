// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import type { AwsDsqlMigrationResult } from "@aws/aurora-dsql-drizzle";
import { assertMigrationSucceeded, DSQL_ADMIN_USER, runMigrations } from "./migrate-runner";
import { resolveDbTarget } from "./db";

const counts = { appliedStatements: 4, totalStatements: 49, completedMigrations: 0, totalMigrations: 1 };

describe("assertMigrationSucceeded", () => {
  it("returns on success", () => {
    expect(() => assertMigrationSucceeded({ success: true, ...counts })).not.toThrow();
  });

  it("throws with the migration name, statement index and message on failure", () => {
    const failed: AwsDsqlMigrationResult = {
      success: false,
      ...counts,
      error: {
        migrationName: "20260917120000",
        statementIndex: 5,
        message: 'relation "tenants" already exists (42P07)',
        sql: 'CREATE TABLE "tenants" (...)',
      },
    };
    expect(() => assertMigrationSucceeded(failed)).toThrow(
      'migration 20260917120000 failed at statement 5: relation "tenants" already exists (42P07)',
    );
  });
});

describe("runMigrations target selection", () => {
  it("migrates DSQL as admin whenever DSQL_ENDPOINT is set, even beside a DATABASE_URL", () => {
    // A developer's .env can carry a local Postgres DATABASE_URL beside DSQL_ENDPOINT. Migrating
    // that database with the DSQL target present would be wrong.
    const env = {
      DSQL_ENDPOINT: "abc.dsql.us-east-1.on.aws",
      DATABASE_URL: "postgres://rds.example/opsybots",
    } as unknown as NodeJS.ProcessEnv;
    expect(resolveDbTarget(env, DSQL_ADMIN_USER)).toEqual({
      kind: "dsql",
      host: "abc.dsql.us-east-1.on.aws",
      user: "admin",
    });
  });

  it("refuses DSQL without the IAM role ARN before opening any connection", async () => {
    const env = { DSQL_ENDPOINT: "abc.dsql.us-east-1.on.aws" } as unknown as NodeJS.ProcessEnv;
    await expect(runMigrations(env, () => {})).rejects.toThrow(/DATABASE_APP_IAM_ROLE_ARN is not set/);
  });
});
