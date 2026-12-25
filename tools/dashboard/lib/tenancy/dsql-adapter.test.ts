// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { drizzle, migrate, isDsqlRetryableError } from "@aws/aurora-dsql-drizzle";

/**
 * The Aurora DSQL Drizzle adapter is pinned EXACTLY (serverless Phase 1, finding F6): 0.1.0's README
 * said the transform removes foreign keys while 0.1.0 kept them NOT VALID, so a version change can
 * silently change what a generated migration contains. A bump must be a reviewed decision.
 * 0.2.0 documents the NOT VALID behavior, and its one runtime change makes migrate() refuse an
 * asynchronous DDL statement that returns no job id (unless it was a skipped IF NOT EXISTS); every
 * index in drizzle/ is created ASYNC and returns one, which the DSQL integration job exercises.
 *
 * dsql-lint is pinned exactly as well, at 0.2.22. It must be 0.2.20 or later: 0.2.19 reports the
 * partial unique index invitations_pending_email_uq as unfixable, which the Phase 1 probe disproved
 * (P8), and the adapter's generate refuses to write a file that holds an unfixable statement. The
 * adapter's CLI and the migration gate (dsql-migrations.test.ts) must lint with that same version.
 */
const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const ADAPTER = "@aws/aurora-dsql-drizzle";
const ADAPTER_VERSION = "0.2.0";
const DSQL_LINT = "@aws/dsql-lint";
const DSQL_LINT_VERSION = "0.2.22";

function readJson(file: string): Record<string, unknown> {
  return JSON.parse(readFileSync(file, "utf8")) as Record<string, unknown>;
}

describe("Aurora DSQL Drizzle adapter", () => {
  it("is a runtime dependency pinned to an exact version", () => {
    const pkg = readJson(path.join(ROOT, "package.json"));
    const deps = pkg.dependencies as Record<string, string>;
    expect(deps[ADAPTER]).toBe(ADAPTER_VERSION);
  });

  it("resolves to the pinned version under vitest", () => {
    const installed = readJson(path.join(ROOT, "node_modules", ADAPTER, "package.json"));
    expect(installed.version).toBe(ADAPTER_VERSION);
    expect(typeof drizzle).toBe("function");
    expect(typeof migrate).toBe("function");
  });

  it("lints with the pinned dsql-lint, the same copy for the gate and for the adapter's CLI", () => {
    const pkg = readJson(path.join(ROOT, "package.json"));
    const devDeps = pkg.devDependencies as Record<string, string>;
    expect(devDeps[DSQL_LINT]).toBe(DSQL_LINT_VERSION);
    const gateCopy = readJson(path.join(ROOT, "node_modules", DSQL_LINT, "package.json"));
    expect(gateCopy.version).toBe(DSQL_LINT_VERSION);
    const fromAdapter = createRequire(createRequire(import.meta.url).resolve(ADAPTER));
    const adapterCopy = readJson(fromAdapter.resolve(`${DSQL_LINT}/package.json`));
    expect(adapterCopy.version).toBe(DSQL_LINT_VERSION);
  });

  it("classifies SQLSTATE 40001 as retryable, which withTx relies on", () => {
    expect(isDsqlRetryableError({ code: "40001" })).toBe(true);
    expect(isDsqlRetryableError({ code: "23505" })).toBe(false);
  });
});
