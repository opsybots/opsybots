// SPDX-License-Identifier: Apache-2.0
import { defineConfig } from "vitest/config";
import base from "./vitest.config";

/**
 * The jobs pass scale harness (lib/jobs/jobs-pass.scale.ts), run as `pnpm bench:jobs`.
 *
 * A separate config, the way vitest.dsql.config.ts isolates *.integration.ts: vitest.config.ts
 * includes *.test.ts only, so `pnpm test` never runs the harness, and this config includes
 * *.scale.ts only. Everything else is the default config's, so makeTestDb restores from the same
 * PGlite seed (its globalSetup) and no AWS call can leave the machine (its env).
 */
export default defineConfig({
  ...base,
  test: {
    ...base.test,
    include: ["lib/**/*.scale.ts"],
    // The results table IS the output, so pin the reporter that prints a passing test's console.
    // Vitest picks a quieter one by itself in some environments, which would hide it.
    reporters: ["default"],
    // One fleet size runs for minutes of real time: one brief per account, one after another,
    // each sleeping BEDROCK_BRIEF_MS / TIME_SCALE, over as many passes as a new week needs.
    testTimeout: 10 * 60_000,
  },
});
