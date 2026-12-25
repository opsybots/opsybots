// SPDX-License-Identifier: Apache-2.0
import { defineConfig } from "vitest/config";
import { fileURLToPath } from "node:url";

const r = (p: string) => fileURLToPath(new URL(p, import.meta.url));

/**
 * The Aurora DSQL integration suite (serverless Phase 1, spec section 5.4), run as `pnpm test:dsql`
 * against the Aurora DSQL cluster DSQL_TEST_ENDPOINT names.
 *
 * A separate config, not a project inside vitest.config.ts, so `pnpm test` can never reach a live
 * cluster: that config includes *.test.ts only, and this one includes *.integration.ts only. No
 * PGlite globalSetup, because nothing here touches PGlite.
 */
export default defineConfig({
  resolve: {
    alias: {
      "@": r("."),
      "server-only": r("./test/server-only-stub.ts"),
    },
  },
  test: {
    environment: "node",
    include: ["lib/**/*.integration.ts"],
    // Every file would share the one test schema on the one cluster.
    fileParallelism: false,
    // Applying the baseline took 278 s in the probe (P10), almost all of it asynchronous index
    // builds, and the migrator test rebuilds an index. Generous, so a slow cluster fails on an
    // assertion rather than a timer.
    hookTimeout: 20 * 60_000,
    testTimeout: 5 * 60_000,
  },
});
