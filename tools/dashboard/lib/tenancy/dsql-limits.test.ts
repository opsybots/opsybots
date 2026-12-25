// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { DSQL_TX_ROW_LIMIT, WRITE_BATCH } from "./dsql-limits";
import { SWEEP_ROW_LIMIT } from "./accounts-repo";

/**
 * Aurora DSQL rejects a transaction that modifies more than 3,000 rows (cascades included). These
 * pins keep every set-based write under that limit.
 */
describe("DSQL transaction row limits", () => {
  it("records AWS's documented limit exactly", () => {
    expect(DSQL_TX_ROW_LIMIT).toBe(3000);
  });

  it("keeps the shared write batch positive and under the limit", () => {
    expect(WRITE_BATCH).toBeGreaterThan(0);
    expect(WRITE_BATCH).toBeLessThan(DSQL_TX_ROW_LIMIT);
  });

  it("keeps every single-statement write bound under the limit", () => {
    // SWEEP_ROW_LIMIT bounds the probe pass's markSwept. AUDIT_PRUNE_CAP stays out: it is a
    // per-pass cap that WRITE_BATCH batches, not a single-statement bound.
    expect(SWEEP_ROW_LIMIT).toBeLessThan(DSQL_TX_ROW_LIMIT);
  });
});
