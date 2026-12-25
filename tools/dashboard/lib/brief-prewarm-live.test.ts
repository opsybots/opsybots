// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";

/**
 * `livePrewarmDeps` in its own file, because it resolves its repos through dynamic `import()`
 * and so needs those modules mocked, which the pure `prewarmReports` tests must not be.
 */
const listForSweep = vi.fn(async (_limit?: number): Promise<{ tenantId: string }[]> => []);
const PREWARM_ROW_LIMIT = 200;

vi.mock("@/lib/tenancy/accounts-repo", () => ({
  getAccountsRepo: () => ({ listForSweep }),
  PREWARM_ROW_LIMIT,
}));

import { livePrewarmDeps } from "./brief-prewarm";

beforeEach(() => {
  listForSweep.mockClear();
});

describe("livePrewarmDeps.list", () => {
  it("claims a BOUNDED page rather than the whole fleet", async () => {
    // #183. Each account costs a header-tier read of every agent, roughly 37 AWS calls, so an
    // unbounded pass over a four-figure fleet is tens of thousands of calls every ten minutes.
    // The bound is safe here specifically because a report needs warming once per account per
    // WEEK and the sweep fires ~1008 times a week.
    await livePrewarmDeps.list();
    expect(listForSweep).toHaveBeenCalledWith(PREWARM_ROW_LIMIT);
  });

  it("uses a bound that is a real number, not undefined", async () => {
    // `listForSweep(undefined)` is unbounded and reads as bounded at the call site, which is
    // exactly how this regresses silently: a renamed or removed constant yields undefined,
    // TypeScript accepts it (the parameter is optional), and the pass quietly goes unbounded.
    await livePrewarmDeps.list();
    const arg = listForSweep.mock.calls[0]![0];
    expect(typeof arg).toBe("number");
    expect(arg).toBeGreaterThan(0);
  });

  it("hands on every row it claimed: no account is left out of its weekly report", async () => {
    const rows = [
      { tenantId: "t-1", accountId: "a1" },
      { tenantId: "t-2", accountId: "a2" },
    ];
    listForSweep.mockResolvedValueOnce(rows as never);
    expect(await livePrewarmDeps.list()).toEqual(rows);
  });
});
