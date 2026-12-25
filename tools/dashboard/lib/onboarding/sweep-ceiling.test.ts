// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import {
  runSweep,
  SWEEP_BUDGET_MS,
  SWEEP_HANDLER_RESERVE_MS,
  PROBE_PHASE_CEILING_MS,
  type SweepDeps,
} from "./sweep";
import { PROBE_WORST_CASE_MS, PROBE_REQUEST_TIMEOUT_MS } from "./verify";
import { SWEEP_ROW_LIMIT, PREWARM_ROW_LIMIT, type SweepRow } from "@/lib/tenancy/accounts-repo";

/**
 * The tenant ceiling (#183, checkbox 4).
 *
 * The ceiling is derived from the cost of one probe (two sequential AWS round trips), not measured
 * on a large fleet, and these tests pin the derivation so it cannot silently stop being true. They
 * deliberately assert PROPERTIES of the bound, not timings: a wall-clock assertion in CI measures
 * the CI runner.
 *
 * The derivation, stated once so the numbers below are checkable:
 *
 *   budget            = SWEEP_BUDGET_MS (15s), inside PROBE_PHASE_CEILING_MS
 *   per-row cost      = 1 STS AssumeRole + 1 S3 ListObjectsV2, ~150-350ms depending on region
 *   rows per pass     = min(SWEEP_ROW_LIMIT, budget / per-row cost) = min(60, 42..100) = 42..60
 *   full coverage     = ceil(fleet / rows per pass) x 10 min
 *
 * The headline: the sweep no longer has a CLIFF, it has a slope. Past ~60 accounts a pass stops
 * covering the whole fleet in one go and coverage latency grows linearly, which is a very
 * different failure from the pre-#183 behavior where the pass simply exceeded the origin
 * timeout, 504'd, and was retried by EventBridge onto a task still running the previous pass.
 */
const row = (i: number): SweepRow => ({
  id: `row-${i}`,
  tenantId: `t${i}`,
  accountId: String(100000000000 + i),
  label: `Account ${i}`,
  status: "active",
  roleArn: "arn:aws:iam::111122223333:role/r",
  externalId: "x",
  region: "us-east-1",
  bucket: null,
  resourcePrefix: "opsybots",
});

/** Drive a synthetic fleet through repeated passes, each pass claiming the stalest rows. */
function fleetOf(size: number, msPerProbe: number) {
  const rows = Array.from({ length: size }, (_, i) => row(i));
  const sweptAt = new Map<string, number>(); // id -> pass number, absent = never
  let clock = 0;
  let pass = 0;

  async function onePass(limit: number): Promise<number> {
    pass++;
    // The repo's ordering, in memory: never-swept first, then stalest first.
    const claimed = [...rows]
      .sort((a, b) => (sweptAt.get(a.id) ?? -1) - (sweptAt.get(b.id) ?? -1))
      .slice(0, limit);
    const deps: SweepDeps = {
      list: async () => claimed,
      probe: async () => {
        clock += msPerProbe;
        return "scanning";
      },
      activate: async () => {},
      disable: async () => {},
      remove: async () => {},
      markSwept: async (ids) => {
        for (const id of ids) sweptAt.set(id, pass);
      },
    };
    const summary = await runSweep(deps, { now: () => clock, budgetMs: SWEEP_BUDGET_MS });
    return summary.checked;
  }

  return { onePass, coverage: () => sweptAt.size, passes: () => pass };
}

describe("sweep ceiling", () => {
  it("covers a fleet inside SWEEP_ROW_LIMIT in a single pass", async () => {
    // Everything is swept every ten minutes, exactly as before #183. Bounding must cost nothing at
    // small fleet sizes.
    const fleet = fleetOf(SWEEP_ROW_LIMIT, 200);
    expect(await fleet.onePass(SWEEP_ROW_LIMIT)).toBe(SWEEP_ROW_LIMIT);
    expect(fleet.coverage()).toBe(SWEEP_ROW_LIMIT);
  });

  it("covers a fleet 5x the per-pass bound in 5 passes, with no account skipped twice", async () => {
    // This is the property that makes bounding safe, and the one a naive bound gets WRONG: with
    // no cursor a bounded pass re-claims the same head of the queue forever and the tail is
    // never probed at all, which is strictly worse than the unbounded pass it replaced.
    const size = SWEEP_ROW_LIMIT * 5;
    const fleet = fleetOf(size, 200);
    for (let i = 0; i < 5; i++) await fleet.onePass(SWEEP_ROW_LIMIT);

    expect(fleet.coverage()).toBe(size); // every account probed exactly once over 5 passes
    expect(fleet.passes()).toBe(5);
    // At a 10-minute cadence that is 50 minutes to full coverage: a slope, not a cliff.
  });

  it("never claims more than the budget allows, however large the fleet", async () => {
    // A slow fleet (350ms/row, the pessimistic end of the range) hits the DEADLINE before the
    // row limit, which is the case the row limit alone cannot handle.
    const fleet = fleetOf(1000, 350);
    const checked = await fleet.onePass(SWEEP_ROW_LIMIT);
    expect(checked).toBeLessThanOrEqual(SWEEP_ROW_LIMIT);
    expect(checked * 350).toBeLessThanOrEqual(SWEEP_BUDGET_MS + 350); // overshoot <= one row
    expect(checked).toBeGreaterThan(0); // and the budget is not so tight it starves the pass
  });

  it("keeps the WORST-CASE probe phase inside the probe-phase ceiling", async () => {
    // The whole point of the exercise, and the assertion that caught a real error while this was
    // being written: an 18s budget against the shared 8s AWS request timeout came to 34s, which
    // would have shipped a sweep that could still exceed the bound it exists to respect.
    //
    // The ceiling is no HTTP timeout: the pass runs in a scheduled task with no HTTP
    // request in front of it. It is now the promise that the probe phase hands control to the
    // rest of the pass promptly, which matters because listForSweep orders `pending` and
    // `tearing_down` first so a human watching onboarding is not queued behind the fleet.
    //
    // The deadline is checked BEFORE each row, so a pass overshoots by at most one row, and that
    // row is bounded only because the probe clients carry a request timeout AND have retries
    // disabled. Restore the SDK's default 3 attempts and this stops holding.
    const worstCase = SWEEP_BUDGET_MS + PROBE_WORST_CASE_MS + SWEEP_HANDLER_RESERVE_MS;
    expect(worstCase).toBeLessThan(PROBE_PHASE_CEILING_MS);

    // And each term has to be doing real work: a zeroed budget or reserve would satisfy the
    // inequality while removing the bound it represents.
    expect(SWEEP_BUDGET_MS).toBeGreaterThan(0);
    expect(PROBE_WORST_CASE_MS).toBeGreaterThan(0);
    expect(SWEEP_HANDLER_RESERVE_MS).toBeGreaterThan(0);
  });

  it("gives the probe a TIGHTER timeout than the shared render-path one", async () => {
    // The probe's two calls are an AssumeRole and a MaxKeys=1 list. Letting them inherit the
    // 8s render-path ceiling is what broke the arithmetic above, so pin the relationship
    // rather than the constant: raising the shared one must stay safe.
    const { AWS_REQUEST_TIMEOUT_MS } = await import("@/lib/aws/client");
    expect(PROBE_REQUEST_TIMEOUT_MS).toBeLessThan(AWS_REQUEST_TIMEOUT_MS);
  });

  it("warms every account's weekly report far faster than weekly, at any plausible fleet size", async () => {
    // The prewarm's bound is only safe because a report needs warming once per account per
    // WEEK. This pins that headroom rather than leaving it as prose.
    const PASSES_PER_WEEK = (7 * 24 * 60) / 10; // rate(10 minutes)
    const accountsCoveredPerWeek = PREWARM_ROW_LIMIT * PASSES_PER_WEEK;
    expect(accountsCoveredPerWeek).toBeGreaterThan(100_000);
  });
});
