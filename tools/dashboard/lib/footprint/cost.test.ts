// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { buildCostModel, COST_WINDOW_DAYS, type CostInputs } from "./cost";
import { US_EAST_1_PRICES } from "./prices";

const BASE: CostInputs = {
  runs: [],
  memoryMbByAgent: {},
  storageBytes: 0,
  windowDays: COST_WINDOW_DAYS,
};

describe("buildCostModel", () => {
  it("sums Bedrock cost across every run in the window and labels it metered", () => {
    const m = buildCostModel(
      {
        ...BASE,
        runs: [
          { agentId: "cost-watchdog", modelCostUsd: 0.12, durationSeconds: 0 },
          { agentId: "cost-watchdog", modelCostUsd: 0.08, durationSeconds: 0 },
          { agentId: "iam-auditor", modelCostUsd: 0.3, durationSeconds: 0 },
        ],
      },
      US_EAST_1_PRICES,
    );
    const bedrock = m.components.find((c) => c.id === "bedrock")!;
    expect(bedrock.usd).toBeCloseTo(0.5, 6);
    expect(bedrock.basis).toBe("metered");
  });

  it("sums ALL runs, not the latest per region", () => {
    // latestRunPerRegion collapses to one run per region for the display path. Using it here
    // would undercount a cost of ownership by roughly the number of runs in the window.
    const runs = Array.from({ length: 12 }, () => ({
      agentId: "cost-watchdog", modelCostUsd: 0.1, durationSeconds: 0,
    }));
    const m = buildCostModel({ ...BASE, runs }, US_EAST_1_PRICES);
    expect(m.components.find((c) => c.id === "bedrock")!.usd).toBeCloseTo(1.2, 6);
  });

  it("derives Lambda cost from duration times memory plus per-request cost", () => {
    const m = buildCostModel(
      {
        ...BASE,
        runs: [{ agentId: "cost-watchdog", modelCostUsd: 0, durationSeconds: 60 }],
        memoryMbByAgent: { "cost-watchdog": 1024 },
      },
      US_EAST_1_PRICES,
    );
    const lambda = m.components.find((c) => c.id === "lambda")!;
    // 60s at 1 GB = 60 GB-seconds, plus one request.
    const expected = 60 * US_EAST_1_PRICES.lambdaGbSecondUsd + US_EAST_1_PRICES.lambdaRequestUsd;
    expect(lambda.usd).toBeCloseTo(expected, 10);
    expect(lambda.basis).toBe("derived");
  });

  it("skips Lambda cost for a run whose function memory is unknown rather than assuming one", () => {
    const m = buildCostModel(
      {
        ...BASE,
        runs: [{ agentId: "ghost", modelCostUsd: 0, durationSeconds: 600 }],
        memoryMbByAgent: {},
      },
      US_EAST_1_PRICES,
    );
    const lambda = m.components.find((c) => c.id === "lambda")!;
    expect(lambda.usd).toBe(0);
    expect(lambda.detail).toMatch(/1 run/);
  });

  it("does not read a memory value off Object.prototype for a hostile agent id", () => {
    // agentId comes from a run document in the customer's bucket. A bare Record lookup would
    // return Object.prototype.constructor here, pass a truthiness check, and yield NaN.
    const m = buildCostModel(
      {
        ...BASE,
        runs: [{ agentId: "constructor", modelCostUsd: 0, durationSeconds: 600 }],
        memoryMbByAgent: {},
      },
      US_EAST_1_PRICES,
    );
    const lambda = m.components.find((c) => c.id === "lambda")!;
    expect(lambda.usd).toBe(0);
    expect(Number.isFinite(m.totalUsd)).toBe(true);
  });

  it("prorates S3 storage to the window and labels it derived", () => {
    const gib = 1024 ** 3;
    const m = buildCostModel({ ...BASE, storageBytes: 10 * gib }, US_EAST_1_PRICES);
    const s3 = m.components.find((c) => c.id === "s3-storage")!;
    expect(s3.usd).toBeCloseTo(10 * US_EAST_1_PRICES.s3StandardGbMonthUsd, 6);
    expect(s3.basis).toBe("derived");
  });

  it("totals the components and names what it deliberately omits", () => {
    const m = buildCostModel(
      { ...BASE, runs: [{ agentId: "a", modelCostUsd: 1, durationSeconds: 0 }] },
      US_EAST_1_PRICES,
    );
    expect(m.totalUsd).toBeCloseTo(m.components.reduce((s, c) => s + c.usd, 0), 10);
    expect(m.omitted.length).toBeGreaterThan(0);
  });

  it("carries the price provenance so the page can state it", () => {
    const m = buildCostModel(BASE, US_EAST_1_PRICES);
    expect(m.pricesAsOf).toBe(US_EAST_1_PRICES.asOf);
    expect(m.priceBasisRegion).toBe("us-east-1");
    expect(m.windowDays).toBe(30);
  });

  it("reports the region of the price table actually used, not anything the caller could supply", () => {
    // CostInputs carries no region field: priceBasisRegion must come from prices.region alone, so
    // a caller cannot make the model claim a customer's real region priced numbers that are
    // actually us-east-1's (pricesFor() always returns US_EAST_1_PRICES today).
    const otherRegionPrices = { ...US_EAST_1_PRICES, region: "eu-west-2" };
    const m = buildCostModel(BASE, otherRegionPrices);
    expect(m.priceBasisRegion).toBe("eu-west-2");
  });

  it("excludes a run whose Bedrock cost is NaN or infinite, and keeps the total finite", () => {
    const m = buildCostModel(
      {
        ...BASE,
        runs: [
          { agentId: "a", modelCostUsd: 0.5, durationSeconds: 0 },
          { agentId: "b", modelCostUsd: NaN, durationSeconds: 0 },
          { agentId: "c", modelCostUsd: Infinity, durationSeconds: 0 },
          { agentId: "d", modelCostUsd: -Infinity, durationSeconds: 0 },
        ],
      },
      US_EAST_1_PRICES,
    );
    const bedrock = m.components.find((c) => c.id === "bedrock")!;
    expect(bedrock.usd).toBeCloseTo(0.5, 6);
    expect(bedrock.detail).toMatch(/3 runs excluded/);
    expect(Number.isFinite(m.totalUsd)).toBe(true);
  });

  it("includes a negative but finite Bedrock cost rather than treating it as invalid", () => {
    // A credit or reversal is a legitimate finite number; only non-finite values are excluded.
    const m = buildCostModel(
      { ...BASE, runs: [{ agentId: "a", modelCostUsd: -0.2, durationSeconds: 0 }] },
      US_EAST_1_PRICES,
    );
    const bedrock = m.components.find((c) => c.id === "bedrock")!;
    expect(bedrock.usd).toBeCloseTo(-0.2, 6);
    expect(Number.isFinite(m.totalUsd)).toBe(true);
  });

  it("excludes a run whose duration is negative or non-finite from the Lambda component", () => {
    const m = buildCostModel(
      {
        ...BASE,
        runs: [
          { agentId: "cost-watchdog", modelCostUsd: 0, durationSeconds: 60 },
          { agentId: "cost-watchdog", modelCostUsd: 0, durationSeconds: -1000 },
          { agentId: "cost-watchdog", modelCostUsd: 0, durationSeconds: NaN },
          { agentId: "cost-watchdog", modelCostUsd: 0, durationSeconds: Infinity },
        ],
        memoryMbByAgent: { "cost-watchdog": 1024 },
      },
      US_EAST_1_PRICES,
    );
    const lambda = m.components.find((c) => c.id === "lambda")!;
    const expected = 60 * US_EAST_1_PRICES.lambdaGbSecondUsd + US_EAST_1_PRICES.lambdaRequestUsd;
    expect(lambda.usd).toBeCloseTo(expected, 10);
    expect(lambda.detail).toMatch(/3 runs excluded/);
    expect(Number.isFinite(m.totalUsd)).toBe(true);
  });

  it("says the storage figure is a floor, not a total, when the listing was capped", () => {
    const gib = 1024 ** 3;
    const m = buildCostModel(
      { ...BASE, storageBytes: 10 * gib, storageIncomplete: true },
      US_EAST_1_PRICES,
    );
    const s3 = m.components.find((c) => c.id === "s3-storage")!;
    // Still the same number: a partial number is disclosed, never withheld or zeroed.
    expect(s3.usd).toBeCloseTo(10 * US_EAST_1_PRICES.s3StandardGbMonthUsd, 6);
    expect(s3.detail).toMatch(/floor/i);
  });

  it("says the storage figure covers run objects only", () => {
    // observe.ts sums only objects matching the run-key pattern, so _reports/, _config/ and
    // drift-watcher's _inventory/ snapshots (and noncurrent versions) are all excluded. Labelling
    // that "Stored object sizes" unqualified presented a subset as the whole bucket.
    const m = buildCostModel({ ...BASE, storageBytes: 1024 ** 3 }, US_EAST_1_PRICES);
    const s3 = m.components.find((c) => c.id === "s3-storage")!;
    expect(s3.detail).toMatch(/run objects/i);
  });

  it("does not mention incompleteness for storage when storageIncomplete is left at its default", () => {
    const gib = 1024 ** 3;
    const m = buildCostModel({ ...BASE, storageBytes: gib }, US_EAST_1_PRICES);
    const s3 = m.components.find((c) => c.id === "s3-storage")!;
    expect(s3.detail).not.toMatch(/floor/i);
  });

  it("says the run-based totals cover only the most recent runs, when runsCapped is set", () => {
    const m = buildCostModel(
      {
        ...BASE,
        runs: [{ agentId: "cost-watchdog", modelCostUsd: 0.1, durationSeconds: 60 }],
        memoryMbByAgent: { "cost-watchdog": 1024 },
        runsCapped: true,
      },
      US_EAST_1_PRICES,
    );
    const bedrock = m.components.find((c) => c.id === "bedrock")!;
    const lambda = m.components.find((c) => c.id === "lambda")!;
    // Still the same numbers: a capped total is disclosed, never withheld or zeroed.
    expect(bedrock.usd).toBeCloseTo(0.1, 6);
    expect(bedrock.detail).toMatch(/held more runs than were read/i);
    expect(lambda.detail).toMatch(/held more runs than were read/i);
    // "The window held more than we read" and "we could not read N runs" are different facts
    // about different failures; setting runsCapped alone must not also claim runs were unreadable.
    expect(bedrock.detail).not.toMatch(/could not be read/i);
  });

  it("says exactly how many runs could not be read, and does so distinctly from a cap", () => {
    const m = buildCostModel(
      {
        ...BASE,
        runs: [{ agentId: "cost-watchdog", modelCostUsd: 0.1, durationSeconds: 60 }],
        memoryMbByAgent: { "cost-watchdog": 1024 },
        runsUnreadable: 3,
      },
      US_EAST_1_PRICES,
    );
    const bedrock = m.components.find((c) => c.id === "bedrock")!;
    const lambda = m.components.find((c) => c.id === "lambda")!;
    // The count is the whole point: a customer reading "some runs" cannot tell three from three
    // hundred, which is the difference between a number they can trust and one they cannot.
    expect(bedrock.detail).toMatch(/3 runs could not be read/i);
    expect(lambda.detail).toMatch(/3 runs could not be read/i);
    expect(bedrock.detail).not.toMatch(/held more runs than were read/i);
  });

  it("uses singular phrasing for a single unreadable run, not the plural default", () => {
    const m = buildCostModel(
      { ...BASE, runs: [], runsUnreadable: 1 },
      US_EAST_1_PRICES,
    );
    const bedrock = m.components.find((c) => c.id === "bedrock")!;
    expect(bedrock.detail).toContain("1 run could not be read and is excluded");
    expect(bedrock.detail).not.toContain("1 runs");
  });

  it("states both facts together when the window was both capped and partly unreadable", () => {
    const m = buildCostModel(
      { ...BASE, runs: [], runsCapped: true, runsUnreadable: 5 },
      US_EAST_1_PRICES,
    );
    const bedrock = m.components.find((c) => c.id === "bedrock")!;
    expect(bedrock.detail).toMatch(/held more runs than were read/i);
    expect(bedrock.detail).toMatch(/5 runs could not be read/i);
  });

  it("does not mention incompleteness for runs when both flags are left at their default", () => {
    const m = buildCostModel(
      {
        ...BASE,
        runs: [{ agentId: "cost-watchdog", modelCostUsd: 0.1, durationSeconds: 60 }],
        memoryMbByAgent: { "cost-watchdog": 1024 },
      },
      US_EAST_1_PRICES,
    );
    const bedrock = m.components.find((c) => c.id === "bedrock")!;
    const lambda = m.components.find((c) => c.id === "lambda")!;
    expect(bedrock.detail).not.toMatch(/could not be read/i);
    expect(bedrock.detail).not.toMatch(/held more runs than were read/i);
    expect(lambda.detail).not.toMatch(/could not be read/i);
    expect(lambda.detail).not.toMatch(/held more runs than were read/i);
  });

  it("uses singular phrasing when exactly one run is counted, not the plural default", () => {
    const m = buildCostModel(
      {
        ...BASE,
        runs: [{ agentId: "cost-watchdog", modelCostUsd: 0.1, durationSeconds: 60 }],
        memoryMbByAgent: { "cost-watchdog": 1024 },
      },
      US_EAST_1_PRICES,
    );
    const bedrock = m.components.find((c) => c.id === "bedrock")!;
    const lambda = m.components.find((c) => c.id === "lambda")!;
    expect(bedrock.detail).toContain("1 run.");
    expect(bedrock.detail).not.toContain("1 runs");
    expect(lambda.detail).toContain("1 run.");
    expect(lambda.detail).not.toContain("1 runs");
  });
});
