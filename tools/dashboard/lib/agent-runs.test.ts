// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { deployedRegions, fetchCovering, RUN_WINDOW_CAP, MAX_TARGETED_BATCHES } from "./agent-runs";
import { latestRunPerRegion } from "./pillars";

type Doc = { id: string; scope: { aws_region: string } };

/** Newest-first keys, each mapping to a doc in the given region. */
function corpus(regions: string[]): { keys: string[]; byKey: Map<string, Doc> } {
  const keys: string[] = [];
  const byKey = new Map<string, Doc>();
  regions.forEach((region, i) => {
    const key = `k${i}`;
    keys.push(key);
    byKey.set(key, { id: key, scope: { aws_region: region } });
  });
  return { keys, byKey };
}

/** Counts what was actually read, which is the metric every assertion below turns on. */
function batcher<T>(byKey: Map<string, T>, counter: { fetched: number }) {
  return async (batch: string[]) => {
    counter.fetched += batch.length;
    return batch.map((k) => byKey.get(k)).filter((d): d is T => d !== undefined);
  };
}

describe("deployedRegions", () => {
  it("splits the comma-separated REGIONS env", () => {
    expect(deployedRegions("us-east-1,us-west-2")).toEqual(["us-east-1", "us-west-2"]);
  });
  it("tolerates whitespace and trailing separators", () => {
    expect(deployedRegions(" us-east-1 , us-west-2 ,")).toEqual(["us-east-1", "us-west-2"]);
  });
  it("returns empty for undefined, a function with no REGIONS variable", () => {
    expect(deployedRegions(undefined)).toEqual([]);
    expect(deployedRegions("")).toEqual([]);
  });
});

describe("fetchCovering", () => {
  it("stops once every wanted region is covered", async () => {
    // 15 keys, all us-east-1, one deployed region: only the first batch should be read.
    const { keys, byKey } = corpus(Array(15).fill("us-east-1"));
    const counter = { fetched: 0 };
    const out = await fetchCovering(keys, ["us-east-1"], batcher(byKey, counter));
    expect(counter.fetched).toBe(1);
    expect(out).toHaveLength(1);
  });

  it("keeps reading until a late region appears", async () => {
    // Two regions, but us-west-2 only shows up at position 5.
    const regions = ["us-east-1", "us-east-1", "us-east-1", "us-east-1", "us-east-1", "us-west-2"];
    const { keys, byKey } = corpus([...regions, ...Array(9).fill("us-east-1")]);
    const counter = { fetched: 0 };
    const out = await fetchCovering(keys, ["us-east-1", "us-west-2"], batcher(byKey, counter));
    expect(counter.fetched).toBe(6);
    expect(out.map((d) => d.scope.aws_region)).toContain("us-west-2");
  });

  it("reads the whole capped window when want is empty", async () => {
    const { keys, byKey } = corpus(Array(20).fill("us-east-1"));
    const counter = { fetched: 0 };
    await fetchCovering(keys, [], batcher(byKey, counter));
    expect(counter.fetched).toBe(RUN_WINDOW_CAP);
  });

  it("never exceeds the cap even when a wanted region never appears", async () => {
    // A generic guard, independent of any particular agent's REGIONS shape: even when three
    // of the four wanted regions are never present in the window, the read count must still
    // stop at the cap rather than run past it. Exact equality also pins the other half of
    // what this test claims: it keeps reading (rather than stopping early on partial
    // coverage) until it actually hits the cap.
    const { keys, byKey } = corpus(Array(20).fill("us-east-1"));
    const counter = { fetched: 0 };
    await fetchCovering(keys, ["us-east-1", "us-west-2", "eu-west-1", "ap-southeast-2"], batcher(byKey, counter));
    expect(counter.fetched).toBe(RUN_WINDOW_CAP);
  });

  it("bounds round trips when a wanted region never appears (known gap: not exercised by account-global agents)", async () => {
    // iam-auditor and commitment-scanner define no REGIONS env at all (see fetchCovering's
    // docstring), so they never reach this path in practice; this test is a generic guard on
    // the mechanism itself, using a single never-appearing wanted region as the simplest case
    // that reaches it. Without a batch-count bound, a single-region `want` reads one key per
    // round trip for the whole window (15 sequential round trips here); with it, the loop
    // gives up on early stopping after MAX_TARGETED_BATCHES and reads the remainder in one.
    const { keys, byKey } = corpus(Array(RUN_WINDOW_CAP).fill("us-east-1"));
    const counter = { fetched: 0 };
    const batches = { count: 0 };
    const countingBatcher = async (batch: string[]) => {
      batches.count += 1;
      return batcher(byKey, counter)(batch);
    };
    await fetchCovering(keys, ["us-west-2"], countingBatcher);
    expect(batches.count).toBeLessThanOrEqual(MAX_TARGETED_BATCHES + 1);
    expect(counter.fetched).toBe(RUN_WINDOW_CAP);
  });

  it("returns the same latest-run-per-region result as reading the full window", async () => {
    // The regression that matters: early stopping must not change what renders.
    // No casts: latestRunPerRegion is constrained to RunRef, the two fields it actually
    // reads, so these small fixtures satisfy it directly.
    // Padded with two older trailing duplicates so the corpus has slack past the point
    // coverage completes: without it, the batch that reaches eu-west-1 also exhausts the
    // rest of the array, and "full" reads no more than "early" did (a tie, not a saving).
    const regions = ["us-east-1", "us-west-2", "us-east-1", "eu-west-1", "us-west-2", "us-east-1", "us-west-2"];
    const byKey = new Map(
      regions.map((region, i) => [
        `k${i}`,
        // Newest first, matching listRunKeys' LastModified-descending sort.
        { id: `k${i}`, scope: { aws_region: region }, run_started_at: new Date(Date.UTC(2026, 6, 20 - i)).toISOString() },
      ]),
    );
    const keys = [...byKey.keys()];
    const stop = { fetched: 0 };
    const all = { fetched: 0 };

    const early = await fetchCovering(keys, ["us-east-1", "us-west-2", "eu-west-1"], batcher(byKey, stop));
    const full = await fetchCovering(keys, [], batcher(byKey, all));

    expect(latestRunPerRegion(early)).toEqual(latestRunPerRegion(full));
    expect(stop.fetched).toBeLessThan(all.fetched);
  });

  it("known limitation, not a desired property: an early stop can pin a region to an older run when write order and start order diverge", async () => {
    // fetchCovering treats key order (S3 LastModified descending, from listRunKeys) as a proxy
    // for run_started_at order, which is what latestRunPerRegion actually compares. The two
    // usually agree but do not have to: a scheduled run that starts first but finishes (and so
    // is written) last still lands on the newest key, while a "Run now" invoke that starts
    // later but finishes sooner writes an older key in the same region. Here k0 (the newest
    // key) holds the EARLIER-started run and k1 (an older key) holds the LATER-started run for
    // the same region. fetchCovering stops as soon as it has seen one document for the wanted
    // region, so it never reads k1, and latestRunPerRegion is left choosing among only what was
    // read: it picks k0, even though k1's run actually started later. Reading the full window
    // does see k1 and picks it instead, so the two disagree. The consequence is cosmetic (that
    // region shows a slightly stale run until the next cycle, never a wrong region), which is
    // why this is documented on fetchCovering as a known limitation rather than fixed here.
    const byKey = new Map([
      [
        "k0",
        {
          id: "k0",
          scope: { aws_region: "us-east-1" },
          run_started_at: new Date(Date.UTC(2026, 6, 20, 10, 0)).toISOString(),
        },
      ],
      [
        "k1",
        {
          id: "k1",
          scope: { aws_region: "us-east-1" },
          run_started_at: new Date(Date.UTC(2026, 6, 20, 12, 0)).toISOString(),
        },
      ],
    ]);
    const keys = ["k0", "k1"]; // newest-write-first, per listRunKeys

    const early = await fetchCovering(keys, ["us-east-1"], batcher(byKey, { fetched: 0 }));
    const full = await fetchCovering(keys, [], batcher(byKey, { fetched: 0 }));

    expect(latestRunPerRegion(early)).toEqual([byKey.get("k0")]);
    expect(latestRunPerRegion(full)).toEqual([byKey.get("k1")]);
    expect(latestRunPerRegion(early)).not.toEqual(latestRunPerRegion(full));
  });
});
