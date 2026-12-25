// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import {
  RUN_COOLDOWN_MS,
  lastRunAt,
  recentKeys,
  runCooldownRemainingMs,
  hasNewerRun,
} from "./run-now";

describe("recentKeys", () => {
  const now = 1_000_000;
  const at = (ms: number) => ({ last_modified: new Date(ms) });

  it("keeps only keys inside the cooldown window", () => {
    const keys = [at(now - 60_000), at(now - RUN_COOLDOWN_MS - 1), at(now - 2 * RUN_COOLDOWN_MS)];
    expect(recentKeys(keys, now, RUN_COOLDOWN_MS)).toEqual([at(now - 60_000)]);
  });

  it("is empty for a quiet agent, which is what keeps the tier lookup free", () => {
    expect(recentKeys([at(now - 3 * RUN_COOLDOWN_MS)], now, RUN_COOLDOWN_MS)).toEqual([]);
  });

  it("treats a key with no last_modified as old, not recent", () => {
    expect(recentKeys([{ last_modified: undefined }], now, RUN_COOLDOWN_MS)).toEqual([]);
  });
});

describe("lastRunAt", () => {
  const t = (ms: number) => ({ last_modified: new Date(ms) });

  it("takes the newest key in the cooldown window", () => {
    expect(lastRunAt([t(500), t(400)])).toBe(500);
  });

  it("is null when nothing ran inside the window, which ALLOWS the run", () => {
    expect(lastRunAt([])).toBeNull();
  });

  it("treats a key with no last_modified as no run rather than as now", () => {
    // Fails OPEN, matching the rest of this path: one extra scan beats blocking a manual run on
    // a timestamp S3 did not give us.
    expect(lastRunAt([{ last_modified: undefined }])).toBeNull();
  });
});

describe("runCooldownRemainingMs", () => {
  const now = 1_000_000;
  it("is 0 when the agent never ran", () => {
    expect(runCooldownRemainingMs(null, now, RUN_COOLDOWN_MS)).toBe(0);
  });
  it("is 0 once the cooldown has elapsed", () => {
    expect(runCooldownRemainingMs(now - RUN_COOLDOWN_MS, now, RUN_COOLDOWN_MS)).toBe(0);
    expect(runCooldownRemainingMs(now - RUN_COOLDOWN_MS - 1, now, RUN_COOLDOWN_MS)).toBe(0);
  });
  it("returns the remaining ms inside the window", () => {
    expect(runCooldownRemainingMs(now - 60_000, now, RUN_COOLDOWN_MS)).toBe(RUN_COOLDOWN_MS - 60_000);
  });
});

describe("hasNewerRun", () => {
  it("true only when a non-null latest key differs from the baseline", () => {
    expect(hasNewerRun("k1", "k2")).toBe(true);
    expect(hasNewerRun(null, "k2")).toBe(true); // first run after a never-run baseline
    expect(hasNewerRun("k1", "k1")).toBe(false);
    expect(hasNewerRun("k1", null)).toBe(false);
    expect(hasNewerRun(null, null)).toBe(false);
  });
});
