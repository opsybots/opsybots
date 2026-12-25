// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { pruneAuthAttempts } from "./signin-prune";

describe("pruneAuthAttempts", () => {
  it("deletes rows before the retention cutoff and echoes the cutoff", async () => {
    const seen: Date[] = [];
    const deps = {
      now: new Date("2026-10-14T00:00:00Z"),
      async deleteAttemptsBefore(cutoff: Date) {
        seen.push(cutoff);
        return 3;
      },
    };
    const out = await pruneAuthAttempts(deps);
    expect(out.pruned).toBe(3);
    // cutoff is 90 days before now
    expect(seen[0]!.toISOString()).toBe(new Date("2026-07-16T00:00:00Z").toISOString());
    expect(out.capHit).toBe(false);
  });
  it("reports capHit when a pass fills the cap", async () => {
    const out = await pruneAuthAttempts({
      now: new Date("2026-10-14T00:00:00Z"),
      async deleteAttemptsBefore() {
        return 5000;
      },
    });
    expect(out.capHit).toBe(true);
  });
});
