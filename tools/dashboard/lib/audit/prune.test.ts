// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { pruneAuditEvents } from "./prune";
import { AUDIT_RETENTION_DAYS, AUDIT_PRUNE_CAP } from "./config";

const DAY_MS = 24 * 60 * 60 * 1000;

describe("pruneAuditEvents", () => {
  it("cuts off exactly AUDIT_RETENTION_DAYS before now", async () => {
    const now = new Date("2026-08-29T00:00:00.000Z");
    let seen: Date | null = null;
    const out = await pruneAuditEvents({
      now,
      async deleteEventsBefore(cutoff) {
        seen = cutoff;
        return 3;
      },
    });
    expect(seen!.getTime()).toBe(now.getTime() - AUDIT_RETENTION_DAYS * DAY_MS);
    expect(out.pruned).toBe(3);
    expect(out.cutoff).toBe(seen!.toISOString());
    expect(out.capHit).toBe(false);
  });

  it("reports capHit when the pass deleted a full batch", async () => {
    const out = await pruneAuditEvents({
      now: new Date("2026-08-29T00:00:00.000Z"),
      deleteEventsBefore: async () => AUDIT_PRUNE_CAP,
    });
    expect(out.capHit).toBe(true);
  });

  it("does not catch errors, leaving the decision to the sweep route", async () => {
    await expect(
      pruneAuditEvents({
        now: new Date(),
        deleteEventsBefore: async () => {
          throw new Error("db down");
        },
      }),
    ).rejects.toThrow("db down");
  });
});
