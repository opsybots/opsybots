// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { applyReconcile, type ReconcileIo } from "./reconcile-run";
import type { ReconcileOp } from "./reconcile";

function io(): ReconcileIo & { calls: string[] } {
  const calls: string[] = [];
  return {
    calls,
    put: vi.fn(async (r, e, s) => void calls.push(`put:${r}:${e}:${s}`)),
    enable: vi.fn(async (r) => void calls.push(`enable:${r}`)),
    disable: vi.fn(async (r) => void calls.push(`disable:${r}`)),
  };
}

describe("applyReconcile", () => {
  it("dispatches each op to the matching IO call", async () => {
    const ops: ReconcileOp[] = [
      { kind: "put", ruleName: "r1", scheduleExpression: "cron(0 13 ? * MON *)", state: "ENABLED" },
      { kind: "disable", ruleName: "r2" },
      { kind: "enable", ruleName: "r3" },
    ];
    const x = io();
    const n = await applyReconcile(ops, x);
    expect(n).toBe(3);
    expect(x.calls).toEqual(["put:r1:cron(0 13 ? * MON *):ENABLED", "disable:r2", "enable:r3"]);
  });
  it("returns 0 and makes no calls for an empty op list", async () => {
    const x = io();
    expect(await applyReconcile([], x)).toBe(0);
    expect(x.calls).toEqual([]);
  });
});
