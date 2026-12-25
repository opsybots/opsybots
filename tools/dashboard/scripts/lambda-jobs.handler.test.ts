// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";

// vi.hoisted so the factories below can reference the spies: vi.mock is hoisted above imports.
// Rest-typed so tsc accepts toHaveBeenCalledWith(...) on them; a bare vi.fn() infers zero params.
const { runJobsPass, runBriefRegenerate } = vi.hoisted(() => ({
  runJobsPass: vi.fn(async (..._args: unknown[]) => ({ jobs: [], failures: 0, skipped: 0, durationMs: 1, deadlineHit: false })),
  runBriefRegenerate: vi.fn(async (..._args: unknown[]) => ({ outcome: "regenerated", durationMs: 1 })),
}));

vi.mock("../lib/jobs/pass", () => ({ runJobsPass }));
vi.mock("../lib/jobs/pass-live", () => ({ liveJobsPassDeps: () => ({}) }));
vi.mock("../lib/tenancy/db", () => ({ closePool: vi.fn(async () => {}) }));
vi.mock("../lib/jobs/brief-regenerate", () => ({ runBriefRegenerate, liveBriefRegenerateDeps: () => ({}) }));

import { handler } from "./lambda-jobs";

const TENANT = "5f0c2b1e-7a41-4c3b-9d0e-1f2a3b4c5d6e";
const LEASE = "0b6f9c1d-2e3a-4b5c-8d7e-6f5a4b3c2d1e";
const BRIEF = { opsybotsBrief: { tenantId: TENANT, accountId: "111122223333", lease: LEASE } };

beforeEach(() => vi.clearAllMocks());
afterEach(() => vi.restoreAllMocks());

describe("handler dispatch", () => {
  it("a valid brief request takes the brief path and never runs a pass", async () => {
    await handler(BRIEF);
    expect(runBriefRegenerate).toHaveBeenCalledWith(
      { ok: true, request: BRIEF.opsybotsBrief },
      expect.anything(),
    );
    expect(runJobsPass).not.toHaveBeenCalled();
  });

  it("a MALFORMED brief request is refused on the brief path, never run as a pass", async () => {
    await handler({ opsybotsBrief: {} });
    expect(runBriefRegenerate).toHaveBeenCalledWith({ ok: false, reason: "bad_shape" }, expect.anything());
    expect(runJobsPass).not.toHaveBeenCalled();
  });

  it("a brief request carrying a fault injection is refused, and the injection is NOT honored", async () => {
    const stderr = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    await handler({ ...BRIEF, opsybotsInject: { throw: true } });
    expect(runBriefRegenerate).toHaveBeenCalledWith(
      { ok: false, reason: "extra_top_level_keys" },
      expect.anything(),
    );
    expect(runJobsPass).not.toHaveBeenCalled();
    expect(stderr).not.toHaveBeenCalledWith(expect.stringContaining("jobs_fault_injected"));
  });

  it("a scheduled EventBridge event runs the pass and never the brief path", async () => {
    await handler({ source: "aws.events", "detail-type": "Scheduled Event" });
    expect(runJobsPass).toHaveBeenCalledOnce();
    expect(runBriefRegenerate).not.toHaveBeenCalled();
  });

  it("no event at all runs the pass", async () => {
    await handler(undefined);
    expect(runJobsPass).toHaveBeenCalledOnce();
    expect(runBriefRegenerate).not.toHaveBeenCalled();
  });
});
