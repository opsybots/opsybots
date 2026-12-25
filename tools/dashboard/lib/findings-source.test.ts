// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";

describe("gatherLatestFindings", () => {
  beforeEach(() => vi.resetModules());

  it("propagates a listAgentIds failure so the page can render the error banner", async () => {
    vi.doMock("@/lib/agent-runs", () => ({
      loadAgentsFull: vi.fn(async () => {
        throw new Error("AccessDenied");
      }),
    }));
    const { gatherLatestFindings } = await import("./findings-source");
    await expect(gatherLatestFindings({} as never)).rejects.toThrow("AccessDenied");
  });

  it("flattens one AgentRef per agent per region", async () => {
    const run = (region: string) => ({
      scope: { aws_region: region },
      run_started_at: "2026-07-01T00:00:00Z",
      findings: [],
    });
    vi.doMock("@/lib/agent-runs", () => ({
      loadAgentsFull: vi.fn(async () => [
        { agent_id: "a", region_runs: [run("us-east-1"), run("us-west-2")], lambda: {}, schedules: [] },
        { agent_id: "b", region_runs: [run("us-east-1")], lambda: {}, schedules: [] },
      ]),
    }));
    const { gatherLatestFindings } = await import("./findings-source");
    const refs = await gatherLatestFindings({} as never);
    expect(refs.map((r) => r.agentId)).toEqual(["a", "a", "b"]);
  });
});

describe("loadLatestFindings", () => {
  beforeEach(() => vi.resetModules());

  it("keeps an agent whose runs could not be read, which the flat list loses", async () => {
    const run = (region: string) => ({
      scope: { aws_region: region },
      run_started_at: "2026-07-01T00:00:00Z",
      findings: [],
    });
    vi.doMock("@/lib/agent-runs", () => ({
      loadAgentsFull: vi.fn(async () => [
        { agent_id: "a", region_runs: [run("us-east-1")], runs_read_failed: false, lambda: {}, schedules: [] },
        { agent_id: "b", region_runs: [], runs_read_failed: true, lambda: {}, schedules: [] },
      ]),
    }));
    const { loadLatestFindings } = await import("./findings-source");
    const out = await loadLatestFindings({} as never);
    expect(out.runs.map((r) => r.agentId)).toEqual(["a"]);
    expect(out.agents.map((a) => [a.agent_id, a.runs_read_failed])).toEqual([
      ["a", false],
      ["b", true],
    ]);
  });
});

describe("gatherSuppressions", () => {
  beforeEach(() => vi.resetModules());

  it("distinguishes a failed read (null) from a legitimately empty file ([])", async () => {
    // This distinction is the live suppression overlay's read-fail-safe: null keeps the baked
    // flags, [] applies the authoritative overlay. Flattening them would silently un-hide
    // suppressed findings on a transient S3 error.
    vi.doMock("@/lib/aws/s3", () => ({
      readSuppressions: vi.fn(async (id: string) => {
        if (id === "broken") throw new Error("AccessDenied");
        return { suppressions: [] };
      }),
    }));
    const { gatherSuppressions } = await import("./findings-source");
    const out = await gatherSuppressions(["ok", "broken"], {} as never);
    expect(out.ok).toEqual([]);
    expect(out.broken).toBeNull();
  });
});
