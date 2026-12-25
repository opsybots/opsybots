// SPDX-License-Identifier: Apache-2.0
/**
 * That the read path actually READS THROUGH the cache (#184).
 *
 * s3-cache.test.ts proves the cache caches. This proves lib/agent-runs.ts, the single loader
 * every run read goes through, is wired to it, which is the half a well-tested module cannot
 * cover on its own: deleting the wiring leaves that suite entirely green.
 *
 * agent-runs.wiring.test.ts deliberately uses a context with NO cacheScope, so it exercises the
 * uncached path and its call counts stay meaningful. This file is the mirror of it.
 */
import { describe, it, expect, vi, beforeEach } from "vitest";
import type { AccountContext } from "@/lib/aws/client";
import type { RunKeyMeta } from "@/lib/aws/s3";
import type { AgentRun } from "@/lib/schema/findings";

vi.mock("@/lib/aws/s3", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/aws/s3")>()),
  listAgentIds: vi.fn(),
  listRunKeys: vi.fn(),
  fetchRuns: vi.fn(),
  fetchRunHeaders: vi.fn(),
}));
vi.mock("@/lib/aws/lambda", () => ({ describeAgentLambda: vi.fn() }));
vi.mock("@/lib/aws/eventbridge", () => ({ listAgentSchedules: vi.fn() }));

import { listAgentIds, listRunKeys, fetchRuns, fetchRunHeaders } from "@/lib/aws/s3";
import { describeAgentLambda } from "@/lib/aws/lambda";
import { listAgentSchedules } from "@/lib/aws/eventbridge";
import { __resetS3Cache } from "@/lib/aws/s3-cache";
import { loadAgents, loadAgentsFull, RUN_WINDOW_CAP } from "./agent-runs";

const ctx: AccountContext = {
  accountId: "111111111111",
  label: "test",
  region: "us-east-1",
  resourcePrefix: "test",
  bucket: "test-bucket",
  clients: {} as never,
  cacheScope: "role-x|hash-y",
};

const KEY: RunKeyMeta = {
  agent_id: "cost-watchdog",
  account_id: "111111111111",
  run_id: "01K",
  key: "agent_id=cost-watchdog/account_id=111111111111/year=2026/month=08/day=06/run_id=01K.json",
  year: "2026",
  month: "08",
  day: "06",
  size: 10,
  last_modified: new Date("2026-08-06T00:00:00Z"),
};

function run(): AgentRun {
  return {
    schema_version: "1.0",
    agent_id: "cost-watchdog",
    agent_version: "1.0.0",
    run_id: "01K",
    run_started_at: "2026-08-06T00:00:00Z",
    run_completed_at: "2026-08-06T00:05:00Z",
    run_status: "success",
    scope: { aws_account_id: "111111111111", aws_region: "us-east-1", environment: "prod" },
    summary: {
      findings_count: 0,
      severity_counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      headline: "ok",
    },
    metrics: { tokens_input: 0, tokens_output: 0, model_cost_usd: 0, duration_seconds: 1 },
    findings: [],
  } as unknown as AgentRun;
}

beforeEach(() => {
  __resetS3Cache();
  vi.mocked(listAgentIds).mockReset().mockResolvedValue(["cost-watchdog"]);
  vi.mocked(listRunKeys).mockReset().mockResolvedValue([KEY]);
  vi.mocked(fetchRunHeaders).mockReset().mockResolvedValue([run()]);
  vi.mocked(fetchRuns).mockReset().mockResolvedValue([run()]);
  vi.mocked(describeAgentLambda)
    .mockReset()
    .mockResolvedValue({ exists: true, function_name: "test-cost-watchdog" });
  vi.mocked(listAgentSchedules).mockReset().mockResolvedValue([]);
});

describe("loadAgents reads through the cache", () => {
  it("a second navigation issues no further S3 reads", async () => {
    await loadAgents(ctx);
    await loadAgents(ctx);

    expect(listAgentIds).toHaveBeenCalledTimes(1);
    expect(listRunKeys).toHaveBeenCalledTimes(1);
    expect(fetchRunHeaders).toHaveBeenCalledTimes(1);
  });

  it("still returns the same runs on the cached pass", async () => {
    const first = await loadAgents(ctx);
    const second = await loadAgents(ctx);

    expect(second).toEqual(first);
    expect(second[0]!.region_runs.map((r) => r.run_id)).toEqual(["01K"]);
  });

  it("asks for a WINDOWED key listing, not the agent's whole history", async () => {
    await loadAgents(ctx);
    expect(listRunKeys).toHaveBeenCalledWith("cost-watchdog", RUN_WINDOW_CAP, ctx, {
      window: true,
    });
  });
});

describe("loadAgentsFull deliberately does not cache run bodies", () => {
  it("re-reads full bodies on every call, while still reusing the cached key listing", async () => {
    await loadAgentsFull(ctx);
    await loadAgentsFull(ctx);

    // Bodies carry every finding, so caching them trades a bounded S3 cost for an unbounded
    // heap one in a function with a fixed memory size. The listing around them is still cached.
    expect(fetchRuns).toHaveBeenCalledTimes(2);
    expect(listRunKeys).toHaveBeenCalledTimes(1);
    expect(listAgentIds).toHaveBeenCalledTimes(1);
  });
});
