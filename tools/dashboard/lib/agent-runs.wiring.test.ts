// SPDX-License-Identifier: Apache-2.0
// Tests at the loadOne/loadAgents/loadAgentsFull level: agent-runs.test.ts only exercises the
// pure fetchCovering/deployedRegions helpers, nothing calls loadOne itself, so a mutation that
// disconnects deployedRegions from fetchCovering, or removes loadOne's per-agent failure
// isolation, passed the whole suite. These tests mock the AWS-facing modules loadOne actually
// calls (@/lib/aws/s3, @/lib/aws/lambda, @/lib/aws/eventbridge) and assert on the wiring itself,
// not just the helpers in isolation.
import { describe, it, expect, vi, beforeEach } from "vitest";
import type { AccountContext } from "@/lib/aws/client";
import type { RunKeyMeta } from "@/lib/aws/s3";
import type { LambdaState } from "@/lib/aws/lambda";
import type { AgentRun } from "@/lib/schema/findings";

// The AwsAccessError export is spread through from the real module (rather than stubbed) so
// that a rejection constructed in this file is `instanceof` the exact class the agent detail
// page imports and checks with `instanceof AwsAccessError` from @/lib/aws/s3. Every AWS module
// now re-exports or imports the one class from @/lib/aws/errors, so this holds by construction;
// lib/aws/errors.test.ts guards it.
vi.mock("@/lib/aws/s3", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/aws/s3")>()),
  listAgentIds: vi.fn(),
  listRunKeys: vi.fn(),
  fetchRuns: vi.fn(),
  fetchRunHeaders: vi.fn(),
}));
vi.mock("@/lib/aws/lambda", () => ({
  describeAgentLambda: vi.fn(),
}));
vi.mock("@/lib/aws/eventbridge", () => ({
  listAgentSchedules: vi.fn(),
}));

import { listAgentIds, listRunKeys, fetchRuns, fetchRunHeaders, AwsAccessError } from "@/lib/aws/s3";
import { describeAgentLambda } from "@/lib/aws/lambda";
import { listAgentSchedules } from "@/lib/aws/eventbridge";
import { loadAgentFull, loadAgents, loadAgentsFull, RUN_WINDOW_CAP } from "./agent-runs";

const ctx: AccountContext = {
  accountId: null,
  label: "test",
  region: "us-east-1",
  resourcePrefix: "test",
  bucket: "test-bucket",
  clients: {} as any,
};

function keyMeta(key: string): RunKeyMeta {
  return {
    agent_id: "agent-a",
    account_id: null,
    run_id: key,
    key,
    year: "2026",
    month: "07",
    day: "20",
    size: 100,
    last_modified: new Date("2026-07-20T00:00:00Z"),
  };
}

function run(region: string, id: string): AgentRun {
  return {
    schema_version: "1.0",
    agent_id: "agent-a",
    agent_version: "1.0.0",
    run_id: id,
    run_started_at: "2026-07-20T00:00:00Z",
    run_completed_at: "2026-07-20T00:05:00Z",
    run_status: "success",
    scope: { aws_account_id: "123456789012", aws_region: region, environment: "prod" },
    summary: {
      findings_count: 0,
      severity_counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      headline: "$0/mo",
    },
    metrics: { tokens_input: 0, tokens_output: 0, model_cost_usd: 0, duration_seconds: 1 },
    findings: [],
  };
}

beforeEach(() => {
  vi.mocked(listAgentSchedules).mockReset().mockResolvedValue([]);
  vi.mocked(listAgentIds).mockReset();
  vi.mocked(listRunKeys).mockReset();
  vi.mocked(describeAgentLambda).mockReset();
  vi.mocked(fetchRuns).mockReset();
  vi.mocked(fetchRunHeaders).mockReset();
});

// #535: the swallow isolates one agent's failure, but an empty region_runs also means "this
// agent has not run yet", so the failure has to travel as its own flag or nothing downstream can
// tell the two apart. The header tier is what the Connections card reads.
describe("a swallowed read is marked, not just emptied (#535)", () => {
  function deployed() {
    vi.mocked(describeAgentLambda).mockImplementation(
      async (agent_id: string): Promise<LambdaState> => ({
        exists: true,
        function_name: `test-${agent_id}`,
        regions: "us-east-1",
      }),
    );
  }

  it("marks an agent whose run listing failed, and not an agent that has no runs yet", async () => {
    vi.mocked(listAgentIds).mockResolvedValue(["agent-a", "agent-b"]);
    deployed();
    vi.mocked(listRunKeys).mockImplementation(async (agent_id: string) => {
      if (agent_id === "agent-a") {
        throw new AwsAccessError("s3://test-bucket/", "AccessDenied", "simulated access denied");
      }
      return [];
    });

    const byId = new Map((await loadAgents(ctx)).map((r) => [r.agent_id, r]));

    expect(byId.get("agent-a")).toMatchObject({ region_runs: [], runs_read_failed: true });
    expect(byId.get("agent-b")).toMatchObject({ region_runs: [], runs_read_failed: false });
  });

  it("marks an agent whose run documents failed after its listing succeeded, and not a readable one", async () => {
    vi.mocked(listAgentIds).mockResolvedValue(["agent-a", "agent-b"]);
    deployed();
    vi.mocked(listRunKeys).mockImplementation(async (agent_id: string) => [
      keyMeta(agent_id === "agent-a" ? "a-k0" : "b-k0"),
    ]);
    vi.mocked(fetchRunHeaders).mockImplementation(async (batch) => {
      if (batch.some((k) => k.startsWith("a-"))) throw new Error("simulated KMS decrypt failure");
      return batch.map((k) => run("us-east-1", k));
    });

    const byId = new Map((await loadAgents(ctx)).map((r) => [r.agent_id, r]));

    expect(byId.get("agent-a")).toMatchObject({ region_runs: [], runs_read_failed: true });
    expect(byId.get("agent-b")?.region_runs).toHaveLength(1);
    expect(byId.get("agent-b")?.runs_read_failed).toBe(false);
  });
});

describe("loadAgentsFull wiring (loadOne)", () => {
  it("passes the deployed region list through to the covering fetch, so a single deployed region reads one run instead of the whole window", async () => {
    const lambda: LambdaState = { exists: true, function_name: "test-agent-a", regions: "us-east-1" };
    vi.mocked(listAgentIds).mockResolvedValue(["agent-a"]);
    vi.mocked(describeAgentLambda).mockResolvedValue(lambda);
    vi.mocked(listRunKeys).mockResolvedValue(
      Array.from({ length: RUN_WINDOW_CAP }, (_, i) => keyMeta(`k${i}`)),
    );
    vi.mocked(fetchRuns).mockImplementation(async (batch) => batch.map((k) => run("us-east-1", k)));

    await loadAgentsFull(ctx);

    const fetchedKeys = vi.mocked(fetchRuns).mock.calls.flatMap(([batch]) => batch);
    // With deployedRegions(lambda.regions) wired in as ["us-east-1"], fetchCovering stops after
    // the first (single-key) batch. If that argument were [] instead, fetchCovering would fall
    // back to reading the entire RUN_WINDOW_CAP-sized window in one batch.
    expect(fetchedKeys).toEqual(["k0"]);
  });

  it("isolates a per-agent fetch failure: the failing agent's region_runs comes back empty, the other agent still loads", async () => {
    vi.mocked(listAgentIds).mockResolvedValue(["agent-a", "agent-b"]);
    vi.mocked(describeAgentLambda).mockImplementation(
      async (agent_id: string): Promise<LambdaState> => ({
        exists: true,
        function_name: `test-${agent_id}`,
        regions: "us-east-1",
      }),
    );
    vi.mocked(listRunKeys).mockImplementation(async (agent_id: string) => [
      keyMeta(agent_id === "agent-a" ? "a-k0" : "b-k0"),
    ]);
    vi.mocked(fetchRuns).mockImplementation(async (batch) => {
      if (batch.some((k) => k.startsWith("a-"))) {
        throw new Error("simulated fetch failure for agent-a");
      }
      return batch.map((k) => run("us-east-1", k));
    });

    const result = await loadAgentsFull(ctx);

    const byId = new Map(result.map((r) => [r.agent_id, r]));
    expect(byId.get("agent-a")?.region_runs).toEqual([]);
    expect(byId.get("agent-b")?.region_runs).toHaveLength(1);
  });
});

describe("loadAgentFull vs loadAgentsFull on the same fetch failure", () => {
  it("loadAgentFull rejects with the real AwsAccessError while loadAgentsFull swallows the same failure into an empty region_runs", async () => {
    const lambda: LambdaState = { exists: true, function_name: "test-agent-a", regions: "us-east-1" };
    vi.mocked(listAgentIds).mockResolvedValue(["agent-a"]);
    vi.mocked(describeAgentLambda).mockResolvedValue(lambda);
    vi.mocked(listRunKeys).mockRejectedValue(
      new AwsAccessError("s3://test-bucket/", "AccessDenied", "simulated access denied"),
    );

    // loadAgentFull backs the single-agent detail page: the failure must propagate as the real
    // AwsAccessError the page's catch checks with `instanceof`, not be swallowed into a silent
    // "no runs" render.
    await expect(loadAgentFull("agent-a", ctx)).rejects.toBeInstanceOf(AwsAccessError);

    // loadAgentsFull backs the multi-agent roll-ups: the identical failure must instead isolate
    // to an empty region_runs for this agent, so one broken agent never blanks the whole roll-up.
    const result = await loadAgentsFull(ctx);
    expect(result[0]?.region_runs).toEqual([]);
  });

  it("collapses two runs in the same region to the newest one (latestRunPerRegion, account-global fallback)", async () => {
    // No REGIONS env on the lambda (the iam-auditor / commitment-scanner shape): deployedRegions
    // returns [], so fetchCovering falls back to reading the whole window in a single batch,
    // which is where two same-region docs can land in one fetchRuns call without needing to
    // fight fetchCovering's early-stop-on-coverage behavior.
    const lambda: LambdaState = { exists: true, function_name: "test-agent-a" };
    vi.mocked(listAgentIds).mockResolvedValue(["agent-a"]);
    vi.mocked(describeAgentLambda).mockResolvedValue(lambda);
    vi.mocked(listRunKeys).mockResolvedValue([keyMeta("k0"), keyMeta("k1")]);
    vi.mocked(fetchRuns).mockImplementation(async (batch) =>
      batch.map((k) => ({
        ...run("us-east-1", k),
        run_started_at: k === "k0" ? "2026-07-19T00:00:00Z" : "2026-07-21T00:00:00Z",
      })),
    );

    const result = await loadAgentsFull(ctx);

    expect(result[0]?.region_runs).toHaveLength(1);
    expect(result[0]?.region_runs[0]?.run_id).toBe("k1");
  });
});

// A refused look at the function or its schedules is swallowed into "not deployed" and "no
// schedules", which read as facts about the account. The flag keeps "could not look" apart.
describe("a swallowed function or schedule read is marked", () => {
  function oneAgent() {
    vi.mocked(listAgentIds).mockResolvedValue(["agent-a"]);
    vi.mocked(listRunKeys).mockResolvedValue([]);
  }
  const deployedState = async (agent_id: string): Promise<LambdaState> => ({
    exists: true,
    function_name: `test-${agent_id}`,
    regions: "us-east-1",
  });

  it("marks an agent whose function could not be described, and keeps the fallback value", async () => {
    oneAgent();
    vi.mocked(describeAgentLambda).mockRejectedValue(new Error("simulated access denied"));
    const [a] = await loadAgents(ctx);
    expect(a).toMatchObject({ state_read_failed: true, lambda: { exists: false } });
  });

  it("marks an agent whose schedules could not be listed, and keeps the fallback value", async () => {
    oneAgent();
    vi.mocked(describeAgentLambda).mockImplementation(deployedState);
    vi.mocked(listAgentSchedules).mockRejectedValue(new Error("simulated access denied"));
    const [a] = await loadAgents(ctx);
    expect(a).toMatchObject({ state_read_failed: true, schedules: [], lambda: { exists: true } });
  });

  it("does not mark an agent when both reads succeed", async () => {
    oneAgent();
    vi.mocked(describeAgentLambda).mockImplementation(deployedState);
    const [a] = await loadAgents(ctx);
    expect(a?.state_read_failed).toBe(false);
  });

  it("sets it on the single-agent loader too", async () => {
    vi.mocked(listRunKeys).mockResolvedValue([]);
    vi.mocked(describeAgentLambda).mockRejectedValue(new Error("simulated access denied"));
    expect((await loadAgentFull("agent-a", ctx)).state_read_failed).toBe(true);
  });
});
