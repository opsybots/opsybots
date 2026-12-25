// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import {
  gatherFootprintInputs,
  RUN_HEADER_CAP,
  KEY_LIMIT,
  HEADER_CHUNK_CONCURRENCY,
  type ObserveDeps,
} from "./observe";
import type { Account } from "@/lib/multiaccount/registry";

const ACCOUNT: Account = {
  accountId: "123456789012", label: "Acme", roleArn: "arn:aws:iam::123456789012:role/acme-dashboard-reader",
  externalId: "x", region: "eu-west-1", resourcePrefix: "acme",
};

const DAY = 86_400_000;

const boom = async (): Promise<never> => {
  throw new Error("AccessDenied");
};

function deps(over: Partial<ObserveDeps> = {}): ObserveDeps {
  return {
    listPrefixedFunctions: async () => [],
    describeAgent: async () => ({ exists: false, function_name: "" }),
    listRules: async () => [],
    listRunKeys: async () => [],
    fetchRunHeaders: async () => [],
    listAgentIds: async () => [],
    // FAITHFUL to the real probe, which either assumes the role or rejects. The old default
    // resolved `false`, an outcome the production code cannot produce: lib/fleet's
    // managerAvailable() catches its own errors, so `settled` recorded ok:true on a probe that
    // had failed and anyReadSucceeded was unconditionally true in production while the tests
    // that pinned it passed. A stub that can do something the real function cannot proves
    // nothing about the real function.
    probeManagerRole: boom,
    now: () => 1_000 * DAY,
    ...over,
  };
}

describe("gatherFootprintInputs", () => {
  it("collects function names and the roles they reference", async () => {
    const out = await gatherFootprintInputs(ACCOUNT, ["cost-watchdog"], deps({
      listPrefixedFunctions: async () => ["acme-cost-watchdog", "acme-first-run-kickoff"],
      describeAgent: async () => ({
        exists: true, function_name: "acme-cost-watchdog", memory_mb: 1024,
        role_arn: "arn:aws:iam::123456789012:role/acme-cost-watchdog",
      }),
    }));
    expect(out.observed.functionNames).toEqual(["acme-cost-watchdog", "acme-first-run-kickoff"]);
    expect(out.observed.referencedRoleNames).toEqual(["acme-cost-watchdog"]);
    expect(out.cost.memoryMbByAgent).toEqual({ "cost-watchdog": 1024 });
  });

  it("counts storage over EVERY run key, not just the window", async () => {
    // Storage is a stock. A customer pays for what is stored, not for what was written this month.
    const now = 1_000 * DAY;
    const out = await gatherFootprintInputs(ACCOUNT, ["cost-watchdog"], deps({
      now: () => now,
      listRunKeys: async () => [
        { key: "old", size: 100, last_modified: new Date(now - 300 * DAY) },
        { key: "new", size: 50, last_modified: new Date(now - 1 * DAY) },
      ] as never,
    }));
    expect(out.cost.storageBytes).toBe(150);
  });

  it("only fetches headers for runs inside the cost window", async () => {
    const now = 1_000 * DAY;
    let asked: string[] = [];
    const out = await gatherFootprintInputs(ACCOUNT, ["cost-watchdog"], deps({
      now: () => now,
      listRunKeys: async () => [
        { key: "old", size: 1, last_modified: new Date(now - 300 * DAY) },
        { key: "new", size: 1, last_modified: new Date(now - 2 * DAY) },
      ] as never,
      fetchRunHeaders: async (keys) => {
        asked = keys;
        return keys.map(() => ({
          agent_id: "cost-watchdog",
          metrics: { model_cost_usd: 0.5, duration_seconds: 30 },
        })) as never;
      },
    }));
    expect(asked).toEqual(["new"]);
    expect(out.cost.runs).toEqual([
      { agentId: "cost-watchdog", modelCostUsd: 0.5, durationSeconds: 30 },
    ]);
  });

  it("caps the number of run headers it will fetch", async () => {
    // Headers are now fetched in chunks (see the chunk-failure-isolation test below), so the cap
    // is asserted over the SUM of keys asked across every chunk call, not a single call's length.
    const now = 1_000 * DAY;
    const many = Array.from({ length: RUN_HEADER_CAP + 50 }, (_, i) => ({
      key: `k${i}`, size: 1, last_modified: new Date(now - DAY),
    }));
    const askedPerCall: number[] = [];
    const out = await gatherFootprintInputs(ACCOUNT, ["cost-watchdog"], deps({
      now: () => now,
      listRunKeys: async () => many as never,
      fetchRunHeaders: async (keys) => {
        askedPerCall.push(keys.length);
        return [] as never;
      },
    }));
    expect(askedPerCall.reduce((a, b) => a + b, 0)).toBe(RUN_HEADER_CAP);
    expect(out.cost.runsCapped).toBe(true);
  });

  it("calls the bucket readable when the listing SUCCEEDS but returns nothing", async () => {
    // A newly connected account has a healthy bucket and zero runs. Conflating that with a
    // failed listing tells the customer their findings bucket is missing.
    const out = await gatherFootprintInputs(ACCOUNT, ["cost-watchdog"], deps({
      listRunKeys: async () => [],
    }));
    expect(out.observed.bucketReadable).toBe(true);
    expect(out.observed.anyReadSucceeded).toBe(true);
  });

  it("calls the bucket readable from the ROOT listing when no agents were discovered", async () => {
    // The brand-new-account case, and the reason bucketReadable can no longer be derived from
    // the per-agent listings alone: those are driven by agentIds, so with none discovered they
    // never run, and the page rendered "Not found" for the findings bucket the customer's stack
    // had just created. cachedListAgentIds is s3:ListBucket at the bucket root and ALWAYS runs.
    let rootListed = false;
    const out = await gatherFootprintInputs(ACCOUNT, [], deps({
      listAgentIds: async () => {
        rootListed = true;
        return [];
      },
      listRunKeys: boom,
    }));
    expect(rootListed).toBe(true);
    expect(out.observed.bucketReadable).toBe(true);
  });

  it("does not claim a rule listing ran when there were no agents to list rules for", async () => {
    // Same shape one column over: with no discovered agents, events:ListRules is never called,
    // and an empty ruleNames there is not evidence that nine schedules are gone.
    const out = await gatherFootprintInputs(ACCOUNT, [], deps());
    expect(out.observed.ruleNames).toEqual([]);
    expect(out.observed.rulesListed).toBe(false);
  });

  it("sets rulesListed once any agent's rule listing succeeds, even if it returned nothing", async () => {
    const out = await gatherFootprintInputs(ACCOUNT, ["cost-watchdog"], deps({
      listRules: async () => [],
    }));
    expect(out.observed.rulesListed).toBe(true);
  });

  it("leaves rulesListed false when every rule listing throws", async () => {
    const out = await gatherFootprintInputs(ACCOUNT, ["cost-watchdog"], deps({
      listRules: boom,
    }));
    expect(out.observed.rulesListed).toBe(false);
  });

  it("reports functionsListed from the listing's own success, not from what it returned", async () => {
    const ok = await gatherFootprintInputs(ACCOUNT, [], deps({
      listPrefixedFunctions: async () => [],
    }));
    expect(ok.observed.functionsListed).toBe(true);
    const failed = await gatherFootprintInputs(ACCOUNT, [], deps({
      listPrefixedFunctions: boom,
    }));
    expect(failed.observed.functionsListed).toBe(false);
  });

  it("reports anyReadSucceeded false only when every read throws", async () => {
    const out = await gatherFootprintInputs(ACCOUNT, ["cost-watchdog"], deps({
      listPrefixedFunctions: boom, listAgentIds: boom, probeManagerRole: boom,
      describeAgent: boom, listRules: boom, listRunKeys: boom,
    }));
    expect(out.observed.anyReadSucceeded).toBe(false);
    expect(out.observed.bucketReadable).toBe(false);
    expect(out.observed.readerRoleAssumed).toBe(false);
    expect(out.observed.managerAssumable).toBe(false);
  });

  it("does not treat an assumable MANAGER role as proof the READER role works", async () => {
    // The two are different roles. The reader-role row on the page used to claim confirmation
    // from the page having rendered at all, which is true on an account whose reader role was
    // just revoked. readerRoleAssumed is deliberately narrower than anyReadSucceeded.
    const out = await gatherFootprintInputs(ACCOUNT, ["cost-watchdog"], deps({
      listPrefixedFunctions: boom, listAgentIds: boom,
      describeAgent: boom, listRules: boom, listRunKeys: boom,
      probeManagerRole: async () => {},
    }));
    expect(out.observed.readerRoleAssumed).toBe(false);
    expect(out.observed.managerAssumable).toBe(true);
    expect(out.observed.anyReadSucceeded).toBe(true);
  });

  it("counts any single successful reader read as proof the reader role was assumed", async () => {
    const out = await gatherFootprintInputs(ACCOUNT, ["cost-watchdog"], deps({
      listPrefixedFunctions: boom, listAgentIds: boom,
      describeAgent: boom, listRules: boom,
      listRunKeys: async () => [],
    }));
    expect(out.observed.readerRoleAssumed).toBe(true);
  });

  it("survives an agent whose describe or rules read throws", async () => {
    // One unreadable agent must not blank the whole page.
    const out = await gatherFootprintInputs(ACCOUNT, ["cost-watchdog", "iam-auditor"], deps({
      describeAgent: async (id) => {
        if (id === "iam-auditor") throw new Error("AccessDenied");
        return { exists: true, function_name: "acme-cost-watchdog", memory_mb: 512 };
      },
      listRules: async (id) => {
        if (id === "iam-auditor") throw new Error("AccessDenied");
        return [{ name: "acme-cost-watchdog-weekly" }] as never;
      },
    }));
    expect(out.observed.ruleNames).toEqual(["acme-cost-watchdog-weekly"]);
    expect(out.cost.memoryMbByAgent).toEqual({ "cost-watchdog": 512 });
  });

  it("flags storage as possibly incomplete when a run-key listing comes back at its cap", async () => {
    // The listing may hold more keys past the cap that were never reached. Storage is billed on
    // everything stored, so treating this list as complete would understate a real bill.
    const now = 1_000 * DAY;
    const atCap = Array.from({ length: KEY_LIMIT }, (_, i) => ({
      key: `k${i}`, size: 1, last_modified: new Date(now - DAY),
    }));
    const out = await gatherFootprintInputs(ACCOUNT, ["cost-watchdog"], deps({
      now: () => now,
      listRunKeys: async () => atCap as never,
    }));
    expect(out.cost.storageIncomplete).toBe(true);
  });

  it("does not flag storage as incomplete when a listing comes back under the cap", async () => {
    const out = await gatherFootprintInputs(ACCOUNT, ["cost-watchdog"], deps({
      listRunKeys: async () => [{ key: "a", size: 1, last_modified: new Date(0) }] as never,
    }));
    expect(out.cost.storageIncomplete).toBe(false);
  });

  it("sorts the window newest first before capping, so a busy agent cannot starve another agent's recent runs", async () => {
    // Before the fix, windowKeys was built by iterating agentIds in order and appending, so
    // whichever agent came first and alone filled RUN_HEADER_CAP would crowd every other agent's
    // runs out of the cost total, however recent those runs actually were.
    const now = 1_000 * DAY;
    const manyOld = Array.from({ length: RUN_HEADER_CAP }, (_, i) => ({
      key: `old-${i}`, size: 1, last_modified: new Date(now - (20 * DAY) - i),
    }));
    const fewNew = [
      { key: "new-1", size: 1, last_modified: new Date(now - 1 * DAY) },
      { key: "new-2", size: 1, last_modified: new Date(now - 2 * DAY) },
    ];
    let asked: string[] = [];
    await gatherFootprintInputs(ACCOUNT, ["a", "b"], deps({
      now: () => now,
      listRunKeys: async (agentId) => (agentId === "a" ? manyOld : fewNew) as never,
      fetchRunHeaders: async (keys) => {
        asked = asked.concat(keys);
        return [] as never;
      },
    }));
    expect(asked).toContain("new-1");
    expect(asked).toContain("new-2");
  });

  it("keeps the other chunks' runs when one header-fetch chunk fails", async () => {
    // fetchRunHeaders batches every key into one Promise.all internally, so a single bad object
    // (AccessDenied, a throttle, an unparseable body) fails that WHOLE call. Chunking means a
    // failure loses only its own chunk of keys, not every agent's entire cost total.
    const now = 1_000 * DAY;
    const keys = Array.from({ length: 120 }, (_, i) => ({
      key: `k${i}`, size: 1, last_modified: new Date(now - DAY),
    }));
    const out = await gatherFootprintInputs(ACCOUNT, ["cost-watchdog"], deps({
      now: () => now,
      listRunKeys: async () => keys as never,
      fetchRunHeaders: async (chunkKeys) => {
        // Keys sort stable and equal-timestamp, so chunk 1 is k0..k49: fail exactly that chunk.
        if (chunkKeys.includes("k0")) throw new Error("AccessDenied");
        return chunkKeys.map((k) => ({
          agent_id: "cost-watchdog",
          metrics: { model_cost_usd: 0.01, duration_seconds: 1 },
        })) as never;
      },
    }));
    // 120 keys / chunk size 50 = chunks of 50, 50, 20. The first (containing k0) fails; the
    // other two (70 keys) still contribute. The window (120 keys) never approached the 400 cap,
    // so runsCapped stays false: this loss is entirely a read failure, not a truncation, and the
    // two must read as distinguishable facts, not both flip the same flag.
    expect(out.cost.runs.length).toBe(70);
    expect(out.cost.runsCapped).toBe(false);
    expect(out.cost.runsUnreadable).toBe(50);
  });

  it("treats a successful function listing as evidence on its own, even when the manager role is not assumable", async () => {
    // Pins the functions.ok disjunct in isolation: the manager probe rejects, the root listing
    // throws, agentIds=[] keeps the per-agent loop out of it, so only the function listing's own
    // success can make anyReadSucceeded true.
    const out = await gatherFootprintInputs(ACCOUNT, [], deps({
      listPrefixedFunctions: async () => ["acme-cost-watchdog"],
      listAgentIds: boom,
      probeManagerRole: boom,
    }));
    expect(out.observed.anyReadSucceeded).toBe(true);
  });

  it("treats an assumable manager role as evidence on its own, even when every reader read fails", async () => {
    // The mirror of the test above: pins the manager disjunct. Every reader-role read throws, so
    // only the manager probe's own success can make anyReadSucceeded true.
    const out = await gatherFootprintInputs(ACCOUNT, [], deps({
      listPrefixedFunctions: boom,
      listAgentIds: boom,
      probeManagerRole: async () => {},
    }));
    expect(out.observed.anyReadSucceeded).toBe(true);
  });

  it("keeps at most HEADER_CHUNK_CONCURRENCY header-fetch chunks in flight", async () => {
    // A chunk's own 50 keys are already capped at 8 in flight by fetchEach's default concurrency
    // (lib/aws/s3.ts), so an unbounded Promise.all over every chunk put about 8 chunks x 8
    // workers, roughly 64 concurrent reads, in flight from one small process; this bound cuts that
    // to roughly 3 x 8, about 24. Same lesson ACCOUNT_FANOUT_LIMIT already recorded for
    // per-account discovery.
    const now = 1_000 * DAY;
    const keys = Array.from({ length: RUN_HEADER_CAP }, (_, i) => ({
      key: `k${i}`, size: 1, last_modified: new Date(now - DAY),
    }));
    let inFlight = 0;
    let peak = 0;
    const out = await gatherFootprintInputs(ACCOUNT, ["cost-watchdog"], deps({
      now: () => now,
      listRunKeys: async () => keys as never,
      fetchRunHeaders: async (chunkKeys) => {
        inFlight += 1;
        peak = Math.max(peak, inFlight);
        await new Promise((r) => setTimeout(r, 1));
        inFlight -= 1;
        return chunkKeys.map(() => ({
          agent_id: "cost-watchdog",
          metrics: { model_cost_usd: 0.01, duration_seconds: 1 },
        })) as never;
      },
    }));
    expect(peak).toBeGreaterThan(1);
    expect(peak).toBeLessThanOrEqual(HEADER_CHUNK_CONCURRENCY);
    // Bounding concurrency must not lose a single run: every chunk still runs, just not at once.
    expect(out.cost.runs.length).toBe(RUN_HEADER_CAP);
  });

  it("records which agents have a schedule, ignoring only an explicitly disabled one", async () => {
    const out = await gatherFootprintInputs(ACCOUNT, ["cost-watchdog", "iam-auditor"], deps({
      listRules: async (id) =>
        id === "cost-watchdog"
          ? [{ name: "acme-cost-watchdog-us-east-1", state: "ENABLED" }]
          : [{ name: "acme-iam-auditor-weekly", state: "DISABLED" }],
    }));
    expect(out.observed.agentScheduleStates).toEqual({
      "cost-watchdog": "scheduled",
      "iam-auditor": "none",
    });
  });

  it("counts a rule with no state, because the gate may only soften a claim", async () => {
    const out = await gatherFootprintInputs(ACCOUNT, ["cost-watchdog"], deps({
      listRules: async () => [{ name: "acme-cost-watchdog-weekly" }],
    }));
    expect(out.observed.agentScheduleStates).toEqual({ "cost-watchdog": "scheduled" });
  });

  it("records a FAILED listing per agent, not as an account-wide absence", async () => {
    // The mixed case: agent A's listing throws while agent B's succeeds. The account-wide
    // rulesListed flag says "we did list rules", so the per-agent answer has to carry A's failure
    // itself or A reads as having no schedule on the strength of a read that never came back.
    const out = await gatherFootprintInputs(ACCOUNT, ["cost-watchdog", "iam-auditor"], deps({
      listRules: async (id) => {
        if (id === "cost-watchdog") throw new Error("denied");
        return [{ name: "acme-iam-auditor-weekly", state: "ENABLED" }];
      },
    }));
    expect(out.observed.rulesListed).toBe(true);
    expect(out.observed.agentScheduleStates).toEqual({
      "cost-watchdog": "unknown",
      "iam-auditor": "scheduled",
    });
  });

  it("records an agent whose rule listing failed as unknown, never as unscheduled", async () => {
    // A listing that threw is not a listing that returned no rules. It must not read as evidence
    // of a schedule (that would suppress a genuine missing verdict) NOR as evidence of none (that
    // would produce a false one), which is why this is a tri-state and not a membership list.
    const out = await gatherFootprintInputs(ACCOUNT, ["cost-watchdog"], deps({
      listRules: async () => { throw new Error("denied"); },
    }));
    expect(out.observed.agentScheduleStates).toEqual({ "cost-watchdog": "unknown" });
  });
});
