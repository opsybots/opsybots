// SPDX-License-Identifier: Apache-2.0
// lib/brief-ensure.test.ts
import { describe, it, expect, vi } from "vitest";
import {
  ensureReport,
  ensureReportWithOutcome,
  loadOverviewBrief,
  degradedRetryDelayMs,
  degradedRetryDue,
  DEGRADED_RETRY_BASE_MS,
  DEGRADED_RETRY_MAX_MS,
} from "./brief-ensure";
import { aggregateAgentRuns } from "./pillars";
import type { AgentView, AgentViewFull } from "./pillars";
import { RunHeader, type AgentRun } from "./schema/findings";
import type { AccountContext } from "./aws/client";
import { buildBriefInput, type BriefInput } from "./brief-input";
import type { ReportModel } from "./brief-compose";
import type { BriefNarrative } from "./brief-schema";
import type { GeneratedNarrative } from "./brief-narrative";
import { weekStartOf } from "./week";

const NOW = new Date("2026-07-09T12:00:00Z");
/** A clock `ms` after NOW. The degraded backoff compares the cached report's generatedAt
 *  against the current pass, so these tests move the clock, not the stamp. */
function afterMs(ms: number): Date {
  return new Date(NOW.getTime() + ms);
}
const r1: AgentRun = {
  schema_version: "1.0", agent_id: "cost-watchdog", agent_version: "1", run_id: "r1",
  run_started_at: "2026-07-09T06:00:00Z", run_completed_at: "2026-07-09T06:01:00Z",
  run_status: "success", run_error: null,
  scope: { aws_account_id: "1", aws_region: "us-east-1", environment: "prod" },
  summary: { findings_count: 0, severity_counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, headline: "$0/mo" },
  metrics: { tokens_input: 0, tokens_output: 0, model_cost_usd: 0, duration_seconds: 0 },
  findings: [],
};
const views: AgentViewFull[] = [
  {
    agentId: "cost-watchdog", displayName: "Cost Watchdog", pillarId: "cost", status: "healthy",
    leadStat: { value: "0", label: "" },
    lastRun: r1, regionRuns: [r1], aggregate: aggregateAgentRuns([r1]),
    lambda: { exists: true, function_name: "x" }, schedules: [],
  } as AgentViewFull,
];

const narrative: BriefNarrative = {
  executiveVerdict: "Steady.", executiveParagraphs: ["All good."], complianceClause: null,
  technicalParagraphs: ["Nothing urgent."], priorities: [], pillarNotes: {},
};

// EnsureDeps.generate now resolves to the narrative AND the model that composed it, so
// ensureReport records what actually ran instead of recomputing an id from ctx.region.
const GENERATED_MODEL_ID = "us.anthropic.claude-sonnet-4-6";
const generated = { narrative, modelId: GENERATED_MODEL_ID };

function realCtx(): AccountContext {
  return { accountId: "acc-1", label: "Acme", region: "us-east-1", resourcePrefix: "x", bucket: "b", clients: {} as any };
}

const TENANT_ID = "t-1";

/** The header projection of `views`, which is what every roll-up surface actually holds. */
function headerViewsOf(full: AgentViewFull[] = views): AgentView[] {
  return full.map((v) => ({
    ...v,
    regionRuns: v.regionRuns.map((r) => RunHeader.parse(r)),
    lastRun: v.lastRun ? RunHeader.parse(v.lastRun) : null,
  }));
}

/**
 * Both tiers as spied thunks. ensureReport takes these rather than a loaded array so that a
 * cache hit can skip the full tier entirely (#243), which means every test here can also assert
 * WHICH tier a given branch paid for.
 */
function sources(opts: { full?: AgentViewFull[]; headers?: AgentView[] } = {}) {
  const fullViews = opts.full ?? views;
  return {
    headers: vi.fn(async () => opts.headers ?? headerViewsOf(fullViews)),
    full: vi.fn(async () => fullViews),
  };
}

describe("ensureReport", () => {
  it("returns the cached report on a data-version hit without calling the model", async () => {
    const generate = vi.fn(async () => generated);
    // Probe once to learn the dataVersion buildBriefInput yields for these views (forces a miss).
    const probe = await ensureReport(TENANT_ID, realCtx(), sources(), NOW, {
      generate,
      archive: { getReport: async () => null, putReport: async () => {} },
    });
    generate.mockClear();
    const cached = { ...probe }; // a fresh, non-degraded report with the same dataVersion
    const putReport = vi.fn(async () => {});
    const archive = { getReport: vi.fn(async () => cached), putReport };
    const out = await ensureReport(TENANT_ID, realCtx(), sources(), NOW, { generate, archive });
    expect(out.dataVersion).toBe(probe.dataVersion);
    expect(generate).not.toHaveBeenCalled();
    expect(putReport).not.toHaveBeenCalled();
  });

  it("generates, composes, and writes the archive on a miss", async () => {
    const generate = vi.fn(async () => generated);
    const putReport = vi.fn(async () => {});
    const archive = { getReport: vi.fn(async () => null), putReport };
    const out = await ensureReport(TENANT_ID, realCtx(), sources(), NOW, { generate, archive });
    expect(out.degraded).toBe(false);
    expect(out.executive.verdict).toBe("Steady.");
    expect(putReport).toHaveBeenCalledOnce();
    // Keyed by the week-Monday anchor, and carries the account context.
    expect(putReport).toHaveBeenCalledWith(weekStartOf(NOW), expect.any(Object), expect.any(Object));
  });

  it("records the model generate REPORTED, not one recomputed from the region", async () => {
    // narrativeDepsFor's fallback to the dashboard's own Bedrock runs us.anthropic on its own
    // credentials while ctx.region derives something else. Recomputing here archived that brief
    // under the account's own geo profile, which is a falsified provenance record. The context
    // below is eu-west-1, so a recomputation would produce `eu.` and this asserts it does not.
    const generate = vi.fn(async () => ({ narrative, modelId: "us.anthropic.claude-sonnet-4-6" }));
    const archive = { getReport: vi.fn(async () => null), putReport: vi.fn(async () => {}) };
    const out = await ensureReport(
      TENANT_ID,
      { ...realCtx(), region: "eu-west-1" },
      sources(),
      NOW,
      { generate, archive },
    );
    expect(out.modelId).toBe("us.anthropic.claude-sonnet-4-6");
  });

  it("falls back to a degraded report AND logs when the model throws", async () => {
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const generate = vi.fn(async () => { throw new Error("bedrock down"); });
    const archive = { getReport: vi.fn(async () => null), putReport: vi.fn(async () => {}) };
    const out = await ensureReport(TENANT_ID, realCtx(), sources(), NOW, { generate, archive });
    expect(out.degraded).toBe(true);
    expect(out.modelId).toBeNull();
    expect(errSpy).toHaveBeenCalledWith(expect.stringContaining("narrative generation failed"), expect.any(Error));
    errSpy.mockRestore();
  });

  it("regenerates a degraded report once the backoff has elapsed, so a transient failure self-heals", async () => {
    const generate = vi.fn(async () => generated);
    const probe = await ensureReport(TENANT_ID, realCtx(), sources(), NOW, {
      generate,
      archive: { getReport: async () => null, putReport: async () => {} },
    });
    generate.mockClear();
    const degradedCached = { ...probe, degraded: true, degradedAttempts: 1 };
    const putReport = vi.fn(async () => {});
    const archive = { getReport: vi.fn(async () => degradedCached), putReport };
    const out = await ensureReport(TENANT_ID, realCtx(), sources(), afterMs(DEGRADED_RETRY_BASE_MS), {
      generate,
      archive,
    });
    expect(generate).toHaveBeenCalledOnce();
    expect(out.degraded).toBe(false);
    expect(putReport).toHaveBeenCalledOnce();
    // Recovery DROPS the counter, which is what makes the next failure start at 30 min again
    // rather than resuming the previous week's escalation.
    expect(out.degradedAttempts).toBeUndefined();
  });

  it("serves a degraded report untouched while inside the backoff window", async () => {
    // THE COST FIX. Before the backoff, a report that composes degraded fell through to
    // fullInput() + a Bedrock call on every 10-minute sweep tick, forever, for an account whose
    // narrative fails deterministically. The `full` assertion is the load-bearing one: it is the
    // full-tier read of every finding body, not the model call, that this is really preventing.
    const generate = vi.fn(async () => generated);
    const probe = await ensureReport(TENANT_ID, realCtx(), sources(), NOW, {
      generate,
      archive: { getReport: async () => null, putReport: async () => {} },
    });
    generate.mockClear();
    const src = sources();
    const putReport = vi.fn(async () => {});
    const out = await ensureReport(
      TENANT_ID,
      realCtx(),
      src,
      afterMs(10 * 60 * 1000), // one sweep tick later, well inside the 30-minute floor
      { generate, archive: { getReport: vi.fn(async () => ({ ...probe, degraded: true, degradedAttempts: 1 })), putReport } },
    );
    expect(generate).not.toHaveBeenCalled();
    expect(src.full).not.toHaveBeenCalled();
    expect(putReport).not.toHaveBeenCalled();
    expect(out.degraded).toBe(true);
  });

  it("counts consecutive degraded generations and marks the account stuck", async () => {
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    // The marker itself is a raw stream write, not console.error; spy on the stream separately.
    const stderrSpy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    const generate = vi.fn(async () => generated);
    const probe = await ensureReport(TENANT_ID, realCtx(), sources(), NOW, {
      generate,
      archive: { getReport: async () => null, putReport: async () => {} },
    });
    const failing = vi.fn(async (): Promise<GeneratedNarrative> => { throw new Error("redacted"); });
    const putReport = vi.fn(async () => {});
    // Two failures already on file, and far enough past the 2nd-attempt delay to be due.
    const out = await ensureReport(TENANT_ID, realCtx(), sources(), afterMs(DEGRADED_RETRY_MAX_MS), {
      generate: failing,
      archive: { getReport: vi.fn(async () => ({ ...probe, degraded: true, degradedAttempts: 2 })), putReport },
    });
    expect(out.degraded).toBe(true);
    expect(out.degradedAttempts).toBe(3);
    expect(putReport).toHaveBeenCalledWith(
      expect.any(String),
      expect.objectContaining({ degradedAttempts: 3 }),
      expect.any(Object),
    );
    // The marker that makes a silently-undelivered brief visible in the log.
    expect(stderrSpy).toHaveBeenCalledWith(expect.stringContaining('"opsEvent":"brief_degraded_stuck"'));
    errSpy.mockRestore();
    stderrSpy.mockRestore();
  });

  it("does not mark an account stuck on its first degraded generation", async () => {
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    // The marker itself is a raw stream write, not console.error; spy on the stream separately,
    // matching the positive-case test above. A console.error-only spy can never fail here, since
    // the marker cannot appear there under any circumstance now.
    const stderrSpy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    const failing = vi.fn(async (): Promise<GeneratedNarrative> => { throw new Error("bedrock down"); });
    const out = await ensureReport(TENANT_ID, realCtx(), sources(), NOW, {
      generate: failing,
      archive: { getReport: vi.fn(async () => null), putReport: vi.fn(async () => {}) },
    });
    expect(out.degradedAttempts).toBe(1);
    expect(stderrSpy).not.toHaveBeenCalledWith(expect.stringContaining("brief_degraded_stuck"));
    errSpy.mockRestore();
    stderrSpy.mockRestore();
  });

  it("resets the attempt counter when the data version changes", async () => {
    // New data earns a fresh budget: last week's deterministic failure says nothing about this
    // week's payload, and without the reset a long-stuck account would stay at the 12h ceiling
    // even after the input that broke it aged out.
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const failing = vi.fn(async (): Promise<GeneratedNarrative> => { throw new Error("still broken"); });
    const putReport = vi.fn(async () => {});
    const stale = { dataVersion: "a-different-version", degraded: true, degradedAttempts: 9, generatedAt: NOW.toISOString() } as unknown as ReportModel;
    const out = await ensureReport(TENANT_ID, realCtx(), sources(), NOW, {
      generate: failing,
      archive: { getReport: vi.fn(async () => stale), putReport },
    });
    expect(out.degradedAttempts).toBe(1);
    errSpy.mockRestore();
  });

  it("backs off exponentially from 30 minutes to a 12-hour ceiling", async () => {
    expect(degradedRetryDelayMs(1)).toBe(30 * 60 * 1000);
    expect(degradedRetryDelayMs(2)).toBe(60 * 60 * 1000);
    expect(degradedRetryDelayMs(3)).toBe(2 * 60 * 60 * 1000);
    expect(degradedRetryDelayMs(6)).toBe(DEGRADED_RETRY_MAX_MS);
    expect(degradedRetryDelayMs(10_000)).toBe(DEGRADED_RETRY_MAX_MS);
    // Absent or nonsense counts (a snapshot written before this landed, a hand-edited document)
    // fall back to the floor rather than to NaN, which would compare false forever and pin the
    // report degraded permanently.
    expect(degradedRetryDelayMs(undefined)).toBe(DEGRADED_RETRY_BASE_MS);
    expect(degradedRetryDelayMs(NaN)).toBe(DEGRADED_RETRY_BASE_MS);
    expect(degradedRetryDelayMs(0)).toBe(DEGRADED_RETRY_BASE_MS);
  });

  it("regenerates when either timestamp is unreadable, failing toward self-healing", async () => {
    // Being wrong here costs one early retry; being wrong the other way freezes a customer's
    // brief degraded until the data changes.
    const cached = { generatedAt: "not-a-date", degraded: true, degradedAttempts: 1 } as unknown as ReportModel;
    expect(degradedRetryDue(cached, NOW.toISOString())).toBe(true);
    expect(degradedRetryDue({ ...cached, generatedAt: NOW.toISOString() }, "not-a-date")).toBe(true);
  });

  it("de-dupes concurrent warms of the same week into a single model + write", async () => {
    const generate = vi.fn(async () => { await Promise.resolve(); return generated; });
    const putReport = vi.fn(async () => {});
    const archive = { getReport: vi.fn(async () => null), putReport };
    const [a, b] = await Promise.all([
      ensureReport(TENANT_ID, realCtx(), sources(), NOW, { generate, archive }),
      ensureReport(TENANT_ID, realCtx(), sources(), NOW, { generate, archive }),
    ]);
    expect(generate).toHaveBeenCalledTimes(1);
    expect(putReport).toHaveBeenCalledTimes(1);
    expect(a).toBe(b);
  });
});

/**
 * #243: /reports loaded and Zod-validated every agent's run bodies on every render, including
 * when the cached brief was served without ever reading a finding. These tests are about the
 * COST, not the output, so they assert which tier was loaded rather than what came back.
 */
describe("ensureReport tier laziness", () => {
  const hit = (report: ReportModel) => ({
    getReport: vi.fn(async () => report),
    putReport: vi.fn(async () => {}),
  });

  async function warm() {
    return ensureReport(TENANT_ID, realCtx(), sources(), NOW, {
      generate: async () => generated,
      archive: { getReport: async () => null, putReport: async () => {} },
    });
  }

  it("never loads the full tier on a cache hit", async () => {
    const cached = await warm();
    const src = sources();

    await ensureReport(TENANT_ID, realCtx(), src, NOW, {
      generate: vi.fn(async () => generated),
      archive: hit(cached),
    });

    expect(src.headers).toHaveBeenCalledTimes(1);
    expect(src.full).not.toHaveBeenCalled();
  });

  it("loads the full tier on a miss, since the model cites findings by id", async () => {
    const src = sources();

    await ensureReport(TENANT_ID, realCtx(), src, NOW, {
      generate: vi.fn(async () => generated),
      archive: { getReport: vi.fn(async () => null), putReport: vi.fn(async () => {}) },
    });

    expect(src.full).toHaveBeenCalledTimes(1);
  });

  it("loads the full tier for a degraded report past its backoff, so self-healing still works", async () => {
    const cached = await warm();
    const src = sources();

    await ensureReport(TENANT_ID, realCtx(), src, afterMs(DEGRADED_RETRY_BASE_MS), {
      generate: vi.fn(async () => generated),
      archive: hit({ ...cached, degraded: true, degradedAttempts: 1 }),
    });

    expect(src.full).toHaveBeenCalledTimes(1);
  });

  it("skips BOTH tiers' expensive half for a degraded report inside its backoff", async () => {
    const cached = await warm();
    const src = sources();

    await ensureReport(TENANT_ID, realCtx(), src, afterMs(60_000), {
      generate: vi.fn(async () => generated),
      archive: hit({ ...cached, degraded: true, degradedAttempts: 1 }),
    });

    // headers() still runs: the dataVersion probe is what decides the report is even comparable.
    expect(src.headers).toHaveBeenCalledTimes(1);
    expect(src.full).not.toHaveBeenCalled();
  });

  it("still produces candidates on the miss path, so laziness did not empty the packet", async () => {
    // A packet whose candidates silently became [] would still generate, still cache, and still
    // look fine on every assertion above. buildBriefInput is the reference for what the full
    // tier is supposed to contribute.
    const seen: BriefInput[] = [];
    await ensureReport(TENANT_ID, realCtx(), sources(), NOW, {
      generate: async (input) => {
        seen.push(input);
        return generated;
      },
      archive: { getReport: async () => null, putReport: async () => {} },
    });

    expect(seen[0]).toMatchObject(buildBriefInput(views, NOW));
  });
});

describe("the stored dataVersion is anchored at the header tier", () => {
  /**
   * loadOne swallows a full-tier parse failure into an EMPTY region_runs for that agent while
   * the header tier keeps it (see its comment in lib/agent-runs.ts). Before #243 the sweep
   * stamped the snapshot from the full tier and the Overview probed from the header tier, so on
   * such an account the two disagreed permanently and the Overview's prose stayed hidden until
   * the offending run aged out of the window. Both now read the same tier.
   */
  const secondAgent: AgentViewFull = {
    ...views[0]!,
    agentId: "iam-auditor",
    displayName: "IAM Auditor",
    pillarId: "security",
  } as AgentViewFull;

  it("a full tier missing an agent does not change the version the Overview compares against", async () => {
    const bothTiersSeeIt = headerViewsOf([views[0]!, secondAgent]);
    // ...but the full tier drops it, exactly as a failed body parse would.
    const src = {
      headers: vi.fn(async () => bothTiersSeeIt),
      full: vi.fn(async () => [views[0]!]),
    };

    const stored = await ensureReport(TENANT_ID, realCtx(), src, NOW, {
      generate: async () => generated,
      archive: { getReport: async () => null, putReport: async () => {} },
    });

    const overview = await loadOverviewBrief(TENANT_ID, realCtx(), bothTiersSeeIt, NOW, {
      archive: { getReport: vi.fn(async () => stored) },
    });

    expect(overview.input.dataVersion).toBe(stored.dataVersion);
    expect(overview.executive?.verdict).toBe("Steady.");
  });
});

describe("ensureReport regeneration policy", () => {
  // THE COST FIX'S SECOND HALF. dataVersion hashes every agent's run_ids, so a single daily
  // agent makes every healthy brief a cache miss once a day, against a design that delivers one a
  // week.
  async function warmed() {
    return ensureReport(TENANT_ID, realCtx(), sources(), NOW, {
      generate: async () => generated,
      archive: { getReport: async () => null, putReport: async () => {} },
    });
  }

  it("serves a superseded HEALTHY report untouched when refreshStale is false", async () => {
    const fresh = await warmed();
    const generate = vi.fn(async () => generated);
    const putReport = vi.fn(async () => {});
    const src = sources();
    const out = await ensureReport(
      TENANT_ID,
      realCtx(),
      src,
      NOW,
      { generate, archive: { getReport: vi.fn(async () => ({ ...fresh, dataVersion: "MOVED-ON" })), putReport } },
      { refreshStale: false },
    );
    expect(generate).not.toHaveBeenCalled();
    // The load-bearing assertion: the full-tier read of every finding body is what actually
    // costs, not just the model call.
    expect(src.full).not.toHaveBeenCalled();
    expect(putReport).not.toHaveBeenCalled();
    expect(out.dataVersion).toBe("MOVED-ON");
  });

  it("still regenerates a superseded report by default, so /reports stays fresh", async () => {
    const fresh = await warmed();
    const generate = vi.fn(async () => generated);
    const out = await ensureReport(TENANT_ID, realCtx(), sources(), NOW, {
      generate,
      archive: { getReport: vi.fn(async () => ({ ...fresh, dataVersion: "MOVED-ON" })), putReport: vi.fn(async () => {}) },
    });
    expect(generate).toHaveBeenCalledOnce();
    expect(out.dataVersion).not.toBe("MOVED-ON");
  });

  it("refreshStale:false does NOT suppress generating a brief that does not exist yet", async () => {
    // Otherwise an account whose ledger says "delivered" from a previous week would never get
    // this week's brief at all.
    const generate = vi.fn(async () => generated);
    const putReport = vi.fn(async () => {});
    const out = await ensureReport(
      TENANT_ID,
      realCtx(),
      sources(),
      NOW,
      { generate, archive: { getReport: vi.fn(async () => null), putReport } },
      { refreshStale: false },
    );
    expect(generate).toHaveBeenCalledOnce();
    expect(putReport).toHaveBeenCalledOnce();
    expect(out.degraded).toBe(false);
  });

  it("refreshStale:false does NOT suppress self-healing a DEGRADED report past its backoff", async () => {
    const fresh = await warmed();
    const generate = vi.fn(async () => generated);
    const out = await ensureReport(
      TENANT_ID,
      realCtx(),
      sources(),
      afterMs(DEGRADED_RETRY_BASE_MS),
      {
        generate,
        archive: {
          getReport: vi.fn(async () => ({ ...fresh, degraded: true, degradedAttempts: 1 })),
          putReport: vi.fn(async () => {}),
        },
      },
      { refreshStale: false },
    );
    expect(generate).toHaveBeenCalledOnce();
    expect(out.degraded).toBe(false);
  });
});

describe("loadOverviewBrief", () => {
  it("returns this week's composed prose, and reads the week-anchored key", async () => {
    const fresh = await ensureReport(TENANT_ID, realCtx(), sources(), NOW, {
      generate: async () => generated,
      archive: { getReport: async () => null, putReport: async () => {} },
    });
    const archive = { getReport: vi.fn(async () => fresh) };
    const ob = await loadOverviewBrief(TENANT_ID, realCtx(), headerViewsOf(), NOW, { archive });
    expect(ob.executive?.verdict).toBe("Steady.");
    // The week anchor IS the freshness scope: a different week is a different object, so
    // "same week" needs no comparison of its own.
    expect(archive.getReport).toHaveBeenCalledWith(weekStartOf(NOW), expect.any(Object));
  });

  it("keeps showing same-week prose after the data version moves on", async () => {
    // The companion half of EnsurePolicy. Requiring an exact dataVersion match here meant the
    // prose blanked the moment ANY agent ran, which is what forced the prewarm to regenerate the
    // brief on every scan. Relaxing it is safe by the same construction the
    // stale branch of warmSnapshot leans on: no prose field may carry a number, dollar figure,
    // severity word or resource name, and `input` beside it is rebuilt live on every render.
    const fresh = await ensureReport(TENANT_ID, realCtx(), sources(), NOW, {
      generate: async () => generated,
      archive: { getReport: async () => null, putReport: async () => {} },
    });
    const archive = { getReport: vi.fn(async () => ({ ...fresh, dataVersion: "MOVED-ON" })) };
    const ob = await loadOverviewBrief(TENANT_ID, realCtx(), headerViewsOf(), NOW, { archive });
    expect(ob.executive?.verdict).toBe("Steady.");
    // The live packet is still rebuilt from the views, never taken from the stale snapshot.
    expect(ob.input.dataVersion).not.toBe("MOVED-ON");
  });

  it("still hides prose from a DEGRADED report", async () => {
    // Relaxing dataVersion must not relax this: a degraded snapshot has no model prose, only the
    // mechanical fallback, and showing it as though it were the brief is the failure the
    // degraded flag exists to prevent.
    const fresh = await ensureReport(TENANT_ID, realCtx(), sources(), NOW, {
      generate: async () => generated,
      archive: { getReport: async () => null, putReport: async () => {} },
    });
    const archive = { getReport: vi.fn(async () => ({ ...fresh, degraded: true })) };
    const ob = await loadOverviewBrief(TENANT_ID, realCtx(), headerViewsOf(), NOW, { archive });
    expect(ob.executive).toBeNull();
    expect(ob.technical).toBeNull();
  });

  it("hits a report the sweep wrote from FULL views while reading only header views", async () => {
    // The Overview runs at the header tier, the sweep at the full tier. dataVersionOf reads
    // run_id, identical at both, so the freshness compare must still match. If it ever stops
    // matching, every Overview load misses and the cache never hits.
    const fresh = await ensureReport(TENANT_ID, realCtx(), sources(), NOW, {
      generate: async () => generated,
      archive: { getReport: async () => null, putReport: async () => {} },
    });
    const headerViews: AgentView[] = views.map((v) => ({
      ...v,
      regionRuns: v.regionRuns.map((r) => RunHeader.parse(r)),
      lastRun: v.lastRun ? RunHeader.parse(v.lastRun) : null,
    }));
    const ob = await loadOverviewBrief(TENANT_ID, realCtx(), headerViews, NOW, {
      archive: { getReport: vi.fn(async () => fresh) },
    });
    expect(ob.input.dataVersion).toBe(fresh.dataVersion);
    expect(ob.executive?.verdict).toBe("Steady.");
  });

  it("returns the snapshot's priorities beside its prose, at no extra read", async () => {
    // The archived ReportModel already carries composed priorities. The Overview fetched it for
    // the prose and threw them away.
    const fresh = await ensureReport(TENANT_ID, realCtx(), sources(), NOW, {
      generate: async () => generated,
      archive: { getReport: async () => null, putReport: async () => {} },
    });
    const row = {
      rank: 1,
      title: "Rotate the key",
      rationale: "Standing credential risk.",
      severity: "critical" as const,
      pillarId: "security" as const,
      agentId: "iam-auditor",
      findingIds: ["a", "b"],
      resources: [],
      impactUsd: null,
    };
    const archive = { getReport: vi.fn(async () => ({ ...fresh, priorities: [row] })) };
    const ob = await loadOverviewBrief(TENANT_ID, realCtx(), headerViewsOf(), NOW, { archive });
    expect(ob.priorities).toEqual([row]);
    // One fetch, the one it already made for the prose.
    expect(archive.getReport).toHaveBeenCalledTimes(1);
  });

  it("returns no priorities when the prose is unavailable, so the card cannot show one half", async () => {
    // A missing or degraded snapshot already blanks executive/technical. Priorities go with them
    // rather than ranking actions under the mechanical fallback paragraph.
    const archive = { getReport: vi.fn(async () => null) };
    const ob = await loadOverviewBrief(TENANT_ID, realCtx(), headerViewsOf(), NOW, { archive });
    expect(ob.executive).toBeNull();
    expect(ob.priorities).toEqual([]);
  });
});

describe("ensureReportWithOutcome", () => {
  // The regenerate handler's completion marker reports what ensureReport DID. It must come from
  // the branch that decided it, not be inferred from timestamps afterwards.
  async function warmed() {
    return ensureReport(TENANT_ID, realCtx(), sources(), NOW, {
      generate: async () => generated,
      archive: { getReport: async () => null, putReport: async () => {} },
    });
  }

  it("reports 'regenerated' when a miss composed a healthy brief", async () => {
    const out = await ensureReportWithOutcome(TENANT_ID, realCtx(), sources(), NOW, {
      generate: async () => generated,
      archive: { getReport: vi.fn(async () => null), putReport: vi.fn(async () => {}) },
    });
    expect(out.outcome).toBe("regenerated");
    expect(out.model.degraded).toBe(false);
  });

  it("reports 'cached' on a fresh hit, without the model or the full tier", async () => {
    const fresh = await warmed();
    const generate = vi.fn(async () => generated);
    const src = sources();
    const out = await ensureReportWithOutcome(TENANT_ID, realCtx(), src, NOW, {
      generate,
      archive: { getReport: vi.fn(async () => fresh), putReport: vi.fn(async () => {}) },
    });
    expect(out.outcome).toBe("cached");
    expect(generate).not.toHaveBeenCalled();
    expect(src.full).not.toHaveBeenCalled();
  });

  it("reports 'degraded' when the model fails", async () => {
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const out = await ensureReportWithOutcome(TENANT_ID, realCtx(), sources(), NOW, {
      generate: async () => {
        throw new Error("bedrock down");
      },
      archive: { getReport: vi.fn(async () => null), putReport: vi.fn(async () => {}) },
    });
    expect(out.outcome).toBe("degraded");
    expect(out.model.degraded).toBe(true);
    errSpy.mockRestore();
  });

  it("says the brief was not persisted, with the error's name, when the archive write fails (#657)", async () => {
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const denied = Object.assign(new Error("User is not authorized to perform s3:PutObject on bucket-x"), {
      name: "AccessDenied",
    });
    const out = await ensureReportWithOutcome(TENANT_ID, realCtx(), sources(), NOW, {
      generate: async () => generated,
      archive: {
        getReport: vi.fn(async () => null),
        putReport: vi.fn(async () => {
          throw denied;
        }),
      },
    });
    // The generation itself was healthy, so the outcome still says so; `persisted` is the
    // separate fact the callers act on.
    expect(out.outcome).toBe("regenerated");
    expect(out.persisted).toBe(false);
    // The NAME only: the message can name a customer bucket.
    expect(out.writeErrorName).toBe("AccessDenied");
    errSpy.mockRestore();
  });

  it("says the brief was persisted when the write succeeds, and when a cache hit wrote nothing", async () => {
    const written = await ensureReportWithOutcome(TENANT_ID, realCtx(), sources(), NOW, {
      generate: async () => generated,
      archive: { getReport: vi.fn(async () => null), putReport: vi.fn(async () => {}) },
    });
    expect(written.persisted).toBe(true);
    expect(written.writeErrorName).toBeUndefined();

    const fresh = await warmed();
    const hit = await ensureReportWithOutcome(TENANT_ID, realCtx(), sources(), NOW, {
      generate: async () => generated,
      archive: { getReport: vi.fn(async () => fresh), putReport: vi.fn(async () => {}) },
    });
    expect(hit.outcome).toBe("cached");
    expect(hit.persisted).toBe(true);
  });
});

describe("ignoreDegradedBackoff (the manual Regenerate, spec D3)", () => {
  async function degradedAt(attempts: number) {
    const probe = await ensureReport(TENANT_ID, realCtx(), sources(), NOW, {
      generate: async () => generated,
      archive: { getReport: async () => null, putReport: async () => {} },
    });
    return { ...probe, degraded: true, degradedAttempts: attempts };
  }

  it("regenerates a degraded report INSIDE its backoff window, and still counts the attempt", async () => {
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const cached = await degradedAt(1);
    const failing = vi.fn(async (): Promise<GeneratedNarrative> => {
      throw new Error("still down");
    });
    const putReport = vi.fn(async () => {});
    const out = await ensureReportWithOutcome(
      TENANT_ID,
      realCtx(),
      sources(),
      afterMs(10 * 60 * 1000), // one sweep tick later: well inside the 30-minute floor
      { generate: failing, archive: { getReport: vi.fn(async () => cached), putReport } },
      { refreshStale: true, ignoreDegradedBackoff: true },
    );
    expect(failing).toHaveBeenCalledOnce();
    expect(out.outcome).toBe("degraded");
    expect(out.model.degradedAttempts).toBe(2);
    expect(putReport).toHaveBeenCalledOnce();
    errSpy.mockRestore();
  });

  it("still fires brief_degraded_stuck at the third consecutive failure when the backoff was bypassed", async () => {
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const stderrSpy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    const cached = await degradedAt(2);
    const out = await ensureReportWithOutcome(
      TENANT_ID,
      realCtx(),
      sources(),
      afterMs(10 * 60 * 1000),
      {
        generate: async () => {
          throw new Error("still down");
        },
        archive: { getReport: vi.fn(async () => cached), putReport: vi.fn(async () => {}) },
      },
      { refreshStale: true, ignoreDegradedBackoff: true },
    );
    expect(out.model.degradedAttempts).toBe(3);
    expect(stderrSpy).toHaveBeenCalledWith(expect.stringContaining('"opsEvent":"brief_degraded_stuck"'));
    errSpy.mockRestore();
    stderrSpy.mockRestore();
  });

  it("a successful bypassed retry reports 'regenerated' and drops the counter", async () => {
    const cached = await degradedAt(1);
    const out = await ensureReportWithOutcome(
      TENANT_ID,
      realCtx(),
      sources(),
      afterMs(60 * 1000),
      {
        generate: async () => generated,
        archive: { getReport: vi.fn(async () => cached), putReport: vi.fn(async () => {}) },
      },
      { refreshStale: true, ignoreDegradedBackoff: true },
    );
    expect(out.outcome).toBe("regenerated");
    expect(out.model.degradedAttempts).toBeUndefined();
  });
});
