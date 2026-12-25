// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";
import { cursorOf } from "@/lib/findings-slice";
import type { AgentRun } from "@/lib/schema/findings";
import type { Suppression } from "@/lib/schema/suppressions";

const ACCOUNT = "111122223333";
const fetchRunById = vi.fn();
const resolveRequestContext = vi.fn(async () => ({ bucket: "b", accountId: ACCOUNT }) as never);
const gatherLatestFindings = vi.fn();
const gatherSuppressions = vi.fn();

vi.mock("@/lib/agent-runs", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/agent-runs")>()),
  fetchRunById: (...a: unknown[]) => fetchRunById(...a),
}));
vi.mock("@/lib/findings-source", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/findings-source")>()),
  gatherLatestFindings: (...a: unknown[]) => gatherLatestFindings(...a),
  gatherSuppressions: (...a: unknown[]) => gatherSuppressions(...a),
}));
vi.mock("@/lib/tenancy/request-context", () => ({ resolveRequestContext: () => resolveRequestContext() }));

// The REAL access gate (lib/entitlement/guard.ts), not a stub. Only the tenant it reads and Next's
// redirect are stubbed, so these tests exercise the decision an outsider actually meets.
const { redirect, resolveTenant } = vi.hoisted(() => ({
  redirect: vi.fn((url: string) => {
    throw new Error("REDIRECT:" + url);
  }),
  resolveTenant: vi.fn(),
}));
vi.mock("next/navigation", () => ({ redirect }));
vi.mock("@/lib/tenancy/current-tenant", () => ({ resolveTenant: () => resolveTenant() }));

const MEMBER = { tenantId: "t-1", role: "viewer" };
const { NoAccessError } = await import("@/lib/auth/errors");

const { getFindingDetail, loadMoreFindings } = await import("@/app/(app)/findings/actions");

// Every test runs as a member unless it says otherwise, so the cases above the gate's own
// block keep testing exactly what they always tested.
beforeEach(() => {
  resolveTenant.mockReset();
  resolveTenant.mockResolvedValue(MEMBER);
  redirect.mockClear();
  resolveRequestContext.mockClear();
});

const FINDING = {
  finding_id: "f-1",
  severity: "high",
  title: "t",
  description: "the full description",
  resource: { type: "aws:s3:bucket", ids: ["a", "b", "c", "d", "e"], region: "us-east-1", total_count: 5 },
  evidence: { query: "q", raw: { k: 1 }, s3_ref: null },
  recommendation: {
    summary: "do the thing",
    estimated_impact_usd_monthly: null,
    confidence: "high",
    action_type: "manual_review",
  },
  tags: ["x", "y"],
  metadata: null,
};

describe("getFindingDetail", () => {
  // Block body, not an implicit return: `beforeEach(() => fetchRunById.mockReset())` would
  // implicitly return mockReset()'s return value (the mock itself, a function), which Vitest
  // treats as an auto-teardown callback and invokes again after the test body finishes. Since
  // the last test below leaves the mock configured to reject, that phantom post-test call
  // produces a genuine but spurious rejection attributed to the test, unrelated to
  // getFindingDetail's own (correct) behavior. Confirmed by direct debugging: the function
  // itself returns null in every case; only the implicit-return form fails.
  beforeEach(() => {
    fetchRunById.mockReset();
    gatherSuppressions.mockReset();
    gatherSuppressions.mockResolvedValue({ "security-scanner": [] });
  });

  it("returns the expensive fields, including the FULL id list", async () => {
    resolveRequestContext.mockResolvedValueOnce({ bucket: "b" } as never);
    fetchRunById.mockResolvedValue({ run_id: "run-a", findings: [FINDING] });
    const d = await getFindingDetail("security-scanner", "run-a", "f-1");
    expect(d).toEqual({
      description: "the full description",
      recommendation: FINDING.recommendation,
      evidence: FINDING.evidence,
      tags: ["x", "y"],
      resourceIds: ["a", "b", "c", "d", "e"],
      region: "us-east-1",
      agentText: null,
      confidence: "high",
      acceptance: null,
    });
  });

  it("builds the text for your agent from the finding, its run and the selected account", async () => {
    resolveRequestContext.mockResolvedValueOnce({ bucket: "b", accountId: "111122223333" } as never);
    fetchRunById.mockResolvedValue({
      run_id: "run-a",
      agent_id: "security-scanner",
      run_started_at: "2026-07-01T00:00:00Z",
      scope: { aws_region: "us-east-1" },
      findings: [FINDING],
    });
    const d = await getFindingDetail("security-scanner", "run-a", "f-1");
    expect(d?.agentText).toContain('"id": "f-1"');
    expect(d?.agentText).toContain('"account_id": "111122223333"');
    expect(d?.agentText).toContain('"agent": "security-scanner"');
  });

  // IAM and S3 findings record none. The scan's own region is not a claim about them.
  it.each([null, undefined])("returns no region for a finding that records %s", async (region) => {
    fetchRunById.mockResolvedValue({
      run_id: "run-a",
      scope: { aws_region: "us-east-1" },
      findings: [{ ...FINDING, resource: { ...FINDING.resource, region } }],
    });
    expect((await getFindingDetail("security-scanner", "run-a", "f-1"))?.region).toBeNull();
  });

  it("returns null when the run has aged out, rather than throwing", async () => {
    fetchRunById.mockResolvedValue(null);
    expect(await getFindingDetail("security-scanner", "gone", "f-1")).toBeNull();
  });

  it("returns null when the finding is not in that run", async () => {
    fetchRunById.mockResolvedValue({ run_id: "run-a", findings: [FINDING] });
    expect(await getFindingDetail("security-scanner", "run-a", "nope")).toBeNull();
  });

  it("returns null rather than propagating a read failure", async () => {
    fetchRunById.mockRejectedValue(new Error("AccessDenied"));
    expect(await getFindingDetail("security-scanner", "run-a", "f-1")).toBeNull();
  });
});

// The page and a connected agent already say what someone accepted. Without it here, an agent told
// "2 found, 1 listed" goes looking for the other one and offers to undo somebody's decision.
describe("getFindingDetail, what someone accepted", () => {
  const FOUND = {
    ...FINDING,
    finding_id: "sg",
    resource: { type: "aws:ec2:security-group", ids: ["sg-1", "sg-2"], region: "us-east-1", total_count: 2 },
  };
  // The next two are what the agents store after applying an entry (`apply` in suppressions.py).
  const STORED_ACCEPTED = {
    ...FOUND,
    severity: "info",
    metadata: { suppressed: true, suppression: { mode: "ack", original_severity: "high" } },
  };
  const STORED_PARTLY = {
    ...FOUND,
    resource: { ...FOUND.resource, ids: ["sg-2"] },
    recommendation: { ...FOUND.recommendation, confidence: "low" },
    metadata: { partially_suppressed: true, suppression: { removed_resource_ids: ["sg-1"] } },
  };
  const entry = (over: Partial<Suppression> = {}): Suppression => ({
    finding_id: "sg",
    mode: "ack",
    resource_ids: null,
    reason: "reason-marker",
    added_by: "author-marker",
    added_at: "2025-01-02",
    expires_at: "2099-03-04",
    ...over,
  });
  const some = entry({ resource_ids: ["sg-1"] });

  const ASK =
    "Someone marked this finding as accepted in OpsyBots, so it may be this way on purpose. Ask me about that before you suggest a fix.";
  const LEAVE =
    "Someone marked some of this finding's resources as accepted in OpsyBots. They are in accepted_resources. Leave those as they are.";

  async function detailFor(stored: object, entries: Suppression[] | null) {
    resolveRequestContext.mockResolvedValueOnce({ bucket: "b", accountId: "111122223333" } as never);
    fetchRunById.mockResolvedValue({
      run_id: "run-a",
      agent_id: "security-scanner",
      run_started_at: "2026-07-01T00:00:00Z",
      scope: { aws_region: "us-east-1" },
      findings: [stored],
    });
    gatherSuppressions.mockResolvedValue({ "security-scanner": entries });
    const d = await getFindingDetail("security-scanner", "run-a", "sg");
    expect(d?.description).toBe("the full description");
    return d!;
  }

  async function textFor(stored: object, entries: Suppression[] | null): Promise<string> {
    return (await detailFor(stored, entries)).agentText!;
  }

  beforeEach(() => {
    fetchRunById.mockReset();
    gatherSuppressions.mockReset();
  });

  const BOTH = ["sg-1", "sg-2"];
  it.each<[string, object, Suppression[] | null, string, string[], string[], string | null]>([
    ["not accepted", FOUND, [], "no", [], BOTH, null],
    ["accepted before the last scan", STORED_ACCEPTED, [entry()], "yes", [], BOTH, ASK],
    ["accepted after the last scan", FOUND, [entry()], "yes", [], BOTH, ASK],
    ["partly accepted before the last scan", STORED_PARTLY, [some], "partly", ["sg-1"], ["sg-2"], LEAVE],
    ["partly accepted after the last scan", FOUND, [some], "partly", ["sg-1"], BOTH, LEAVE],
    ["no longer accepted since the last scan", STORED_ACCEPTED, [], "no", [], BOTH, null],
    ["no longer partly accepted since the last scan", STORED_PARTLY, [], "no", [], ["sg-2"], null],
    ["accepted by an entry that has expired", STORED_ACCEPTED, [entry({ expires_at: "2020-01-01" })], "no", [], BOTH, null],
    ["partly accepted, and the file cannot be read", STORED_PARTLY, null, "partly", ["sg-1"], ["sg-2"], LEAVE],
  ])("%s", async (_, stored, entries, accepted, acceptedIds, listed, line) => {
    const text = await textFor(stored, entries);
    const block = JSON.parse(text.slice(text.indexOf("```json\n") + 8, text.lastIndexOf("\n```")));
    expect(block).toMatchObject({
      accepted,
      accepted_resources: acceptedIds,
      resources: { listed, total: 2 },
      severity: "high",
    });
    expect([ASK, LEAVE].filter((l) => text.includes(l))).toEqual(line === null ? [] : [line]);
  });

  it.each<[string, Suppression[], string]>([
    ["still suppressed", [some], "some"],
    ["no longer suppressed", [], "removed"],
  ])("returns every name the scan found, and no made-up confidence, when %s", async (_, entries, state) => {
    const d = await detailFor(STORED_PARTLY, entries);
    expect(d.resourceIds).toEqual(["sg-2", "sg-1"]);
    expect(d.confidence).toBeNull();
    expect(d.acceptance?.state).toBe(state);
  });

  it("keeps a real low confidence on a finding suppressed since the scan", async () => {
    const low = { ...FOUND, recommendation: { ...FOUND.recommendation, confidence: "low" } };
    expect((await detailFor(low, [some])).confidence).toBe("low");
  });

  it("gives the saving left after what is accepted now, to the reader and to their agent", async () => {
    const priced = {
      ...FOUND,
      recommendation: { ...FOUND.recommendation, estimated_impact_usd_monthly: -669 },
      metadata: { savings_by_id: { "sg-1": 657, "sg-2": 12 } },
    };
    const d = await detailFor(priced, [some]);
    expect(d.recommendation.estimated_impact_usd_monthly).toBe(-12);
    expect(d.agentText).toContain('"monthly_cost_usd": -12,');
  });

  it("leaves out the reason, the author and the dates, which are people's notes", async () => {
    for (const e of [entry(), some]) {
      const text = await textFor(FOUND, [e]);
      for (const note of ["reason-marker", "author-marker", "2025-01-02", "2099-03-04"]) {
        expect(text).not.toContain(note);
      }
    }
  });

  it("reads that agent's entries, in the selected account, without waiting for the run", async () => {
    const ctx = { bucket: "b", accountId: "111122223333" };
    resolveRequestContext.mockResolvedValueOnce(ctx as never);
    fetchRunById.mockReturnValue(new Promise(() => {}));
    void getFindingDetail("security-scanner", "run-a", "sg");
    await vi.waitFor(() => expect(gatherSuppressions).toHaveBeenCalledWith(["security-scanner"], ctx));
  });
});

/** One run carrying `count` findings, all the same severity so the sort order is decided by title/finding_id. */
function mkRun(count: number): AgentRun {
  return {
    schema_version: "1.0",
    agent_id: "security-scanner",
    agent_version: "1.0.0",
    run_id: "run-a",
    run_started_at: "2026-07-01T00:00:00Z",
    run_completed_at: "2026-07-01T00:05:00Z",
    run_status: "success",
    run_error: null,
    scope: { aws_account_id: "1", aws_region: "us-east-1", environment: "prod" },
    summary: {
      findings_count: count,
      severity_counts: { critical: 0, high: 0, medium: count, low: 0, info: 0 },
      headline: "h",
    },
    metrics: { tokens_input: 0, tokens_output: 0, model_cost_usd: 0, duration_seconds: 0 },
    findings: Array.from({ length: count }, (_, i) => ({
      finding_id: `f-${String(i).padStart(4, "0")}`,
      severity: "medium",
      title: `Finding ${String(i).padStart(4, "0")}`,
      description: "d",
      resource: { type: "aws:s3:bucket", ids: ["a"], region: "us-east-1", total_count: 1 },
      evidence: { query: null, raw: null, s3_ref: null },
      recommendation: {
        summary: "s",
        estimated_impact_usd_monthly: null,
        confidence: "high",
        action_type: "manual_review",
      },
      tags: [],
      metadata: null,
    })),
  };
}

describe("loadMoreFindings", () => {
  // Block body, not an implicit return (see the comment on getFindingDetail's beforeEach above).
  beforeEach(() => {
    gatherLatestFindings.mockReset();
    gatherSuppressions.mockReset();
  });

  it("pages strictly after the cursor rather than by index", async () => {
    // More findings than one FINDINGS_LOAD_MORE_CHUNK (2000), so the walk needs a second page.
    gatherLatestFindings.mockResolvedValue([{ agentId: "security-scanner", run: mkRun(2500) }]);
    gatherSuppressions.mockResolvedValue({});
    const first = await loadMoreFindings(null, ACCOUNT);
    expect(first.length).toBeGreaterThan(0);
    const second = await loadMoreFindings(cursorOf(first.at(-1)!), ACCOUNT);
    expect(second.some((r) => first.some((p) => p.finding_id === r.finding_id))).toBe(false);
  });

  // The selected account is a cookie another tab can change. Rows of a second account on this page would
  // be read, and suppressed, as the first one's.
  it("returns nothing when the page was showing another account", async () => {
    gatherLatestFindings.mockResolvedValue([{ agentId: "security-scanner", run: mkRun(3) }]);
    expect(await loadMoreFindings(null, "444455556666")).toEqual([]);
    expect(gatherLatestFindings).not.toHaveBeenCalled();
  });
});

// #502. This action re-derives the COMPLETE set from S3 on every click, so a scope the caller
// omits comes back as account-wide rows: Load more would append unrelated findings under the
// page's own "Filtered to the findings behind: X" banner, while the histogram counted only the
// scoped set. Only reachable above FINDINGS_PAGE_CAP, which is exactly why nobody sees it break.
describe("loadMoreFindings and the practice scope", () => {
  beforeEach(() => {
    gatherLatestFindings.mockReset();
    gatherSuppressions.mockReset();
  });

  /** A run where every other finding carries the check: tag backing cloudtrail-all-regions. */
  function taggedRun(count: number): AgentRun {
    const run = mkRun(count);
    return {
      ...run,
      findings: run.findings.map((f, i) =>
        i % 2 === 0 ? { ...f, tags: ["check:cloudtrail_posture"] } : f,
      ),
    };
  }

  it("returns only the findings behind the named practice", async () => {
    gatherLatestFindings.mockResolvedValue([
      { agentId: "security-scanner", run: taggedRun(400) },
    ]);
    gatherSuppressions.mockResolvedValue({});
    const rows = await loadMoreFindings(null, ACCOUNT, undefined, "cloudtrail-all-regions");
    // SlimFinding drops tags, so identity is the assertion: only even-indexed ids were tagged.
    expect(rows.length).toBe(200);
    expect(rows.every((r) => Number(r.finding_id.slice(2)) % 2 === 0)).toBe(true);
  });

  it("spans the account when no practice is named", async () => {
    gatherLatestFindings.mockResolvedValue([
      { agentId: "security-scanner", run: taggedRun(400) },
    ]);
    gatherSuppressions.mockResolvedValue({});
    expect((await loadMoreFindings(null, ACCOUNT)).length).toBe(400);
  });

  // findingsForPractice matches on (agent, check) together, so another agent reusing the check
  // name must not be swept in.
  it("does not admit another agent reusing the same check name", async () => {
    gatherLatestFindings.mockResolvedValue([
      { agentId: "iam-auditor", run: taggedRun(400) },
    ]);
    gatherSuppressions.mockResolvedValue({});
    expect(await loadMoreFindings(null, ACCOUNT, undefined, "cloudtrail-all-regions")).toEqual([]);
  });
});

// Customer-edition spec 4.3 (design finding 1). Both actions read findings, and Next runs a server
// action before any layout renders, so the (app) layout's gate never protected them: each gates itself.
describe("the tenant access gate on the findings actions", () => {
  beforeEach(() => {
    fetchRunById.mockReset();
    gatherLatestFindings.mockReset();
    gatherSuppressions.mockReset();
  });

  it("getFindingDetail redirects an outsider before reading anything, not into a null", async () => {
    // Rejects rather than resolving null: the gate sits OUTSIDE the action's catch-all, which
    // would otherwise swallow the redirect, and the row would say "The details could not be loaded."
    resolveTenant.mockRejectedValue(new NoAccessError("user has no tenant membership"));
    await expect(getFindingDetail("security-scanner", "run-a", "f-1")).rejects.toThrow(
      "REDIRECT:/no-access",
    );
    expect(resolveRequestContext).not.toHaveBeenCalled();
    expect(fetchRunById).not.toHaveBeenCalled();
    expect(gatherSuppressions).not.toHaveBeenCalled();
  });

  it("getFindingDetail serves a member", async () => {
    fetchRunById.mockResolvedValue({ run_id: "run-a", findings: [FINDING] });
    gatherSuppressions.mockResolvedValue({ "security-scanner": [] });
    const d = await getFindingDetail("security-scanner", "run-a", "f-1");
    expect(d?.description).toBe("the full description");
    expect(redirect).not.toHaveBeenCalled();
  });

  it("loadMoreFindings redirects an outsider before touching S3", async () => {
    resolveTenant.mockRejectedValue(new NoAccessError("user has no tenant membership"));
    await expect(loadMoreFindings(null, ACCOUNT)).rejects.toThrow("REDIRECT:/no-access");
    expect(resolveRequestContext).not.toHaveBeenCalled();
    expect(gatherLatestFindings).not.toHaveBeenCalled();
  });

  it("loadMoreFindings serves a member", async () => {
    gatherLatestFindings.mockResolvedValue([{ agentId: "security-scanner", run: mkRun(3) }]);
    gatherSuppressions.mockResolvedValue({});
    expect(await loadMoreFindings(null, ACCOUNT)).toHaveLength(3);
    expect(redirect).not.toHaveBeenCalled();
  });
});
