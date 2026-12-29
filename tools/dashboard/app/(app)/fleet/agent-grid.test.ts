// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type { ReactElement } from "react";
import { AwsAccessError } from "@/lib/aws/errors";
import { buildAgentView } from "@/lib/pillars";
import type { LambdaState } from "@/lib/aws/lambda";
import { humanizeSchedule, type AgentHealthRow } from "@/lib/fleet/health";

const loadTenantViews = vi.fn();

// FleetAgentGrid's I/O dependency for the grid itself. The grid must render (or fail) on its own
// off loadTenantViews alone; nothing below depends on it.
vi.mock("@/lib/load-views", () => ({ loadTenantViews: () => loadTenantViews() }));

const currentTenantAccount = vi.fn();
const getAccountHealth = vi.fn();

// FleetAgentGrid's SECOND, cadence-only dependency: the pair of cache()-memoized functions
// (currentTenantAccount / getAccountHealth) that resolve the tenant, look up its account, and read
// its AWS-side health. Both reach getDb()/cookies()/AWS in their real implementations, none of
// which exist in this test's process (the same reason schedule-rollup.test.ts mocks the same
// module), so the whole module is mocked here rather than left to exercise the real chain. Cadence
// is decoration behind a bare try/catch in agent-grid.tsx, so every test below that does not care
// about it can leave these mocks unconfigured (currentTenantAccount rejects by default in
// beforeEach) and still assert on the grid alone.
vi.mock("@/lib/fleet/account-health", () => ({
  currentTenantAccount: () => currentTenantAccount(),
  getAccountHealth: () => getAccountHealth(),
}));

// AgentsExplorer (rendered on the success path) is a client component that calls useRouter and
// useSearchParams. Outside a mounted Next app router those throw "invariant expected app router
// to be mounted", so both are stubbed the same way
// components/findings/findings-explorer.test.ts stubs useSearchParams for the same reason.
vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace: () => {} }),
  useSearchParams: () => new URLSearchParams(),
  usePathname: () => "/fleet",
}));

const LAMBDA: LambdaState = { exists: true, function_name: "x-iam-auditor" };
const NOW = new Date("2026-08-12T12:00:00Z");

// scheduleSummary comes from the real producer, not a hand-written guess at its wording: this
// file used to pass "Weekly", which `humanizeSchedule` never emits, and so could not see that a
// real weekly schedule rendered as "Runs weekly (mon)".
const healthRow = (agentId: string, scheduleSummary: string): AgentHealthRow =>
  ({ agentId, scheduleSummary, paused: false }) as AgentHealthRow;

const WEEKLY = humanizeSchedule("cron(0 13 ? * MON *)");

async function render(): Promise<string> {
  const { FleetAgentGrid } = await import("./agent-grid");
  const el = (await FleetAgentGrid()) as ReactElement;
  return renderToStaticMarkup(el);
}

/** Never settles, and never rejects either. This is the shape a bare catch cannot help with:
 *  `getAccountHealth` swallows discovery failure and returns a disconnected shape, so a slow and
 *  then unreachable account does not throw, it just takes the SDK's request timeout plus its
 *  retries. */
function hangs<T>(): Promise<T> {
  return new Promise<T>(() => {});
}

beforeEach(() => {
  loadTenantViews.mockReset();
  currentTenantAccount.mockReset();
  getAccountHealth.mockReset();
  // Default: no control-plane access at all, so cadence resolves to {} unless a test opts in.
  currentTenantAccount.mockRejectedValue(new Error("no request context in this test"));
});

describe("FleetAgentGrid", () => {
  it("renders its grid normally off loadTenantViews alone", async () => {
    const view = buildAgentView({
      agent_id: "iam-auditor",
      region_runs: [],
      lambda: LAMBDA,
      schedules: [],
    });
    loadTenantViews.mockResolvedValue({ views: [view], now: NOW });

    const html = await render();

    expect(html).toContain("Agents</h2>");
    expect(html).toContain("IAM Auditor");
  });

  // The symmetric case to FleetScheduleRollup's own heading-on-failure test: each section keeps
  // its own identity when ITS OWN load fails, independent of the other.
  it("renders its own error banner, with the section heading kept, when its own load throws AwsAccessError", async () => {
    loadTenantViews.mockRejectedValue(
      new AwsAccessError("s3://opsybots-agent-findings/", "AccessDenied", "denied", "customer"),
    );

    const html = await render();

    expect(html).toContain("Agents</h2>");
    expect(html).toContain("AccessDenied");
  });

  it("shows each agent's cadence on its card when the control plane is readable", async () => {
    const view = buildAgentView({
      agent_id: "iam-auditor",
      region_runs: [],
      lambda: LAMBDA,
      schedules: [],
    });
    loadTenantViews.mockResolvedValue({ views: [view], now: NOW });
    currentTenantAccount.mockResolvedValue({ accountId: "1" });
    getAccountHealth.mockResolvedValue({ rows: [healthRow("iam-auditor", WEEKLY)] });

    const html = await render();

    expect(WEEKLY).toBe("weekly (Mon)");
    expect(html).toContain("Runs weekly (Mon)");
  });

  // This is the degradation path the task exists for: a tenant whose control plane cannot be read
  // (a revoked reader role) still gets the whole grid, just with no cadence line.
  it("still renders the grid, with no cadence, when the health load fails", async () => {
    const view = buildAgentView({
      agent_id: "iam-auditor",
      region_runs: [],
      lambda: LAMBDA,
      schedules: [],
    });
    loadTenantViews.mockResolvedValue({ views: [view], now: NOW });
    currentTenantAccount.mockRejectedValue(
      new AwsAccessError("the control plane encryption key", "AccessDeniedException", "denied", "platform"),
    );

    const html = await render();

    expect(html).toContain("Agents</h2>");
    expect(html).toContain("IAM Auditor");
    expect(html).not.toContain("Runs ");
  });

  /** The bound the grid renders behind. Two Suspense boundaries exist so each section paints when
   *  ITS OWN data is ready, and the roll-up below awaiting the same memoized read is no reason for
   *  the grid to wait it out: the roll-up is the section that cannot render without it. */
  it("gives up on cadence and renders the grid when the control-plane read hangs", async () => {
    const { cadencesWithinBudget } = await import("./agent-grid");
    currentTenantAccount.mockReturnValue(hangs());

    // Driven at 10ms rather than the shipped budget so the test does not wait one out. Without the
    // race this call never settles at all and the test dies on its own timeout.
    await expect(cadencesWithinBudget(10)).resolves.toEqual({});
  });

  it("still returns real cadence when the read beats the budget", async () => {
    const { cadencesWithinBudget } = await import("./agent-grid");
    currentTenantAccount.mockResolvedValue({ accountId: "1" });
    getAccountHealth.mockResolvedValue({ rows: [healthRow("iam-auditor", WEEKLY)] });

    await expect(cadencesWithinBudget(10_000)).resolves.toEqual({ "iam-auditor": "weekly (Mon)" });
  });

  /** Mirrors lib/aws/client.test.ts's own bound assertion: a budget of 0 or Infinity would both
   *  typecheck and both defeat the point, in opposite directions. */
  it("uses a cadence budget that can actually fire, well inside the 60s request limits", async () => {
    const { CADENCE_BUDGET_MS } = await import("./agent-grid");
    expect(Number.isFinite(CADENCE_BUDGET_MS)).toBe(true);
    expect(CADENCE_BUDGET_MS).toBeGreaterThan(0);
    expect(CADENCE_BUDGET_MS).toBeLessThanOrEqual(5_000);
  });
});
