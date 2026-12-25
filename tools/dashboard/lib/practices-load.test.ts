// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";

const CTX = {} as never;

// `cloudtrail-all-regions` is backed by exactly one check, security-scanner:cloudtrail_posture
// (lib/practices.generated.ts). One backing check keeps the row's status a direct read of that
// check, so these cases are about the overlay rather than about worst-wins across siblings.
const AGENT = "security-scanner";
const CHECK = "cloudtrail_posture";
const PRACTICE = "cloudtrail-all-regions";

function suppression(over: { resource_ids?: string[] } = {}) {
  return {
    finding_id: "f1",
    mode: "ack" as const,
    reason: "accepted, single-account trail is enough here",
    added_by: "admin@example.com",
    added_at: "2026-09-01",
    expires_at: null,
    ...over,
  };
}

/** One agent, one region, one failing check, and the finding tagged for that check. */
function fixture() {
  return {
    agentId: AGENT,
    displayName: "Security Scanner",
    regionRuns: [
      {
        scope: { aws_region: "us-east-1" },
        checks: [{ name: CHECK, status: "fail", findings_count: 1, worst_severity: "high" }],
        findings: [
          {
            finding_id: "f1",
            severity: "high",
            tags: [`check:${CHECK}`],
            resource: { ids: ["trail-a", "trail-b"], total_count: 2 },
            recommendation: { summary: "s", confidence: "high", action_type: "manual_review" },
            metadata: {},
          },
        ],
      },
    ],
  };
}

function mockViews(views: unknown[]) {
  vi.doMock("@/lib/view-sources", () => ({ viewSourcesFor: () => ({ full: async () => views }) }));
}

describe("loadLivePractices", () => {
  beforeEach(() => vi.resetModules());

  it("returns the full-tier views alongside the rows, so callers need no second load", async () => {
    const views = [fixture()];
    mockViews(views);
    vi.doMock("@/lib/findings-source", () => ({ gatherSuppressions: async () => ({}) }));
    const { loadLivePractices } = await import("./practices-load");
    const out = await loadLivePractices(CTX);
    expect(out.views).toBe(views);
    expect(out.rows.find((r) => r.id === PRACTICE)?.status).toBe("gap");
  });

  it("applies the live suppression overlay, so a just-added suppression moves the row off gap", async () => {
    // The whole reason this loader runs at the full tier: the run's baked check says "fail", and
    // the suppressions file is what turns that into "accepted" before the next agent run.
    mockViews([fixture()]);
    vi.doMock("@/lib/findings-source", () => ({
      gatherSuppressions: async () => ({ [AGENT]: [suppression()] }),
    }));
    const { loadLivePractices } = await import("./practices-load");
    const { rows } = await loadLivePractices(CTX);
    expect(rows.find((r) => r.id === PRACTICE)?.status).toBe("accepted");
  });

  it("keeps the row a gap when only some of its resources are suppressed", async () => {
    // The case that needs finding_id AND resource.ids, which is exactly what the header tier
    // cannot see and why the Overview's card had to move tiers to agree with /practices.
    mockViews([fixture()]);
    vi.doMock("@/lib/findings-source", () => ({
      gatherSuppressions: async () => ({ [AGENT]: [suppression({ resource_ids: ["trail-a"] })] }),
    }));
    const { loadLivePractices } = await import("./practices-load");
    const { rows } = await loadLivePractices(CTX);
    expect(rows.find((r) => r.id === PRACTICE)?.status).toBe("gap");
  });

  it("propagates a read failure so the caller can render the access banner", async () => {
    vi.doMock("@/lib/view-sources", () => ({
      viewSourcesFor: () => ({
        full: async () => {
          throw new Error("AccessDenied");
        },
      }),
    }));
    vi.doMock("@/lib/findings-source", () => ({ gatherSuppressions: async () => ({}) }));
    const { loadLivePractices } = await import("./practices-load");
    await expect(loadLivePractices(CTX)).rejects.toThrow("AccessDenied");
  });

  it("lists the agents whose suppressions could not be read, and only those", async () => {
    mockViews([fixture()]);
    vi.doMock("@/lib/findings-source", () => ({
      gatherSuppressions: async () => ({ "iam-auditor": null, "cost-watchdog": [] }),
    }));
    const { loadLivePractices } = await import("./practices-load");
    const out = await loadLivePractices(CTX);
    expect(out.suppressionsUnread).toEqual(["iam-auditor"]);
  });

  it("does not count an agent missing from the record as unread", async () => {
    mockViews([fixture()]);
    vi.doMock("@/lib/findings-source", () => ({ gatherSuppressions: async () => ({}) }));
    const { loadLivePractices } = await import("./practices-load");
    const out = await loadLivePractices(CTX);
    expect(out.suppressionsUnread).toEqual([]);
  });
});
