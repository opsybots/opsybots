// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { existsSync, readFileSync } from "node:fs";
import { Suspense, isValidElement, type ReactElement, type ReactNode } from "react";

// This file pins COMPOSITION, not rendering, so every collaborator is stubbed to the smallest
// thing that lets OverviewBody return its element tree. Two kinds are mocked: modules that need a
// session or the tenancy database to answer, and the pure derivations whose real output would need a
// full AgentView fixture to produce nothing this test looks at.
// vi.hoisted, because vi.mock factories are hoisted above ordinary top-level consts.
const { practices } = vi.hoisted(() => ({ practices: vi.fn(() => new Promise(() => {})) }));

vi.mock("@/lib/tenancy/request-context", () => ({ resolveRequestContext: async () => ({}) }));

// Reaches @/lib/tenancy/request-context and the tenancy repos, so replaced wholesale.
vi.mock("@/lib/load-views", () => ({
  loadTenantViews: async () => ({
    ctx: { label: "acct", accountId: "1" },
    tenantId: "t",
    views: [{ aggregate: { findingsCount: 0 } }],
    now: new Date("2026-09-09T00:00:00Z"),
  }),
}));
vi.mock("@/lib/getting-started-load", () => ({ loadGettingStarted: async () => null }));
vi.mock("@/lib/brief-ensure", () => ({ loadOverviewBrief: async () => null }));

// The pure derivations. SPREAD over the real module rather than replaced: page.tsx is not the
// only importer in this graph. components/weekly-brief.tsx needs severityPhrase, and
// lib/practices.ts reads PILLARS off lib/pillars and OVERVIEW_PILLAR_ORDER off lib/pillar-cards at
// module scope, so a factory returning only the stubbed functions leaves vitest throwing
// "No PILLARS export is defined on the mock" the moment the section is imported. Same trap
// app/(app)/fleet/page.test.ts records for account-health.
vi.mock("@/lib/brief", async (io) => ({
  ...(await io<typeof import("@/lib/brief")>()),
  buildBrief: () => ({}),
}));
vi.mock("@/lib/stance", async (io) => ({
  ...(await io<typeof import("@/lib/stance")>()),
  buildStance: () => ({}),
}));
vi.mock("@/lib/pillars", async (io) => ({
  ...(await io<typeof import("@/lib/pillars")>()),
  rollupPillars: () => [],
}));
vi.mock("@/lib/pillar-cards", async (io) => ({
  ...(await io<typeof import("@/lib/pillar-cards")>()),
  buildPillarCards: () => [],
}));

// The full-tier load. It NEVER resolves, so any await on it from the page body would hang.
vi.mock("@/lib/practices-load", () => ({ loadLivePractices: practices }));

import OverviewPage, { OverviewBody } from "./page";
import { SlackNotice } from "./slack-notice";
import { BestPracticesSection } from "./best-practices-section";
import { ExecutiveSection } from "./executive-section";
import { ExecutiveOverview } from "@/components/executive-overview";

interface FoundSuspense {
  element: ReactElement;
  depth: number;
}

/** The component a boundary wraps, or undefined when it wraps anything but one element. */
function childOf(f: FoundSuspense): unknown {
  const child = (f.element.props as { children?: ReactNode }).children;
  return isValidElement(child) ? child.type : undefined;
}

function findSuspenseBoundaries(node: ReactNode, depth: number, out: FoundSuspense[]): void {
  if (Array.isArray(node)) {
    for (const child of node) findSuspenseBoundaries(child, depth, out);
    return;
  }
  if (!isValidElement(node)) return;
  const isSuspense = node.type === Suspense;
  if (isSuspense) out.push({ element: node, depth });
  findSuspenseBoundaries(
    (node.props as { children?: ReactNode }).children,
    isSuspense ? depth + 1 : depth,
    out,
  );
}

describe("Overview composition", () => {
  it("does not wait on the full-tier practices read", async () => {
    // The guard against someone "simplifying" the section away by hoisting loadLivePractices into
    // OverviewBody. The mock never settles, so a body that awaited it would time out here; the
    // whole point of spec section 9 is that the expensive tier streams in behind the page.
    const tree = await OverviewBody();
    expect(tree).toBeTruthy();
    expect(practices).not.toHaveBeenCalled();
  });

  it("puts the Best Practices card alone in its own Suspense boundary", async () => {
    const found: FoundSuspense[] = [];
    findSuspenseBoundaries(await OverviewBody(), 0, found);
    const card = found.filter((f) => childOf(f) === BestPracticesSection);
    expect(card).toHaveLength(1);
  });

  // The Executive mode reads the same full-tier rows (one request-cached read). Its consumer must
  // sit behind a boundary of its own too, and the two are the ONLY boundaries: a third would be a
  // full-tier consumer nobody has reviewed for the critical path.
  it("has exactly two boundaries, one per full-tier consumer", async () => {
    const found: FoundSuspense[] = [];
    findSuspenseBoundaries(await OverviewBody(), 0, found);
    expect(found.map(childOf)).toEqual([ExecutiveSection, BestPracticesSection]);
  });

  it("paints the Executive view from the header tier while only its practice lines wait", async () => {
    const found: FoundSuspense[] = [];
    findSuspenseBoundaries(await OverviewBody(), 0, found);
    const exec = found.find((f) => childOf(f) === ExecutiveSection)!;
    const fallback = (exec.element.props as { fallback?: ReactNode }).fallback;
    expect(isValidElement(fallback)).toBe(true);
    expect((fallback as ReactElement).type).toBe(ExecutiveOverview);
    expect(((fallback as ReactElement).props as { practices: unknown }).practices).toBe("loading");
  });

  // Beside the body's boundary, never inside it: neither the page nor the notice waits for the other.
  it("streams the Slack notice in its own boundary, above the body", () => {
    const found: FoundSuspense[] = [];
    findSuspenseBoundaries((OverviewPage() as ReactElement<{ children: ReactNode }>).props.children, 0, found);
    expect(found.map((f) => [childOf(f), f.depth])).toEqual([
      [SlackNotice, 0],
      [OverviewBody, 0],
    ]);
    expect((found[0]!.element.props as { fallback?: ReactNode }).fallback).toBeNull();
  });

  // Check-in and updates spec 4.7, "The notice": the layout's one update notice replaced the
  // Overview's agent upgrade banner, so there is never a second notice about the same update. What
  // this guards is the source: the page no longer builds or imports a banner, and the banner is gone.
  it("builds no agent upgrade banner of its own: the layout's update notice replaced it", () => {
    const source = readFileSync(new URL("./page.tsx", import.meta.url), "utf8");
    expect(source).not.toMatch(/UpgradeBanner|buildUpgradeNotice|upgrade-notice/);
    expect(existsSync(new URL("../../components/upgrade-banner.tsx", import.meta.url))).toBe(false);
  });
});
