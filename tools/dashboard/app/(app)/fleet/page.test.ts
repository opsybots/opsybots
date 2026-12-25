// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { Suspense, isValidElement, type ReactElement, type ReactNode } from "react";

// FleetPage is synchronous and returns an un-invoked element tree: <FleetAgentGrid /> is just
// { type: FleetAgentGrid, props: {} }, never a call to the function. So none of these mocked
// bodies are ever exercised in this file — they exist purely so importing "./agent-grid" and
// "./schedule-rollup" (which page.tsx imports statically) resolves at all. loadTenantViews
// reaches @/lib/tenancy/request-context; the tenancy repos reach getDb() and next/headers. Same
// modules agent-grid.test.ts and schedule-rollup.test.ts already mock for the same reason.
vi.mock("@/lib/load-views", () => ({ loadTenantViews: () => Promise.resolve() }));
vi.mock("@/lib/tenancy/current-tenant", () => ({ resolveTenant: () => Promise.resolve() }));
vi.mock("@/lib/tenancy/accounts-repo", () => ({ getAccountsRepo: () => ({}) }));
vi.mock("@/lib/tenancy/memberships-repo", () => ({ getMembershipsRepo: () => ({}) }));
vi.mock("@/lib/tenancy/slack-channels-repo", () => ({ getSlackChannelsRepo: () => ({}) }));
// BOTH exports agent-grid.tsx and schedule-rollup.tsx import. A factory that omits one leaves
// vitest throwing "No X export is defined on the mock" the moment anything touches it, and this
// file only got away with it because FleetPage returns an un-invoked element tree.
vi.mock("@/lib/fleet/account-health", () => ({
  currentTenantAccount: () => Promise.resolve(null),
  getAccountHealth: () => Promise.resolve(),
}));

import FleetPage from "./page";
import { FleetAgentGrid } from "./agent-grid";
import { FleetScheduleRollup } from "./schedule-rollup";

/** Every Suspense element found in the tree, tagged with how many Suspense ancestors sit above
 *  it. A tree where every Suspense boundary is at depth 0 has no boundary nested inside another. */
interface FoundSuspense {
  element: ReactElement;
  depth: number;
}

function findSuspenseBoundaries(node: ReactNode, depth: number, out: FoundSuspense[]): void {
  if (Array.isArray(node)) {
    for (const child of node) findSuspenseBoundaries(child, depth, out);
    return;
  }
  if (!isValidElement(node)) return;

  const isSuspense = node.type === Suspense;
  if (isSuspense) out.push({ element: node, depth });

  const children = (node.props as { children?: ReactNode }).children;
  findSuspenseBoundaries(children, isSuspense ? depth + 1 : depth, out);
}

// agent-grid.test.ts and schedule-rollup.test.ts
// each prove their OWN component handles its OWN failure correctly in isolation, but neither
// ever imports page.tsx, so neither says anything about how the page composes the two. An edit
// that collapses both loads under one shared <Suspense>, or nests one boundary inside the other,
// would pass every test in those two files while defeating the whole point of the split. This
// test inspects the actual element tree FleetPage() returns (it is a plain synchronous function,
// no rendering needed) rather than rendered HTML, so it pins the composition directly.
describe("FleetPage composition", () => {
  it("wraps the grid and the schedule roll-up in two sibling Suspense boundaries, never one shared or nested boundary", () => {
    const root = FleetPage();
    const found: FoundSuspense[] = [];
    findSuspenseBoundaries(root, 0, found);

    // Fails if the two loads are merged into one shared <Suspense>: there would be exactly one
    // boundary in the tree instead of two.
    expect(found).toHaveLength(2);

    // Fails if one Suspense boundary is nested inside the other: the inner one's depth would be
    // 1, not 0. Two SIBLING boundaries both sit with no Suspense ancestor above either of them.
    expect(found.map((f) => f.depth)).toEqual([0, 0]);

    // Fails if a boundary wraps more than the one section component it should, wraps the wrong
    // one, or if both boundaries end up wrapping the SAME section (for example both wrapping the
    // grid, or one boundary wrapping both components as siblings inside it): each Suspense's
    // single child must be one of the two section components, and the two must differ.
    const wrappedTypes = found.map((f) => {
      const child = (f.element.props as { children?: ReactNode }).children;
      expect(isValidElement(child)).toBe(true);
      return (child as ReactElement).type;
    });
    expect(wrappedTypes).toContain(FleetAgentGrid);
    expect(wrappedTypes).toContain(FleetScheduleRollup);
    expect(wrappedTypes[0]).not.toBe(wrappedTypes[1]);
  });
});
