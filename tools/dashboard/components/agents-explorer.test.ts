// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

// The explorer is a client component: useRouter/useSearchParams/usePathname all throw
// "invariant expected app router to be mounted" outside a mounted Next app router, the same
// reason app/(app)/fleet/agent-grid.test.ts stubs them. usePathname is a spy here because one
// test below asserts the component actually calls it.
const usePathname = vi.fn(() => "/fleet");
vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace: () => {} }),
  useSearchParams: () => new URLSearchParams(),
  usePathname: () => usePathname(),
}));

const { AgentsExplorer, pillarFilterHref } = await import("./agents-explorer");

describe("pillarFilterHref", () => {
  /** The regression this exists for: the chip used to navigate to a hardcoded "/agents", which
   *  is a redirect("/fleet") now, and a Next redirect drops the query string. The target has to
   *  be built on the path the explorer is actually mounted at. */
  it("builds the target on the pathname it is given, not a fixed route", () => {
    expect(pillarFilterHref("/fleet", new URLSearchParams(), "security")).toBe(
      "/fleet?pillar=security",
    );
    expect(pillarFilterHref("/agents", new URLSearchParams(), "security")).toBe(
      "/agents?pillar=security",
    );
  });

  it("clears the filter without leaving a bare question mark", () => {
    expect(pillarFilterHref("/fleet", new URLSearchParams("pillar=cost"), null)).toBe("/fleet");
  });

  it("keeps every other query param when it sets or clears the pillar", () => {
    expect(pillarFilterHref("/fleet", new URLSearchParams("view=table"), "cost")).toBe(
      "/fleet?view=table&pillar=cost",
    );
    expect(pillarFilterHref("/fleet", new URLSearchParams("view=table&pillar=cost"), null)).toBe(
      "/fleet?view=table",
    );
  });
});

describe("AgentsExplorer", () => {
  /** Pairs with the pure test above. That one proves the target is derived from a pathname
   *  ARGUMENT; this one proves the component still reads the LIVE pathname to supply it. An edit
   *  that hardcodes the route back deletes this call, and nothing else in the suite would notice:
   *  there is no DOM in this environment, so no test can click the chip. */
  it("reads the live pathname rather than assuming the route it is mounted at", () => {
    usePathname.mockClear();
    const html = renderToStaticMarkup(
      createElement(AgentsExplorer, { views: [], chips: [], nowMs: 0 }),
    );
    expect(html).toContain("Agents</h2>");
    expect(usePathname).toHaveBeenCalled();
  });
});
