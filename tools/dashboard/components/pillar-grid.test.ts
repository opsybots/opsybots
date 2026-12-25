// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { PillarGrid } from "./pillar-grid";

/**
 * The grid's own tile is a doorway, and the route it opens moved. `/agents` is now a
 * `redirect("/fleet")`, so the tile still worked but cost the reader an extra hop, and every
 * other link in this family lost its query string on the way through. Pin the live route.
 */
describe("PillarGrid", () => {
  it("opens the full agent list at the live route, not the retired /agents index", () => {
    const html = renderToStaticMarkup(
      createElement(PillarGrid, { cards: [], agentCount: 9, findingsCount: 52 }),
    );
    expect(html).toContain('href="/fleet"');
    expect(html).not.toContain('href="/agents"');
  });

  /** One name for one location. The rail said Fleet, this tile said "All agents" with a "Go to
   *  Agents" call to action, and the top bar on agent detail said Agents: three names, one place. */
  it("calls the destination Fleet, the same word the rail and the top bar use", () => {
    const html = renderToStaticMarkup(
      createElement(PillarGrid, { cards: [], agentCount: 9, findingsCount: 52 }),
    );
    expect(html).toContain("Go to Fleet");
    expect(html).not.toContain("Go to Agents");
    expect(html).not.toContain("All agents");
  });
});
