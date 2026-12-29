// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { FINDING_IDS_PARAM, parseFindingIds, findingsHrefForIds } from "./brief-actions";
import { findingsByIds } from "./all-findings";

/**
 * The scope reaches FOUR surfaces, and a missed one costs this:
 * above FINDINGS_PAGE_CAP a Load-more click appends account-wide findings under a banner still
 * claiming the page is filtered. A render test on any single surface cannot see that, and neither
 * can typecheck, because every one of these parameters is optional by necessity.
 */
const SURFACES = [
  "app/(app)/findings/page.tsx",
  "app/(app)/findings/actions.ts",
  "app/api/findings/export/route.ts",
  "components/findings/download-findings-button.tsx",
  "components/findings/findings-explorer.tsx",
];

describe("the finding-id scope wiring", () => {
  it("is read or written by every surface that re-derives or forwards the findings set", () => {
    for (const file of SURFACES) {
      const src = readFileSync(new URL(`../${file}`, import.meta.url), "utf8");
      expect(src, `${file} does not reference the id scope`).toMatch(
        /FINDING_IDS_PARAM|findingIds|parseFindingIds/,
      );
    }
  });

  it("has the findings page read a capped link's true size and say it was capped (#789)", () => {
    // The page is an async server component behind AWS reads, so no render test reaches it; its
    // wiring is checked here by source. Without it a link capped at FINDING_IDS_MAX lands under
    // "Filtered to 20 findings from the link you followed", as if that were the whole action.
    const src = readFileSync(new URL("../app/(app)/findings/page.tsx", import.meta.url), "utf8");
    expect(src).toMatch(/parseFindingIdsTotal\(/);
    expect(src).toMatch(/cappedScopeNote\(/);
    // The banner renders the note (components/findings/id-scope-banner.test.ts); the page must hand it over.
    expect(src).toMatch(/<IdScopeBanner\b[^>]*\bcappedNote=\{cappedNote\}/);
  });

  // An emailed link to one informational finding, or an agent that reports nothing else (Drift
  // Watcher), would otherwise open on a list that hides all it was opened for.
  it("starts with informational findings showing where hiding them would leave nothing", () => {
    const read = (file: string) => readFileSync(new URL(`../${file}`, import.meta.url), "utf8");
    expect(read("app/(app)/findings/page.tsx")).toContain(
      "showInfoByDefault={findingIds.length > 0 || Boolean(practiceId)}",
    );
    expect(read("app/(app)/agents/[agent_id]/page.tsx")).toContain(
      "showInfoByDefault={findings.every(isInformational)}",
    );
  });

  it("agrees on one parameter name", () => {
    expect(FINDING_IDS_PARAM).toBe("ids");
    expect(findingsHrefForIds(["a"])).toContain(`${FINDING_IDS_PARAM}=a`);
  });

  it("never widens a malformed scope to the unscoped set", () => {
    const all = [{ finding_id: "a" }, { finding_id: "b" }];
    expect(findingsByIds(all, parseFindingIds(""))).toEqual([]);
    expect(findingsByIds(all, parseFindingIds(",,,"))).toEqual([]);
  });
});
