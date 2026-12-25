// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { IdScopeBanner } from "./id-scope-banner";
import { cappedScopeNote, FINDING_IDS_MAX } from "@/lib/brief-actions";

const text = (count: number, cappedNote: string | null) =>
  renderToStaticMarkup(createElement(IdScopeBanner, { count, cappedNote }))
    .replace(/<[^>]+>/g, "")
    .replace(/&#x27;/g, "'");

describe("IdScopeBanner (#789)", () => {
  it("says the link held only the first ids when the action's group was capped", () => {
    expect(text(FINDING_IDS_MAX, cappedScopeNote(FINDING_IDS_MAX, 34))).toContain(
      `Filtered to ${FINDING_IDS_MAX} findings from the link you followed. Only the first ${FINDING_IDS_MAX} of that action's 34 findings fit in one link.`,
    );
  });

  it("claims no cap when the link carried the whole group", () => {
    const out = text(3, cappedScopeNote(3, null));
    expect(out).toContain("Filtered to 3 findings from the link you followed.");
    expect(out).not.toMatch(/first|fit in one link/);
  });

  it("counts one finding in the singular, and names no way in", () => {
    // An agent's link to one finding lands here too, so the sentence must not name ranked actions.
    expect(text(1, null)).toContain("Filtered to 1 finding from the link you followed.");
    expect(text(1, null)).not.toMatch(/action/);
  });
});
