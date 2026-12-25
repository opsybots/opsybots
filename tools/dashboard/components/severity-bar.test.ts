// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { SeverityBar } from "./severity-bar";
import type { SeverityCounts } from "@/lib/schema/findings";

const counts = (p: Partial<SeverityCounts>): SeverityCounts => ({
  critical: 0, high: 0, medium: 0, low: 0, info: 0, ...p,
});

describe("SeverityBar clear threading (variant=bar)", () => {
  it("forwards clear=false to SeverityMarks, suppressing the clear branch despite zero counts", () => {
    const html = renderToStaticMarkup(
      createElement(SeverityBar, { counts: counts({}), variant: "bar", clear: false }),
    );
    expect(html).not.toContain('data-state="clear"');
  });

  it("forwards clear=true to SeverityMarks, taking the clear branch despite actionable counts", () => {
    const html = renderToStaticMarkup(
      createElement(SeverityBar, { counts: counts({ high: 1 }), variant: "bar", clear: true }),
    );
    expect(html).toContain('data-state="clear"');
  });

  /**
   * `clear` used to be optional here and to default to a counts-only isClear(counts) read, which
   * is a health claim counts cannot support: counts alone cannot tell a
   * clean run from a failed one, from an agent that never ran, or from a pillar whose agents have
   * not all run. It is required on the bar path so the fallback cannot be reached, and this is the
   * guard for that. `tsc` fails on an unused @ts-expect-error, so making the prop optional again
   * breaks the typecheck here rather than silently reinstating the claim.
   */
  it("refuses the bar variant without an explicit clear (type-level)", () => {
    // @ts-expect-error clear is required whenever variant is "bar".
    const el = createElement(SeverityBar, { counts: counts({}), variant: "bar" });
    expect(el).toBeTruthy();
  });

  it("takes no clear on the default variant, which has no clear branch at all", () => {
    const html = renderToStaticMarkup(createElement(SeverityBar, { counts: counts({ high: 1 }) }));
    expect(html).not.toContain('data-state="clear"');
    // @ts-expect-error clear is meaningless off the bar path, so it is not accepted there.
    createElement(SeverityBar, { counts: counts({}), clear: true });
  });
});
