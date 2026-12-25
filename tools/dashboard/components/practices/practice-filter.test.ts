// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { PracticeFilter } from "./practice-filter";
import type { PracticeView } from "@/lib/practice-filter";

function html(active: PracticeView) {
  return renderToStaticMarkup(createElement(PracticeFilter, { active }));
}

describe("PracticeFilter", () => {
  it("offers all three views", () => {
    const out = html("all");
    expect(out).toContain("All");
    expect(out).toContain("Needs attention");
    expect(out).toContain("No gaps found");
  });

  it("links each segment at its own URL, so a view is shareable", () => {
    const out = html("all");
    expect(out).toContain('href="/practices"');
    expect(out).toContain('href="/practices?only=gaps"');
    expect(out).toContain('href="/practices?only=in-place"');
  });

  it("marks the active segment for assistive technology, not by colour alone", () => {
    expect(html("attention")).toContain('aria-current="page"');
  });

  it("marks exactly one segment active", () => {
    expect(html("in-place").match(/aria-current/g) ?? []).toHaveLength(1);
  });
});
