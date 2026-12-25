// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { PracticeRing } from "./practice-ring";
import type { PracticeArc } from "@/lib/practice-card";

const arcs: PracticeArc[] = [
  { key: "inPlace", count: 22, label: "22 with no gaps" },
  { key: "gaps", count: 13, label: "13 gaps" },
  { key: "accepted", count: 2, label: "2 accepted" },
];

function html(a: PracticeArc[], checked: number) {
  return renderToStaticMarkup(createElement(PracticeRing, { arcs: a, checked }));
}

describe("PracticeRing", () => {
  it("names the denominator in the centre, so 22 of 37 is readable without the legend", () => {
    const out = html(arcs, 37);
    expect(out).toContain("37");
    expect(out).toContain("checked");
  });

  it("states the score in one sentence for assistive technology", () => {
    expect(html(arcs, 37)).toContain('aria-label="22 of 37 checked practices with no gaps"');
  });

  it("draws one arc per non-zero count and skips the zero ones", () => {
    // A zero-length arc still paints a line cap, which reads as a sliver of a category that is
    // not there.
    const out = html([arcs[0]!, { key: "gaps", count: 0, label: "0 gaps" }, arcs[2]!], 24);
    expect(out.match(/stroke-dasharray/g) ?? []).toHaveLength(2);
  });

  it("draws the empty track and no arcs when nothing was checked", () => {
    const out = html(
      [
        { key: "inPlace", count: 0, label: "0 with no gaps" },
        { key: "gaps", count: 0, label: "0 gaps" },
        { key: "accepted", count: 0, label: "0 accepted" },
      ],
      0,
    );
    expect(out).toContain("checked");
    expect(out.match(/stroke-dasharray/g) ?? []).toHaveLength(0);
  });
});
