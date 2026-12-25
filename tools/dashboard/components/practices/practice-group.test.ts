// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { PracticeGroupCard } from "./practice-group";
import { summarizePractices } from "@/lib/practices";
import type { PracticeGroup, PracticeRow, PracticeStatus } from "@/lib/practices";
import type { PracticeView } from "@/lib/practice-filter";

function row(status: PracticeStatus, id: string): PracticeRow {
  return {
    id,
    label: `practice ${id}`,
    why: "why",
    pillarId: "security",
    references: [],
    status,
    states: [
      {
        agentId: "security-scanner",
        agentLabel: "Guardrail Auditor",
        check: id,
        region: "us-east-1",
        status: status === "gap" ? "fail" : "pass",
        findingsCount: status === "gap" ? 2 : 0,
        worstSeverity: status === "gap" ? "high" : null,
      },
    ],
    agentsWithoutData: [],
    checksNotRun: [],
  };
}

function group(rows: PracticeRow[]): PracticeGroup {
  return { pillarId: "security", label: "Security", rows, counts: summarizePractices(rows) };
}

function html(g: PracticeGroup, view?: PracticeView) {
  return renderToStaticMarkup(createElement(PracticeGroupCard, { group: g, view }));
}

const MIXED = group([
  row("gap", "g1"),
  row("gap", "g2"),
  row("in_place", "p1"),
  row("in_place", "p2"),
  row("accepted", "a1"),
]);

describe("PracticeGroupCard", () => {
  it("names what the collapsed half holds, from that half's own counts", () => {
    // Not rounded to the largest bucket: the line has to say the accepted one is in there too.
    expect(html(MIXED)).toContain("2 with no gaps · 1 accepted");
  });

  it("renders the gap rows outside the disclosure, so they need no click", () => {
    const out = html(MIXED);
    // Anchored on the disclosure ELEMENT, not on its label: the group heading's own summary also
    // reads "2 with no gaps" and sits above everything, so indexing on the text finds the wrong one.
    const disclosureAt = out.indexOf('<details class="group/disclosure');
    expect(disclosureAt).toBeGreaterThan(-1);
    expect(out.indexOf("practice g1")).toBeLessThan(disclosureAt);
    expect(out.indexOf("practice g2")).toBeLessThan(disclosureAt);
    // ...and the collapsed rows really are inside it.
    expect(out.indexOf("practice p1")).toBeGreaterThan(disclosureAt);
  });

  it("renders no disclosure at all for a pillar with nothing to collapse", () => {
    expect(html(group([row("gap", "g1")]))).not.toContain("with no gaps");
  });

  it("renders no disclosure in a FILTERED view, where the filter already narrowed the set", () => {
    // Collapsing inside "No gaps found" would hide the very rows the reader asked to see.
    const out = html(group([row("in_place", "p1"), row("in_place", "p2")]), "in-place");
    expect(out).toContain("practice p1");
    expect(out).not.toContain("<details class=\"group/disclosure");
  });

  it("keeps the group heading and its full-set summary", () => {
    const out = html(MIXED);
    expect(out).toContain("Security");
    // The heading line describes the PILLAR, so it counts the gaps the split moved elsewhere.
    expect(out).toContain("2 gaps");
  });
});
