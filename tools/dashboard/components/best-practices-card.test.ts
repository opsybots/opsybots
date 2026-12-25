// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { BestPracticesCard } from "./best-practices-card";
import type { PracticeCardView } from "@/lib/practice-card";
import type { Stance } from "@/lib/stance";

const STANCE: Stance = {
  agentCount: 9,
  regionCount: 3,
  runCostUsd: 0.42,
  lastScanRelative: "4h ago",
};

function view(over: Partial<PracticeCardView> = {}): PracticeCardView {
  return {
    checked: 37,
    arcs: [
      { key: "inPlace", count: 22, label: "22 with no gaps" },
      { key: "gaps", count: 13, label: "13 gaps" },
      { key: "accepted", count: 2, label: "2 accepted" },
    ],
    notVerified: 1,
    notChecked: 0,
    pillars: [
      { pillarId: "security", label: "Security", inPlace: 16, checked: 22 },
      { pillarId: "operations", label: "Operations", inPlace: 1, checked: 3 },
      { pillarId: "performance", label: "Performance", inPlace: 0, checked: 0 },
    ],
    unavailable: false,
    ...over,
  };
}

function html(v: PracticeCardView = view(), s: Stance = STANCE) {
  return renderToStaticMarkup(createElement(BestPracticesCard, { view: v, stance: s }));
}

describe("BestPracticesCard", () => {
  it("shows the legend breakdown beside the ring", () => {
    const out = html();
    expect(out).toContain("22 with no gaps");
    expect(out).toContain("13 gaps");
    expect(out).toContain("2 accepted");
  });

  it("states what could not be verified on its own line, never folded into the score", () => {
    const out = html();
    expect(out).toContain("1 could not be verified");
    // 37 is in place + gaps + accepted. The unverified one sits outside it.
    expect(out).toContain("37");
  });

  it("says nothing about verification when everything was verified", () => {
    expect(html(view({ notVerified: 0 }))).not.toContain("could not be verified");
  });

  it("keeps not checked separate from not verified, because they are different claims", () => {
    const out = html(view({ notVerified: 1, notChecked: 4 }));
    expect(out).toContain("1 could not be verified");
    expect(out).toContain("4 not checked");
  });

  it("measures each pillar in practices, not findings", () => {
    const out = html();
    expect(out).toContain("Security");
    expect(out).toContain("16/22");
  });

  it("says a pillar was not checked rather than drawing it as 0/0", () => {
    const out = html();
    expect(out).not.toContain("0/0");
    expect(out).toContain("not checked");
  });

  it("demotes the account metadata to the foot and drops the account row", () => {
    const out = html();
    expect(out).toContain("9 agents");
    expect(out).toContain("3 regions");
    expect(out).toContain("4h ago");
    expect(out).toContain("$0.42");
    expect(out).not.toContain(">Account<");
  });

  it("tells a pre-checks fleet to upgrade instead of drawing an empty ring", () => {
    const out = html(view({ unavailable: true, checked: 0, notChecked: 38, pillars: [] }));
    expect(out).toContain("upgrade");
    expect(out).not.toContain("with no gaps");
  });

  it("links into the practices page", () => {
    expect(html()).toContain('href="/practices"');
  });
});
