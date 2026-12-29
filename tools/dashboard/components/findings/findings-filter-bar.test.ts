// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { FindingsFilterBar } from "./findings-filter-bar";

type Props = Parameters<typeof FindingsFilterBar>[0];

function html(over: Partial<Props> = {}) {
  return renderToStaticMarkup(
    createElement(FindingsFilterBar, {
      agents: [
        { id: "cost-watchdog", name: "Cost Watchdog" },
        { id: "iam-auditor", name: "IAM Auditor" },
      ],
      regions: ["us-east-1", "eu-west-1"],
      severities: ["critical", "high"],
      showInfo: false,
      infoCount: 0,
      showSuppressed: false,
      onAgent: () => {},
      onRegion: () => {},
      onSeverity: () => {},
      onShowInfo: () => {},
      onShowSuppressed: () => {},
      ...over,
    } as Props),
  );
}

describe("FindingsFilterBar", () => {
  it("renders one select per dimension rather than a chip per value", () => {
    // Ten agents wrapped to two lines of chips before this.
    expect((html().match(/<select/g) ?? []).length).toBe(3);
  });

  it("offers every value the facets carry", () => {
    const out = html();
    expect(out).toContain("Cost Watchdog");
    expect(out).toContain("IAM Auditor");
    expect(out).toContain("us-east-1");
    expect(out).toContain("critical");
  });

  it("marks the active value as selected, so a URL-restored filter shows in the control", () => {
    // The point of the URL mirror is a shared link opening the same view. A control that does not
    // reflect the restored filter leaves the list filtered while the toolbar says it is not.
    expect(html({ agent: "iam-auditor" })).toMatch(/<option[^>]*selected[^>]*>IAM Auditor/);
  });

  it("offers both toggles, and says how many informational ones there are", () => {
    expect(html()).toContain("Show suppressed");
    expect(html()).toMatch(/Show informational</);
    expect(html({ infoCount: 13 })).toContain("Show informational (13)");
  });

  it("hides a dimension with nothing to choose between", () => {
    // Same rule the chip version had: one agent is not a choice.
    const out = html({ agents: [{ id: "only", name: "Only One" }] });
    expect((out.match(/<select/g) ?? []).length).toBe(2);
  });

  it("still offers region when the caller asks for it explicitly", () => {
    // /agents/[agent_id] passes alwaysShowRegion so a single-region agent still shows the control.
    const out = html({ regions: ["us-east-1"], alwaysShowRegion: true });
    expect((out.match(/<select/g) ?? []).length).toBe(3);
  });
});
