// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { AgentNoFindings } from "./agent-no-findings";
import type { CheckResult } from "@/lib/schema/findings";

const pass: CheckResult = { name: "a", status: "pass", findings_count: 0 };
const error: CheckResult = {
  name: "b",
  status: "error",
  findings_count: 0,
  error_kind: "AccessDenied",
};

function render(regionRuns: { checks?: CheckResult[] | null }[]) {
  return renderToStaticMarkup(
    createElement(AgentNoFindings, { agentId: "cost-watchdog", regionRuns, asOf: "2026-12-12" }),
  );
}

const NOT_RUN = "No open findings, but some checks could not run.";
const CLEAR = "All clear as of 2026-12-12";

describe("AgentNoFindings", () => {
  it("withholds the all-clear line and links the run history when a check could not run", () => {
    const html = render([{ checks: [pass, error] }]);
    expect(html).toContain(NOT_RUN);
    expect(html).toContain("/agents/cost-watchdog/runs");
    expect(html).not.toContain("All clear");
  });

  it("keeps All clear when every check passed", () => {
    const html = render([{ checks: [pass] }, { checks: [pass] }]);
    expect(html).toContain(CLEAR);
    expect(html).not.toContain(NOT_RUN);
  });

  it("keeps All clear for a checks: null region beside an all-pass region", () => {
    const html = render([{ checks: null }, { checks: [pass] }]);
    expect(html).toContain(CLEAR);
  });

  it("withholds it for a checks: null region beside a region with an error check", () => {
    const html = render([{ checks: null }, { checks: [error] }]);
    expect(html).toContain(NOT_RUN);
    expect(html).not.toContain("All clear");
  });
});
