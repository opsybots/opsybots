// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

// The real button calls useRouter, which needs a mounted App Router; the strip's job is WHETHER
// it renders one and with which label.
vi.mock("@/components/regenerate-report-button", async () => {
  const { createElement: h } = await import("react");
  return {
    RegenerateReportButton: ({ label }: { label: string }) => h("button", { "data-regenerate": "" }, label),
  };
});

import { ReportStatusStrip } from "./report-status-strip";
import type { CurrentWeekStatus } from "@/lib/report-status";

const AT = "2026-09-23T09:12:00Z";
function render(status: CurrentWeekStatus, canRegenerate = true): string {
  return renderToStaticMarkup(createElement(ReportStatusStrip, { status, accountId: "111122223333", canRegenerate }));
}

describe("ReportStatusStrip", () => {
  it("current: says up to date and offers nothing, even to an editor", () => {
    const html = render({ kind: "current", generatedAt: AT });
    expect(html).toContain("Up to date");
    expect(html).not.toContain("data-regenerate");
    expect(html).toContain('data-report-status="current"');
  });

  it("stale: names the newer agents and offers Regenerate", () => {
    const html = render({ kind: "stale", generatedAt: AT, newerAgents: ["Drift Watcher"] });
    expect(html).toContain("Drift Watcher");
    expect(html).toMatch(/<button data-regenerate="">Regenerate<\/button>/);
  });

  it("stale for a viewer: the text, without the button", () => {
    const html = render({ kind: "stale", generatedAt: AT, newerAgents: [] }, false);
    expect(html).toContain("Out of date");
    expect(html).not.toContain("data-regenerate");
  });

  it("missing and degraded offer Generate now and Retry now", () => {
    expect(render({ kind: "missing" })).toContain(">Generate now<");
    expect(render({ kind: "degraded", generatedAt: AT })).toContain(">Retry now<");
  });

  it("renders no em dash in any state", () => {
    const states: CurrentWeekStatus[] = [
      { kind: "missing" },
      { kind: "current", generatedAt: AT },
      { kind: "stale", generatedAt: AT, newerAgents: ["A", "B"] },
      { kind: "degraded", generatedAt: AT },
    ];
    for (const s of states) expect(render(s)).not.toContain("—");
  });
});
