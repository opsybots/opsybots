// SPDX-License-Identifier: Apache-2.0
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, it, expect, vi } from "vitest";
import { SuppressionForm, prefillFrom } from "@/components/suppressions/suppression-form";
import { SuppressedMessage } from "@/components/suppressions/suppress-from-finding";
import type { Finding } from "@/lib/schema/findings";
import type { Suppression } from "@/lib/schema/suppressions";

// The provider's module imports the server action, and with it the tenancy database.
vi.mock("@/app/(app)/agents/[agent_id]/suppressions/actions", () => ({ addSuppression: vi.fn() }));

function finding(listed: number, total_count: number | null): Finding {
  return {
    finding_id: "cw-logs-no-retention-us-east-1",
    severity: "critical",
    title: "t",
    description: "d",
    resource: {
      type: "aws:logs:log-group",
      ids: Array.from({ length: listed }, (_, i) => `log-group-${i}`),
      region: "us-east-1",
      total_count,
    },
    evidence: {},
    recommendation: { summary: "s", confidence: "high", action_type: "manual_review" },
    tags: [],
  };
}

function render(f: Finding, initial: Suppression | null = null): string {
  return renderToStaticMarkup(
    createElement(SuppressionForm, {
      initial,
      prefill: initial ? undefined : prefillFrom(f),
      defaultAddedBy: "me",
      pending: false,
      onSubmit: () => {},
      onCancel: () => {},
      submitLabel: "Add suppression",
    }),
  );
}

describe("SuppressionForm for a finding that lists only some of its resources", () => {
  it("says how many are listed and what a partial suppression leaves open", () => {
    expect(render(finding(200, 214))).toContain(
      "This finding lists only 200 of its 214 resources. A partial suppression of those leaves the other 14 open.",
    );
  });

  it.each([
    ["lists all of them", finding(200, 200)],
    ["has no recorded total", finding(200, null)],
  ])("says nothing when the finding %s", (_, f) => {
    expect(render(f)).not.toContain("This finding lists only");
  });
});

function entry(resource_ids: string[] | null): Suppression {
  return {
    finding_id: "cw-logs-no-retention-us-east-1",
    mode: "ack",
    resource_ids,
    reason: "r",
    added_by: "me",
    added_at: "2026-09-01",
    expires_at: null,
  };
}

describe("SuppressionForm's copy", () => {
  it.each([
    ["new", null],
    ["editing the whole finding", entry(null)],
    ["editing part of it", entry(["log-group-0"])],
  ])("has no long dash when %s", (_, initial) => {
    expect(render(finding(2, 2), initial)).not.toMatch(/[\u2013\u2014]/);
  });
});

describe("SuppressedMessage", () => {
  const out = renderToStaticMarkup(
    createElement(SuppressedMessage, { agentId: "cost-watchdog", onDone: () => {} }),
  );

  it("says it is done, above the link to the suppressions page", () => {
    expect(out).toContain("Suppressed.");
    expect(out.indexOf("Suppressed.")).toBeLessThan(
      out.indexOf("/agents/cost-watchdog/suppressions"),
    );
  });

  it("does not say the finding waits for a scan", () => {
    expect(out).not.toContain("next scan");
    expect(out).not.toContain("won&#x27;t change");
  });
});
