// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { DownloadFindingsButton } from "@/components/findings/download-findings-button";
import type { FindingFilters } from "@/lib/all-findings";

// DownloadFindingsButton uses no hooks, so it can be called directly as a plain function rather
// than rendered via createElement (contrast slim-finding-row.tsx, which does use hooks).
function html(
  filters: FindingFilters,
  agentId?: string,
  disabled?: boolean,
  practiceId?: string,
): string {
  return renderToStaticMarkup(DownloadFindingsButton({ filters, agentId, disabled, practiceId }));
}

function hrefOf(out: string): string {
  const m = out.match(/href="([^"]*)"/);
  return m ? m[1]! : "";
}

describe("DownloadFindingsButton", () => {
  it("links to the bare export route under /app when no filter is active", () => {
    expect(hrefOf(html({ showSuppressed: false }))).toBe("/app/api/findings/export");
  });

  it("keeps /app in front of a filtered export", () => {
    expect(hrefOf(html({ severity: "high", showSuppressed: false }))).toMatch(/^\/app\/api\/findings\/export\?/);
  });

  it("puts the agent filter in the query string", () => {
    expect(hrefOf(html({ agent: "cost-watchdog", showSuppressed: false }))).toContain(
      "agent=cost-watchdog",
    );
  });

  it("puts the region filter in the query string", () => {
    expect(hrefOf(html({ region: "us-east-1", showSuppressed: false }))).toContain(
      "region=us-east-1",
    );
  });

  it("puts the severity filter in the query string", () => {
    expect(hrefOf(html({ severity: "high", showSuppressed: false }))).toContain("severity=high");
  });

  it("puts the actionable focus filter in the query string", () => {
    expect(hrefOf(html({ showSuppressed: false, focus: "actionable" }))).toContain(
      "focus=actionable",
    );
  });

  // THE assertion this test exists for: the export route checks `q.get("showSuppressed") === "1"`
  // exactly, so serializing "true" (or anything else) reads as false and silently exports the
  // wrong set.
  it("serializes showSuppressed as exactly \"1\", not \"true\"", () => {
    const href = hrefOf(html({ showSuppressed: true }));
    expect(href).toContain("showSuppressed=1");
    expect(href).not.toContain("showSuppressed=true");
  });

  it("omits showSuppressed entirely when it is false", () => {
    expect(hrefOf(html({ showSuppressed: false }))).not.toContain("showSuppressed");
  });

  it("scopes the export to one agent via agentScope when an agentId is given", () => {
    expect(hrefOf(html({ showSuppressed: false }, "iam-auditor"))).toContain(
      "agentScope=iam-auditor",
    );
  });

  it("omits agentScope when no agentId is given", () => {
    expect(hrefOf(html({ showSuppressed: false }))).not.toContain("agentScope");
  });

  it("scopes the export to a practice via practice when a practiceId is given", () => {
    expect(
      hrefOf(html({ showSuppressed: false }, undefined, false, "cloudtrail-all-regions")),
    ).toContain("practice=cloudtrail-all-regions");
  });

  it("omits practice when no practiceId is given", () => {
    expect(hrefOf(html({ showSuppressed: false }))).not.toContain("practice=");
  });

  it("renders a disabled, non-link control when disabled", () => {
    const out = html({ showSuppressed: false }, undefined, true);
    expect(out).not.toContain("<a ");
    expect(out).toContain("Download CSV");
  });

  it("renders a real link when not disabled", () => {
    const out = html({ showSuppressed: false });
    expect(out).toContain("<a ");
    expect(out).toContain("Download CSV");
  });

  it("puts the id scope in the export query, so the CSV is the filtered set", () => {
    // The route re-derives the complete set from S3, so a scope the button omits means the
    // download is account-wide while the page it was clicked on is filtered. Called directly
    // rather than through html(), whose positional signature is already at four arguments.
    const out = renderToStaticMarkup(
      DownloadFindingsButton({ filters: { showSuppressed: false }, findingIds: ["a", "b"] }),
    );
    expect(hrefOf(out)).toContain("ids=a%2Cb");
  });

  it("omits ids when no findingIds are given", () => {
    expect(hrefOf(html({ showSuppressed: false }))).not.toContain("ids=");
  });
});
