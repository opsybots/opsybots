// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";
import { readFileSync } from "node:fs";
import { createElement, isValidElement, type ReactElement, type ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";

vi.mock("@/app/(app)/findings/actions", () => ({ getFindingDetail: vi.fn() }));

// FindingDetailBody offers Suppress, whose provider imports a server action, which reaches the
// tenancy database.
vi.mock("@/app/(app)/agents/[agent_id]/suppressions/actions", () => ({ addSuppression: vi.fn() }));

const { SlimFindingRow, RowStatus, loadFindingDetail, needsRefetch, shouldFocusSummary } = await import("@/components/findings/slim-finding-row");
import { getFindingDetail, type FindingDetail } from "@/app/(app)/findings/actions";
import type { SlimFinding } from "@/lib/findings-slice";
import { Badge } from "@/components/ui/badge";

const F: SlimFinding = {
  finding_id: "f-1",
  runId: "run-a",
  agentId: "security-scanner",
  agentName: "Security scanner",
  region: "us-east-1",
  severity: "critical",
  title: "Public S3 bucket",
  resource: { type: "aws:s3:bucket", ids: ["bucket-a", "bucket-b", "bucket-c"], total_count: 47 },
  recommendation: { action_type: "manual_review", estimated_impact_usd_monthly: null },
  metadata: null,
};

// createElement, not SlimFindingRow(props): the component uses hooks.
function html(f: SlimFinding, singleRun?: boolean) {
  return renderToStaticMarkup(createElement(SlimFindingRow, { f, singleRun }));
}

const classLists = (out: string) => [...out.matchAll(/class="([^"]*)"/g)].map((m) => m[1]!.split(/\s+/));

/** The class list of the element whose text is exactly `text`. */
function classesOf(out: string, text: string): string[] {
  const escaped = text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const m = out.match(new RegExp(`class="([^"]*)"[^>]*>${escaped}<`));
  expect(m, `no element reads "${text}"`).not.toBeNull();
  return m![1]!.split(/\s+/);
}

const SUPPRESSED = { suppressed: true, suppression: { reason: "accepted risk" } };
const PARTIAL = {
  partially_suppressed: true,
  suppression: { reason: "r", removed_resource_ids: ["bucket-z"], original_resource_count: 4 },
};

describe("SlimFindingRow", () => {
  it("renders the collapsed summary", () => {
    const out = html(F);
    expect(out).toContain("Public S3 bucket");
    expect(out).toContain("Security scanner");
    expect(out).toContain("bucket-a, bucket-b, bucket-c");
    expect(out).toContain("us-east-1");
  });

  it("states the overflow from total_count, not from the ids it holds", () => {
    expect(html(F)).toContain("+44 more");
  });

  // Ported from finding-row.test.ts (#224): the resource name must be in the collapsed row,
  // because Executive mode hides .technical-only and the bucket name used to render only there.
  it("names the first three and counts the remainder", () => {
    const out = html({
      ...F,
      resource: {
        type: "aws:s3:bucket",
        ids: ["bucket-0", "bucket-1", "bucket-2"],
        total_count: 12,
      },
    });
    expect(out).toContain("bucket-0, bucket-1, bucket-2 +9 more");
  });

  it("names a single resource without an overflow count", () => {
    const out = html({
      ...F,
      resource: { type: "aws:s3:bucket", ids: ["example-phi-uploads"], total_count: 1 },
    });
    expect(out).toContain("example-phi-uploads");
    expect(out).not.toContain("more");
  });

  it("falls back to the type label when a finding carries no ids", () => {
    const out = html({
      ...F,
      resource: { type: "aws:s3:bucket", ids: [], total_count: 0 },
    });
    expect(out).toContain("bucket");
  });

  it("still counts every resource found when the ones it lists are all suppressed", () => {
    const out = html({
      ...F,
      resource: { type: "aws:s3:bucket", ids: [], total_count: 214 },
    });
    expect(out).toContain("214 buckets");
  });

  it("ships NO detail in the collapsed markup", () => {
    const out = html(F);
    for (const leaked of ["What we found", "What to do", "How we checked", "Finding ID"]) {
      expect(out).not.toContain(leaked);
    }
  });

  it("shows the suppressed badge from row metadata alone, with no fetch", () => {
    const out = html({
      ...F,
      metadata: { suppressed: true, suppression: { reason: "accepted risk" } },
    });
    expect(out).toContain("suppressed");
  });

  it("marks a pending suppression distinctly", () => {
    const out = html({
      ...F,
      metadata: { suppressed: true, suppression_pending: true, suppression: { reason: "r" } },
    });
    expect(out).toContain("pending next run");
  });
});

describe("SlimFindingRow, the look of a row", () => {
  // A bare `group` would also match the open severity section around the row.
  it("turns its arrow with its own row, not with whatever is open around it", () => {
    const out = html(F);
    const all = classLists(out).flat();
    expect(all).toContain("group/row");
    expect(all).toContain("group-open/row:rotate-90");
    expect(all).not.toContain("group");
    expect(all.filter((c) => c.startsWith("group-open:"))).toEqual([]);
  });

  it("makes an open row's title stand out", () => {
    expect(classesOf(html(F), F.title)).toContain("group-open/row:font-semibold");
  });

  it("mutes a suppressed row's title instead of dimming the row", () => {
    const out = html({ ...F, metadata: SUPPRESSED });
    expect(out).not.toContain("opacity-");
    expect(classesOf(out, F.title)).toEqual(
      expect.arrayContaining(["text-fg-muted", "group-open/row:text-fg"]),
    );
    expect(classesOf(html(F), F.title)).not.toContain("text-fg-muted");
  });

  it.each([
    ["suppressed", SUPPRESSED],
    ["suppressed · pending next run", { ...SUPPRESSED, suppression_pending: true }],
    ["partial", PARTIAL],
    ["partial · pending next run", { ...PARTIAL, suppression_pending: true }],
  ])("shows the %s badge in grey", (text, metadata) => {
    const neutral = classLists(renderToStaticMarkup(createElement(Badge, { tone: "neutral" }, "x")))[0];
    expect(classesOf(html({ ...F, metadata }), text)).toEqual(neutral);
  });

  // The row holds what the last scan recorded, which may be an old reason. The strip has today's.
  it.each([
    ["suppressed", SUPPRESSED],
    ["partial", PARTIAL],
  ])("gives the %s badge no hover text", (text, metadata) => {
    const badge = html({ ...F, metadata }).match(new RegExp(`<span([^>]*)>${text}<`));
    expect(badge, `no badge reads "${text}"`).not.toBeNull();
    expect(badge![1]).not.toContain("title=");
  });

  it("lets a long name in a title shrink and break, so a phone does not scroll sideways", () => {
    expect(classesOf(html(F), F.title)).toEqual(expect.arrayContaining(["min-w-0", "wrap-anywhere"]));
  });

  it("hides the line of names while the row is open", () => {
    expect(classesOf(html(F), "bucket-a, bucket-b, bucket-c +44 more · us-east-1")).toContain(
      "group-open/row:hidden",
    );
  });

  it("says a saving is one, with no minus sign", () => {
    const out = html({
      ...F,
      recommendation: { action_type: "manual_review", estimated_impact_usd_monthly: -48 },
    });
    expect(out).toContain("saves $48/mo");
    expect(out).not.toContain("-$");
  });

  it.each([
    ["suppressed", SUPPRESSED],
    ["partial", PARTIAL],
  ])("promises nothing about a next run on a single run's page (%s)", (text, metadata) => {
    const out = html({ ...F, metadata: { ...metadata, suppression_pending: true } }, true);
    expect(classesOf(out, text).length).toBeGreaterThan(0);
    expect(out).not.toContain("pending next run");
  });
});

// A closed row renders no detail here, and the flag is optional, so only this sees it go missing.
it("tells the open finding that it is on a single run's page", () => {
  const src = readFileSync(new URL("./slim-finding-row.tsx", import.meta.url), "utf8");
  expect(src).toMatch(/<FindingDetailBody\b[^>]*\bsingleRun=\{singleRun\}/);
});

// Nothing here can run the row's effects, so only this sees it go missing: a refetch that overtakes a
// retry still brings the details that take the "Try again" button, and the focus on it, away.
it("remembers a retry through a refetch, until the details have arrived", () => {
  const src = readFileSync(new URL("./slim-finding-row.tsx", import.meta.url), "utf8");
  expect(src).toContain(
    "if (needsRefetch(fetchedFor.current, f)) load(retried.current && detail === null);",
  );
});

type ClickElement = ReactElement<{ onClick?: () => void; children?: ReactNode }>;
function clickables(node: ReactNode): ClickElement[] {
  if (Array.isArray(node)) return node.flatMap(clickables);
  if (!isValidElement<{ onClick?: () => void; children?: ReactNode }>(node)) return [];
  if (node.props.onClick) return [node];
  return clickables(node.props.children);
}

// RowStatus uses no hooks, so it is called directly to reach its button's handler.
describe("RowStatus", () => {
  const markup = (pending: boolean, failed: boolean) =>
    renderToStaticMarkup(RowStatus({ pending, failed, onRetry: () => {} }));
  const said = (out: string) => out.match(/role="status"[^>]*>([^<]*)</)?.[1];

  it("says it is loading, readably, with no button", () => {
    const out = markup(true, false);
    expect(said(out)).toBe("Loading the details…");
    expect(classLists(out).flat()).toContain("text-fg-muted");
    expect(out).not.toContain("<button");
  });

  it("says the load failed, and offers to try again", () => {
    const onRetry = vi.fn();
    const tree = RowStatus({ pending: false, failed: true, onRetry });
    const out = renderToStaticMarkup(tree);
    expect(said(out)).toBe("The details could not be loaded.");
    expect(out).toMatch(/<button[^>]*>Try again<\/button>/);
    const buttons = clickables(tree);
    expect(buttons).toHaveLength(1);
    buttons[0]!.props.onClick!();
    expect(onRetry).toHaveBeenCalledTimes(1);
  });

  it("keeps the button during a retry, so keyboard focus is not lost", () => {
    const out = markup(true, true);
    expect(said(out)).toBe("Loading the details…");
    expect(out).toMatch(/<button[^>]*>Try again<\/button>/);
    expect(out).not.toContain('disabled=""');
  });

  // A screen reader misses a status element that arrives together with its message.
  it("is there, empty, before the row opens", () => {
    expect(said(markup(false, false))).toBe("");
    expect(said(html(F))).toBe("");
  });
});

// loadFindingDetail is the toggle handler's awaited body, pulled out to a standalone export so it
// can be driven directly: this test env has no jsdom, so there is no way to fire a real <details>
// toggle event and observe React state through it (see the doc comment on the export).
describe("loadFindingDetail", () => {
  beforeEach(() => {
    // Block body, not an implicit-return arrow: `() => mock.mockReset()` hands Vitest the mock
    // itself as the "beforeEach callback", which it then invokes as teardown and misreports.
    vi.mocked(getFindingDetail).mockReset();
  });

  const DETAIL = { description: "d" } as FindingDetail;
  const setters = () => ({ setDetail: vi.fn(), setFailed: vi.fn() });

  it("shows the detail, and clears an earlier failure", async () => {
    vi.mocked(getFindingDetail).mockResolvedValueOnce(DETAIL);
    const { setDetail, setFailed } = setters();
    await loadFindingDetail(F, () => true, setDetail, setFailed);
    expect(getFindingDetail).toHaveBeenCalledWith("security-scanner", "run-a", "f-1");
    expect(setDetail.mock.calls).toEqual([[DETAIL]]);
    expect(setFailed.mock.calls).toEqual([[false]]);
  });

  it("leaves what is on the row alone until the answer arrives", async () => {
    let answer!: (d: FindingDetail) => void;
    vi.mocked(getFindingDetail).mockReturnValueOnce(new Promise((r) => (answer = r)));
    const { setDetail, setFailed } = setters();
    const done = loadFindingDetail(F, () => true, setDetail, setFailed);
    expect(setDetail).not.toHaveBeenCalled();
    expect(setFailed).not.toHaveBeenCalled();
    answer(DETAIL);
    await done;
    expect(setDetail).toHaveBeenCalledWith(DETAIL);
  });

  // The old detail goes too, or the row would keep offering text that may no longer be true.
  it.each([
    ["resolves null", () => Promise.resolve(null)],
    ["rejects", () => Promise.reject(new Error("connection dropped"))],
  ])("fails, and drops the old detail, when the fetch %s", async (_, fetch) => {
    vi.mocked(getFindingDetail).mockImplementationOnce(fetch);
    const { setDetail, setFailed } = setters();
    await loadFindingDetail(F, () => true, setDetail, setFailed);
    expect(setDetail.mock.calls).toEqual([[null]]);
    expect(setFailed.mock.calls).toEqual([[true]]);
  });

  it.each([
    ["an answer", () => Promise.resolve(DETAIL)],
    ["a failure", () => Promise.reject(new Error("connection dropped"))],
  ])("ignores %s that a newer fetch has overtaken", async (_, fetch) => {
    vi.mocked(getFindingDetail).mockImplementationOnce(fetch);
    const { setDetail, setFailed } = setters();
    await loadFindingDetail(F, () => false, setDetail, setFailed);
    expect(setDetail).not.toHaveBeenCalled();
    expect(setFailed).not.toHaveBeenCalled();
  });
});

describe("needsRefetch", () => {
  it("is false for a row that was never opened", () => {
    expect(needsRefetch(null, F)).toBe(false);
  });

  it("is false while the row is the one that was fetched", () => {
    expect(needsRefetch(F, F)).toBe(false);
  });

  // Even when nothing on the row differs: which resources are accepted may not show on it.
  it("is true once the server sends the row again", () => {
    expect(needsRefetch(F, { ...F })).toBe(true);
  });
});

describe("shouldFocusSummary", () => {
  const body = {};
  const elsewhere = {};

  it.each([
    ["the focus went with the button", true, true, body, true],
    ["nothing has the focus", true, true, null, true],
    ["the person has moved on", true, true, elsewhere, false],
    ["the retry failed, or has not answered", true, false, body, false],
    ["the details came from an open or a refetch", false, true, body, false],
  ])("when %s", (_, afterRetry, arrived, active, expected) => {
    expect(shouldFocusSummary(afterRetry, arrived, active, body)).toBe(expected);
  });
});
