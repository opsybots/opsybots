// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

// Mutable so a test can drive the URL the explorer reads its initial filters from. Declared
// before the dynamic import below for the same reason `filterBarCalls` is: vi.mock is hoisted,
// but this binding must exist by the time the mocked module is first actually imported.
let urlParams = new URLSearchParams();
vi.mock("next/navigation", () => ({ useSearchParams: () => urlParams }));
vi.mock("@/app/(app)/findings/actions", () => ({ loadMoreFindings: vi.fn() }));

// FindingsExplorer renders FindingsList -> SlimFindingRow -> FindingDetailBody -> SuppressAction,
// whose provider imports a server action and from there @/lib/tenancy/request-context and the
// tenancy database. Every row here stays collapsed, so the action is never called; stubbing it at
// the boundary keeps this a unit test of the explorer, the same pattern slim-finding-row.test.ts
// and finding-detail-body.test.ts use one level down.
vi.mock("@/app/(app)/agents/[agent_id]/suppressions/actions", () => ({ addSuppression: vi.fn() }));

// FindingsFilterBar's rendered markup is not a reliable signal: "low" (and every severity name)
// already appears in the document via the histogram-derived summary chips and the truncation
// notice text, so asserting on rendered text cannot tell "facets came from the complete set"
// apart from "facets came from the loaded rows". Mocking the filter bar and asserting on the
// props it is CALLED WITH is the only way to pin that distinction. The array is declared here,
// before the dynamic import below triggers module resolution, so the factory closure below
// captures an already-initialized binding (vi.mock is hoisted above imports, but this const is
// not; it must exist by the time the mocked module is actually first imported).
//
// It also records the ACTIVE filter values, which is how the URL-initialisation cases below check
// what the explorer started with: the rendered list cannot distinguish "filtered to agent X" from
// "these rows happen to be agent X".
interface FilterBarProps {
  agents: unknown;
  regions: unknown;
  severities: unknown;
  agent?: string;
  region?: string;
  severity?: string;
  showSuppressed?: boolean;
  showInfo?: boolean;
  infoCount?: number;
}
const filterBarCalls: FilterBarProps[] = [];
vi.mock("@/components/findings/findings-filter-bar", () => ({
  FindingsFilterBar: (props: FilterBarProps) => {
    filterBarCalls.push(props);
    return null;
  },
}));

const { truncationNotice, loadMoreAndApply, resyncLoadedRows, FindingsExplorer } = await import(
  "@/components/findings/findings-explorer"
);
import { loadMoreFindings } from "@/app/(app)/findings/actions";
import { buildHistogram, type FilterHistogram } from "@/lib/findings-histogram";
import type { AggregatedFinding } from "@/lib/all-findings";
import { cursorOf, type SlimFinding } from "@/lib/findings-slice";
import type { Severity } from "@/lib/schema/findings";

const h: FilterHistogram = {
  agents: ["threat-scanner"],
  regions: ["us-east-1"],
  cells: [
    { a: 0, r: 0, s: "critical", sup: false, at: "manual_review", info: false, n: 10 },
    { a: 0, r: 0, s: "high", sup: false, at: "manual_review", info: false, n: 40 },
    { a: 0, r: 0, s: "low", sup: false, at: "manual_review", info: false, n: 1190 },
  ],
};

// A histogram where some criticals are suppressed. Used by the two regression tests below: the
// bug mixed a filtered histogram count with an unfiltered row count, and suppression is exactly
// the dimension that makes "filtered" and "unfiltered" disagree.
const hSuppressed: FilterHistogram = {
  agents: ["threat-scanner"],
  regions: ["us-east-1"],
  cells: [
    { a: 0, r: 0, s: "critical", sup: false, at: "manual_review", info: false, n: 8 },
    { a: 0, r: 0, s: "critical", sup: true, at: "manual_review", info: false, n: 2 },
    { a: 0, r: 0, s: "high", sup: false, at: "manual_review", info: false, n: 40 },
  ],
};

function rowsOf(n: number, severity: Severity, offset = 0): SlimFinding[] {
  return Array.from({ length: n }, (_, i) => row(offset + i, severity));
}

const ACCOUNT = "111122223333";

describe("truncationNotice", () => {
  it("is null when nothing is truncated", () => {
    const shown = [...rowsOf(10, "critical"), ...rowsOf(40, "high"), ...rowsOf(1190, "low")];
    expect(truncationNotice(h, { showSuppressed: false }, shown)).toBeNull();
  });

  it("names the complete bands and the partial one", () => {
    const shown = [...rowsOf(10, "critical"), ...rowsOf(40, "high"), ...rowsOf(50, "low")];
    const n = truncationNotice(h, { showSuppressed: false }, shown)!;
    expect(n.total).toBe(1240);
    expect(n.loaded).toBe(100);
    expect(n.completeBands).toEqual(["critical", "high"]);
    expect(n.partialBand).toEqual({ severity: "low", loaded: 50, total: 1190 });
  });

  it("treats a band the loaded page did not reach as neither complete nor partial", () => {
    const shown = [...rowsOf(10, "critical"), ...rowsOf(15, "high")];
    const n = truncationNotice(h, { showSuppressed: false }, shown)!;
    expect(n.completeBands).toEqual(["critical"]);
    expect(n.partialBand).toEqual({ severity: "high", loaded: 15, total: 40 });
  });

  // Regression: 8 visible + 2 suppressed criticals held, 40 unsuppressed highs total
  // but only 35 of them held. The old budget-subtraction logic let the 2 suppressed criticals
  // (never shown, since showSuppressed is false) eat 2 units of the high band's budget, reporting
  // "high: 37 of 40" instead of the true 35. `shownRows` here is exactly what applyFilters would
  // return: the 2 suppressed criticals are already gone, same as the real render path.
  it("does not let suppressed rows held off-screen steal budget from a later band", () => {
    const shown = [...rowsOf(8, "critical"), ...rowsOf(35, "high", 1000)];
    const n = truncationNotice(hSuppressed, { showSuppressed: false }, shown)!;
    expect(n.total).toBe(48); // 8 unsuppressed critical + 40 unsuppressed high; the 2 suppressed
    // criticals are excluded from the active-filter total, same as summaryFromHistogram.
    expect(n.completeBands).toEqual(["critical"]);
    expect(n.partialBand).toEqual({ severity: "high", loaded: 35, total: 40 });
  });

  // Regression: with an active severity filter, the old code still measured its
  // budget off the RAW held count across every severity (45: 10 criticals + 35 highs), which
  // exceeded the high band's own total (40) and wrongly marked "high" complete. Counting directly
  // off the already-filtered rows can never overcount like that.
  it("reports a partial band as partial even when an unrelated severity filter is active", () => {
    const shown = rowsOf(35, "high", 2000);
    const n = truncationNotice(hSuppressed, { severity: "high", showSuppressed: false }, shown)!;
    expect(n.total).toBe(40);
    expect(n.completeBands).toEqual([]);
    expect(n.partialBand).toEqual({ severity: "high", loaded: 35, total: 40 });
  });
});

function row(i: number, severity: Severity): SlimFinding {
  return {
    finding_id: `f-${i}`,
    runId: "run-a",
    agentId: "threat-scanner",
    agentName: "Threat scanner",
    region: "us-east-1",
    severity,
    title: `Finding ${i}`,
    resource: { type: "aws:s3:bucket", ids: [`r-${i}`], total_count: 1 },
    recommendation: { action_type: "manual_review", estimated_impact_usd_monthly: null },
    metadata: null,
  };
}

// A mounted FindingsExplorer must
// resync `loaded` when the server hands it a NEW `rows` prop (a re-render from router.refresh()
// on the account/workspace switchers, or revalidatePath after a suppression), not freeze on
// whatever `rows` it first mounted with. `renderToStaticMarkup` cannot exercise this directly:
// every call is a fresh mount, where `rowsSeen` initializes FROM `rows` (so they always start
// equal) and the guard can never fire regardless of whether it is wired up correctly. This is
// the same reason loadMoreAndApply above is exported rather than an inline closure: exercising
// the pure decision is the only way to pin it in this jsdom-less test env.
describe("resyncLoadedRows", () => {
  it("does nothing when rows is the same reference already seen (a normal re-render)", () => {
    const rows = [row(0, "critical")];
    expect(resyncLoadedRows(rows, rows)).toBeNull();
  });

  it("resets loaded/rowsSeen and clears loadFailed when the server hands a new rows reference", () => {
    const rowsSeen = [row(0, "critical"), row(1, "critical")]; // e.g. after a Load more
    const rows = [row(2, "high")]; // the new server render (different account/suppression state)

    expect(resyncLoadedRows(rows, rowsSeen)).toEqual({
      rowsSeen: rows,
      loaded: rows,
      loadFailed: false,
    });
  });
});

describe("FindingsExplorer", () => {
  // 50 rows held; the histogram describes a complete set of 1240.
  const rows = [
    ...Array.from({ length: 10 }, (_, i) => row(i, "critical")),
    ...Array.from({ length: 40 }, (_, i) => row(100 + i, "high")),
  ];
  const facets = {
    agents: [{ id: "threat-scanner", name: "Threat scanner" }],
    regions: ["us-east-1"],
    severities: ["critical", "high", "low"] as Severity[],
  };

  function html(pendingCount = 0) {
    return renderToStaticMarkup(
      createElement(FindingsExplorer, { accountId: ACCOUNT, rows, pendingCount, facets, histogram: h, asOf: null }),
    );
  }

  // THE assertion this branch exists for: the count describes the COMPLETE set while the list
  // ships only what it holds. Reverting to summarize(filtered) turns this red.
  it("reports the complete total, not the number of rows it holds", () => {
    const out = html();
    expect(out).toContain("1240 findings");
    expect(out).not.toContain("50 findings");
  });

  // The pending-suppression count is a prop computed over the
  // complete set (buildExplorerProps), not something the component re-derives from `loaded`. None
  // of `rows` here carry a pending suppression, so a component that went back to counting off
  // `loaded` would render no banner at all regardless of what is passed in.
  it("shows the pending-suppression banner from the passed count, not one derived from loaded rows", () => {
    expect(html(7)).toContain(
      "7 suppression changes since the last scan. They already show here, and the next scan applies them.",
    );
  });

  it("words the banner for one change", () => {
    expect(html(1)).toContain(
      "1 suppression change since the last scan. It already shows here, and the next scan applies it.",
    );
  });

  it("shows no pending banner when the passed count is zero", () => {
    expect(html(0)).not.toContain("suppression change");
  });

  it("renders only the rows it holds", () => {
    expect((html().match(/Finding \d+/g) ?? []).length).toBe(rows.length);
  });

  it("offers Load more with an honest per-band notice", () => {
    const out = html();
    expect(out).toContain("Showing 50 of 1240");
    expect(out).toContain("Load more");
  });

  // THE assertion this branch exists for: the filter bar must be handed the facets computed over
  // the COMPLETE set, not facets re-derived from whatever rows happen to be loaded. Deriving
  // severities from `loaded` instead of `facets` inside FindingsExplorer would drop "low" here
  // (no loaded row is "low") while every rendered-text assertion elsewhere in this file stays
  // green, which is exactly why this checks the prop handed to the mock and not markup.
  it("hands the filter bar the complete facets, not facets derived from the loaded rows", () => {
    expect(rows.some((r) => r.severity === "low")).toBe(false);
    html();
    const call = filterBarCalls.at(-1)!;
    expect(call.severities).toEqual(["critical", "high", "low"]);
    expect(call.agents).toEqual(facets.agents);
    expect(call.regions).toEqual(facets.regions);
  });
});

describe("informational findings", () => {
  const info = row(1, "info");
  const high = row(2, "high");
  // What an accepted one looks like: stored as info, with the severity it had.
  const accepted = { ...row(3, "info"), metadata: { suppressed: true, suppression: { original_severity: "high" } } };
  const page = (rows: SlimFinding[], url = "", showInfoByDefault = false) => {
    urlParams = new URLSearchParams(url);
    const props = {
      accountId: ACCOUNT, rows, pendingCount: 0, asOf: null, showInfoByDefault,
      facets: { agents: [], regions: [], severities: [] },
      histogram: buildHistogram(rows as unknown as AggregatedFinding[]),
    };
    const out = renderToStaticMarkup(createElement(FindingsExplorer, props));
    urlParams = new URLSearchParams();
    return { out, bar: filterBarCalls.at(-1)! };
  };

  it("are left out until asked for, and the control says how many there are", () => {
    const { out, bar } = page([high, info]);
    expect(out).toContain("Finding 2");
    expect(out).not.toContain("Finding 1");
    expect(out).toContain("1 finding<");
    expect(bar).toMatchObject({ showInfo: false, infoCount: 1 });
    expect(page([high, info], "showInfo=1").out).toContain("Finding 1");
  });

  it("are named when nothing else is left to list, never an empty page with no reason", () => {
    const { out } = page([info, row(4, "info")]);
    expect(out).toContain("2 informational ones are");
    expect(out).toContain("Show them");
    expect(page([high], "severity=low").out).toContain("No findings match these filters.");
  });

  it("show from the start where the page is about them", () => {
    expect(page([info], "", true).out).toContain("Finding 1");
    expect(page([info], "severity=info").out).toContain("Finding 1");
  });

  it("do not take the accepted ones with them: Show suppressed alone brings those back", () => {
    const { out, bar } = page([high, accepted], "showSuppressed=1");
    expect(out).toContain("Finding 3");
    expect(out).toContain("2 findings");
    expect(bar.infoCount).toBe(0);
  });
});

// loadMoreAndApply is loadMore's awaited body, pulled out to a standalone export so it can be
// driven directly: this test env has no jsdom, so there is no way to fire a real click event and
// observe React state through it (see the doc comment on the export). Pagination is otherwise
// completely unexercised: nothing else in this file drives a "Load more" click.
describe("loadMoreAndApply", () => {
  beforeEach(() => {
    // Block body, not an implicit-return arrow: `() => mock.mockReset()` hands Vitest the mock
    // itself as the "beforeEach callback", which it then invokes as teardown and misreports.
    vi.mocked(loadMoreFindings).mockReset();
  });

  it("derives the cursor from the LAST currently-held row, not the first or a count", async () => {
    const held = [row(0, "critical"), row(1, "critical"), row(2, "high")];
    vi.mocked(loadMoreFindings).mockResolvedValueOnce([]);

    await loadMoreAndApply(held, ACCOUNT, "threat-scanner", undefined, undefined, vi.fn(), vi.fn());

    expect(loadMoreFindings).toHaveBeenCalledWith(
      cursorOf(held[2]!),
      ACCOUNT,
      "threat-scanner",
      undefined,
      undefined,
    );
  });

  it("passes a null cursor for the first page, when nothing is held yet", async () => {
    vi.mocked(loadMoreFindings).mockResolvedValueOnce([]);

    await loadMoreAndApply([], ACCOUNT, undefined, undefined, undefined, vi.fn(), vi.fn());

    expect(loadMoreFindings).toHaveBeenCalledWith(null, ACCOUNT, undefined, undefined, undefined);
  });

  it("appends the fetched page to what is already held", async () => {
    const held = [row(0, "critical")];
    const next = [row(1, "high")];
    vi.mocked(loadMoreFindings).mockResolvedValueOnce(next);
    const setLoaded = vi.fn();
    const setLoadFailed = vi.fn();

    await loadMoreAndApply(held, ACCOUNT, undefined, undefined, undefined, setLoaded, setLoadFailed);

    expect(setLoadFailed).not.toHaveBeenCalledWith(true);
    expect(setLoaded).toHaveBeenCalledTimes(1);
    const updater = setLoaded.mock.calls[0]![0] as (prev: SlimFinding[]) => SlimFinding[];
    expect(updater(held)).toEqual([...held, ...next]);
  });

  it("sets the failed state on an empty page rather than appending nothing silently", async () => {
    vi.mocked(loadMoreFindings).mockResolvedValueOnce([]);
    const setLoaded = vi.fn();
    const setLoadFailed = vi.fn();

    await loadMoreAndApply([row(0, "critical")], ACCOUNT, undefined, undefined, undefined, setLoaded, setLoadFailed);

    expect(setLoadFailed).toHaveBeenCalledWith(true);
    expect(setLoaded).not.toHaveBeenCalled();
  });

  it("sets the failed state on a rejection rather than letting it escape", async () => {
    vi.mocked(loadMoreFindings).mockRejectedValueOnce(new Error("connection dropped"));
    const setLoaded = vi.fn();
    const setLoadFailed = vi.fn();

    await expect(
      loadMoreAndApply([row(0, "critical")], ACCOUNT, undefined, undefined, undefined, setLoaded, setLoadFailed),
    ).resolves.toBeUndefined();

    expect(setLoadFailed).toHaveBeenCalledWith(true);
    expect(setLoaded).not.toHaveBeenCalled();
  });

  // The server action re-derives the complete set from S3, so an omitted practice scope comes
  // back account-wide and lands unrelated rows under the page's "Filtered to the findings behind"
  // banner. Only reachable above FINDINGS_PAGE_CAP, which is exactly why nothing else catches it.
  it("threads the practice scope so a scoped page cannot append account-wide findings", async () => {
    vi.mocked(loadMoreFindings).mockResolvedValueOnce([]);

    await loadMoreAndApply([], ACCOUNT, undefined, "cloudtrail-all-regions", undefined, vi.fn(), vi.fn());

    expect(loadMoreFindings).toHaveBeenCalledWith(
      null,
      ACCOUNT,
      undefined,
      "cloudtrail-all-regions",
      undefined,
    );
  });

  it("threads both scopes together, since a page can carry an agent and a practice at once", async () => {
    vi.mocked(loadMoreFindings).mockResolvedValueOnce([]);

    await loadMoreAndApply([], ACCOUNT, "threat-scanner", "cloudtrail-all-regions", undefined, vi.fn(), vi.fn());

    expect(loadMoreFindings).toHaveBeenCalledWith(
      null,
      ACCOUNT,
      "threat-scanner",
      "cloudtrail-all-regions",
      undefined,
    );
  });
});

// An accepted practice row links here with showSuppressed=1, because its evidence IS suppressed
// findings. Before this the explorer initialized the filter to false and never read the URL, so
// that link rendered "No findings match these filters" under a banner naming the practice.
describe("FindingsExplorer initial showSuppressed", () => {
  const suppressedRow = { ...row(9000, "critical"), metadata: { suppressed: true } };
  const facets = {
    agents: [{ id: "threat-scanner", name: "Threat scanner" }],
    regions: ["us-east-1"],
    severities: ["critical"] as Severity[],
  };

  function html() {
    return renderToStaticMarkup(
      createElement(FindingsExplorer, {
        accountId: ACCOUNT,
        rows: [suppressedRow],
        pendingCount: 0,
        facets,
        histogram: hSuppressed,
        asOf: null,
      }),
    );
  }

  it("hides suppressed rows when the URL does not ask for them", () => {
    urlParams = new URLSearchParams();
    expect(html()).not.toContain("Finding 9000");
  });

  it("shows suppressed rows when the URL carries showSuppressed=1", () => {
    urlParams = new URLSearchParams("showSuppressed=1");
    try {
      expect(html()).toContain("Finding 9000");
    } finally {
      urlParams = new URLSearchParams();
    }
  });

  // Same failure one scope over: the Overview's ranked actions land on /findings?ids=<a,b>, and
  // an omitted id scope makes Load-more append account-wide rows under a banner still naming the
  // action. Only reachable above FINDINGS_PAGE_CAP, which is why nothing else catches it.
  it("threads the id scope, so a ranked action's page stays its own set past the cap", async () => {
    vi.mocked(loadMoreFindings).mockResolvedValueOnce([]);

    await loadMoreAndApply([], ACCOUNT, undefined, undefined, ["a", "b"], vi.fn(), vi.fn());

    expect(loadMoreFindings).toHaveBeenCalledWith(null, ACCOUNT, undefined, undefined, ["a", "b"]);
  });
});

describe("FindingsExplorer initial filters from the URL", () => {
  const rows = [row(1, "critical")];
  const facets = {
    agents: [
      { id: "cost-watchdog", name: "Cost Watchdog" },
      { id: "iam-auditor", name: "IAM Auditor" },
    ],
    regions: ["us-east-1", "eu-west-1"],
    severities: ["critical", "high"] as Severity[],
  };

  function render() {
    return renderToStaticMarkup(
      createElement(FindingsExplorer, { accountId: ACCOUNT, rows, pendingCount: 0, facets, histogram: h, asOf: null }),
    );
  }

  beforeEach(() => {
    filterBarCalls.length = 0;
    urlParams = new URLSearchParams();
  });

  it("starts filtered when the URL says so, so a shared link opens the same view", () => {
    urlParams = new URLSearchParams("agent=cost-watchdog&severity=high");
    render();
    const call = filterBarCalls[filterBarCalls.length - 1]!;
    expect(call.agent).toBe("cost-watchdog");
    expect(call.severity).toBe("high");
  });

  it("ignores a severity that is not a real severity rather than matching nothing", () => {
    urlParams = new URLSearchParams("severity=catastrophic");
    render();
    expect(filterBarCalls[filterBarCalls.length - 1]!.severity).toBeUndefined();
  });

  it("restores the region filter too", () => {
    urlParams = new URLSearchParams("region=eu-west-1");
    render();
    expect(filterBarCalls[filterBarCalls.length - 1]!.region).toBe("eu-west-1");
  });

  it("starts unfiltered with a bare URL", () => {
    render();
    const call = filterBarCalls[filterBarCalls.length - 1]!;
    expect(call.agent).toBeUndefined();
    expect(call.region).toBeUndefined();
    expect(call.severity).toBeUndefined();
    expect(call.showSuppressed).toBe(false);
  });
});
