// SPDX-License-Identifier: Apache-2.0
"use client";

import { useEffect, useMemo, useState, useTransition } from "react";
import { useSearchParams } from "next/navigation";
import { FindingsSummaryBar } from "@/components/findings/findings-summary-bar";
import { FindingsFilterBar } from "@/components/findings/findings-filter-bar";
import { FindingsList } from "@/components/findings-list";
import { DownloadFindingsButton } from "@/components/findings/download-findings-button";
import { Button } from "@/components/ui/button";
import { findingFilterParams, parseFindingFilters } from "@/lib/findings-filter-url";
import { applyFilters, type FindingFilters } from "@/lib/all-findings";
import { summaryFromHistogram, type FilterHistogram } from "@/lib/findings-histogram";
import type { ExplorerFacets } from "@/lib/findings-explorer-props";
import { loadMoreFindings } from "@/app/(app)/findings/actions";
import { SEVERITY_ORDER } from "@/lib/findings";
import { cursorOf, type SlimFinding } from "@/lib/findings-slice";
import type { Severity } from "@/lib/schema/findings";

export interface TruncationNotice {
  total: number;
  loaded: number;
  completeBands: Severity[];
  partialBand: { severity: Severity; loaded: number; total: number } | null;
}

/**
 * Which severity bands the rendered page covers completely.
 *
 * aggregateFindings sorts severity-major, so a cap cuts at a severity boundary: every band above
 * the cut is whole, exactly one is partial, and the rest are absent. That is what lets the notice
 * say precisely what is missing instead of hedging about the whole list.
 *
 * Exported for test. `shownRows` must be the FILTERED rows actually being rendered (what
 * `applyFilters` returns), not the raw held page: counting each band directly off those rows and
 * comparing against the histogram (also read under the same filters) means both sides describe
 * the same universe, for any combination of severity/agent/region/suppression filters. Passing
 * the raw held count here was the historical bug: it mixed the filtered histogram counts with an
 * unfiltered budget, so a suppressed or filtered-out row silently ate another band's budget.
 */
export function truncationNotice(
  histogram: FilterHistogram,
  filters: FindingFilters,
  shownRows: SlimFinding[],
): TruncationNotice | null {
  const counts = summaryFromHistogram(histogram, filters).severityCounts;
  const total = SEVERITY_ORDER.reduce((sum, sev) => sum + counts[sev], 0);
  const shownCounts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const r of shownRows) shownCounts[r.severity]++;
  const loaded = shownRows.length;
  if (loaded >= total) return null;

  const completeBands: Severity[] = [];
  let partialBand: TruncationNotice["partialBand"] = null;
  for (const sev of SEVERITY_ORDER) {
    const n = counts[sev];
    if (n === 0) continue;
    const shown = shownCounts[sev];
    if (shown >= n) {
      completeBands.push(sev);
    } else {
      partialBand = { severity: sev, loaded: shown, total: n };
      break;
    }
  }
  return { total, loaded, completeBands, partialBand };
}

/**
 * Fetches the next page of findings (via keyset cursor) and applies the result to component
 * state. Exported (rather than an inline closure inside `loadMore`) so it can be exercised
 * directly in a test: this repo's test env is node-only with no jsdom, so there is no way to fire
 * a real click event and drive React state through it. Same pattern as `loadFindingDetail` in
 * `components/findings/slim-finding-row.tsx`.
 *
 * The cursor is derived from the LAST row in `loaded`, not a separately-tracked value, so keyset
 * pagination always resumes from wherever the currently-held page actually ends. An empty next
 * page and a rejected fetch both mean "could not get more right now" and both set the failed
 * state; nothing here throws past this function, which is what lets the caller await it inside a
 * transition without its own try/catch.
 *
 * BOTH scopes are threaded, for the same reason: the server action re-derives the set from S3, so
 * a scope the page applied and this call omits comes back as unrelated rows appended under a
 * banner that says otherwise.
 */
export async function loadMoreAndApply(
  loaded: SlimFinding[],
  accountId: string | null,
  agentId: string | undefined,
  practiceId: string | undefined,
  findingIds: string[] | undefined,
  setLoaded: (updater: (prev: SlimFinding[]) => SlimFinding[]) => void,
  setLoadFailed: (failed: boolean) => void,
): Promise<void> {
  const cursor = loaded.length > 0 ? cursorOf(loaded[loaded.length - 1]!) : null;
  try {
    const next = await loadMoreFindings(cursor, accountId, agentId, practiceId, findingIds);
    if (next.length === 0) setLoadFailed(true);
    else setLoaded((prev) => [...prev, ...next]);
  } catch {
    setLoadFailed(true);
  }
}

export interface RowsResync {
  rowsSeen: SlimFinding[];
  loaded: SlimFinding[];
  loadFailed: false;
}

/**
 * The "adjust state during render" resync decision for a new `rows` prop (React's documented
 * pattern for resetting state when a prop changes, rather than an effect: an effect would run
 * after paint and double-render). Pulled out to a pure function for the same reason
 * `loadMoreAndApply` above is: this test env has no jsdom/react-test-renderer, so there is no way
 * to mount `FindingsExplorer`, hand an ALREADY-MOUNTED instance a new `rows` prop, and observe how
 * it reacts. Every `renderToStaticMarkup` call is a fresh mount, where `rowsSeen` initializes FROM
 * `rows` (`useState(rows)`), so the two are equal and this can never fire in such a test regardless
 * of whether it is wired up correctly; exercising the decision directly is the only way to pin it.
 *
 * `rows !== rowsSeen` compares by REFERENCE, not deep equality, which is deliberate: a server
 * re-render always produces a brand new array, so identity is exactly the signal "the data
 * changed." Two real paths land a fresh `rows` prop on an already-mounted `FindingsExplorer` while
 * preserving React state, and both are reachable from `/findings`: the account switcher
 * (`components/account-switcher.tsx`), mounted in the top bar on every authed page, calls
 * `router.refresh()`; and suppressing a finding calls `revalidatePath`
 * (`app/(app)/agents/[agent_id]/suppressions/actions.ts`). Without this guard, `loaded` freezes on
 * whatever `rows` the component first mounted with (`useState(rows)` only seeds the INITIAL
 * value), so after switching AWS account the list keeps showing the previous account's findings
 * while the summary bar/dropdowns/truncation notice already describe the new one, and after
 * suppressing a finding the row keeps rendering unbadged while the total silently drops.
 *
 * Returns null when nothing changed (do nothing, matching a plain `useState` that never re-seeds);
 * otherwise the three next values to apply. Discarding any Load-more pages the user had fetched is
 * the correct call here, not a regret: those pages describe a prior account/suppression state that
 * may no longer exist. THIS GUARD LOOKS REDUNDANT NEXT TO THE `useState(rows)` ABOVE IT: it is
 * not, and reads as dead code only until one of the two trigger paths above actually fires.
 */
export function resyncLoadedRows(rows: SlimFinding[], rowsSeen: SlimFinding[]): RowsResync | null {
  if (rows === rowsSeen) return null;
  return { rowsSeen: rows, loaded: rows, loadFailed: false };
}

export function FindingsExplorer({
  rows,
  pendingCount,
  facets,
  histogram,
  asOf,
  accountId,
  agentId,
  hideAgentCount = false,
  alwaysShowRegion = false,
  showExport = false,
  practiceId,
  findingIds,
  showInfoByDefault = false,
}: {
  rows: SlimFinding[];
  /** Over the COMPLETE set, not `rows`. See `ExplorerProps.pendingCount`. */
  pendingCount: number;
  facets: ExplorerFacets;
  histogram: FilterHistogram;
  asOf: string | null;
  /** The account these rows are from. Load more fetches nothing once another one is selected. */
  accountId: string | null;
  /** Scopes Load more and Export to one agent on /agents/[agent_id]. */
  agentId?: string;
  hideAgentCount?: boolean;
  alwaysShowRegion?: boolean;
  showExport?: boolean;
  /**
   * The practice, if any, this page's COMPLETE set is already scoped to (see
   * app/(app)/findings/page.tsx). `rows`/`histogram` already reflect it; this is passed through so
   * Export and Load more both re-derive the same scope server-side rather than the whole account.
   */
  practiceId?: string;
  findingIds?: string[];
  /** Starts with the informational ones showing: a page opened on particular findings, or on an
   *  agent that reports nothing else, would otherwise open on an empty list. */
  showInfoByDefault?: boolean;
}) {
  const searchParams = useSearchParams();
  // Read ONCE, at mount. The URL is a MIRROR of this state, not its source (see the effect below),
  // so rendering never depends on the hook re-reading after a shallow update. An accepted practice
  // row links here with showSuppressed=1, because its evidence is suppressed by definition and the
  // default filter would otherwise render "No findings match these filters" under a banner naming
  // the practice.
  const [initial] = useState(() =>
    parseFindingFilters(new URLSearchParams(searchParams.toString()), showInfoByDefault),
  );
  // The SCOPE params (app/(app)/findings/page.tsx reads `practice` and `ids`) say which set this
  // page is over, which no control here changes, so they are preserved through every mirror write.
  // Captured once, for the loop reason on the effect below.
  const [scope] = useState<[string, string][]>(() => {
    const out: [string, string][] = [];
    for (const key of ["practice", "ids"]) {
      const v = searchParams.get(key);
      if (v) out.push([key, v]);
    }
    return out;
  });
  const [agent, setAgent] = useState<string | undefined>(initial.agent);
  const [region, setRegion] = useState<string | undefined>(initial.region);
  const [severity, setSeverity] = useState<Severity | undefined>(initial.severity);
  const [showSuppressed, setShowSuppressed] = useState(initial.showSuppressed);
  const [hideInfo, setHideInfo] = useState(initial.hideInfo ?? false);
  const [loaded, setLoaded] = useState<SlimFinding[]>(rows);
  const [loadFailed, setLoadFailed] = useState(false);
  // See resyncLoadedRows above for why this exists: without it, `loaded` freezes on whatever
  // `rows` this component first mounted with, and a later account switch or suppression stops
  // reaching the list at all.
  const [rowsSeen, setRowsSeen] = useState(rows);
  const resync = resyncLoadedRows(rows, rowsSeen);
  if (resync) {
    setRowsSeen(resync.rowsSeen);
    setLoaded(resync.loaded);
    setLoadFailed(resync.loadFailed);
  }
  const [loading, startLoading] = useTransition();
  const [focus, setFocus] = useState<"actionable" | undefined>(initial.focus);

  const filters: FindingFilters = { agent, region, showSuppressed, focus, severity, hideInfo };

  // The URL follows the controls, so a filtered view can be shared, bookmarked, and survives
  // leaving the page and coming back.
  //
  // history.replaceState, NOT router.replace: this page is force-dynamic, so a router navigation
  // re-runs the server component and re-reads every agent's findings from S3, to change a filter
  // applyFilters already applies client-side on rows the browser is holding. replaceState rather
  // than pushState so Back leaves the page instead of undoing one filter at a time.
  //
  // The SCOPE params are preserved (app/(app)/findings/page.tsx reads `practice` and `ids`): they
  // say which set this page is over, which no control here changes. Dropping them would silently
  // widen the page on the next load.
  useEffect(() => {
    const q = findingFilterParams(
      { agent, region, showSuppressed, focus, severity, hideInfo },
      showInfoByDefault,
    );
    for (const [key, value] of scope) q.set(key, value);
    const query = q.toString();
    window.history.replaceState(null, "", query ? `?${query}` : window.location.pathname);
    // Depends ONLY on the filter fields. `filters` is rebuilt every render, and `searchParams`
    // must NOT be in here: replaceState updates what useSearchParams returns, so depending on it
    // makes this effect retrigger itself. That loop pegs the main thread, and the symptom is not
    // an error but a page that renders correctly and then ignores every click, because hydration
    // completes and the loop starves it. `scope` is captured once at mount instead, which is
    // sound because those params change only by navigation, and a navigation remounts.
  }, [agent, region, showSuppressed, focus, severity, hideInfo, showInfoByDefault, scope]);
  const filtered = useMemo(
    () => applyFilters(loaded, filters),
    [loaded, agent, region, showSuppressed, focus, severity, hideInfo],
  );
  // Counts come from the histogram, which was built over the COMPLETE set, so the summary bar
  // stays exact even when the list below it is capped. Never summarize(filtered) here.
  const summary = useMemo(
    () => summaryFromHistogram(histogram, filters),
    [histogram, agent, region, showSuppressed, focus, severity, hideInfo],
  );
  // Whether they show or not, so the control can say what it would bring in.
  const infoCount = useMemo(
    () => summaryFromHistogram(histogram, { ...filters, hideInfo: false }).informational,
    [histogram, agent, region, showSuppressed, focus, severity],
  );
  const notice = useMemo(
    () => truncationNotice(histogram, filters, filtered),
    [histogram, filtered, agent, region, showSuppressed, focus, severity, hideInfo],
  );
  function loadMore() {
    setLoadFailed(false);
    startLoading(() =>
      loadMoreAndApply(loaded, accountId, agentId, practiceId, findingIds, setLoaded, setLoadFailed),
    );
  }

  return (
    <div className="space-y-4">
      {showExport ? (
        <div className="flex flex-wrap items-start justify-between gap-3">
          <FindingsSummaryBar summary={summary} asOf={asOf} hideAgentCount={hideAgentCount} />
          <DownloadFindingsButton
            filters={filters}
            agentId={agentId}
            practiceId={practiceId}
            findingIds={findingIds}
            disabled={summary.total === 0}
          />
        </div>
      ) : (
        <FindingsSummaryBar summary={summary} asOf={asOf} hideAgentCount={hideAgentCount} />
      )}
      {pendingCount > 0 ? (
        <p className="px-1 text-xs text-fg-muted">
          {pendingCount === 1
            ? "1 suppression change since the last scan. It already shows here, and the next scan applies it."
            : `${pendingCount} suppression changes since the last scan. They already show here, and the next scan applies them.`}
        </p>
      ) : null}
      {focus ? (
        <button
          type="button"
          onClick={() => setFocus(undefined)}
          aria-label="Remove actionable filter"
          className="inline-flex items-center gap-1.5 rounded-full border border-accent bg-accent/10 px-3 py-1 text-xs font-semibold text-fg"
        >
          Actionable only
          <span aria-hidden>✕</span>
        </button>
      ) : null}
      <FindingsFilterBar
        agents={facets.agents}
        regions={facets.regions}
        severities={facets.severities}
        agent={agent}
        region={region}
        severity={severity}
        showInfo={!hideInfo}
        infoCount={infoCount}
        showSuppressed={showSuppressed}
        onAgent={setAgent}
        onRegion={setRegion}
        onSeverity={(v) => {
          setSeverity(v);
          if (v === "info") setHideInfo(false);
        }}
        onShowInfo={(show) => setHideInfo(!show)}
        onShowSuppressed={setShowSuppressed}
        alwaysShowRegion={alwaysShowRegion}
      />
      {filtered.length > 0 ? (
        <FindingsList findings={filtered} agentId={agentId} />
      ) : hideInfo && infoCount > 0 ? (
        <p className="text-sm text-fg-muted">
          No findings to show. {infoCount} informational {infoCount === 1 ? "one is" : "ones are"}{" "}
          hidden.{" "}
          <button
            type="button"
            onClick={() => setHideInfo(false)}
            className="font-medium text-accent-text hover:underline"
          >
            Show {infoCount === 1 ? "it" : "them"}
          </button>
        </p>
      ) : (
        <p className="text-sm text-fg-muted">No findings match these filters.</p>
      )}
      {notice ? (
        <div className="space-y-2 rounded-md border border-line bg-surface-2/40 p-3 text-xs text-fg-muted">
          <p>
            Showing {notice.loaded} of {notice.total}.
            {notice.completeBands.length > 0
              ? ` ${notice.completeBands.join(", ")} complete.`
              : ""}
            {notice.partialBand
              ? ` ${notice.partialBand.severity}: ${notice.partialBand.loaded} of ${notice.partialBand.total} shown.`
              : ""}
          </p>
          {loadFailed ? (
            <p className="text-status-risk">
              {showExport
                ? "Could not load more findings. Refresh the page and try again, or export to CSV for the complete set."
                : "Could not load more findings. Try again, or refresh the page for the latest results."}
            </p>
          ) : null}
          <Button variant="outline" size="sm" disabled={loading} onClick={loadMore}>
            {loading ? "Loading…" : "Load more"}
          </Button>
        </div>
      ) : null}
    </div>
  );
}
