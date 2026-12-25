// SPDX-License-Identifier: Apache-2.0
"use client";

import { useEffect, useRef, useState, useTransition } from "react";
import { cn } from "@/lib/utils";
import { impactWording } from "@/lib/format";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { SeverityChip } from "@/components/severity-bar";
import { FindingDetailBody } from "@/components/findings/finding-detail-body";
import { getFindingDetail, type FindingDetail } from "@/app/(app)/findings/actions";
import {
  affectedLabel,
  affectedNames,
  isSuppressed,
  isPartiallySuppressed,
} from "@/lib/findings";
import type { SlimFinding } from "@/lib/findings-slice";

/**
 * Fetches finding detail and applies the result to component state. Exported (rather than an
 * inline closure inside the component) so it can be exercised directly in a test: this repo's
 * test env is node-only with no jsdom, so there is no way to fire a real `<details>` toggle event
 * and drive React state through it.
 *
 * `getFindingDetail` try/catches its own body and always resolves, but this await crosses a
 * Server Action RPC boundary that can reject independently of that (a dropped connection, an
 * aborted request). Without this catch, a rejection here would leave neither `setDetail` nor
 * `setFailed` called, and the row would sit on "Loading the details…" forever.
 *
 * `isLatest` is asked when the answer arrives, so one that a newer fetch has overtaken changes
 * nothing. A failure drops the detail the row had, because its text may no longer be true.
 */
export async function loadFindingDetail(
  f: Pick<SlimFinding, "agentId" | "runId" | "finding_id">,
  isLatest: () => boolean,
  setDetail: (d: FindingDetail | null) => void,
  setFailed: (v: boolean) => void,
): Promise<void> {
  let detail: FindingDetail | null = null;
  try {
    detail = await getFindingDetail(f.agentId, f.runId, f.finding_id);
  } catch {
    // Null already means the detail cannot be shown right now.
  }
  if (!isLatest()) return;
  setDetail(detail);
  setFailed(detail === null);
}

/**
 * Whether a row that has fetched its detail must fetch it again: the server sent the list again,
 * after an acceptance for example, so the text for a person's agent may have changed. Filtering the
 * list or opening a row hands it the same object, so a new one can only come from the server.
 */
export function needsRefetch(fetchedFor: SlimFinding | null, f: SlimFinding): boolean {
  return fetchedFor !== null && fetchedFor !== f;
}

/**
 * Whether to put the focus on the row's summary: the details have arrived after "Try again", and
 * the focus went with the button. Someone who has moved on is never pulled back.
 */
export function shouldFocusSummary(
  afterRetry: boolean,
  arrived: boolean,
  active: unknown,
  body: unknown,
): boolean {
  return afterRetry && arrived && (active === null || active === body);
}

/**
 * What an open row says while it has no detail. No hooks, so a test can reach the button's handler.
 *
 * The status element is there before there is anything to say, because a screen reader misses one
 * that arrives together with its message. `failed` stays set during a retry, which keeps the button,
 * and the keyboard focus on it, in place.
 */
export function RowStatus({
  pending,
  failed,
  onRetry,
}: {
  pending: boolean;
  failed: boolean;
  onRetry: () => void;
}) {
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-2 border-t border-line-subtle px-4 py-3 text-sm text-fg-muted">
      <div role="status">
        {pending ? "Loading the details…" : failed ? "The details could not be loaded." : null}
      </div>
      {failed ? (
        <Button type="button" variant="outline" size="sm" onClick={onRetry}>
          Try again
        </Button>
      ) : null}
    </div>
  );
}

/**
 * A findings-list row. The collapsed state renders from the slim row alone; the detail is
 * fetched the first time it opens and then kept, so reopening is free. It is fetched again only
 * when the server sends the row again (needsRefetch), and the old one shows until the new one
 * arrives.
 *
 * The Suppress button lives inside the detail body, so it is only reachable once the fetch has
 * completed, which is what lets its form prefill from the complete resource id list.
 *
 * `singleRun` marks the page of one past run, which says nothing about a next run.
 */
export function SlimFindingRow({
  f,
  agentId,
  singleRun,
}: {
  f: SlimFinding;
  agentId?: string;
  singleRun?: boolean;
}) {
  const [detail, setDetail] = useState<FindingDetail | null>(null);
  const [failed, setFailed] = useState(false);
  const [pending, startTransition] = useTransition();
  /** The row as it was when the last fetch started. */
  const fetchedFor = useRef<SlimFinding | null>(null);
  /** Whether the details on their way are for somebody who pressed "Try again". */
  const retried = useRef(false);
  const summaryRef = useRef<HTMLElement>(null);

  const suppressed = isSuppressed(f);
  const partial = isPartiallySuppressed(f);
  const awaitsNextRun = !singleRun && f.metadata?.suppression_pending === true;
  const impact = impactWording(f.recommendation);
  const regionSuffix = f.region ? ` · ${f.region}` : "";
  const { shown, overflow } = affectedNames(f.resource);
  const identity =
    shown.length > 0
      ? `${shown.join(", ")}${overflow > 0 ? ` +${overflow} more` : ""}`
      : affectedLabel(f.resource);
  const summaryLine = `${identity}${regionSuffix}`;

  function load(afterRetry = false) {
    fetchedFor.current = f;
    retried.current = afterRetry;
    startTransition(() =>
      loadFindingDetail(f, () => fetchedFor.current === f, setDetail, setFailed),
    );
  }

  useEffect(() => {
    // One that overtakes a retry stands in for it, until details have arrived.
    if (needsRefetch(fetchedFor.current, f)) load(retried.current && detail === null);
  }, [f]);

  // After the commit, so the "Try again" button is gone by now.
  useEffect(() => {
    const { activeElement, body } = document;
    if (shouldFocusSummary(retried.current, detail !== null, activeElement, body)) {
      summaryRef.current?.focus({ preventScroll: true });
    }
  }, [detail]);

  function onToggle(e: React.SyntheticEvent<HTMLDetailsElement>) {
    // React also calls this when a fold inside the row toggles, with the row as currentTarget, so
    // such a call never looks like a close. The guard is what makes it safe: do nothing unless the
    // row is open, has no detail and has nothing in flight. And never drop the detail here: a fold
    // that opened as it mounted would then remount the detail forever.
    if (!e.currentTarget.open || detail || pending) return;
    setFailed(false);
    load();
  }

  return (
    <details
      onToggle={onToggle}
      // Named, because the severity section around the row is an open `group` itself.
      className="group/row rounded-md border border-line bg-surface shadow-xs"
    >
      <summary ref={summaryRef} className="flex cursor-pointer list-none items-start gap-3 px-3 py-2 text-sm hover:bg-surface-2 [&::-webkit-details-marker]:hidden">
        <span aria-hidden="true" className="mt-0.5 select-none text-fg-faint transition-transform group-open/row:rotate-90">›</span>
        <SeverityChip severity={f.severity} />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span
              className={cn(
                // Inside a word too: a resource name in a title can be wider than a phone.
                "min-w-0 font-medium wrap-anywhere group-open/row:font-semibold",
                suppressed ? "text-fg-muted group-open/row:text-fg" : "text-fg",
              )}
            >
              {f.title}
            </span>
            {f.agentName ? <Badge tone="info">{f.agentName}</Badge> : null}
            {suppressed ? (
              <Badge tone="neutral">
                {awaitsNextRun ? "suppressed · pending next run" : "suppressed"}
              </Badge>
            ) : null}
            {partial ? (
              <Badge tone="neutral">
                {awaitsNextRun ? "partial · pending next run" : "partial"}
              </Badge>
            ) : null}
            {impact ? <span className="font-mono text-xs text-fg-muted">{impact.row}</span> : null}
          </div>
          <div className="truncate text-xs text-fg-faint group-open/row:hidden" title={summaryLine}>{summaryLine}</div>
        </div>
      </summary>

      {detail ? (
        <FindingDetailBody f={f} detail={detail} agentId={agentId ?? f.agentId} singleRun={singleRun} />
      ) : (
        <RowStatus
          pending={pending}
          failed={failed}
          onRetry={() => {
            if (!pending) load(true);
          }}
        />
      )}
    </details>
  );
}
