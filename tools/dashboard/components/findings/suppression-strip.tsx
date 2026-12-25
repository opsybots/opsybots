// SPDX-License-Identifier: Apache-2.0
import { Fragment } from "react";
import { ChangeSuppression } from "@/components/suppressions/suppress-action";
import { affectedLabel } from "@/lib/findings";
import { formatDateOnly } from "@/lib/format";
import type { Acceptance } from "@/lib/suppression-overlay";

const NAMES_SHOWN = 5;

/** The date in words, or null when there is none to show: the formatter then gives a lone dash. */
function day(iso: string | null): string | null {
  const text = formatDateOnly(iso);
  return text === "\u2014" ? null : text;
}

function sentence(text: string): string {
  return /[.!?]$/.test(text) ? text : `${text}.`;
}

function Names({ names }: { names: string[] }) {
  const more = names.length - NAMES_SHOWN;
  return (
    <>
      {names.slice(0, NAMES_SHOWN).map((name, i) => (
        <Fragment key={name}>
          {i > 0 && ", "}
          <code className="font-mono wrap-anywhere">{name}</code>
        </Fragment>
      ))}
      {more > 0 && ` and ${more} more`}.
    </>
  );
}

/** Who did it, when, until when, and why. Each part that is not recorded is left out. */
function Details({ acceptance }: { acceptance: Acceptance }) {
  const { by, on, until, reason } = acceptance;
  const added = day(on);
  const ends = day(until);
  // Every record of a suppression holds its end date, so none there means it has no end.
  const endless = until === null && (by !== null || on !== null || reason !== null);
  return (
    <>
      {by && ` by ${by}`}
      {added && ` on ${added}`}
      {ends && `, until ${ends}`}
      {endless && ", with no end date"}.{reason?.trim() && ` ${sentence(reason.trim())}`}
    </>
  );
}

/** The band across the top of an open finding that somebody has suppressed, or had. */
export function SuppressionStrip({
  acceptance,
  type,
  total,
  suppressed,
  agentName,
  agentId,
  singleRun = false,
}: {
  acceptance: Acceptance;
  type: string;
  total: number;
  suppressed: number; // more than the names when the scan found one of them twice
  agentName: string;
  agentId: string;
  singleRun?: boolean; // a past run's page, where the next run may already have happened
}) {
  const { state, names, notListed, originalSeverity, leftOutNextRun } = acceptance;
  const opening =
    state === "removed"
      ? "No longer suppressed."
      : state === "all"
        ? "Suppressed"
        : suppressed > 0
          ? `${suppressed} of ${total} suppressed`
          : "Suppressed for other resources";
  // Still info from the last run, though nothing or only part of it is suppressed now.
  const restored = originalSeverity && state !== "all" && !singleRun;

  return (
    <div className="border-b border-line bg-surface-2 px-4 py-2.5 md:px-5">
      <p className="max-w-[32rem] text-sm text-fg wrap-anywhere">
        <span className="font-semibold">{opening}</span>
        {state !== "removed" && <Details acceptance={acceptance} />}
        {state === "some" && names.length > 0 && (
          <>
            {" Left out: "}
            <Names names={names} />
          </>
        )}
        {state === "some" && names.length === 0 && notListed.length > 0 && (
          <>
            {" This finding does not list "}
            <Names names={notListed} />
          </>
        )}
        {originalSeverity &&
          (restored
            ? ` It was ${originalSeverity}, and the next ${agentName} run restores that.`
            : ` It was ${originalSeverity}.`)}
        {state === "removed" &&
          !originalSeverity &&
          total > 1 &&
          ` All ${affectedLabel({ type, ids: [], total_count: total })} are open again.`}
        {leftOutNextRun && !singleRun && ` The next ${agentName} run leaves it out.`}
        {state !== "removed" && (
          <>
            {" "}
            <ChangeSuppression agentId={agentId} />
          </>
        )}
      </p>
    </div>
  );
}
