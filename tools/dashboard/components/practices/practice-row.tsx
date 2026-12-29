// SPDX-License-Identifier: Apache-2.0
import { PracticeMark } from "./practice-mark";
import { SeverityChip } from "@/components/severity-bar";
import { gapEvidence, refusedActions, type PracticeRow, type PracticeStatus } from "@/lib/practices";
import { appPath } from "@/lib/front-door";
import { cn } from "@/lib/utils";

export const STATUS_LABEL: Record<PracticeStatus, string> = {
  // Not "In place": an account with no databases passes every database check, and a practice about
  // something the account does not have is not in place. What the checks know is that they found
  // no gap. The key keeps its name, which the MCP server's callers read.
  in_place: "No gaps found",
  gap: "Gap",
  not_verified: "Not verified",
  accepted: "Accepted",
  not_checked: "Not checked",
};

const EMPTY: ReadonlySet<string> = new Set();

/**
 * `outdatedAgents` names the backing agents whose deployed bundle is known to be behind, and it
 * exists to keep the checks-not-run copy honest about WHICH cause it is describing.
 *
 * A backing check can be absent from every scanned region's plan for two unrelated reasons: no
 * region in scope plans it (the region-planning case, three catalogued checks are us-east-1 only),
 * or the customer's deployed bundle predates the check being catalogued at all. The second becomes
 * reachable the first time a check is catalogued after a release ships, and until then the copy
 * would have explained region planning to someone whose real fix is an upgrade.
 *
 * Empty by default, so a caller with no version data gets the region-planning wording rather than
 * a guess. Only KNOWN-outdated agents are ever in the set (see outdatedAgentIds).
 */
export function PracticeRowItem({
  row,
  outdatedAgents = EMPTY,
}: {
  row: PracticeRow;
  outdatedAgents?: ReadonlySet<string>;
}) {
  const notRunOnOldAgent = row.checksNotRun.some((c) => outdatedAgents.has(c.agentId));
  // Only a GAP earns the extra weight in the summary row. An in-place row stays one quiet line,
  // which is what makes the actionable minority legible in a list where sixteen green rows sit
  // above four red ones. Its severity and count say what is wrong, so the word "Gap" is left to
  // the mark, and to a screen reader.
  const refused = refusedActions(row);
  const evidence = row.status === "gap" ? gapEvidence(row) : null;
  // An accepted row's evidence IS its suppressed findings, and the explorer hides suppressed rows
  // unless asked. Without this the link lands on "No findings match these filters" under a banner
  // naming the practice, on the same page whose row just said the practice was suppressed.
  const evidenceHref = appPath(
    `/findings?practice=${encodeURIComponent(row.id)}` +
      (row.status === "accepted" ? "&showSuppressed=1" : ""),
  );
  // A passing or unverified row has no findings to show, and its link landed on an empty list.
  const hasFindings =
    row.status === "gap" || row.status === "accepted" || row.states.some((s) => s.findingsCount > 0);
  return (
    <details className="group border-t border-line-subtle first:border-t-0">
      <summary className="-mx-2 flex cursor-pointer list-none items-start gap-2.5 rounded-lg px-2 py-2.5 text-sm hover:bg-surface-2 [&::-webkit-details-marker]:hidden">
        <PracticeMark status={row.status} className="mt-0.5" />
        <span className="flex min-w-0 flex-1 flex-col gap-1 sm:flex-row sm:items-baseline sm:justify-between sm:gap-4">
          <span className="font-medium text-fg">{row.label}</span>
          <span className="flex shrink-0 items-baseline gap-2 empty:hidden">
            {/* No chip when nothing reported a severity: an empty one would imply a severity that
                does not exist. Same rule the status ranking follows one layer down. */}
            {evidence?.worstSeverity ? <SeverityChip severity={evidence.worstSeverity} /> : null}
            {evidence && evidence.findingsCount > 0 ? (
              <span className="text-xs font-medium text-fg-muted">
                {evidence.findingsCount} finding{evidence.findingsCount === 1 ? "" : "s"}
              </span>
            ) : null}
            <span className={row.status === "gap" ? "sr-only" : "text-xs font-medium text-fg-faint"}>
              {STATUS_LABEL[row.status]}
            </span>
          </span>
        </span>
        <span
          aria-hidden="true"
          className="shrink-0 text-fg-faint transition-transform group-open:rotate-90"
        >
          ›
        </span>
      </summary>

      <div className="space-y-2 pb-3 pl-[1.625rem]">
        <p className="text-xs text-fg-muted">{row.why}</p>

        {row.references.length > 0 ? (
          <p className="text-xs text-fg-faint">
            {row.references.map((r) => `${r.framework} ${r.id}`).join(" · ")}
          </p>
        ) : null}

        {row.states.length > 0 ? (
          // The check names are for whoever maintains the account's agents. An unverified row keeps
          // them in both modes, because there they are the only account of what went wrong.
          <ul
            className={cn(
              "space-y-1 text-xs text-fg-faint",
              row.status === "not_verified" ? null : "technical-only",
            )}
          >
            {row.states.map((s) => (
              <li key={`${s.agentId}:${s.check}:${s.region}`} className="flex flex-wrap gap-x-2">
                <span className="break-all font-mono">{s.check}</span>
                <span>{s.region}</span>
                <span className="ml-auto">
                  {s.status === "pass" ? "passed" : null}
                  {s.status === "fail" ? `${s.findingsCount} finding${s.findingsCount === 1 ? "" : "s"}` : null}
                  {s.status === "accepted" ? "suppressed" : null}
                  {s.status === "error"
                    ? Object.keys(s.unread ?? {}).length > 0
                      ? "couldn't read"
                      : "could not run"
                    : null}
                </span>
              </li>
            ))}
          </ul>
        ) : null}

        {refused.length > 0 ? (
          <p className="text-xs text-fg-faint">
            The scanning role was refused{" "}
            {refused
              .map(
                (r) =>
                  // A fallback key with no colon is a botocore operation name, not an IAM action.
                  `${r.action.includes(":") ? r.action : `the ${r.action} call`} on ${r.count} resource${r.count === 1 ? "" : "s"} in ${r.regions.join(", ")}`,
              )
              .join("; ")}
            . Allow these reads, wherever the refusal comes from (the role&apos;s policy, an SCP, a
            permissions boundary or a resource policy), and the next run will check those resources.
          </p>
        ) : null}

        {row.checksNotRun.length > 0 ? (
          <p className="text-xs text-fg-faint">
            No region scanned ran {row.checksNotRun.map((c) => c.check).join(", ")}, so that part of
            this practice is unverified.
            {notRunOnOldAgent
              ? " Upgrade the agent, which is behind the latest bundle, or widen the scanned regions."
              : null}
          </p>
        ) : null}

        {row.agentsWithoutData.length > 0 ? (
          <p className="text-xs text-fg-faint">
            No check data from {row.agentsWithoutData.join(", ")}. Upgrade the agent to see this
            practice.
          </p>
        ) : null}

        {hasFindings ? (
          <a
            className="inline-block py-1 text-xs font-medium text-accent-text hover:underline"
            href={evidenceHref}
          >
            View the findings behind this
            <span className="sr-only"> {row.label}</span>
          </a>
        ) : null}
      </div>
    </details>
  );
}
