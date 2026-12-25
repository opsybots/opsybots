// SPDX-License-Identifier: Apache-2.0
"use client";

import { useState } from "react";
import { Button } from "@/components/ui/button";
import { CopyLabel } from "@/components/findings/copy-label";
import { useCopy, type CopyState } from "@/components/findings/copy-state";
import { consoleUrlFor } from "@/lib/aws-console";
import { resourcesHeading } from "@/lib/findings";
import { cn } from "@/lib/utils";

/** Up to this many names show in full. */
const SHOW_IN_FULL = 7;
/** From one more than that, this many show until "Show all". */
const SHOW_FIRST = 5;

interface FindingResourcesProps {
  type: string;
  /** For the console links: the row's, which falls back to the scan's own. */
  region: string;
  /** For the heading: the finding's own, or null when it records none. */
  headingRegion: string | null;
  /** The names to list: those not suppressed. */
  open: string[];
  /** How many names the scan listed, suppressed ones included. */
  listed: number;
  /** How many the scan found. */
  total: number;
  /** How many of the listed names are suppressed. */
  suppressed: number;
}

/** No hooks, so a test can call it as a plain function. */
export function FindingResourcesView({
  type,
  region,
  headingRegion,
  open,
  listed,
  total,
  suppressed,
  all,
  onToggleAll,
  copy,
  onCopy,
}: FindingResourcesProps & {
  all: boolean;
  onToggleAll: () => void;
  copy: CopyState;
  onCopy: () => void;
}) {
  const refused = copy === "refused";
  const copied = copy === "copied";
  const long = open.length > SHOW_IN_FULL;
  // After a refusal every name has to be there to select by hand.
  const expanded = all || refused;
  // A scan with no resource to name writes "(none)" or "(account)", say.
  const namesNothing = listed === 1 && open.length === 1 && /^\([^()]*\)$/.test(open[0]!);
  const unlisted = namesNothing ? 0 : total - listed;

  return (
    <div className="min-w-0">
      <div className="flex items-start justify-between gap-2">
        <h3 className="min-w-0 text-sm font-semibold text-fg wrap-anywhere">
          {resourcesHeading(type, total, suppressed)}
          {headingRegion ? (
            <span className="font-normal text-fg-muted">{` in ${headingRegion}`}</span>
          ) : null}
        </h3>
        {open.length > 1 ? (
          <div className="technical-only shrink-0">
            <Button variant="ghost" size="sm" className="min-h-6" onClick={onCopy}>
              <CopyLabel copied={copied}>Copy names</CopyLabel>
            </Button>
          </div>
        ) : null}
      </div>
      {/* Always rendered: a screen reader misses a live region that arrives with its message. */}
      <div aria-live="polite" className="max-w-[27rem] text-xs text-fg">
        {copied ? <span className="sr-only">Copied</span> : null}
        {refused ? (
          <p className="mt-1">
            Your browser did not allow the copy. Select the names and copy them.
          </p>
        ) : null}
      </div>
      {open.length === 0 && listed > 0 && unlisted > 0 ? (
        <p className="mt-1 max-w-[27rem] text-xs text-fg-muted">
          {`All ${listed} listed resources are suppressed. The scan found ${unlisted} more than it can list, so this finding stays open.`}
        </p>
      ) : listed > 0 && unlisted > 0 ? (
        <p className="mt-1 max-w-[27rem] text-xs text-fg-muted">
          {`The first ${listed} of ${total} are listed.`}
        </p>
      ) : null}
      {open.length > 0 && !namesNothing ? (
        <div
          className={cn("-mx-1 mt-1 px-1", long && expanded && "max-h-80 overflow-y-auto")}
          {...(long && expanded
            ? { tabIndex: 0, role: "region", "aria-label": "Resource names" }
            : {})}
        >
          <ul className="font-mono text-xs text-fg">
            {open.map((id, i) => {
              // Null for anything not on the allowlist, and the name is then plain text.
              const url = consoleUrlFor(type, id, region);
              return (
                <li
                  key={`${id}-${i}`}
                  // relative keeps the screen-reader text inside the scrolling box.
                  className={cn(
                    "relative break-all",
                    i > 0 && "border-t border-line-subtle",
                    long && !expanded && i >= SHOW_FIRST && "hidden",
                  )}
                >
                  {url ? (
                    // Leaves the app for a different origin, so noreferrer alongside noopener.
                    <a
                      href={url}
                      target="_blank"
                      rel="noreferrer noopener"
                      className="inline-block min-h-6 py-1 hover:underline"
                    >
                      {id}
                      {/* select-none: neither belongs in names selected by hand. */}
                      <span aria-hidden="true" className="select-none">
                        {" ↗"}
                      </span>
                      <span className="sr-only select-none"> (opens the AWS console)</span>
                    </a>
                  ) : (
                    <span className="block min-h-6 py-1">{id}</span>
                  )}
                </li>
              );
            })}
          </ul>
        </div>
      ) : null}
      {/* Not offered after a refusal: the list stays open then, so it would do nothing. */}
      {long && !refused ? (
        <button
          type="button"
          aria-expanded={all}
          onClick={onToggleAll}
          className="mt-1 inline-flex min-h-6 items-center text-xs text-accent-text hover:underline"
        >
          {all ? "Show fewer" : `Show all ${open.length}`}
        </button>
      ) : null}
    </div>
  );
}

export function FindingResources(props: FindingResourcesProps) {
  const [all, setAll] = useState(false);
  const [copy, onCopy] = useCopy(props.open.join("\n"));
  return (
    <FindingResourcesView
      {...props}
      all={all}
      onToggleAll={() => setAll((v) => !v)}
      copy={copy}
      onCopy={onCopy}
    />
  );
}
