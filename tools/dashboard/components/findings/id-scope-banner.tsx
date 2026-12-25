// SPDX-License-Identifier: Apache-2.0
import { appPath } from "@/lib/front-door";

/**
 * The banner /findings shows when a link scoped it to named findings: a ranked action on the
 * Overview or in a weekly report, or an agent's link to one finding. So it names no way in.
 *
 * Its own component so a render test reaches it: the page is an async server component behind AWS
 * reads. `cappedNote` is required, not optional, so a caller that stops passing it fails typecheck
 * rather than quietly presenting the first FINDING_IDS_MAX findings as the whole action (#789).
 */
export function IdScopeBanner({ count, cappedNote }: { count: number; cappedNote: string | null }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-line bg-surface-2/40 px-3 py-2 text-xs text-fg-muted">
      <span>
        Filtered to{" "}
        <span className="font-medium text-fg">
          {count} finding{count === 1 ? "" : "s"}
        </span>{" "}
        from the link you followed.
        {cappedNote ? ` ${cappedNote}` : null}
      </span>
      <a href={appPath("/findings")} className="font-medium text-accent-text hover:underline">
        Clear
      </a>
    </div>
  );
}
