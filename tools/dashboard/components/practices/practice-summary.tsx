// SPDX-License-Identifier: Apache-2.0
import type { PracticeCounts } from "@/lib/practices";

/** `className` lets a caller quieten the line (the group disclosure uses it) without duplicating
 *  the count composition, which is the one thing this component exists to own. */
export function PracticeSummary({
  counts,
  className = "text-sm text-fg-muted",
}: {
  counts: PracticeCounts;
  className?: string;
}) {
  const parts = [
    counts.inPlace > 0 ? `${counts.inPlace} with no gaps` : null,
    counts.gaps > 0 ? `${counts.gaps} ${counts.gaps === 1 ? "gap" : "gaps"}` : null,
    counts.accepted > 0 ? `${counts.accepted} accepted` : null,
    counts.notVerified > 0 ? `${counts.notVerified} not verified` : null,
    counts.notChecked > 0 ? `${counts.notChecked} not checked` : null,
  ].filter(Boolean);
  return <p className={className}>{parts.join(" · ") || "Nothing to report yet"}</p>;
}
