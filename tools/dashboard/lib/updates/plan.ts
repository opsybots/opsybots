// SPDX-License-Identifier: Apache-2.0
import { compareRelease, parseRelease, type Release } from "@/lib/install/versions";
import type { IndexRelease, ReleaseIndex, ReleaseKind } from "./release-index";

/**
 * WHICH UPDATE THE DASHBOARD OFFERS (customer-edition check-in and updates spec 4.5).
 *
 * A pure function over the running version, the stored release index and which bucket the stack loads
 * from. It decides; it reads nothing, so the notice, Settings > Updates and the jobs pass all ask it the
 * same question and get the same answer: the newest release, because only the newest one gets fixes
 * (open source v2 design, section 6).
 *
 * Pure: no `server-only`, no AWS, no `next/*`. The jobs bundle and pages both import it.
 */

/**
 * The first version whose dashboard template is published to OpsyBots' public buckets
 * (tools/release/layout.py, `PUBLIC_DASHBOARD_FROM`, release engineering decision 14). Before it the
 * template is only in the private release bucket, so a stack that loads from OpsyBots' bucket cannot
 * install anything below it. A copy, not an import: plan.test.ts reads layout.py and fails when the
 * two disagree.
 */
export const PUBLIC_DASHBOARD_FROM = "v1.0.0";

const PUBLIC_FROM = parseRelease(PUBLIC_DASHBOARD_FROM) as Release;

export interface PlannedRelease {
  /** "vX.Y.Z". */
  version: string;
  /** "X.Y". */
  line: string;
  kind: ReleaseKind;
}

export interface UpdatePlan {
  /** The update the notice offers, or null when there is none. */
  target: PlannedRelease | null;
  /** True when a release after the running version, up to the target, is a security release. */
  security: boolean;
}

export interface PlanInput {
  /** The running version (GENERATED_DEFAULT_ARTIFACT_VERSION). */
  running: string;
  index: ReleaseIndex;
  /** True when the stack loads from a bucket of the customer's own (OPSYBOTS_ARTIFACT_BUCKET). */
  ownBucket: boolean;
}

interface Entry {
  release: IndexRelease;
  parsed: Release;
}

/** The newest of `entries` by version number, or null when there are none. Order-independent. */
function newest(entries: readonly Entry[]): Entry | null {
  let best: Entry | null = null;
  for (const entry of entries) if (best === null || compareRelease(entry.parsed, best.parsed) > 0) best = entry;
  return best;
}

function planned(entry: Entry | null): PlannedRelease | null {
  return entry && { version: entry.release.version, line: entry.release.line, kind: entry.release.kind };
}

/**
 * The plan, or null when `running` is not a product version (a development build gets no plan).
 *
 * A release is a CANDIDATE when it is newer than the running version and its dashboard template
 * exists for this install. `target` is the newest candidate, whatever its line, and `security` is
 * described on {@link UpdatePlan.security}.
 *
 * Never a release at or below the running version. Everything is decided from `index.releases`; a
 * line's `latest` is not read, and neither list's order is trusted.
 */
export function planUpdate(input: PlanInput): UpdatePlan | null {
  const running = parseRelease(input.running);
  if (!running) return null;

  // Every release with a readable version on a line the index lists.
  const lines = new Set(input.index.lines.map((l) => l.line));
  const all: Entry[] = [];
  for (const release of input.index.releases) {
    const parsed = parseRelease(release.version);
    if (parsed && lines.has(release.line)) all.push({ release, parsed });
  }

  const newer = all.filter((e) => compareRelease(e.parsed, running) > 0);
  // Before PUBLIC_DASHBOARD_FROM the dashboard template is only in OpsyBots' private bucket.
  const hasTemplate = (e: Entry) => input.ownBucket || compareRelease(e.parsed, PUBLIC_FROM) >= 0;
  const target = newest(newer.filter(hasTemplate));

  // Inside the range the update crosses: after the running version, up to and including the target.
  // Any release in that range counts, whatever its bucket: a newer release holds the fixes of the ones
  // before it.
  const security =
    target !== null &&
    newer.some((e) => e.release.kind === "security" && compareRelease(e.parsed, target.parsed) <= 0);

  return { target: planned(target), security };
}
