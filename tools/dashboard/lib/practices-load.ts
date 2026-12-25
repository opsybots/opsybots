// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { viewSourcesFor } from "@/lib/view-sources";
import { gatherSuppressions } from "@/lib/findings-source";
import { overlaySuppressions } from "@/lib/suppression-overlay";
import {
  agentRegionKey,
  applyLivePractices,
  rollupPractices,
  type PracticeRow,
} from "@/lib/practices";
import { todayIso } from "@/lib/format";
import type { AccountContext } from "@/lib/aws/client";
import type { AgentViewFull } from "@/lib/pillars";
import type { Finding } from "@/lib/schema/findings";

export interface LivePractices {
  rows: PracticeRow[];
  /** The views the rows were built from. Returned rather than reloaded: /practices also feeds
   *  these to outdatedAgentIds and outdatedVersion, and this is the expensive tier. */
  views: AgentViewFull[];
  /** Agents whose suppressions file could not be read. Their rows may overstate the gaps. */
  suppressionsUnread: string[];
}

/**
 * The one path to live-suppressed practice rows, read by BOTH /practices and the Overview's
 * Best Practices card.
 *
 * Deliberately one function rather than two similar page bodies. The Overview's headline score
 * and /practices are the same claim about the same account, and a suppression added on one must
 * not leave the other reading a different number: two surfaces disagreeing about the headline
 * would undermine the assurance framing the whole design rests on
 * (the dashboard UX refresh spec, section 9).
 *
 * FULL tier, not header. rollupPractices alone works on the header tier, because checks[] lives on
 * RunHeader. applyLivePractices does not: evaluating a partial suppression needs finding_id and
 * resource.ids, which only a parsed finding body carries. The Overview pays that cost inside the
 * card's own Suspense boundary, so the rest of the page still paints immediately; the measured
 * cost of that is in spec section 9.
 */
export async function loadLivePractices(ctx: AccountContext): Promise<LivePractices> {
  const views = await viewSourcesFor(ctx).full();
  const suppressionsByAgent = await gatherSuppressions(
    views.map((v) => v.agentId),
    ctx,
  );
  const today = todayIso();
  const live = new Map<string, Finding[]>();
  for (const v of views) {
    for (const run of v.regionRuns) {
      live.set(
        agentRegionKey(v.agentId, run.scope.aws_region),
        overlaySuppressions(run.findings, () => suppressionsByAgent[v.agentId] ?? null, today),
      );
    }
  }
  const suppressionsUnread = Object.entries(suppressionsByAgent)
    .filter(([, list]) => list === null)
    .map(([agentId]) => agentId);
  return { rows: applyLivePractices(rollupPractices(views), live), views, suppressionsUnread };
}
