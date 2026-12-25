// SPDX-License-Identifier: Apache-2.0
// The account metadata strip at the foot of the Overview's Best Practices card. Pure derivation
// from latest runs, at the HEADER tier: nothing here parses a finding body.
//
// This used to be the whole "Current Stance" card. Its per-pillar posture rows counted the same
// findings as the five pillar cards directly beneath them, and its practice counts now come from
// the full tier through lib/practices-load.ts so the Overview cannot disagree with /practices.
// What is left is the metadata that belongs nowhere else.
import { fleetRunCostUsd, type AgentView } from "@/lib/pillars";
import { formatRelativeTo } from "@/lib/format";

export interface Stance {
  agentCount: number;
  regionCount: number;
  /** Bedrock inference cost of the current scan cycle (sum of each agent's latest run cost). */
  runCostUsd: number;
  /** Most recent run, relative to now; null with no runs. */
  lastScanRelative: string | null;
}

export function buildStance(views: AgentView[], now: Date): Stance {
  const regions = new Set<string>();
  let lastIso: string | null = null;
  let lastT = -Infinity;

  for (const v of views) {
    for (const run of v.regionRuns) regions.add(run.scope.aws_region);
    const t = v.aggregate.lastRunAt ? new Date(v.aggregate.lastRunAt).getTime() : NaN;
    if (!Number.isNaN(t) && t > lastT) {
      lastT = t;
      lastIso = v.aggregate.lastRunAt;
    }
  }

  return {
    agentCount: views.length,
    regionCount: regions.size,
    runCostUsd: fleetRunCostUsd(views),
    lastScanRelative: lastIso ? formatRelativeTo(lastIso, now) : null,
  };
}
