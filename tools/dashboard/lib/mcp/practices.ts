// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { loadLivePractices } from "@/lib/practices-load";
import {
  groupPracticesByPillar,
  refusedActions,
  type PracticeRow,
  type PracticeStatus,
} from "@/lib/practices";
import { PRACTICES } from "@/lib/practices.generated";
import type { PillarId } from "@/lib/pillars";
import type { OpenedAccount } from "./accounts";
import { scanReport, type ScannedAgent, type ScanRow } from "./scan-report";
import { ToolError } from "./tool-error";
import { cmp, cut } from "./text";

export interface PracticesAnswer {
  account: { id: string; label: string };
  /** Over the pillar asked for, before the status filter. */
  totals: Record<PracticeStatus, number>;
  practices: {
    id: string;
    label: string;
    pillar: PillarId;
    status: PracticeStatus;
    missing_permissions?: { action: string; resources: number; regions: string[] }[];
    unreadable_agents?: string[];
  }[];
  scans: ScanRow[];
  warnings: string[];
}

export interface BestPractice {
  id: string;
  label: string;
  why: string;
  pillar: PillarId;
  references: { framework: string; id: string }[];
  checks: { agent: string; check: string }[];
}

const backingAgents = new Map(
  PRACTICES.map((p) => [p.id, [...new Set(p.checks.map((c) => c.agent))]]),
);

export async function checkBestPractices(
  account: OpenedAccount,
  args: { status?: PracticeStatus; pillar?: PillarId },
  now: Date,
): Promise<PracticesAnswer> {
  const { rows, views, suppressionsUnread } = await loadLivePractices(account.ctx);
  const unreadable = new Set(views.filter((v) => v.runsReadFailed === true).map((v) => v.agentId));
  const unreadableFor = (id: string): string[] =>
    (backingAgents.get(id) ?? []).filter((a) => unreadable.has(a)).sort(cmp);

  // A practice nobody could read is not verified. The rollup reads it as not checked, which is
  // what a practice with no agent deployed reads as, and the two are not the same claim.
  const adjusted: PracticeRow[] = rows.map((r) =>
    r.status === "not_checked" && unreadableFor(r.id).length > 0
      ? { ...r, status: "not_verified" }
      : r,
  );

  const inPillar = args.pillar ? adjusted.filter((r) => r.pillarId === args.pillar) : adjusted;
  const totals: Record<PracticeStatus, number> = {
    gap: 0,
    not_verified: 0,
    accepted: 0,
    in_place: 0,
    not_checked: 0,
  };
  for (const r of inPillar) totals[r.status] += 1;

  const practices = groupPracticesByPillar(inPillar)
    .flatMap((g) => g.rows)
    .filter((r) => !args.status || r.status === args.status)
    .map((r) => {
      const missing = refusedActions(r).map((a) => ({
        action: a.action,
        resources: a.count,
        regions: a.regions,
      }));
      const agents = unreadableFor(r.id);
      return {
        id: r.id,
        label: r.label,
        pillar: r.pillarId,
        status: r.status,
        ...(missing.length > 0 ? { missing_permissions: missing } : {}),
        ...(agents.length > 0 ? { unreadable_agents: agents } : {}),
      };
    });

  const scanned: ScannedAgent[] = views.map((v) => ({
    agentId: v.agentId,
    regionRuns: v.regionRuns,
    readFailed: v.runsReadFailed === true,
    stateReadFailed: v.stateReadFailed === true,
    schedules: v.schedules,
    lambda: v.lambda,
  }));
  const report = scanReport(scanned, account.enabledAgents, suppressionsUnread, now);

  return {
    account: { id: account.id, label: account.label },
    totals,
    practices,
    scans: report.scans,
    warnings: report.warnings,
  };
}

/** Reads only the generated catalog, so it needs no account. */
export function getBestPractice(id: string): BestPractice {
  const p = PRACTICES.find((x) => x.id === id);
  if (!p) {
    throw new ToolError(
      `No best practice has the ID ${cut(id)}. Call check_best_practices to see them.`,
    );
  }
  return {
    id: p.id,
    label: p.label,
    why: p.why,
    pillar: p.pillarId as PillarId,
    references: p.references.map((r) => ({ framework: r.framework, id: r.id })),
    checks: p.checks.map((c) => ({ agent: c.agent, check: c.check })),
  };
}
