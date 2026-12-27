// SPDX-License-Identifier: Apache-2.0
// Pure composition of the final ReportModel. Numbers come from the packet, prose from the narrative.
import type { BriefCore, BriefInput, Candidate } from "@/lib/brief-input";
import type { BriefNarrative } from "@/lib/brief-schema";
import type { Severity } from "@/lib/schema/findings";
import type { PillarId, AgentStatus, Posture } from "@/lib/pillars";
import { PILLARS } from "@/lib/pillars";
import { namesComplianceFramework } from "@/lib/org-context";

const SEV_RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const FALLBACK_PRIORITIES = 4;
const MAX_PRIORITIES = 6;

export interface PriorityRow {
  rank: number;
  title: string;
  rationale: string;
  severity: Severity;
  pillarId: PillarId | null;
  agentId: string;
  findingIds: string[];
  resources: string[];
  impactUsd: number | null;
}

/** The prose halves of a report. Derived from the narrative plus header-tier context only,
 *  which is what lets the Overview render them without parsing findings[]. */
export interface ReportSections {
  executive: { verdict: string; paragraphs: string[]; complianceClause: string | null };
  technical: { paragraphs: string[] };
}

export interface ReportModel extends ReportSections {
  generatedAt: string;
  dateLine: string;
  windowDays: number;
  dataVersion: string;
  modelId: string | null;
  degraded: boolean;
  /** Consecutive degraded generations at THIS dataVersion, used by warmSnapshot to back off.
   *  Absent on every healthy report and on any snapshot written before the backoff landed, and
   *  reset by a dataVersion change, since new data deserves a fresh budget: the previous
   *  failure may well have been about the previous data.
   *
   *  Adding this deliberately did NOT bump BRIEF_SCHEMA_VERSION, against the usual rule for a
   *  stored-shape change. That rule exists so a cached snapshot cannot serve stale CONTENT, and
   *  no content moved here: the field is additive, optional, and absent reads as zero, which is
   *  the correct starting count. Bumping would invalidate every account's current brief and
   *  force a full regeneration, i.e. one Bedrock call per account, to buy nothing, which is the
   *  opposite of what the backoff this field feeds is for. */
  degradedAttempts?: number;
  account: { label: string; accountId: string | null };
  posture: Posture;
  /** Baked practice coverage. Optional for the same reason degradedAttempts is: additive, and a
   *  report composed before it existed renders no coverage line rather than claiming "0 of 0". */
  practices?: BriefInput["practices"];
  stats: BriefInput["stats"];
  priorities: PriorityRow[];
  /** `lesser` and `fullyChecked` are absent on a report composed before they existed, which reads as
   *  unknown, never as zero or as checked. */
  pillars: {
    pillarId: PillarId; label: string; status: AgentStatus; note: string; crit: number; high: number;
    lesser?: number; fullyChecked?: boolean;
  }[];
  pillarDetail: BriefInput["pillarDetail"];
}

function worst(a: Severity, b: Severity): Severity {
  return SEV_RANK[a] >= SEV_RANK[b] ? a : b;
}

/** The no-model verdict, one sentence, derived purely from posture status. Exported so
 *  brief-contract.ts's verdict repair can reuse it: a scrubbed model verdict should read exactly
 *  like this mechanical fallback, not a separate "no narrative available" sentence that would be
 *  false whenever the rest of the narrative is the model's real prose. */
export function verdictForPosture(status: Posture["status"]): string {
  return status === "risk"
    ? "Findings need attention."
    : status === "attention"
      ? "Some attention needed."
      : "Posture is holding steady.";
}

function rowFromGroup(rank: number, title: string, rationale: string, group: Candidate[]): PriorityRow {
  const severity = group.reduce<Severity>((s, c) => worst(s, c.severity), "info");
  const resources = [...new Set(group.flatMap((c) => c.resources))];
  const impacts = group.map((c) => c.impactUsd).filter((n): n is number => n !== null);
  return {
    rank,
    title,
    rationale,
    severity,
    pillarId: group[0]!.pillarId,
    agentId: group[0]!.agentId,
    findingIds: group.map((c) => c.findingId),
    resources,
    impactUsd: impacts.length ? impacts.reduce((s, n) => s + n, 0) : null,
  };
}

function pillarRows(input: BriefInput, notes: Record<string, string>): ReportModel["pillars"] {
  return input.pillars.map((p) => ({
    pillarId: p.pillarId,
    label: PILLARS.find((d) => d.id === p.pillarId)?.label ?? p.label,
    status: p.status,
    note: notes[p.pillarId] ?? "",
    crit: p.crit,
    high: p.high,
    lesser: p.lesser,
    fullyChecked: p.fullyChecked,
  }));
}

/**
 * Compose the executive and technical prose. Reads only the core packet (posture drives the
 * no-model verdict, a framework named in orgContext gates the compliance clause), never candidates, so the Overview
 * can render a cached narrative from header-tier views alone.
 */
export function composeSections(
  core: Pick<BriefCore, "orgContext" | "posture">,
  narrative: BriefNarrative | null,
): ReportSections {
  if (narrative) {
    return {
      executive: {
        verdict: narrative.executiveVerdict,
        paragraphs: narrative.executiveParagraphs,
        complianceClause:
          core.orgContext && namesComplianceFramework(core.orgContext) ? narrative.complianceClause : null,
      },
      technical: { paragraphs: narrative.technicalParagraphs },
    };
  }
  const verdict = verdictForPosture(core.posture.status);
  return {
    executive: { verdict, paragraphs: ["A detailed narrative is not available for this run."], complianceClause: null },
    technical: { paragraphs: ["Priorities ranked by severity."] },
  };
}

export function composeReport(
  input: BriefInput,
  narrative: BriefNarrative | null,
  account: { label: string; accountId: string | null },
  modelId: string | null,
): ReportModel {
  const byId = new Map(input.candidates.map((c) => [c.findingId, c]));
  const base = {
    generatedAt: input.generatedAt,
    dateLine: input.dateLine,
    windowDays: input.windowDays,
    dataVersion: input.dataVersion,
    account,
    posture: input.posture,
    practices: input.practices,
    stats: input.stats,
    pillarDetail: input.pillarDetail,
  };

  if (narrative) {
    const rows: PriorityRow[] = [];
    for (const p of narrative.priorities) {
      const group = p.findingIds.map((id) => byId.get(id)).filter((c): c is Candidate => !!c);
      if (group.length === 0) continue;
      rows.push(rowFromGroup(0, p.title, p.rationale, group));
    }
    // By severity, never the model's order alone: the Overview, email and Slack show only the first
    // three, so a low item placed third hid a high one. The sort is stable, so within one severity
    // the model's order stands.
    const priorities = rows
      .sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity])
      .slice(0, MAX_PRIORITIES)
      .map((row, i) => ({ ...row, rank: i + 1 }));
    return {
      ...base,
      modelId,
      degraded: false,
      ...composeSections(input, narrative),
      priorities,
      pillars: pillarRows(input, narrative.pillarNotes),
    };
  }

  // Fallback: no LLM. Mechanical, severity-ranked, prose free of numbers.
  const ranked = [...input.candidates].sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity]);
  const priorities = ranked.slice(0, FALLBACK_PRIORITIES).map((c, i) =>
    rowFromGroup(i + 1, c.title, c.recommendation, [c]),
  );
  return {
    ...base,
    modelId: null,
    degraded: true,
    ...composeSections(input, null),
    priorities,
    pillars: pillarRows(input, {}),
  };
}
