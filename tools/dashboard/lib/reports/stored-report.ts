// SPDX-License-Identifier: Apache-2.0
import { z } from "zod";
import type { ReportModel } from "@/lib/brief-compose";
import { Severity } from "@/lib/schema/findings";
import { listOf, listOfText } from "@/lib/schema/lists";

/**
 * The shape of a stored weekly report, checked when it is read back.
 *
 * composeReport is what writes it, but it is kept in the connected account's own bucket, and whoever
 * administers that account can write there too. The report goes into an email from the dashboard's
 * address, to everyone who follows the account, so its shape is never taken on trust.
 *
 * Fields that were added over time have a default or are optional, so a report from an earlier week is
 * still read. The lengths are far above anything composeReport writes; they only bound what is rendered.
 */
const text = z.string().max(20_000);
/** Bounded because the pages add counts up and draw them: two that each pass as numbers can still add
 *  up to Infinity. */
const count = z.number().int().nonnegative().max(1_000_000);
const list = <T extends z.ZodType>(item: T) => listOf(item, 100);
const paragraphs = listOf(text, 20);
const resources = listOfText(10_000);

const PillarId = z.enum(["security", "cost", "availability", "operations", "performance"]);
const AgentStatus = z.enum(["risk", "attention", "healthy", "failed", "none"]);

const Candidate = z.object({
  findingId: text,
  agentId: text,
  pillarId: PillarId.nullable(),
  severity: Severity,
  title: text,
  recommendation: text,
  resources,
  impactUsd: z.number().nullable(),
  tags: list(text),
});

/** The technical section was one paragraph, called intro, before it was a list. */
const Technical = z
  .object({ paragraphs: paragraphs.optional(), intro: text.optional() })
  .transform((t) => ({ paragraphs: t.paragraphs ?? (t.intro ? [t.intro] : []) }));

const StoredReport = z.object({
  generatedAt: text,
  dateLine: z.string().max(100),
  windowDays: count,
  dataVersion: text,
  modelId: text.nullable(),
  degraded: z.boolean(),
  degradedAttempts: count.optional(),
  account: z.object({ label: text, accountId: text.nullable() }),
  posture: z.object({
    status: AgentStatus,
    totalCritical: count.default(0),
    headline: text,
    allAgentsRan: z.boolean().default(false),
  }),
  practices: z
    .object({ inPlace: count, gaps: count, accepted: count, notVerified: count, notChecked: count })
    .optional(),
  stats: z.object({
    criticals: count,
    highs: count,
    costUsd: z.number().nullable(),
    ranCount: count,
    totalAgents: count,
    actionableTotal: count,
    runCostUsd: z.number().nonnegative().default(0),
  }),
  executive: z.object({ verdict: text, paragraphs, complianceClause: text.nullable() }),
  technical: Technical,
  priorities: list(
    z.object({
      rank: count,
      title: text,
      rationale: text,
      severity: Severity,
      pillarId: PillarId.nullable(),
      agentId: text,
      findingIds: list(text),
      resources,
      impactUsd: z.number().nullable(),
    }),
  ),
  pillars: list(
    z.object({
      pillarId: PillarId, label: text, status: AgentStatus, note: text, crit: count, high: count,
      lesser: count.optional(), fullyChecked: z.boolean().optional(),
    }),
  ),
  pillarDetail: list(z.object({ pillarId: PillarId, label: text, findings: list(Candidate) })),
});

/** The report, or null when what was stored is not one. */
export function parseStoredReport(raw: unknown): ReportModel | null {
  const parsed = StoredReport.safeParse(raw);
  return parsed.success ? parsed.data : null;
}
