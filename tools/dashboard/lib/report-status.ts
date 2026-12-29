// SPDX-License-Identifier: Apache-2.0
import type { AgentView } from "@/lib/pillars";
import type { ReportModel } from "@/lib/brief-compose";
import { dataVersionOf } from "@/lib/brief-input";
import { ROLE_RANK, type Role } from "@/lib/auth/roles";

/**
 * Where this week's archived report stands. Spec: the reports read-only and Regenerate spec, 4.1.
 */
export type CurrentWeekStatus =
  | { kind: "missing" }
  /** Nothing archived because the last generation could not be SAVED (#657): the report was
   *  written and lost, so "missing"'s "within about 10 minutes" would be false. */
  | { kind: "unsaved" }
  | { kind: "current"; generatedAt: string }
  | { kind: "stale"; generatedAt: string; newerAgents: string[] }
  | { kind: "degraded"; generatedAt: string };

/**
 * No AWS call: `views` is the header tier the page already loaded, and dataVersionOf is the hash
 * ensureReport stamps snapshots with, so "current" here means exactly "ensureReport would serve
 * it". `newerAgents` names agents with a region run started after the snapshot; it can be empty,
 * because a BRIEF_SCHEMA_VERSION bump or an added or removed agent also moves the version.
 */
export function currentWeekStatus(
  snapshot: ReportModel | null,
  views: AgentView[],
  opts: { saveFailed?: boolean } = {},
): CurrentWeekStatus {
  // `saveFailed` is the save-failure backoff (lib/brief-save-backoff.ts). It only explains an
  // ABSENT snapshot: once one is archived, that snapshot is the truth whatever happened before.
  if (!snapshot) return opts.saveFailed ? { kind: "unsaved" } : { kind: "missing" };
  if (snapshot.degraded) return { kind: "degraded", generatedAt: snapshot.generatedAt };
  if (snapshot.dataVersion === dataVersionOf(views)) {
    return { kind: "current", generatedAt: snapshot.generatedAt };
  }
  const since = Date.parse(snapshot.generatedAt);
  const newerAgents = Number.isFinite(since)
    ? views
        .filter((v) => v.regionRuns.some((r) => Date.parse(r.run_started_at) > since))
        .map((v) => v.displayName)
    : [];
  return { kind: "stale", generatedAt: snapshot.generatedAt, newerAgents };
}

const DAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const pad = (n: number) => String(n).padStart(2, "0");

/** "Wed Sep 23, 09:12 UTC". Built by hand, in UTC, so the server render never depends on locale. */
export function formatGeneratedAt(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "at an unknown time";
  return `${DAYS[d.getUTCDay()]} ${MONTHS[d.getUTCMonth()]} ${d.getUTCDate()}, ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())} UTC`;
}

function joinNames(names: string[]): string {
  if (names.length <= 1) return names[0] ?? "";
  return `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`;
}

/** The strip's copy and its action label. `action` is null only when the report is current (D1). */
export function statusCopy(s: CurrentWeekStatus): { text: string; action: string | null } {
  switch (s.kind) {
    case "missing":
      return {
        text: "This week's report hasn't been generated yet. Reports generate automatically within about 10 minutes of new scan results.",
        action: "Generate now",
      };
    case "current":
      return { text: `This week's report was generated ${formatGeneratedAt(s.generatedAt)}. Up to date.`, action: null };
    case "stale":
      return {
        text:
          s.newerAgents.length > 0
            ? `This week's report was generated ${formatGeneratedAt(s.generatedAt)}. Out of date: new results from ${joinNames(s.newerAgents)} since then.`
            : `This week's report was generated ${formatGeneratedAt(s.generatedAt)}. Out of date: the scan data has changed since then.`,
        action: "Regenerate",
      };
    case "degraded":
      return {
        text: `This week's summary couldn't be written (last attempt ${formatGeneratedAt(s.generatedAt)}). It retries automatically.`,
        action: "Retry now",
      };
    case "unsaved":
      return {
        text: "This week's report was generated but couldn't be saved to this account's findings bucket, so it can't be shown or delivered. Check that the dashboard can still write to that bucket. It retries automatically.",
        action: "Retry now",
      };
  }
}

/** Show the Regenerate control: editor or admin (canRunNow's rank rule, D2), a real connected account, and a configured jobs function. */
export function canRegenerateReport(a: {
  role: Role;
  accountId: string | null;
  functionConfigured: boolean;
}): boolean {
  return a.accountId !== null && a.functionConfigured && ROLE_RANK[a.role] >= ROLE_RANK.editor;
}

/** Whether a regeneration requested against `baseline` (the snapshot's generatedAt then, or null) has landed. */
export function regenerateLanded(baseline: string | null, generatedAt: string | null): boolean {
  return generatedAt !== null && generatedAt !== baseline;
}
