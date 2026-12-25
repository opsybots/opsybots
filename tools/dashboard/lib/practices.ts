// SPDX-License-Identifier: Apache-2.0
// Best-practice checklist derivation. Pure: no I/O, no server-only, no app imports.
//
// Reads AgentRun.checks, which the agents write and which lands in the HEADER parse tier, so
// Current Stance gets its counts without parsing a single finding body. The page layers
// applyLivePractices on top for live suppression state; nothing else needs findings.
import type { CheckResult, Finding, Severity } from "@/lib/schema/findings";
import type { PillarId } from "@/lib/pillars";
import { PILLARS } from "@/lib/pillars";
import { OVERVIEW_PILLAR_ORDER } from "@/lib/pillar-cards";
import { PRACTICES, type GeneratedPractice } from "@/lib/practices.generated";
import { SEVERITY_ORDER } from "@/lib/findings";

export const CHECK_TAG_PREFIX = "check:";

/** Mirrors opsybots_agents.scanning.check_name_of. */
export function checkNameOf(f: { tags: string[] }): string | null {
  const tag = f.tags.find((t) => t.startsWith(CHECK_TAG_PREFIX));
  return tag ? tag.slice(CHECK_TAG_PREFIX.length) : null;
}

export type PracticeStatus = "gap" | "not_verified" | "accepted" | "in_place" | "not_checked";

/**
 * The minimum an agent view must carry to be rolled up. Constraining to this rather than to
 * AgentView states what this module actually reads, and lets both view tiers satisfy it: an
 * AgentView[] and an AgentViewFull[] are both assignable.
 */
export interface PracticeSource {
  agentId: string;
  displayName: string;
  regionRuns: { scope: { aws_region: string }; checks?: CheckResult[] | null }[];
}

export interface PracticeCheckState {
  agentId: string;
  agentLabel: string;
  check: string;
  region: string;
  status: CheckResult["status"];
  findingsCount: number;
  worstSeverity: Severity | null;
  /** IAM action to resources refused. Absent or null: the run predates the field (unknown). */
  unread?: Record<string, number> | null;
}

/** A state is refused when its run recorded at least one refused IAM action. */
function isRefused(s: PracticeCheckState): boolean {
  return Object.keys(s.unread ?? {}).length > 0;
}

export interface RefusedAction {
  action: string;
  count: number;
  regions: string[];
}

/**
 * The reads a practice's checks were refused, summed per IAM action across regions. Only states
 * that reported refusals contribute, so a region whose run predates the field is not named.
 */
export function refusedActions(row: PracticeRow): RefusedAction[] {
  const byAction = new Map<string, { count: number; regions: Set<string> }>();
  for (const s of row.states) {
    for (const [action, count] of Object.entries(s.unread ?? {})) {
      // A count below 1 names no refused resource (an old or malformed run), so it says nothing.
      if (!(count >= 1)) continue;
      const entry = byAction.get(action) ?? { count: 0, regions: new Set<string>() };
      entry.count += count;
      entry.regions.add(s.region);
      byAction.set(action, entry);
    }
  }
  return [...byAction.entries()]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([action, e]) => ({ action, count: e.count, regions: [...e.regions].sort() }));
}

/**
 * A backing check whose agent DID report check data, in at least one region, without this check
 * ever appearing in a plan. Distinct from agentsWithoutData, which is the agent reporting nothing
 * at all. See the note on rollupPractices for why the two cannot be collapsed.
 */
export interface PracticeCheckAbsence {
  agentId: string;
  agentLabel: string;
  check: string;
}

export interface PracticeRow {
  id: string;
  label: string;
  why: string;
  pillarId: PillarId;
  references: { framework: string; id: string }[];
  status: PracticeStatus;
  /** Every backing check in every region that ran it. Empty means nothing reported. */
  states: PracticeCheckState[];
  /** Backing agents that reported no check data, for the "needs an upgrade" copy. */
  agentsWithoutData: string[];
  /** Backing checks their (reporting) agent never ran in any scanned region. */
  checksNotRun: PracticeCheckAbsence[];
}

export interface PracticeCounts {
  inPlace: number;
  gaps: number;
  accepted: number;
  notVerified: number;
  notChecked: number;
}

export interface PracticeGroup {
  pillarId: PillarId;
  label: string;
  rows: PracticeRow[];
  counts: PracticeCounts;
}

/**
 * Worst-wins across every backing check in every region.
 *
 * A gap outranks an error because an unverified check cannot make a known failure less true; an
 * error outranks accepted because "we could not check" is a weaker claim than "we checked and
 * chose to accept it". not_checked is not part of the ranking: it is the absence of any state.
 *
 * `checksNotRun` ranks WITH error, and for the same reason: a backing check that never ran in any
 * scanned region was not verified, so the practice cannot claim to be in place on the strength of
 * its siblings. Four catalogued checks are planned only in us-east-1 (`security-scanner:s3_posture`,
 * `reliability-scanner:s3_versioning`, `sunset-scanner:aws_health_deprecations`,
 * `performance-scanner:cloudfront_absent`), so an EU, AU or JP residency customer scanning only
 * their own regions would otherwise read "In place" over a claim about buckets that nothing
 * checked. It is NOT not_checked: the agent is reporting, so "we could not confirm this" is the
 * honest answer rather than "we have nothing".
 *
 * `agentsWithoutData` ranks there too, and is the SAME overclaim one level up: the backing agent
 * reported nothing at all rather than a plan without the check. `external-access-analyzed` is the
 * one catalogued practice backed by more than one agent, so a customer running security-scanner
 * but not iam-auditor read "In place" over a claim two of three checks supported and the third
 * had never been asked. It is deliberately checked AFTER the not_checked guard, not folded into
 * it: when NOTHING reported (no states, no checks-not-run), the row is still the absence of any
 * state, which is what keeps everyPracticeUnchecked routing a pre-field fleet to the upgrade page
 * instead of painting the whole catalog red.
 */
export function practiceStatusOf(
  states: PracticeCheckState[],
  checksNotRun: readonly PracticeCheckAbsence[] = [],
  agentsWithoutData: readonly string[] = [],
): PracticeStatus {
  if (states.length === 0 && checksNotRun.length === 0) return "not_checked";
  if (states.some((s) => s.status === "fail")) return "gap";
  if (
    states.some((s) => s.status === "error") ||
    checksNotRun.length > 0 ||
    agentsWithoutData.length > 0
  ) {
    return "not_verified";
  }
  if (states.some((s) => s.status === "accepted")) return "accepted";
  return "in_place";
}

const PILLAR_LABEL: Record<string, string> = Object.fromEntries(
  PILLARS.map((p) => [p.id, p.label]),
);

export function rollupPractices(
  sources: PracticeSource[],
  catalog: GeneratedPractice[] = PRACTICES,
): PracticeRow[] {
  const byAgent = new Map(sources.map((s) => [s.agentId, s]));

  return catalog.map((p) => {
    const states: PracticeCheckState[] = [];
    const without: string[] = [];
    const notRun: PracticeCheckAbsence[] = [];

    for (const backing of p.checks) {
      const source = byAgent.get(backing.agent);
      if (!source) {
        // Agent not deployed. Nothing to report, and nothing to claim.
        if (!without.includes(backing.agent)) without.push(backing.agent);
        continue;
      }
      let sawData = false;
      let ranSomewhere = false;
      // Every region, never a representative run. Collapsing to the newest run across regions is
      // what let a DR region mask the primary and undercount an account's real posture.
      for (const run of source.regionRuns) {
        if (run.checks == null) continue; // predates the field: unknown, not a pass
        sawData = true;
        const found = run.checks.find((c) => c.name === backing.check);
        if (!found) continue; // not in this region's plan: not applicable here
        ranSomewhere = true;
        states.push({
          agentId: source.agentId,
          agentLabel: source.displayName,
          check: backing.check,
          region: run.scope.aws_region,
          status: found.status,
          findingsCount: found.findings_count,
          worstSeverity: found.worst_severity ?? null,
          unread: found.unread ?? undefined,
        });
      }
      if (!sawData) {
        if (!without.includes(backing.agent)) without.push(backing.agent);
      } else if (!ranSomewhere) {
        // The agent reported, and this check was in NO region's plan. Absent from SOME regions is
        // not-applicable-there and stays silent (see the `continue` above); absent from ALL of
        // them means nothing verified it, and a sibling check must not carry the row to green on
        // its behalf. Recorded per (agent, check) rather than fixed in the catalog so the next
        // practice mixing a region-conditional check with a per-region one is covered too.
        notRun.push({
          agentId: source.agentId,
          agentLabel: source.displayName,
          check: backing.check,
        });
      }
    }

    return {
      id: p.id,
      label: p.label,
      why: p.why,
      pillarId: p.pillarId as PillarId,
      references: p.references,
      status: practiceStatusOf(states, notRun, without),
      states,
      agentsWithoutData: without,
      checksNotRun: notRun,
    };
  });
}

export function summarizePractices(rows: PracticeRow[]): PracticeCounts {
  const counts: PracticeCounts = {
    inPlace: 0,
    gaps: 0,
    accepted: 0,
    notVerified: 0,
    notChecked: 0,
  };
  for (const r of rows) {
    if (r.status === "in_place") counts.inPlace += 1;
    else if (r.status === "gap") counts.gaps += 1;
    else if (r.status === "accepted") counts.accepted += 1;
    else if (r.status === "not_verified") counts.notVerified += 1;
    else counts.notChecked += 1;
  }
  return counts;
}

// Gaps first. A checklist that makes you scroll past forty green ticks to reach three reds is a
// worse product than a list of three reds.
const SORT_RANK: Record<PracticeStatus, number> = {
  gap: 0,
  not_verified: 1,
  accepted: 2,
  in_place: 3,
  not_checked: 4,
};

export function groupPracticesByPillar(rows: PracticeRow[]): PracticeGroup[] {
  return OVERVIEW_PILLAR_ORDER.map((pillarId) => {
    const inPillar = rows
      .filter((r) => r.pillarId === pillarId)
      .sort((a, b) => SORT_RANK[a.status] - SORT_RANK[b.status] || a.label.localeCompare(b.label));
    return {
      pillarId,
      label: PILLAR_LABEL[pillarId] ?? pillarId,
      rows: inPillar,
      counts: summarizePractices(inPillar),
    };
  }).filter((g) => g.rows.length > 0);
}

/**
 * True when no agent anywhere reported a single check, which means the fleet predates the field.
 *
 * Reads the DATA, never a version string. An agent reporting checks from an unexpected version is
 * believed; only silence produces the upgrade page. An empty catalog is false: that is a build
 * problem, and telling the customer to upgrade would send them to fix the wrong thing.
 */
export function everyPracticeUnchecked(rows: PracticeRow[]): boolean {
  return rows.length > 0 && rows.every((r) => r.status === "not_checked" && r.states.length === 0);
}

/** Key for the caller's per-(agent, region) map of overlaid findings. */
export function agentRegionKey(agentId: string, region: string): string {
  return `${agentId}::${region}`;
}

function isSuppressed(f: Finding): boolean {
  return (f.metadata as Record<string, unknown> | null | undefined)?.suppressed === true;
}

/**
 * The severity this finding would carry if nothing had been suppressed.
 *
 * An `ack` suppression coerces the STORED severity down to "info" and records what it was under
 * `metadata.suppression.original_severity` (see `suppressions.py`'s `apply`); the display-time
 * overlay rewrites only the amount and the `suppressed` / `partially_suppressed` /
 * `suppression_pending` flags and spreads the rest of `metadata` through, so that record is still
 * here to read. A `drop` suppression removes the finding outright and a `partial` one leaves
 * severity alone, so neither writes the key.
 *
 * Reading the stored severity alone would therefore treat every ack-suppressed finding as info and
 * break the accepted-back-to-gap transition on a DELETED suppression, which is the one case where
 * the stored severity is a lie the overlay cannot correct.
 *
 * A value that is not one of the five severities cannot occur from the agent, and if it somehow
 * did it reads as actionable, which can only produce a gap. Nothing here can invent a green tick.
 *
 * THE KEY THIS READS IS PINNED AGENT-SIDE, and it has to be: nothing in this repo's TypeScript can
 * see a Python refactor rename it, and the resulting failure is a silent false green rather than an
 * error. `shared/opsybots_agents/tests/test_suppressions_load.py` asserts the exact key names the
 * ack branch writes, and says why. Change either side and change both.
 */
export function effectiveSeverityOf(f: Finding): string {
  const suppression = (f.metadata as Record<string, unknown> | null | undefined)?.suppression as
    | Record<string, unknown>
    | null
    | undefined;
  const original = suppression?.original_severity;
  return typeof original === "string" ? original : f.severity;
}

/**
 * Whether a finding describes a gap, which is every finding except the genuinely info ones.
 *
 * Mirrors `opsybots_agents.scanning._actionable`, which the agent applies before deciding a
 * check's baked status. Without it this overlay disagreed with the very run it is overlaying: an
 * unconditional info finding beside a suppressed real one flipped a baked `accepted` row to Gap,
 * a fresh suppression of every real finding failed to take because the info one kept the list
 * non-empty, and the expanded row's finding count included findings that describe no gap at all.
 */
function isActionable(f: Finding): boolean {
  return effectiveSeverityOf(f) !== "info";
}

/**
 * Findings whose check: tag names one of this practice's backing checks: the evidence a
 * practice row's "View the findings behind this" link promises.
 *
 * Matches on (agentId, check) TOGETHER, never check name alone. Two different agents are free to
 * reuse a check name for something unrelated, and rollupPractices above already scopes every
 * lookup to backing.agent for the same reason. This is a plain prefilter over the complete set,
 * the same shape /agents/[agent_id] already uses to scope to one agent (see aggregateFindings
 * there): it runs BEFORE buildExplorerProps, so the histogram and the capped row list it derives
 * are built from the SAME already-scoped array and can never disagree, with no new dimension
 * needed in applyFilters or findings-histogram.ts.
 *
 * A practice id absent from the catalog returns an EMPTY array, never the unfiltered input:
 * showing everything when the requested scope cannot be resolved would silently reintroduce the
 * exact bug this function exists to fix (a link that promises a scope it does not deliver).
 */
export function findingsForPractice<T extends { agentId: string; tags: string[] }>(
  findings: T[],
  practiceId: string,
  catalog: GeneratedPractice[] = PRACTICES,
): T[] {
  const practice = catalog.find((p) => p.id === practiceId);
  if (!practice) return [];
  const keys = new Set(practice.checks.map((c) => `${c.agent}::${c.check}`));
  return findings.filter((f) => {
    const check = checkNameOf(f);
    return check !== null && keys.has(`${f.agentId}::${check}`);
  });
}

/**
 * Re-evaluate fail/accepted against the CURRENT suppressions, so a just-added or just-deleted
 * suppression shows immediately, exactly as /findings already behaves.
 *
 * Callers pass findings that have already been through overlaySuppressions, so this module never
 * reimplements suppression matching. Deliberately narrow: `pass` and `error` are untouchable, so
 * no input can promote a row to in_place, and a suppression cannot claim to have verified a check
 * that failed to run. The one thing it may PRODUCE is an `error`, from a `fail` that was refused a
 * read (`unread`) and has every actionable finding suppressed: a refusal is never accepted away. `checksNotRun` is carried through untouched for the same reason: no
 * suppression can stand in for a check that was never run. Returns new rows; never mutates.
 */
export function applyLivePractices(
  rows: PracticeRow[],
  overlaidByAgentRegion: Map<string, Finding[]>,
): PracticeRow[] {
  return rows.map((row) => {
    const states = row.states.map((s): PracticeCheckState => {
      if (s.status !== "fail" && s.status !== "accepted") return s;
      const live = (overlaidByAgentRegion.get(agentRegionKey(s.agentId, s.region)) ?? []).filter(
        (f) => checkNameOf(f) === s.check && isActionable(f),
      );
      if (live.length === 0) return s;
      const remaining = live.filter((f) => !isSuppressed(f));
      // A refusal cannot be accepted away: a refused check with nothing actionable left reads
      // error (Not verified), the same state the agent writes when it finds no gap at all, so it
      // carries no finding count either.
      if (remaining.length === 0) {
        return isRefused(s)
          ? { ...s, status: "error", findingsCount: 0 }
          : { ...s, status: "accepted", findingsCount: live.length };
      }
      return { ...s, status: "fail", findingsCount: remaining.length };
    });
    return {
      ...row,
      states,
      status: practiceStatusOf(states, row.checksNotRun, row.agentsWithoutData),
    };
  });
}

export interface GapEvidence {
  /** Findings behind this practice's FAILING checks, summed across regions. */
  findingsCount: number;
  /** Worst severity across those checks, or null when nothing failed. */
  worstSeverity: Severity | null;
}

/**
 * What a gap row shows beside its status: how much is behind it, and how bad the worst of it is.
 *
 * Reads only FAILING checks. A practice can pass in one region and fail in another
 * (rollupPractices keeps one state per region, deliberately, so a DR region cannot mask the
 * primary), and this number is evidence for the GAP, not a census of the practice.
 *
 * No new severity ranking: SEVERITY_ORDER is already worst-first, so the first entry present is
 * the worst present. SEV_RANK is privately duplicated in brief-compose.ts and brief-input.ts;
 * a third copy is not the answer.
 */
export function gapEvidence(row: PracticeRow): GapEvidence {
  const failing = row.states.filter((s) => s.status === "fail");
  const present = new Set(failing.map((s) => s.worstSeverity).filter((s): s is Severity => !!s));
  return {
    findingsCount: failing.reduce((n, s) => n + s.findingsCount, 0),
    worstSeverity: SEVERITY_ORDER.find((s) => present.has(s)) ?? null,
  };
}

/**
 * Split a pillar's rows into the ones that stay open and the ones that collapse behind a
 * disclosure line.
 *
 * Open is `gap | not_verified`: the actionable minority, which today sits under sixteen green
 * rows carrying identical weight. Everything else collapses, and the caller composes the
 * disclosure label from THAT set's own counts, so the line names what it is hiding rather than
 * rounding it to the largest bucket.
 *
 * Order is preserved in both halves. groupPracticesByPillar already sorts gaps first by
 * SORT_RANK; resorting here would silently take that over.
 */
export function splitGroupRows(rows: PracticeRow[]): {
  open: PracticeRow[];
  collapsed: PracticeRow[];
} {
  const open: PracticeRow[] = [];
  const collapsed: PracticeRow[] = [];
  for (const r of rows) {
    (r.status === "gap" || r.status === "not_verified" ? open : collapsed).push(r);
  }
  return { open, collapsed };
}

/**
 * The practice a finding's backing check belongs to, or null.
 *
 * The exact reverse of findingsForPractice, and matched on (agentId, check) TOGETHER for the same
 * reason that one gives: two different agents are free to reuse a check name for something
 * unrelated. Null for a finding with no check tag (every finding written before checks[] existed)
 * and for a check no catalogued practice backs, which is most of them: tools/manifest/
 * uncatalogued.txt is a deliberate list, not a gap.
 */
export function practiceForCheck(
  agentId: string,
  tags: string[],
  catalog: GeneratedPractice[] = PRACTICES,
): { id: string; label: string } | null {
  const check = checkNameOf({ tags });
  if (check === null) return null;
  const hit = catalog.find((p) => p.checks.some((c) => c.agent === agentId && c.check === check));
  return hit ? { id: hit.id, label: hit.label } : null;
}
