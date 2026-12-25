// SPDX-License-Identifier: Apache-2.0
"use server";

import { resolveRequestContext } from "@/lib/tenancy/request-context";
import { requireTenantAccess } from "@/lib/entitlement/guard";
import { fetchRunById, loadAgentFull } from "@/lib/agent-runs";
import { gatherLatestFindings, gatherSuppressions } from "@/lib/findings-source";
import { aggregateFindings, findingsByIds } from "@/lib/all-findings";
import { findingsForPractice } from "@/lib/practices";
import {
  acceptanceOf,
  acceptedResources,
  foundResourceIds,
  overlaySuppressions,
  type Acceptance,
} from "@/lib/suppression-overlay";
import {
  sliceAfter,
  FINDINGS_LOAD_MORE_CHUNK,
  type SlimFinding,
  type FindingCursor,
} from "@/lib/findings-slice";
import { todayIso } from "@/lib/format";
import type { Finding } from "@/lib/schema/findings";
import { findingTextForAgent } from "@/lib/agent-handoff";

/** Everything a row needs once expanded, which a slim row deliberately omits. */
export interface FindingDetail {
  description: string;
  recommendation: Finding["recommendation"];
  evidence: Finding["evidence"];
  tags: string[];
  /** Every id the finding found and can name, those the last run took off as suppressed included.
   *  The suppress drawer prefills from this to offer partial suppression. */
  resourceIds: string[];
  /** Where the finding itself says its resources are, or null when it does not, as for IAM and S3.
   *  A row's region falls back to the scan's own, which is not a claim about the finding. */
  region: string | null;
  /** What a person copies into their own AI agent, or null when there is no button. Built here
   *  because only the server knows the account and the dashboard's address. */
  agentText: string | null;
  /** Who suppressed this finding and what of it, as of today, or null when nobody has. */
  acceptance: Acceptance | null;
  /** Null when the stored "low" is only what a partial suppression wrote over the real one. */
  confidence: Finding["recommendation"]["confidence"] | null;
}

/*
 * THE TENANT ACCESS GATE (customer-edition spec 4.3, design finding 1). Both actions below call
 * requireTenantAccess() before anything else, as every server action that reads findings or acts on
 * AWS does. Next runs a server action before any layout renders, so the (app) layout's gate cannot
 * stop a direct call, and these two hand back findings, the complete set included, through Load more.
 */

/**
 * One finding's expensive fields. Takes only ids; the bucket, credentials and account all come
 * from the request context, so a client cannot point this at an arbitrary object.
 *
 * Null means "cannot show detail right now" for every reason: the run aged out of the prefix
 * between render and expand, the finding is not in it, or the read failed. The row renders an
 * inline notice, which is the right failure direction for a display enhancement.
 *
 * The access gate is the one exception, and runs BEFORE the try: it refuses by throwing
 * NEXT_REDIRECT, and the catch-all below would turn that into null, leaving an outsider on a row
 * that says "The details could not be loaded." instead of sending them to /no-access. Its other
 * failures reject the call, which loadFindingDetail (components/findings/slim-finding-row.tsx) already handles.
 */
export async function getFindingDetail(
  agentId: string,
  runId: string,
  findingId: string,
): Promise<FindingDetail | null> {
  await requireTenantAccess();
  try {
    const ctx = await resolveRequestContext();
    const [run, suppressionsByAgent] = await Promise.all([
      fetchRunById(agentId, runId, ctx),
      gatherSuppressions([agentId], ctx),
    ]);
    if (!run) return null;
    const stored = run.findings.find((x) => x.finding_id === findingId);
    if (!stored) return null;
    const suppressions = suppressionsByAgent[agentId] ?? null;
    const today = todayIso();
    const f = overlaySuppressions([stored], () => suppressions, today)[0]!;
    return {
      description: f.description,
      recommendation: f.recommendation,
      evidence: f.evidence,
      tags: f.tags,
      resourceIds: foundResourceIds(stored),
      region: stored.resource.region ?? null,
      agentText: findingTextForAgent(
        f,
        run,
        ctx.accountId,
        acceptedResources(f, suppressions, today),
      ),
      acceptance: acceptanceOf(stored, suppressions, today),
      confidence:
        stored.metadata?.partially_suppressed === true ? null : stored.recommendation.confidence,
    };
  } catch {
    return null;
  }
}

/**
 * The next page of rows, by cursor rather than offset. Re-reads and re-aggregates, which costs
 * one navigation's worth of S3 work; that is acceptable for a rare, user-initiated click and is
 * the same cost the page already pays on every navigation.
 *
 * accountId is the account the page is showing. The selected one is a cookie another tab can change, and
 * its rows must not join another account's page, where suppressing one would act on the wrong account. An
 * empty page is what the list already shows as "could not load more".
 *
 * agentId scopes it to a single agent for /agents/[agent_id]; omitted, it spans the account.
 * practiceId applies /findings?practice=<id>'s own scope, through the SAME function the page uses
 * (findingsForPractice), so the appended page belongs to the practice the page's banner names.
 * Both scopes must be threaded: this re-derives the complete set from S3, so a scope the caller
 * omits silently comes back as account-wide rows.
 */
export async function loadMoreFindings(
  cursor: FindingCursor | null,
  accountId: string | null,
  agentId?: string,
  practiceId?: string,
  findingIds?: string[],
): Promise<SlimFinding[]> {
  await requireTenantAccess();
  const ctx = await resolveRequestContext();
  if (ctx.accountId !== accountId) return [];
  const runs = agentId
    ? (await loadAgentFull(agentId, ctx)).region_runs.map((run) => ({ agentId, run }))
    : await gatherLatestFindings(ctx);
  const agentIds = [...new Set(runs.map((r) => r.agentId))];
  const suppressionsByAgent = await gatherSuppressions(agentIds, ctx);
  const complete = overlaySuppressions(
    aggregateFindings(runs),
    (fnd) => suppressionsByAgent[fnd.agentId] ?? null,
    todayIso(),
  );
  // Re-derives the complete set from S3, so it must apply the SAME scope the page did. Without
  // it, a Load-more click past FINDINGS_PAGE_CAP appends account-wide findings while the page's
  // own banner keeps claiming the list is filtered.
  const scoped = findingIds?.length
    ? findingsByIds(complete, findingIds)
    : practiceId
      ? findingsForPractice(complete, practiceId)
      : complete;
  return sliceAfter(scoped, cursor, FINDINGS_LOAD_MORE_CHUNK);
}
