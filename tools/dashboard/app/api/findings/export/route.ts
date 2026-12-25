// SPDX-License-Identifier: Apache-2.0
import { resolveRequestContext } from "@/lib/tenancy/request-context";
import { gatherLatestFindings, gatherSuppressions } from "@/lib/findings-source";
import { loadAgentFull } from "@/lib/agent-runs";
import {
  aggregateFindings,
  applyFilters,
  findingsByIds,
  type AggregatedFinding,
  type FindingFilters,
} from "@/lib/all-findings";
import { overlaySuppressions } from "@/lib/suppression-overlay";
import { findingsToCsv } from "@/lib/findings-csv";
import { findingsForPractice } from "@/lib/practices";
import { parseFindingIds } from "@/lib/brief-actions";
import { todayIso } from "@/lib/format";
import { Severity } from "@/lib/schema/findings";
import { AwsAccessError } from "@/lib/aws/s3";
import { resolveTenant } from "@/lib/tenancy/current-tenant";
import { NoAccessError } from "@/lib/auth/errors";

export const dynamic = "force-dynamic";

// Excel on Windows only decodes UTF-8 with a leading BOM. Use the escape, never a literal BOM
// character: editors silently strip it.
const BOM = "\uFEFF";

/**
 * The complete findings set as CSV, honoring the explorer's current filters.
 *
 * This exists because the list is capped: building the CSV in the browser from the rows it holds
 * would silently export a fraction. Deliberately NOT in ALLOW_PREFIXES, so the edge auth gate
 * runs.
 *
 * Only the query string is read off request.url. The HOST on that URL need not be the public
 * hostname: never build a redirect or an absolute link from it (use APP_BASE_URL for that).
 *
 * `/api/*` sits outside the `(app)` route group, so it never passes through the
 * `requireTenantAccess()` gate the pages get from their layout, and absence from `ALLOW_PREFIXES`
 * only buys authentication. So the route checks membership itself, before it reads anything. It
 * calls `resolveTenant()` and not `requireTenantAccess()`, which signals by `redirect()`-ing to
 * `/no-access`: a route handler should answer a programmatic caller with a plain Response, not a
 * page redirect. The `NoAccessError` it throws for a signed-in user with no membership is handled
 * in the same try/catch as the AWS reads below, so it answers cleanly instead of 500ing.
 */
export async function GET(request: Request): Promise<Response> {
  const q = new URL(request.url).searchParams;
  const scope = q.get("agentScope") ?? undefined;
  const practiceId = q.get("practice") ?? undefined;
  const findingIds = parseFindingIds(q.get("ids") ?? undefined);

  const rawSeverity = q.get("severity");
  const severity =
    rawSeverity && Severity.safeParse(rawSeverity).success
      ? (rawSeverity as FindingFilters["severity"])
      : undefined;
  const filters: FindingFilters = {
    agent: q.get("agent") ?? undefined,
    region: q.get("region") ?? undefined,
    severity,
    showSuppressed: q.get("showSuppressed") === "1",
    focus: q.get("focus") === "actionable" ? "actionable" : undefined,
  };

  let complete: AggregatedFinding[];
  try {
    // Membership, before touching AWS: throws NoAccessError for a caller with no tenant.
    await resolveTenant();

    const ctx = await resolveRequestContext();
    const runs = scope
      ? (await loadAgentFull(scope, ctx)).region_runs.map((run) => ({ agentId: scope, run }))
      : await gatherLatestFindings(ctx);
    const agentIds = [...new Set(runs.map((r) => r.agentId))];
    const suppressionsByAgent = await gatherSuppressions(agentIds, ctx);
    complete = overlaySuppressions(
      aggregateFindings(runs),
      (f) => suppressionsByAgent[f.agentId] ?? null,
      todayIso(),
    );
  } catch (err) {
    // An authenticated caller with no tenant membership at all. Answer cleanly rather than letting it fall through to the 500 below.
    if (err instanceof NoAccessError) {
      return new Response("Not found.", {
        status: 404,
        headers: { "content-type": "text/plain;charset=utf-8" },
      });
    }
    // Mirrors app/(app)/findings/page.tsx's FindingsBody: gatherLatestFindings / loadAgentFull /
    // gatherSuppressions read S3 through a cross-account role and throw AwsAccessError when a
    // customer's role or trust is broken. That page catches it and renders an ErrorBanner instead
    // of crashing; this route has no page to render, so a download click gets a short, readable
    // plain-text body naming what could not be read, not a stack trace or an HTML error page.
    // Customer-configuration state (a broken role/trust), not a fault in our own system, so this
    // is deliberately NOT alarmed via logOpsError, matching the sibling page, which also does not
    // log this case.
    if (err instanceof AwsAccessError) {
      return new Response(
        `Could not read findings: ${err.code} on ${err.resource}\n\n${err.message}`,
        {
          status: 502,
          headers: { "content-type": "text/plain;charset=utf-8" },
        },
      );
    }
    // An unexpected failure in our own code, not customer state. Logged for visibility (the same
    // convention app/api/unsubscribe/[token]/route.ts uses for its own catch-all), without
    // leaking internals to the client.
    console.error("[findings export] failed", err);
    return new Response("Could not generate the export. Please try again.", {
      status: 500,
      headers: { "content-type": "text/plain;charset=utf-8" },
    });
  }

  // Mirrors app/(app)/findings/page.tsx: a scoped page must not export the unscoped set, so
  // re-derive the same scope here before the explorer's own filters are applied.
  const scoped = findingIds.length
    ? findingsByIds(complete, findingIds)
    : practiceId
      ? findingsForPractice(complete, practiceId)
      : complete;
  const csv = findingsToCsv(applyFilters(scoped, filters));
  return new Response(BOM + csv, {
    headers: {
      "content-type": "text/csv;charset=utf-8",
      "content-disposition": `attachment; filename="opsybots-findings-${todayIso()}.csv"`,
      "cache-control": "no-store",
    },
  });
}
