// SPDX-License-Identifier: Apache-2.0
import { requireRole } from "@/lib/auth/rbac";
import { resolveTenant } from "@/lib/tenancy/current-tenant";
import { getAuditRepo } from "@/lib/audit/audit-repo";
import { buildActivityView } from "@/lib/audit/activity-view";
import { activityToCsv } from "@/lib/audit/activity-csv";
import { isOutcome, isCategory, one } from "@/lib/audit/activity-query";
import { todayIso } from "@/lib/format";
import { Forbidden, NoAccessError } from "@/lib/auth/errors";

export const dynamic = "force-dynamic";

// A hard cap, not true pagination: the CSV is a bounded snapshot, not the whole retention window.
// Mirrors app/api/findings/export's MAX_ROWS shape for the same reason (a bounded read here is
// strictly better than an unbounded one that could hang the request on a very old tenant).
//
// The cap itself must never be SILENT: this file's stated purpose is evidence a customer admin
// hands an auditor, and an export that quietly contains 10,000 of
// 12,000 matching rows is worse than one that errors, since it looks complete and nobody checks.
// So the fetch below asks for one row PAST the cap purely to detect whether more exist ("exactly
// at the cap" vs "more exist" cannot otherwise be told apart), trims back to MAX_ROWS before
// building the CSV, and activityToCsv appends a trailing notice row when it was capped. See that
// file's doc comment for why the notice lives in the artifact itself, not only in a response
// header a person opening the download would never see.
const MAX_ROWS = 10_000;

/**
 * A tenant's activity log as CSV, honoring the SAME outcome/category/actor filters the Activity
 * page (app/(app)/settings/activity/page.tsx) applies, so "Export CSV" hands an auditor evidence
 * of what the admin was actually looking at, not an unfiltered dump. This is how a customer admin
 * hands their activity log to an auditor as evidence, so it must be complete for whatever it
 * claims to cover: filtering must happen in SQL (inside listForTenantWithAuth), before the
 * database applies LIMIT. Filtering an already-capped page in memory here would silently export
 * far fewer rows than actually match, which for a compliance artifact is the worst possible
 * failure, since it looks complete and is not.
 *
 * Admin-only: `requireRole("admin")` mirrors the page's own gate. Tenant-scoped:
 * `listForTenantWithAuth` scopes to the caller's own tenant internally, exactly as it does for the
 * page, so an admin can never export another tenant's rows. With one organization the export
 * lists every untenanted sign-in attempt too and keeps the IPs as a sixth column: the view's
 * `scope: "operator"` leaves `source_ip` on each row, where `scope: "tenant"` would strip it
 * before it reached `activityToCsv`, and with one organization the admin is the operator of their
 * own install.
 *
 * Membership gate: `/api/*` sits outside the `(app)` route group, so it never passes through
 * `requireTenantAccess()` in `app/(app)/layout.tsx`. `requireRole` and `resolveTenant()` both throw
 * NoAccessError for a signed-in user with no membership, answered below with a plain 404 rather than
 * a page redirect (a route handler should never `redirect()` a programmatic caller).
 *
 * Deliberately NOT in lib/auth/middleware.ts's ALLOW_PREFIXES, so the auth gate runs first
 * (unauthenticated requests never reach this handler at all).
 */
export async function GET(request: Request): Promise<Response> {
  const q = new URL(request.url).searchParams;
  const outcomeParam = one(q.get("outcome") ?? undefined);
  const categoryParam = one(q.get("category") ?? undefined);
  const actorParam = one(q.get("actor") ?? undefined)?.trim();

  const outcome = isOutcome(outcomeParam) ? outcomeParam : undefined;
  const category = isCategory(categoryParam) ? categoryParam : undefined;
  const actorEmail = actorParam ? actorParam : undefined;

  let csv: string;
  try {
    await requireRole("admin");
    const { tenantId } = await resolveTenant();
    // Fetch one row past the cap so "exactly MAX_ROWS matching rows" (nothing dropped) can be
    // told apart from "more than MAX_ROWS" (something dropped); a bare `limit: MAX_ROWS` fetch
    // cannot distinguish the two, and would make the truncation notice below either fire on a
    // file that is actually complete or never fire on one that is not.
    const rows = await getAuditRepo().listForTenantWithAuth(tenantId, {
      limit: MAX_ROWS + 1,
      outcome,
      category,
      actorEmail,
      includeUntenanted: true,
    });
    const truncated = rows.length > MAX_ROWS;
    // The same three options the Activity page passes, so the file an admin hands an auditor holds
    // exactly the rows and columns the page showed them.
    const view = buildActivityView(rows, { limit: MAX_ROWS, scope: "operator" });
    csv = activityToCsv(view.rows, { truncated, includeSourceIp: true });
  } catch (err) {
    if (err instanceof Forbidden) {
      return new Response("Exporting activity requires an admin role.", {
        status: 403,
        headers: { "content-type": "text/plain;charset=utf-8" },
      });
    }
    // An authenticated caller with no tenant membership at all. Mirrors the findings export
    // route's handling of the same case: answer cleanly rather than falling through to a 500.
    if (err instanceof NoAccessError) {
      return new Response("Not found.", {
        status: 404,
        headers: { "content-type": "text/plain;charset=utf-8" },
      });
    }
    console.error("[activity export] failed", err);
    return new Response("Could not generate the export. Please try again.", {
      status: 500,
      headers: { "content-type": "text/plain;charset=utf-8" },
    });
  }

  // Excel on Windows only decodes UTF-8 with a leading BOM; see lib/findings-csv.ts for the same
  // convention. Use the escape, never a literal BOM character: editors silently strip it. The BOM
  // is added here at the download layer, not inside activityToCsv, so that function stays pure
  // and its tests compare exact strings with no BOM to strip.
  const BOM = "\uFEFF";
  return new Response(BOM + csv, {
    headers: {
      "content-type": "text/csv;charset=utf-8",
      "content-disposition": `attachment; filename="opsybots-activity-${todayIso()}.csv"`,
      "cache-control": "no-store",
    },
  });
}
