// SPDX-License-Identifier: Apache-2.0
import { sql } from "drizzle-orm";
import { getDb } from "@/lib/tenancy/db";
import { runHealthChecks, isHealthy, publicView } from "@/lib/health/checks";
import { logOpsError, OPS_EVENTS } from "@/lib/observability/ops-event";

export const dynamic = "force-dynamic";

/**
 * Readiness probe for the install's smoke check (lib/install/smoke.ts). Asserts real dependencies
 * (required config + control-plane DB reachable) and returns 503 when any fail, so a broken install
 * cannot pass its own smoke check. A failure also emits a metric marker (#174).
 *
 * PUBLIC: this route is in the middleware allow-list, so treat the response body as world-readable.
 * It carries the subsystem names and their pass/fail only, via `publicView`. It previously returned
 * each check's `detail` too, which named the missing environment variables and carried database
 * error text (#478), so an anonymous caller could read which config was absent after a deploy. The
 * old comment here claimed it revealed "only check names, never config values": true of values, not
 * of the body as a whole.
 *
 * `detail` goes to the health_check_failed marker below instead, as a map from each FAILED check's
 * name to its own detail (null when it has none) beside `failed`, so a responder reading the log can
 * tell a Secrets Manager failure from a database timeout (spec 5.4 item 1). That is safe in a log
 * because every check's detail is an error NAME, "unreachable" or a list of environment variable
 * NAMES (lib/health/checks.ts). A metric filter on the marker matches on `opsEvent` alone, so the
 * field moves nothing. The narrowing is on the response only.
 *
 * SECRETS (serverless Phase 3). The checks RESOLVE the Cognito secret through lib/secrets.ts: on the
 * web Lambda a Secrets Manager read by ARN (an injected value in local development), cached per
 * instance for five minutes. That is deliberate on this path: it is the only thing that proves, on
 * every install's smoke check, that the web function can read it. The read is cached, runs alongside
 * the database ping, and is bounded by SECRET_RESOLVE_TIMEOUT_MS. No value, ARN or error text
 * reaches the body or a marker.
 */
export async function GET() {
  const checks = await runHealthChecks({
    env: process.env,
    pingDb: async () => {
      await getDb().execute(sql`select 1`);
    },
  });
  const ok = isHealthy(checks);
  if (!ok) {
    const failed = checks.filter((c) => !c.ok);
    logOpsError(OPS_EVENTS.healthCheckFailed, {
      failed: failed.map((c) => c.name),
      detail: Object.fromEntries(failed.map((c) => [c.name, c.detail ?? null])),
    });
  }

  return Response.json(
    {
      status: ok ? "ok" : "degraded",
      checks: publicView(checks),
    },
    { status: ok ? 200 : 503 },
  );
}
