// SPDX-License-Identifier: Apache-2.0
import { NextResponse, type NextRequest } from "next/server";
import { OPS_EVENTS, logOpsInfo } from "@/lib/observability/ops-event";
import { sanitizeClientErrorReport } from "@/lib/observability/client-report";

/**
 * Where the browser error boundaries report a crash (#474).
 *
 * Before this, `app/error.tsx` rendered a friendly page and called nothing: a hydration mismatch,
 * a client-component null deref or a failed dynamic import showed the user "Something went wrong"
 * and left zero trace on our side.
 *
 * FOUR THINGS BOUND THIS, and they are all here because the endpoint is deliberately reachable
 * WITHOUT a session (the login page can crash too, and that is the crash a customer is least
 * able to work around):
 *
 * 1. **Nothing should alarm on it.** `client_error` is info-only, so no unauthenticated caller can
 *    page anyone by posting to it in a loop. The server-side catch-all (`unhandled_server_error`)
 *    is the marker to alarm on.
 * 2. **Same-site only.** A cross-site POST is dropped, the same guard `/api/auth/refresh` uses,
 *    so it cannot be driven from an attacker's page.
 * 3. **The body is capped before it is parsed**, so a large POST is rejected without being read
 *    into memory as JSON.
 * 4. **Every field is sanitized and length-capped** by the pure `sanitizeClientErrorReport`.
 *    Whatever a client posts is attacker-controlled text heading for CloudWatch.
 *
 * Always answers 204, whatever happened. This is a beacon on an error path, and a caller that
 * gets an error back from the error reporter can do nothing useful with it.
 */
export const runtime = "nodejs";

/** Bigger than any legitimate report (a name, a digest, a route), small enough to be free. */
const MAX_BODY_BYTES = 2048;

export async function POST(request: NextRequest): Promise<NextResponse> {
  const done = new NextResponse(null, { status: 204 });
  try {
    if (request.headers.get("sec-fetch-site") === "cross-site") return done;

    const raw = await request.text();
    if (raw.length > MAX_BODY_BYTES) return done;

    const report = sanitizeClientErrorReport(JSON.parse(raw));
    if (report === null) return done;

    logOpsInfo(OPS_EVENTS.clientError, report);
  } catch {
    // Malformed JSON, a stream error, anything: the beacon fails silently by design.
  }
  return done;
}
