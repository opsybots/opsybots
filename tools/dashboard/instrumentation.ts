// SPDX-License-Identifier: Apache-2.0
/**
 * Next's server-side error hook: the catch-all under the named markers (#474).
 *
 * `onRequestError` fires for every uncaught server-side error, in Server Components, route
 * handlers and server actions alike, which is what turns error tracking from "remember to add a
 * marker at each new site" into a default that holds for code nobody has written yet. The 25
 * markers in `ops-event.ts` are a closed allowlist; this is the net under them.
 *
 * Deliberately thin. Every decision about what may be logged, and about what counts as a failure,
 * lives in the pure `lib/observability/unhandled.ts` so it can be tested without a running server.
 *
 * This file must stay importable in BOTH runtimes, but importable is no longer the same as safe
 * to RUN on edge. `ops-event.ts`'s marker write is a raw `process.stderr.write` now, not
 * `console.error` (see that file's own header for why), and `process.stderr` does not exist in
 * Next's edge runtime. Nothing runs on edge today, and the try/catch below swallows any throw, so
 * calling this from an edge route would not crash the request, it would silently LOSE the marker
 * instead, which is exactly the failure this comment exists to flag before the next person wires
 * an edge route up to it. `unhandled.ts` is still pure and drags in nothing either way.
 */
import { OPS_EVENTS, logOpsError, logOpsInfo } from "@/lib/observability/ops-event";
import { classifyUnhandled } from "@/lib/observability/unhandled";

export function onRequestError(
  err: unknown,
  _request: unknown,
  context?: { routePath?: string; routeType?: string },
): void {
  // Never let the reporter break the response it is reporting on.
  try {
    const verdict = classifyUnhandled(err, {
      route: context?.routePath,
      routeType: context?.routeType,
    });
    if (verdict === null) return; // Next's own redirect/not-found signalling
    if (verdict.alarm) logOpsError(OPS_EVENTS.unhandledServerError, verdict.detail);
    else logOpsInfo(OPS_EVENTS.unhandledServerError, verdict.detail);
  } catch {
    // Swallow: an error thrown here would replace the real one.
  }
}
