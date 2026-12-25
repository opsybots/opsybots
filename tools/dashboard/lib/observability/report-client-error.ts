// SPDX-License-Identifier: Apache-2.0
import { appPath } from "@/lib/front-door";
/**
 * Fire-and-forget beacon from a browser error boundary to /api/client-error (#474).
 *
 * `sendBeacon` first: a boundary often renders while the user is already navigating away or
 * reloading, and a fetch from an unloading document is cancelled, which is exactly the crash we
 * would most want recorded. `keepalive: true` on the fetch fallback is there for the same reason.
 *
 * Sends the error NAME and Next's digest, never the message. In production Next redacts a server
 * error's name and message before they reach the client anyway, so `digest` is usually the only
 * thing with any content; that is precisely why it is worth sending.
 *
 * Never throws. A reporter that can break the error page is worse than no reporter.
 */
export function reportClientError(
  error: { name?: string; digest?: string },
  boundary: "error" | "global-error",
): void {
  try {
    const body = JSON.stringify({
      error: error.name || "Error",
      digest: error.digest,
      // The pattern-ish path, not a query string: same rule as the server marker's `route`.
      route: typeof location !== "undefined" ? location.pathname : undefined,
      boundary,
    });
    const url = appPath("/api/client-error");
    if (typeof navigator !== "undefined" && typeof navigator.sendBeacon === "function") {
      navigator.sendBeacon(url, new Blob([body], { type: "application/json" }));
      return;
    }
    void fetch(url, {
      method: "POST",
      body,
      headers: { "content-type": "application/json" },
      keepalive: true,
    }).catch(() => {});
  } catch {
    // Reporting is best-effort by definition.
  }
}
