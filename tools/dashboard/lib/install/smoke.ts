// SPDX-License-Identifier: Apache-2.0
/**
 * The smoke check (customer-edition install package spec 4.6, Install step 1): GET the new version's
 * /app/api/health until it answers 200, for up to five minutes, because a new API deployment takes
 * up to minutes to reach every edge (C's spike findings 5 and 6). A redirect is never followed: the
 * health route answers directly, and a redirect to the sign-in page is not health.
 */
export const SMOKE_BUDGET_MS = 300_000;
export const SMOKE_INTERVAL_MS = 10_000;
export const SMOKE_REQUEST_TIMEOUT_MS = 10_000;

export type Healthy = { ok: true } | { ok: false; last: string };

export interface SmokeDeps {
  fetch(url: string, init: { signal: AbortSignal; redirect: "manual" }): Promise<{ status: number }>;
  sleep(ms: number): Promise<void>;
  now(): number;
}

/** Node's fetch reports every network failure as "fetch failed" and keeps the reason on e.cause. */
function causeOf(e: Error): string {
  const cause: unknown = e.cause;
  if (cause instanceof Error) {
    const code = (cause as Error & { code?: unknown }).code;
    return cause.message || (typeof code === "string" ? code : "");
  }
  return typeof cause === "string" ? cause : "";
}

export async function waitForHealthy(url: string, deps: SmokeDeps, budgetMs = SMOKE_BUDGET_MS): Promise<Healthy> {
  const deadline = deps.now() + budgetMs;
  let last = "no answer";
  for (;;) {
    try {
      const res = await deps.fetch(url, { signal: AbortSignal.timeout(SMOKE_REQUEST_TIMEOUT_MS), redirect: "manual" });
      if (res.status === 200) return { ok: true };
      last = `HTTP ${res.status}`;
    } catch (e) {
      const cause = e instanceof Error ? causeOf(e) : "";
      last = e instanceof Error ? `${e.name}: ${e.message}${cause ? ` (${cause})` : ""}` : "an error";
    }
    if (deps.now() + SMOKE_INTERVAL_MS > deadline) return { ok: false, last };
    await deps.sleep(SMOKE_INTERVAL_MS);
  }
}
