// SPDX-License-Identifier: Apache-2.0
import type { RegeneratePoll, RegenerateResult } from "@/app/(app)/reports/actions";

/** 36 polls at 10 s: 6 minutes. A typical generation takes 1 to 2; a pathological one can run to
 *  the handler's 13-minute watchdog, which is why a timeout says "check back", not "failed". */
export const REGENERATE_POLL_TRIES = 36;
export const REGENERATE_POLL_INTERVAL_MS = 10_000;

export interface RegenerateFlowDeps {
  request(accountId: string): Promise<RegenerateResult>;
  poll(accountId: string, baseline: string | null): Promise<RegeneratePoll>;
  sleep(ms: number): Promise<void>;
  /** Called once the regeneration is known to be underway (started now, or already in flight). */
  onRunning(): void;
}

export type RegenerateFlowResult =
  | { kind: "done" }
  /** The run is over and wrote nothing: already current, refused, or failed (#656). */
  | { kind: "no_new_report" }
  | { kind: "timeout" }
  | { kind: "refused"; message: string };

/** Start or join a regeneration, then wait for its snapshot. Pure over its deps, so testable without React. */
export async function regenerateAndWait(
  accountId: string,
  deps: RegenerateFlowDeps,
  tries: number = REGENERATE_POLL_TRIES,
  intervalMs: number = REGENERATE_POLL_INTERVAL_MS,
): Promise<RegenerateFlowResult> {
  const r = await deps.request(accountId);
  if (!r.ok) return { kind: "refused", message: r.message };
  deps.onRunning();
  for (let i = 0; i < tries; i++) {
    await deps.sleep(intervalMs);
    const p = await deps.poll(accountId, r.baseline);
    // A snapshot that landed wins over a finished run: the run saves before it releases its lease.
    if (p.done) return { kind: "done" };
    if (p.finished) return { kind: "no_new_report" };
  }
  return { kind: "timeout" };
}

export interface RegenerateOutcome {
  /** The line under the button; null when the report itself is the answer. */
  message: string | null;
  /** The button's next state; null leaves it as it is. */
  state: "idle" | "done" | null;
  /** Re-render the page from the archive, so the status strip shows this week as it now stands. */
  refresh: boolean;
}

/** What the button does with each result. Pure, so the hook (lib/use-regenerate-report.ts)
 *  only applies it. */
export function regenerateOutcome(result: RegenerateFlowResult): RegenerateOutcome {
  switch (result.kind) {
    case "done":
      return { message: null, state: "done", refresh: true };
    case "no_new_report":
      return { message: "Finished without a new report.", state: "idle", refresh: true };
    case "timeout":
      return {
        message: "Still generating. Check back in a few minutes.",
        state: "idle",
        refresh: false,
      };
    case "refused":
      return { message: result.message, state: null, refresh: false };
  }
}
