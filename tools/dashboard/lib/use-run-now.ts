// SPDX-License-Identifier: Apache-2.0
"use client";

import { useState, useTransition } from "react";
import { triggerRun, pollForNewRun } from "@/app/(app)/accounts/actions";

const POLL_TRIES = 18;
const POLL_INTERVAL_MS = 10_000;

export type RunNowState = "idle" | "running" | "done";

export interface UseRunNow {
  /** True while a transition started via `start` (or `runNow`) is pending. */
  isPending: boolean;
  /** Shared transition starter so callers can run sibling actions under the same pending state. */
  start: ReturnType<typeof useTransition>[1];
  /** Run-now lifecycle: idle → running → done (→ idle again if polling times out). */
  runState: RunNowState;
  /**
   * Which scan tier `runState` refers to, or null for a single-tier agent. A host rendering one
   * button per tier must gate its "Running…" label on this, or triggering the daily pass would
   * show the full pass as running too.
   */
  /** Last error / status message, or null. Shared with sibling actions via `setMsg`. */
  msg: string | null;
  setMsg: (m: string | null) => void;
  /**
   * Trigger a run for this account+agent and poll until the new run appears.
   *
   * NOTE the explicit parameter: pass this as `onClick={() => runNow(mode)}`, never
   * `onClick={runNow}`. React hands the click handler a MouseEvent, which would arrive here as
   * `mode` and be rejected by the action as an unknown scan mode. TypeScript rejects the bare
   * form, which is why the parameter is typed rather than loosely accepted.
   */
  runNow: () => void;
}

/**
 * Shared run-now machinery for the agent-landing button and the account-hub controls.
 * Owns the run lifecycle state plus the transition, so a host with sibling controls
 * (pause/cadence) can reuse the same `start`/`msg`/`isPending`.
 */
export function useRunNow(accountId: string, agentId: string): UseRunNow {
  const [isPending, start] = useTransition();
  const [runState, setRunState] = useState<RunNowState>("idle");
  const [msg, setMsg] = useState<string | null>(null);

  function runNow() {
    start(async () => {
      setMsg(null);
      const r = await triggerRun(accountId, agentId);
      if (!r.ok) {
        setMsg(r.message);
        return;
      }
      setRunState("running");
      for (let i = 0; i < POLL_TRIES; i++) {
        await new Promise((res) => setTimeout(res, POLL_INTERVAL_MS));
        const poll = await pollForNewRun(accountId, agentId, r.baselineKey);
        if (poll.newRun) {
          setRunState("done");
          return;
        }
      }
      setRunState("idle");
      setMsg("Still running. Refresh later.");
    });
  }

  return { isPending, start, runState, msg, setMsg, runNow };
}
