// SPDX-License-Identifier: Apache-2.0
"use client";

import { useEffect, useRef, useState } from "react";
import { triggerRun, pollForNewRun } from "@/app/(app)/accounts/actions";

const POLL_TRIES = 18;
const POLL_INTERVAL_MS = 10_000;

/** `starting` covers the request alone; `running` lasts until the new run shows up. */
export type RunNowState = "idle" | "starting" | "running" | "done";

export interface UseRunNow {
  runState: RunNowState;
  /** Why the run did not start, or null. */
  error: string | null;
  /** Something to know that is not a failure, such as a scan that is taking a while. */
  note: string | null;
  runNow: () => void;
}

/**
 * Run one agent now and watch for the new run. Shared by the agent page's button and the account
 * page's controls.
 *
 * Only the request itself is `starting`. Waiting for the scan is up to three minutes, and it used to
 * hold the same pending state as Pause beside it, so nobody could pause an agent while one ran.
 */
export function useRunNow(accountId: string, agentId: string): UseRunNow {
  const [runState, setRunState] = useState<RunNowState>("idle");
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  async function run() {
    setError(null);
    setNote(null);
    setRunState("starting");
    let started;
    try {
      started = await triggerRun(accountId, agentId);
    } catch {
      started = { ok: false as const, message: "Couldn't start the run. Reload the page and try again." };
    }
    if (!started.ok) {
      setError(started.message);
      setRunState("idle");
      return;
    }
    setRunState("running");
    for (let i = 0; i < POLL_TRIES; i++) {
      await new Promise((res) => setTimeout(res, POLL_INTERVAL_MS));
      if (!mounted.current) return;
      // One failed look says nothing about the scan, so it is left to the next one.
      const poll = await pollForNewRun(accountId, agentId, started.baselineKey).catch(() => null);
      if (poll?.newRun) {
        setRunState("done");
        return;
      }
    }
    setRunState("idle");
    setNote("The scan hasn't finished yet. Reload in a few minutes.");
  }

  return { runState, error, note, runNow: () => void run() };
}
