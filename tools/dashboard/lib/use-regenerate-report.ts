// SPDX-License-Identifier: Apache-2.0
"use client";

import { useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { requestReportRegenerate, pollReportRegenerate } from "@/app/(app)/reports/actions";
import { regenerateAndWait, regenerateOutcome } from "@/lib/regenerate-flow";

export type RegenerateState = "idle" | "running" | "done";

/** The Regenerate button's lifecycle, modeled on lib/use-run-now.ts. */
export function useRegenerateReport(accountId: string) {
  const router = useRouter();
  const [isPending, start] = useTransition();
  const [state, setState] = useState<RegenerateState>("idle");
  const [msg, setMsg] = useState<string | null>(null);

  function regenerate() {
    start(async () => {
      setMsg(null);
      const result = await regenerateAndWait(accountId, {
        request: requestReportRegenerate,
        poll: pollReportRegenerate,
        sleep: (ms) => new Promise((res) => setTimeout(res, ms)),
        onRunning: () => setState("running"),
      });
      const outcome = regenerateOutcome(result);
      setMsg(outcome.message);
      if (outcome.state) setState(outcome.state);
      // Re-renders the strip (and the report) from the archive, which shows this week as it now stands.
      if (outcome.refresh) router.refresh();
    });
  }

  return { isPending, state, msg, regenerate };
}
