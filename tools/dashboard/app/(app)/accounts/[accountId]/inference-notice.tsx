// SPDX-License-Identifier: Apache-2.0
"use client";

import { useState } from "react";
import { checkBedrockAccess } from "../actions";
import { BedrockAccessNotice } from "@/components/bedrock-access-notice";
import type { InferenceFinding } from "@/lib/fleet/inference-health";

/**
 * The passive finding, plus the one affordance that can turn it into a precise answer.
 *
 * The finding itself is free: it reads provenance already on the runs. The recheck is the active
 * probe, and it runs only because a human clicked it. A probe that comes back clean does NOT
 * delete the finding's history, so it says so rather than pretending the past runs were reviewed.
 */
export function InferenceNotice({
  accountId,
  finding,
  canRecheck,
}: {
  accountId: string;
  finding: InferenceFinding;
  canRecheck: boolean;
}) {
  const [busy, setBusy] = useState(false);
  const [rechecked, setRechecked] = useState<"ok" | "still" | null>(null);

  if (rechecked === "ok") {
    return (
      <p className="rounded-md border border-status-healthy/40 bg-status-healthy/10 p-4 text-sm">
        Bedrock accepts this account&apos;s credentials now. The next scan will be model-reviewed.
      </p>
    );
  }

  return (
    <div className="space-y-2">
      <BedrockAccessNotice cause={finding.cause} region={finding.region}>
        {canRecheck ? (
          <button
            type="button"
            disabled={busy}
            onClick={async () => {
              setBusy(true);
              const r = await checkBedrockAccess(accountId);
              setRechecked(r.cause === "ok" ? "ok" : "still");
              setBusy(false);
            }}
            className="rounded-sm border px-2 py-1 text-xs disabled:opacity-50"
          >
            {busy ? "Rechecking…" : "Recheck"}
          </button>
        ) : null}
      </BedrockAccessNotice>
      <p className="text-xs text-fg-muted">{finding.detail}</p>
      {rechecked === "still" ? (
        <p className="text-xs text-status-attention">Bedrock is still refusing the call.</p>
      ) : null}
    </div>
  );
}
