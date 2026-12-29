// SPDX-License-Identifier: Apache-2.0
import { UNVERIFIED_NOTE } from "@/lib/check-coverage";
import type { OperationalStatus } from "@/lib/fleet/health";

/** What the account page says about one agent: is it deployed, scheduled and reporting. Never
 *  findings severity. "Couldn't check everything" is what the Overview and Fleet call the same run. */
export const OPERATIONAL_STATUS: Record<OperationalStatus, { label: string; dot: string }> = {
  not_deployed: { label: "Not deployed", dot: "bg-status-idle" },
  unreadable: { label: "Findings unreadable", dot: "bg-status-attention" },
  paused: { label: "Paused", dot: "bg-status-attention" },
  pending: { label: "No runs yet", dot: "bg-status-idle" },
  failed: { label: "Last run failed", dot: "bg-status-risk" },
  partial: { label: UNVERIFIED_NOTE, dot: "bg-status-attention" },
  stale: { label: "Behind schedule", dot: "bg-status-attention" },
  ok: { label: "OK", dot: "bg-status-healthy" },
};
