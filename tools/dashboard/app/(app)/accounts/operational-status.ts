// SPDX-License-Identifier: Apache-2.0
import type { OperationalStatus } from "@/lib/fleet/health";

/** Operational status → display label + dot color. Shared by the account-detail table and the
 *  Connected-accounts card so both surfaces read the same operational states (deploy / pause /
 *  run-status / staleness), never findings severity. */
export const OPERATIONAL_STATUS: Record<OperationalStatus, { label: string; dot: string }> = {
  not_deployed: { label: "not deployed", dot: "bg-slate-400" },
  unreadable: { label: "findings unreadable", dot: "bg-amber-500" },
  paused: { label: "paused", dot: "bg-amber-500" },
  pending: { label: "no runs yet", dot: "bg-slate-400" },
  failed: { label: "run failed", dot: "bg-red-500" },
  partial: { label: "partial", dot: "bg-amber-500" },
  stale: { label: "stale", dot: "bg-amber-500" },
  ok: { label: "ok", dot: "bg-emerald-500" },
};
