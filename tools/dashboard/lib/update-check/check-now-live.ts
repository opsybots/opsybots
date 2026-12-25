// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { logSystemError, OPS_EVENTS } from "@/lib/observability/ops-event";
import { getDb } from "@/lib/tenancy/db";
import { claimLease } from "@/lib/tenancy/job-lock";
import { CHECKS_OFF } from "@/lib/updates/copy";
import { CHECK_NOW_LEASE_KEY, CHECK_NOW_MIN_INTERVAL_MS } from "./cadence";
import { checkNow, type CheckNowResult } from "./check-now";
import { runUpdateCheckNow } from "./live";
import { updateChecksOn } from "./setting";

/**
 * Check now against the real database (check-in and updates spec, section 4.3): the lease is the
 * `update-check:now` marker for a minute, a key of its own so a click never moves the daily run, and the
 * run is `runUpdateCheckNow`, which refreshes the account versions too. Called from server actions only.
 *
 * A rejection (the database is not configured or not reachable) is logged by error NAME as
 * `update_check_failure` with `via: "check-now"`, the event and tag `runUpdateCheckNow` uses for a failed
 * account refresh, so one filter covers both, and the click is answered with a retry message.
 *
 * With checks turned off the page shows no button, so only an old tab or a crafted call gets here: it is
 * refused before the marker is claimed.
 */
export async function checkNowLive(): Promise<CheckNowResult> {
  if (!updateChecksOn()) return { ok: false, message: CHECKS_OFF };
  return checkNow({
    claim: async () => (await claimLease(getDb(), CHECK_NOW_LEASE_KEY, CHECK_NOW_MIN_INTERVAL_MS)) !== null,
    run: () => runUpdateCheckNow(),
    onError: (err) => {
      logSystemError(OPS_EVENTS.updateCheckFailure, err, { via: "check-now" });
    },
  });
}
