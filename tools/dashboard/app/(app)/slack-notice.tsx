// SPDX-License-Identifier: Apache-2.0
import "server-only";
import Link from "next/link";
import { CAPABILITIES, hasRole } from "@/lib/auth/rbac";
import { logOpsInfo, OPS_EVENTS } from "@/lib/observability/ops-event";
import { coversAny } from "@/lib/reports/slack-plan";
import { getAccountsRepo } from "@/lib/tenancy/accounts-repo";
import { resolveTenant } from "@/lib/tenancy/current-tenant";
import { getSlackChannelsRepo, type SlackChannel } from "@/lib/tenancy/slack-channels-repo";

/** How long a channel fails before the Overview says so: one that fails once and recovers on the
 *  next pass should not alarm anyone. */
const FAILING_FOR_MS = 60 * 60_000;

function failingForAnHour(channels: SlackChannel[], now: Date): SlackChannel[] {
  return channels.filter(
    (c) => c.failingSince && now.getTime() - c.failingSince.getTime() >= FAILING_FOR_MS,
  );
}

/** A channel that covers no active account is "Not posting" in Settings, so it is not broken here. */
function broken(channels: SlackChannel[], activeAccountIds: string[], now: Date): SlackChannel[] {
  return failingForAnHour(channels, now).filter((c) => coversAny(c, activeAccountIds));
}

function sentence([first, ...rest]: SlackChannel[]): string | null {
  if (!first) return null;
  return rest.length === 0
    ? `The Slack channel "${first.name}" isn't working.`
    : `${rest.length + 1} Slack channels aren't working.`;
}

export function slackNoticeText(
  channels: SlackChannel[],
  activeAccountIds: string[],
  now: Date,
): string | null {
  return sentence(broken(channels, activeAccountIds, now));
}

/**
 * The Overview's line for a Slack channel that has stopped working, so an admin who never opens
 * Settings, Notifications still hears of it. Admins only, because only they can fix it.
 *
 * Never throws into the page: a failed read renders nothing and logs the error name only.
 */
export async function SlackNotice() {
  const now = new Date();
  let channels: SlackChannel[];
  let activeAccountIds: string[];
  try {
    if (!(await hasRole(CAPABILITIES.administer))) return null;
    const { tenantId } = await resolveTenant();
    channels = await getSlackChannelsRepo().list(tenantId);
    // The accounts are read only when some channel could be named, so the usual page makes no
    // account read.
    if (failingForAnHour(channels, now).length === 0) return null;
    // Admins only, so every account is listed whatever the viewer's own scope.
    const accounts = await getAccountsRepo().listSummariesForTenant(tenantId, { kind: "all" });
    activeAccountIds = accounts.filter((a) => a.status === "active").map((a) => a.accountId);
  } catch (err) {
    logOpsInfo(OPS_EVENTS.slackNoticeFailed, {
      where: "overview",
      error: err instanceof Error ? err.name : "unknown",
    });
    return null;
  }

  const down = broken(channels, activeAccountIds, now);
  const text = sentence(down);
  if (text === null) return null;
  return (
    // The margin is its own, so a page with nothing to say has no gap.
    <div className="mb-5 break-words rounded-2xl border border-status-attention/30 bg-status-attention/10 px-5 py-3 text-sm text-fg">
      {text}{" "}
      <Link href="/settings/notifications" className="font-semibold underline underline-offset-2">
        {down.length > 1 ? "Check them in Settings" : "Check it in Settings"}
      </Link>
    </div>
  );
}
