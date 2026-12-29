// SPDX-License-Identifier: Apache-2.0
import { resolveTenant } from "@/lib/tenancy/current-tenant";
import { getMembershipsRepo } from "@/lib/tenancy/memberships-repo";
import { getAccountsRepo } from "@/lib/tenancy/accounts-repo";
import { getSlackChannelsRepo } from "@/lib/tenancy/slack-channels-repo";
import { buildSlackView } from "@/lib/slack/channels-view";
import { reportEmailConfigured } from "@/lib/reports/email-configured";
import { DASHBOARD_SETTING_LABELS } from "@/lib/updates/dashboard-stack";
import { WeeklyEmailToggle } from "./toggle";
import { SlackSection } from "./slack-section";

export const dynamic = "force-dynamic";

export default async function NotificationsPage() {
  const { userId, tenantId, role } = await resolveTenant();
  const enabled = await getMembershipsRepo().getWeeklyEmail(userId, tenantId);
  const slack = role === "admin" ? await slackView(tenantId) : null;
  return (
    <div className="space-y-6">
      <header className="space-y-1 border-b border-line pb-5">
        <h2 className="text-base font-semibold text-fg">Notifications</h2>
        <p className="max-w-prose text-sm text-fg-muted">Choose which emails you receive from OpsyBots.</p>
      </header>
      {/* An install sends report email through SES in its own AWS account, which a new account
          cannot do until SES is set up there; Slack needs nothing. */}
      <div className="space-y-2">
        <WeeklyEmailToggle initial={enabled} />
        {reportEmailConfigured() ? null : (
          <p className="max-w-prose text-sm text-fg">
            Email is not set up on this install, so nobody gets the weekly report by email. To set
            it up, an admin updates the dashboard stack with the address to send from in{" "}
            <span className="font-medium">{DASHBOARD_SETTING_LABELS.ReportSenderEmail}</span>.
          </p>
        )}
        <p className="max-w-prose text-xs text-fg-muted">
          Email delivery goes through Amazon SES in this AWS account, so SES needs to be set up
          there first: a verified sender identity, and production access to reach recipients
          SES has not verified. Slack delivery works immediately.
        </p>
      </div>
      {slack ? <SlackSection view={slack} /> : null}
    </div>
  );
}

/** Admins only, so every account is listed whatever the viewer's own scope. */
async function slackView(tenantId: string) {
  const [accounts, channels] = await Promise.all([
    getAccountsRepo().listSummariesForTenant(tenantId, { kind: "all" }),
    getSlackChannelsRepo().list(tenantId),
  ]);
  return buildSlackView(accounts, channels);
}
