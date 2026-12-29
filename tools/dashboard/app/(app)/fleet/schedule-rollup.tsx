// SPDX-License-Identifier: Apache-2.0
import Link from "next/link";
import { resolveTenant } from "@/lib/tenancy/current-tenant";
import { currentTenantAccount, getAccountHealth } from "@/lib/fleet/account-health";
import { getMembershipsRepo } from "@/lib/tenancy/memberships-repo";
import { getSlackChannelsRepo } from "@/lib/tenancy/slack-channels-repo";
import { buildScheduleView, slackChannelNames, type ScheduleView } from "@/lib/schedule-hub";
import { reportEmailConfigured } from "@/lib/reports/email-configured";
import { ErrorBanner } from "@/components/error-banner";
import { AwsAccessError } from "@/lib/aws/errors";

const EMAIL_STATUS: Record<ScheduleView["delivery"]["email"], string> = {
  subscribed: "You are subscribed",
  unsubscribed: "Not subscribed",
  not_set_up: "Not set up on this install",
};

/** One line of the section: what it is, its state, and where to change it. */
function Row({
  title,
  href,
  action,
  children,
}: {
  title: string;
  href: string;
  action: string;
  children: React.ReactNode;
}) {
  return (
    <section className="grid gap-x-6 gap-y-1.5 px-5 py-4 sm:grid-cols-[9rem_1fr_auto]">
      <h3 className="text-sm font-semibold text-fg">{title}</h3>
      <div className="min-w-0 space-y-1 text-sm text-fg-muted">{children}</div>
      <Link href={href} className="justify-self-start text-sm font-medium text-accent-text hover:underline">
        {action} <span aria-hidden>→</span>
      </Link>
    </section>
  );
}

/** Reads the control plane and AWS describes, so it fails where the agent grid above it does not.
 *  It owns its error rendering for that reason: a tenant whose ExternalId cannot be decrypted
 *  still gets the whole grid, and loses only this section.
 *
 *  `currentTenantAccount`/`getAccountHealth` are `cache()`-memoized per request and shared with the
 *  agent grid's own cadence lookup above, so the two sections' independent needs for "this
 *  tenant's account health" cost one control-plane read + AWS discovery fan-out between them,
 *  not two. */
export async function FleetScheduleRollup() {
  const { userId, tenantId, role } = await resolveTenant();

  let account;
  let emailSubscribed;
  let slackChannels;
  let health;
  try {
    [account, emailSubscribed, slackChannels] = await Promise.all([
      currentTenantAccount(),
      getMembershipsRepo().getWeeklyEmail(userId, tenantId),
      role === "admin" ? getSlackChannelsRepo().list(tenantId) : Promise.resolve([]),
    ]);
    health = account ? (await getAccountHealth(account)).rows : null;
  } catch (err) {
    if (err instanceof AwsAccessError) {
      // The heading stays visible on the error path so a reader can tell this section, not the
      // whole page, failed to load: ErrorBanner's platform-origin copy says "could not finish
      // loading this page", which reads as the whole page only if nothing here names the section.
      return (
        <div className="space-y-3">
          <h2 className="text-sm font-bold tracking-tight text-fg">Schedules</h2>
          <ErrorBanner resource={err.resource} code={err.code} message={err.message} origin={err.origin} />
        </div>
      );
    }
    throw err;
  }

  const view: ScheduleView = buildScheduleView({
    health,
    accountId: account?.accountId ?? null,
    emailConfigured: reportEmailConfigured(),
    emailSubscribed,
    slackChannels: account ? slackChannelNames(slackChannels, account.accountId) : [],
    isAdmin: role === "admin",
  });

  return (
    <div className="space-y-3">
      <h2 className="text-sm font-bold tracking-tight text-fg">Schedules</h2>

      <div className="divide-y divide-line rounded-2xl border border-line bg-surface shadow-xs">
        <Row
          title="Agent runs"
          href={view.accountId ? `/accounts/${view.accountId}` : "/accounts"}
          action={view.accountId ? "Manage agent schedules" : "Connect an account"}
        >
          {view.agentsAvailable ? (
            view.agentLines.map((line) => <p key={line}>{line}</p>)
          ) : (
            <p>
              {view.accountId
                ? "This account is currently unreachable."
                : "Connect an account to see live agent schedules."}
            </p>
          )}
        </Row>

        <Row title="Weekly report" href="/reports" action="View reports">
          <p>Your weekly brief is generated {view.report.cadence}.</p>
        </Row>

        <Row title="Delivery" href="/settings/notifications" action="Manage delivery">
          <p>
            Email: <span className="font-medium text-fg">{EMAIL_STATUS[view.delivery.email]}</span>
          </p>
          {view.delivery.slack !== "hidden" ? (
            <p>
              Slack:{" "}
              <span className="font-medium text-fg">
                {view.delivery.slack.length > 0 ? view.delivery.slack.join(", ") : "This account isn't posting to Slack"}
              </span>
            </p>
          ) : null}
        </Row>
      </div>
    </div>
  );
}
