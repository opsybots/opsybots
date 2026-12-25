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

function Card({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="space-y-3 rounded-2xl border border-line bg-surface p-5">
      <h3 className="text-sm font-bold tracking-tight text-fg">{title}</h3>
      {children}
    </section>
  );
}

function ManageLink({ href, children }: { href: string; children: React.ReactNode }) {
  return (
    <Link href={href} className="inline-flex items-center gap-1 text-xs font-semibold text-accent hover:underline">
      {children} <span aria-hidden>-&gt;</span>
    </Link>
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
        <div className="space-y-4">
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
    <div className="space-y-4">
      <h2 className="text-sm font-bold tracking-tight text-fg">Schedules</h2>

      <Card title="Agent runs">
        {view.agentsAvailable ? (
          <ul className="divide-y divide-line">
            {view.agents.map((a) => (
              <li key={a.name} className="flex items-center justify-between py-2 text-sm">
                <span className="font-medium text-fg">{a.name}</span>
                <span className="text-fg-muted">{a.cadence}</span>
                <span className="w-20 text-right text-xs text-fg-faint">{a.lastRun}</span>
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-sm text-fg-muted">
            {view.accountId
              ? "This account is currently unreachable."
              : "Connect an account to see live agent schedules."}
          </p>
        )}
        {view.accountId ? (
          <ManageLink href={`/accounts/${view.accountId}`}>Manage agent schedules</ManageLink>
        ) : (
          <ManageLink href="/accounts">Connect an account</ManageLink>
        )}
      </Card>

      <Card title="Weekly report">
        <p className="text-sm text-fg-muted">Your weekly brief is generated {view.report.cadence}.</p>
        <ManageLink href="/reports">View reports</ManageLink>
      </Card>

      <Card title="Delivery">
        <p className="text-sm text-fg-muted">
          Email: <span className="font-medium text-fg">{EMAIL_STATUS[view.delivery.email]}</span>
        </p>
        {view.delivery.slack !== "hidden" ? (
          <p className="text-sm text-fg-muted">
            Slack:{" "}
            <span className="font-medium text-fg">
              {view.delivery.slack.length > 0 ? view.delivery.slack.join(", ") : "This account isn't posting to Slack"}
            </span>
          </p>
        ) : null}
        <ManageLink href="/settings/notifications">Manage delivery</ManageLink>
      </Card>
    </div>
  );
}
