// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { weekStartOf } from "@/lib/week";
import type { ReportModel } from "@/lib/brief-compose";
import { buildReportEmail } from "./report-email";
import { logOpsError, logOpsInfo, OPS_EVENTS } from "@/lib/observability/ops-event";
import { appUrl } from "@/lib/app-url";
import { reportOpenHref } from "./open-href";

const CHANNEL = "email";

export interface DeliverAccount {
  tenantId: string;
  accountId: string;
  /** The account's current label, which names it in the brief whatever the stored report says. */
  label: string;
}
export interface DeliverRecipient {
  userId: string;
  email: string;
  unsubscribeToken: string;
}

export interface DeliverDeps {
  now: Date;
  appBaseUrl: string;
  /** Whether a sender address is configured for this deployment. Absent means yes, so a caller
   *  that does not care (a test) need not say. False stands
   *  the whole email lane down for the pass: see deliverReports. */
  emailConfigured?(): boolean;
  listAccounts(): Promise<DeliverAccount[]>;
  getWeekSnapshot(tenantId: string, accountId: string, week: string): Promise<ReportModel | null>;
  hasDelivered(tenantId: string, accountId: string, week: string, channel: string): Promise<boolean>;
  listRecipients(tenantId: string, accountId: string): Promise<DeliverRecipient[]>;
  send(
    to: string,
    email: { subject: string; text: string; html: string },
    /** RFC 8058 List-Unsubscribe target: the POST endpoint, not the confirmation page (#188). */
    listUnsubscribeUrl: string,
  ): Promise<void>;
  recordDelivery(tenantId: string, accountId: string, week: string, channel: string, recipientCount: number): Promise<void>;
}

/** Deliver each active account's weekly brief once. Idempotent via the delivery ledger; skips
 *  degraded/missing/already-sent/no-recipient cases; isolates per-recipient send errors.
 *
 *  With no sender configured (a customer install launched with ReportSenderEmail empty, which sets
 *  no REPORT_FROM_EMAIL on the jobs function) the lane does nothing at all: reports go to Slack
 *  only, as that parameter's description says. It must stand down BEFORE the loop, because
 *  weekly_email defaults to true, so every recipient of every account with this week's brief would
 *  otherwise reach getReportSendDeps(), which throws, and since a failed send records nothing the
 *  same failures would repeat on every pass all week. One info line per pass says so; it names no
 *  account and no recipient. */
export async function deliverReports(deps: DeliverDeps): Promise<{ sent: number; skipped: number }> {
  if (deps.emailConfigured && !deps.emailConfigured()) {
    logOpsInfo(OPS_EVENTS.reportEmailDisabled, { reason: "no-sender-configured" });
    return { sent: 0, skipped: 0 };
  }
  const week = weekStartOf(deps.now);
  let sent = 0;
  let skipped = 0;
  const accounts = await deps.listAccounts();
  for (const a of accounts) {
    try {
      if (await deps.hasDelivered(a.tenantId, a.accountId, week, CHANNEL)) {
        skipped++;
        continue;
      }
      const snap = await deps.getWeekSnapshot(a.tenantId, a.accountId, week);
      if (!snap || snap.degraded) {
        skipped++;
        continue;
      }
      const recipients = await deps.listRecipients(a.tenantId, a.accountId);
      if (recipients.length === 0) {
        skipped++;
        continue;
      }
      const view = appUrl(reportOpenHref(a.accountId, week), deps.appBaseUrl);
      let delivered = 0;
      // The snapshot is the same for every recipient, so the redaction count is too. Captured
      // here and logged ONCE per account below, rather than once per recipient.
      let redactions = 0;
      for (const r of recipients) {
        try {
          // Two different URLs on purpose (#188). The in-body footer link points at the human
          // confirmation PAGE, which renders a form; the RFC 8058 header points at the POST
          // endpoint, because a one-click POST to the page would 405 and the mail client's native
          // Unsubscribe control would silently do nothing.
          // Destructured rather than handing the whole object to deps.send: buildReportEmail
          // also returns `redactions`, an internal counter that has no business reaching the
          // send call. Mirrors deliver-slack.ts, which does this deliberately for the same field.
          const { subject, text, html, redactions: count } = buildReportEmail(
            snap,
            { view, unsubscribe: appUrl(`/unsubscribe/${r.unsubscribeToken}`, deps.appBaseUrl) },
            a,
          );
          redactions = count;
          await deps.send(
            r.email,
            { subject, text, html },
            appUrl(`/api/unsubscribe/${r.unsubscribeToken}`, deps.appBaseUrl),
          );
          delivered++;
        } catch (e) {
          // The name alone: SES's message can repeat the address.
          const error = e instanceof Error ? e.name : "unknown";
          console.error(`[deliver] send failed (tenant=${a.tenantId} user=${r.userId}): ${error}`);
        }
      }
      if (delivered > 0) {
        if (redactions > 0) {
          logOpsInfo(OPS_EVENTS.reportDeliveryRedaction, { channel: CHANNEL, count: redactions });
        }
        await deps.recordDelivery(a.tenantId, a.accountId, week, CHANNEL, delivered);
        sent++;
      } else {
        skipped++; // all sends failed; leave unrecorded so the next sweep retries
        logOpsError(OPS_EVENTS.reportDeliveryFailure, {
          scope: "all-recipients",
          tenantId: a.tenantId,
          accountId: a.accountId,
        });
      }
    } catch (e) {
      console.error(`[deliver] account failed (tenant=${a.tenantId} account=${a.accountId})`, e);
      logOpsError(OPS_EVENTS.reportDeliveryFailure, {
        scope: "account",
        tenantId: a.tenantId,
        accountId: a.accountId,
        error: e instanceof Error ? e.name : "unknown",
      });
      skipped++;
    }
  }
  return { sent, skipped };
}

export const liveDeliverDeps: DeliverDeps = {
  now: new Date(),
  get appBaseUrl() {
    return process.env.APP_BASE_URL ?? "";
  },
  // The same variable getReportSendDeps requires, read per call so it follows the environment.
  emailConfigured: () => Boolean(process.env.REPORT_FROM_EMAIL),
  listAccounts: async () => {
    const rows = await (await import("@/lib/tenancy/accounts-repo")).getAccountsRepo().listForSweep();
    return rows
      .filter((r) => r.status === "active")
      .map((r) => ({ tenantId: r.tenantId, accountId: r.accountId, label: r.label }));
  },
  getWeekSnapshot: async (tenantId, accountId, week) =>
    (await import("./report-source")).liveGetWeekSnapshot(tenantId, accountId, week),
  hasDelivered: async (tenantId, accountId, week, channel) =>
    (await import("@/lib/tenancy/report-deliveries-repo")).getReportDeliveriesRepo().hasDelivered(tenantId, accountId, week, channel),
  listRecipients: async (tenantId, accountId) =>
    (await import("@/lib/tenancy/memberships-repo")).getMembershipsRepo().listMembersForAccount(tenantId, accountId),
  send: async (to, email, listUnsubscribeUrl) => {
    const mod = await import("./report-email");
    await mod.sendReportEmail(mod.getReportSendDeps(), { to, ...email, listUnsubscribeUrl });
  },
  recordDelivery: async (tenantId, accountId, week, channel, recipientCount) =>
    (await import("@/lib/tenancy/report-deliveries-repo")).getReportDeliveriesRepo().recordDelivery(tenantId, accountId, week, channel, recipientCount),
};
