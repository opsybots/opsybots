// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { SendEmailCommand } from "@aws-sdk/client-sesv2";
import { getSesClient } from "@/lib/email/ses";
import { formatUsdMonthly } from "@/lib/format";
import type { ReportModel } from "@/lib/brief-compose";
import { accountDisplayName } from "@/lib/account-name";
import { escapeHtml } from "@/lib/email/escape";
import { renderEmail, emailButton, EMAIL_BRAND, EMAIL_FONT } from "@/lib/email/layout";
import type { Severity } from "@/lib/schema/findings";
import { redactPrioritiesForDelivery } from "./delivery-redaction";
import { sanitizeForSubject } from "@/lib/email/subject";
import { removeLinks } from "./links";

export interface ReportEmailUrls {
  view: string;
  unsubscribe: string;
}

function statsLine(s: ReportModel["stats"]): string {
  const parts = [`${s.criticals} critical`, `${s.highs} high`];
  if (s.costUsd !== null) parts.push(`${formatUsdMonthly(s.costUsd)} savings`);
  parts.push(`${s.ranCount}/${s.totalAgents} agents ran`);
  return parts.join(" · ");
}

/** Each severity's text colour, over 4.5:1 on white. Medium/low/info never reach the top-3
 *  priorities in practice, but the map is total so a future severity cannot crash the email. */
const SEV_TEXT: Record<Severity, string> = {
  critical: "#991b1b",
  high: "#9a3412",
  medium: "#92400e",
  low: "#3f6212",
  info: "#334155",
};

const SEV_LABEL: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

function stat(value: string, label: string, color: string): string {
  return (
    `<span style="display:inline-block;white-space:nowrap;margin:0 22px 6px 0">` +
    `<span style="font:700 22px/1.2 ${EMAIL_FONT};color:${color}">${escapeHtml(value)}</span> ` +
    `<span style="font:400 14px/1.2 ${EMAIL_FONT};color:${EMAIL_BRAND.muted}">${label}</span>` +
    `</span>`
  );
}

/** The figures, in one row that wraps between figures on a phone. Savings is left out when costUsd
 *  is null: formatUsdMonthly(null) returns an em dash, which both looks wrong and trips the
 *  no-em-dash guard. */
function statRow(s: ReportModel["stats"]): string {
  const figures = [
    stat(String(s.criticals), "critical", EMAIL_BRAND.critical),
    stat(String(s.highs), "high", EMAIL_BRAND.high),
  ];
  if (s.costUsd !== null) {
    figures.push(stat(formatUsdMonthly(s.costUsd).replace("/mo", ""), "savings/mo", EMAIL_BRAND.tealText));
  }
  figures.push(stat(`${s.ranCount} of ${s.totalAgents}`, "agents ran", EMAIL_BRAND.heading));
  return `<div style="margin:0 0 22px">${figures.join(" ")}</div>`;
}

function priorityRow(p: ReportModel["priorities"][number], n: number): string {
  const line = `border-top:1px solid ${EMAIL_BRAND.border};padding:16px 0`;
  return (
    `<tr><td valign="top" width="30" style="${line};font:600 16px/1.4 ${EMAIL_FONT};color:${EMAIL_BRAND.muted}">${n}</td>` +
    `<td valign="top" style="${line}">` +
    `<div style="font:600 16px/1.4 ${EMAIL_FONT};color:${EMAIL_BRAND.heading}">${escapeHtml(p.title)}</div>` +
    `<div style="font:400 15px/1.55 ${EMAIL_FONT};color:${EMAIL_BRAND.prose};margin-top:4px">` +
    `<span style="font-weight:600;color:${SEV_TEXT[p.severity]}">${SEV_LABEL[p.severity]}.</span> ${escapeHtml(p.rationale)}</div>` +
    `</td></tr>`
  );
}

/**
 * Redaction runs INSIDE the builder for the same reason it does in slack-message.ts: a future
 * caller is covered by construction. Slicing first keeps the returned count equal to what the
 * recipient actually received. Both bodies are covered, because the text part is delivered
 * alongside the HTML one and is just as readable.
 */
export function buildReportEmail(
  model: ReportModel,
  urls: ReportEmailUrls,
  account: { label: string; accountId: string },
): { subject: string; text: string; html: string; redactions: number } {
  const accountName = accountDisplayName(account.label, account.accountId);
  // accountName carries connected_accounts.label, set by any workspace admin and validated only by
  // ConnectionName. accountDisplayName already drops its line breaks; the subject does not rely on
  // that. See lib/email/subject.ts.
  const dateLine = sanitizeForSubject(removeLinks(model.dateLine));
  const subject = `Weekly brief: ${sanitizeForSubject(accountName)} - ${dateLine}`;
  const stats = statsLine(model.stats);
  const redacted = redactPrioritiesForDelivery(model.priorities.slice(0, 3));
  const { redactions } = redacted;
  const top = redacted.rows.map((p) => ({ ...p, title: removeLinks(p.title), rationale: removeLinks(p.rationale) }));
  const verdict = removeLinks(model.executive.verdict);
  const paragraphs = model.executive.paragraphs.map(removeLinks);

  const text = [
    `${accountName} - ${dateLine}`,
    "",
    verdict,
    "",
    ...paragraphs,
    "",
    stats,
    ...(top.length ? ["", "What to do first:", ...top.map((p, i) => `${i + 1}. ${p.title} (${p.severity})\n   ${p.rationale}`)] : []),
    "",
    `View the full report: ${urls.view}`,
    "",
    `Unsubscribe from weekly emails: ${urls.unsubscribe}`,
  ].join("\n");

  // The verdict is the headline: it is the week's news. The account is named right under it, and in
  // the subject.
  const body =
    `<h1 style="margin:0 0 8px;font-size:24px;line-height:1.3;font-weight:700;letter-spacing:-.3px">${escapeHtml(verdict)}</h1>` +
    `<p style="margin:0 0 20px;font-size:14px;line-height:1.5;color:${EMAIL_BRAND.muted}">${escapeHtml(accountName)}</p>` +
    paragraphs
      .map((p) => `<p style="margin:0 0 16px;font-size:16px;line-height:1.6;color:${EMAIL_BRAND.prose}">${escapeHtml(p)}</p>`)
      .join("") +
    `<div style="height:6px;line-height:6px">&nbsp;</div>` +
    statRow(model.stats) +
    (top.length
      ? `<h2 style="margin:0 0 12px;font-size:17px;line-height:1.3;font-weight:700">What to do first</h2>` +
        `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 22px">` +
        top.map((p, i) => priorityRow(p, i + 1)).join("") +
        `</table>`
      : "") +
    emailButton({ href: escapeHtml(urls.view), label: "View the full report" });

  const footer =
    `You get this weekly brief for ${escapeHtml(accountName)}. ` +
    `<a href="${escapeHtml(urls.unsubscribe)}" style="color:${EMAIL_BRAND.tealText}">Unsubscribe</a>`;

  const html = renderEmail({
    preheader: escapeHtml(paragraphs[0] ?? verdict),
    badge: escapeHtml(dateLine),
    body,
    footer,
  });

  return { subject, text, html, redactions };
}

export interface ReportSendDeps {
  send: (cmd: SendEmailCommand) => Promise<unknown>;
  from: string;
}

/** App-wired sender. The From address is REPORT_FROM_EMAIL, which the install template sets from
 *  its ReportSenderEmail parameter (a verified SES identity in the customer's account). */
export function getReportSendDeps(): ReportSendDeps {
  const from = process.env.REPORT_FROM_EMAIL;
  if (!from) throw new Error("REPORT_FROM_EMAIL is required");
  return { send: (cmd) => getSesClient().send(cmd), from };
}

export async function sendReportEmail(
  deps: ReportSendDeps,
  msg: {
    to: string;
    subject: string;
    text: string;
    html: string;
    /** The POST endpoint (/api/unsubscribe/<token>), NOT the confirmation page: a one-click POST
     *  to the page would 405 and the client's control would silently do nothing. */
    listUnsubscribeUrl: string;
  },
): Promise<void> {
  await deps.send(
    new SendEmailCommand({
      FromEmailAddress: deps.from,
      Destination: { ToAddresses: [msg.to] },
      Content: {
        Simple: {
          Subject: { Data: msg.subject },
          Body: { Text: { Data: msg.text }, Html: { Data: msg.html } },
          // RFC 8058 one-click unsubscribe (#188), so Gmail and Outlook render a native
          // Unsubscribe control instead of leaving the recipient to hunt for the footer link.
          // Both headers are required: without List-Unsubscribe-Post a client shows a plain link
          // and never POSTs. The angle brackets around the URL are RFC 2369, and some clients
          // ignore a bare URL without them.
          //
          // This needs no Raw MIME message: the SES v2 SDK carries Headers on the SIMPLE content
          // path (`Message.Headers`), which is why the fast-follow was cheaper than #188 assumed.
          Headers: [
            { Name: "List-Unsubscribe", Value: `<${msg.listUnsubscribeUrl}>` },
            { Name: "List-Unsubscribe-Post", Value: "List-Unsubscribe=One-Click" },
          ],
        },
      },
    }),
  );
}
