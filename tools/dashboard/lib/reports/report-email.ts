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

/** Severity to its rule colour and chip colours. Medium/low/info never reach the top-3
 *  priorities in practice, but the map is total so a future severity cannot crash the email. */
const SEV_STYLE: Record<Severity, { rule: string; chipBg: string; chipFg: string }> = {
  critical: { rule: EMAIL_BRAND.critical, chipBg: "#fee2e2", chipFg: "#991b1b" },
  high: { rule: EMAIL_BRAND.high, chipBg: "#ffedd5", chipFg: "#9a3412" },
  medium: { rule: "#d97706", chipBg: "#fef3c7", chipFg: "#92400e" },
  low: { rule: "#65a30d", chipBg: "#ecfccb", chipFg: "#3f6212" },
  info: { rule: "#64748b", chipBg: "#f1f5f9", chipFg: "#334155" },
};

function statCell(value: string, label: string, color: string, width: string, first: boolean): string {
  const border = first ? "" : `border-left:1px solid ${EMAIL_BRAND.border};`;
  return (
    `<td width="${width}" align="center" style="${border}padding:14px 6px;font-family:${EMAIL_FONT}">` +
    `<div style="font:700 20px/1 ${EMAIL_FONT};color:${color}">${escapeHtml(value)}</div>` +
    `<div style="font:600 11px/1.4 ${EMAIL_FONT};color:${EMAIL_BRAND.muted};text-transform:uppercase;letter-spacing:.5px;margin-top:5px">${label}</div>` +
    `</td>`
  );
}

/** The stat strip. The savings cell is omitted when costUsd is null: formatUsdMonthly(null)
 *  returns an em dash, which both looks wrong and trips the no-em-dash guard. Cell width is
 *  derived from the actual cell count (built first, rendered once the count is known) so 3
 *  cells render at 33% and 4 at 25%, instead of a hardcoded 25% leaving dead space when the
 *  savings cell is omitted. */
function statStrip(s: ReportModel["stats"]): string {
  const items: Array<{ value: string; label: string; color: string }> = [
    { value: String(s.criticals), label: "Critical", color: EMAIL_BRAND.critical },
    { value: String(s.highs), label: "High", color: EMAIL_BRAND.high },
  ];
  if (s.costUsd !== null) {
    items.push({
      value: formatUsdMonthly(s.costUsd).replace("/mo", ""),
      label: "Savings/mo",
      color: EMAIL_BRAND.tealText,
    });
  }
  items.push({ value: `${s.ranCount}/${s.totalAgents}`, label: "Agents ran", color: EMAIL_BRAND.heading });

  const width = `${Math.round(100 / items.length)}%`;
  const cells = items.map((item, i) => statCell(item.value, item.label, item.color, width, i === 0));

  return (
    `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="border:1px solid ${EMAIL_BRAND.border};border-radius:10px;background:${EMAIL_BRAND.footerBg}">` +
    `<tr>${cells.join("")}</tr></table>`
  );
}

function priorityCard(p: ReportModel["priorities"][number], last: boolean): string {
  const st = SEV_STYLE[p.severity];
  const gap = last ? "22px" : "10px";
  return (
    `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin-bottom:${gap}">` +
    `<tr><td style="border-left:3px solid ${st.rule};background:${EMAIL_BRAND.footerBg};border-radius:0 8px 8px 0;padding:12px 14px">` +
    `<span style="display:inline-block;background:${st.chipBg};color:${st.chipFg};font:700 10px/1 ${EMAIL_FONT};letter-spacing:.6px;text-transform:uppercase;padding:4px 7px;border-radius:4px">${escapeHtml(p.severity)}</span>` +
    `<div style="font:600 15px/1.45 ${EMAIL_FONT};color:${EMAIL_BRAND.heading};margin:8px 0 4px">${escapeHtml(p.title)}</div>` +
    `<div style="font:400 13px/1.6 ${EMAIL_FONT};color:${EMAIL_BRAND.muted}">${escapeHtml(p.rationale)}</div>` +
    `</td></tr></table>`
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
    ...(top.length ? ["", "Top priorities:", ...top.map((p, i) => `${i + 1}. ${p.title} (${p.severity})\n   ${p.rationale}`)] : []),
    "",
    `View the full report: ${urls.view}`,
    "",
    `Unsubscribe from weekly emails: ${urls.unsubscribe}`,
  ].join("\n");

  const body =
    `<div style="font:600 12px/1 ${EMAIL_FONT};color:${EMAIL_BRAND.muted};letter-spacing:.6px;text-transform:uppercase">${escapeHtml(dateLine)}</div>` +
    `<h1 style="margin:8px 0 18px;font-size:22px;line-height:1.3;font-weight:700;letter-spacing:-.3px">${escapeHtml(accountName)}</h1>` +
    `<p style="margin:0 0 16px;font-size:16px;line-height:1.5;font-weight:600;color:${EMAIL_BRAND.heading}">${escapeHtml(verdict)}</p>` +
    paragraphs
      .map((p) => `<p style="margin:0 0 14px;font-size:15px;line-height:1.65;color:${EMAIL_BRAND.prose}">${escapeHtml(p)}</p>`)
      .join("") +
    `<div style="height:8px"></div>` +
    statStrip(model.stats) +
    (top.length
      ? `<div style="font:700 13px/1 ${EMAIL_FONT};color:${EMAIL_BRAND.heading};letter-spacing:.4px;text-transform:uppercase;padding:22px 0 12px">Top priorities</div>` +
        top.map((p, i) => priorityCard(p, i === top.length - 1)).join("")
      : `<div style="height:22px"></div>`) +
    emailButton({ href: escapeHtml(urls.view), label: "View the full report" });

  const footer =
    `You're receiving the weekly brief for ${escapeHtml(accountName)}. ` +
    `<a href="${escapeHtml(urls.unsubscribe)}" style="color:${EMAIL_BRAND.tealText}">Unsubscribe</a>.`;

  const html = renderEmail({
    preheader: escapeHtml(verdict),
    badge: "Weekly brief",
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
