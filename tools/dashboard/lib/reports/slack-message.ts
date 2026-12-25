// SPDX-License-Identifier: Apache-2.0
import { formatUsdMonthly } from "@/lib/format";
import type { ReportModel } from "@/lib/brief-compose";
import { accountDisplayName } from "@/lib/account-name";
import { redactPrioritiesForDelivery } from "./delivery-redaction";
import { removeLinks } from "./links";

/** Escape Slack mrkdwn control characters in a dynamic value. */
function esc(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

/** verbatim: Slack makes a link of nothing but the one this message writes itself. */
const section = (text: string) => ({ type: "section", text: { type: "mrkdwn", text, verbatim: true } });

function statsLine(s: ReportModel["stats"]): string {
  const parts = [`${s.criticals} critical`, `${s.highs} high`];
  if (s.costUsd !== null) parts.push(`${formatUsdMonthly(s.costUsd)} savings`);
  parts.push(`${s.ranCount}/${s.totalAgents} agents ran`);
  return parts.join(" · "); // middot separator, not an em dash
}

/**
 * The redaction runs INSIDE the builder rather than at a deps boundary, mirroring
 * enforceBriefContract living inside generateBriefNarrative: a future caller is covered by
 * construction, and there is no "did this call site remember to redact" question to answer.
 *
 * Slicing happens FIRST so the returned count describes exactly what the customer received,
 * which is what the ops marker is for.
 */
export function buildSlackMessage(
  model: ReportModel,
  viewUrl: string,
  account: { label: string; accountId: string },
): { text: string; blocks: unknown[]; redactions: number } {
  const name = (maxLength?: number) => accountDisplayName(account.label, account.accountId, maxLength);
  const prefix = "Weekly brief: ";
  const suffix = ` - ${removeLinks(model.dateLine)}`;
  const title = `${prefix}${name()}${suffix}`;
  // Slack rejects a header over 150 characters. A long label loses its end; the ID and date stay.
  const header = `${prefix}${name(150 - prefix.length - suffix.length)}${suffix}`;
  const stats = statsLine(model.stats);
  const verdict = removeLinks(model.executive.verdict);
  const { rows: top, redactions } = redactPrioritiesForDelivery(model.priorities.slice(0, 3));

  const blocks: unknown[] = [
    { type: "header", text: { type: "plain_text", text: header } },
    section(`*${esc(verdict)}*\n${esc(stats)}`),
  ];
  if (top.length) {
    const lines = top
      .map((p, i) => `${i + 1}. *${esc(removeLinks(p.title))}* (${esc(p.severity)})\n${esc(removeLinks(p.rationale))}`)
      .join("\n");
    const prioritiesText = `*Top priorities*\n${lines}`.slice(0, 2900);
    blocks.push(section(prioritiesText));
  }
  blocks.push(section(`<${esc(viewUrl)}|View the full report>`));

  const text = esc(`${title}\n${verdict}\n${stats}`);
  return { text, blocks, redactions };
}
