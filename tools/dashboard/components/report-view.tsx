// SPDX-License-Identifier: Apache-2.0
import Link from "next/link";
import { formatUsdMonthly } from "@/lib/format";
import { findingsHrefForIds } from "@/lib/brief-actions";
import type { ReportModel } from "@/lib/brief-compose";
import type { Severity } from "@/lib/schema/findings";
import type { AgentStatus } from "@/lib/pillars";
import "./report-print.css";

const SEV_CLASS: Record<Severity, string> = {
  critical: "text-status-risk bg-status-risk/15",
  high: "text-status-attention bg-status-attention/15",
  medium: "text-fg-muted bg-surface-2",
  low: "text-fg-muted bg-surface-2",
  info: "text-fg-muted bg-surface-2",
};

/** What a pillar card says when the model gave it no note. Built from counts the row already
 *  carries, so a card is never blank even if the model ignores the one-note-per-pillar rule or a
 *  brief cached before that rule existed is served. `status` is checked first: a failed run
 *  carries crit/high of 0 (they are meaningless in that state, not evidence of a clean pillar),
 *  and "none" means no agent has reported at all, not that the pillar is clear.
 *
 *  A pillar rolls up several agents, and STATUS_RANK (lib/pillars.ts) ranks "failed" above
 *  "attention", so one failed agent alongside a sibling that reported real high/critical
 *  findings still resolves the whole pillar to "failed". Reporting only "Scan did not complete."
 *  in that case would silently drop the sibling's real counts, so both are said together: the
 *  scan-did-not-complete wording still leads (a run failure is the more urgent fact), followed by
 *  the count clause when there is one to report.
 *
 *  A "healthy" pillar can still hold medium and low findings, an agent that did not run this week or a
 *  check AWS refused, so it says nothing is outstanding only of what was checked, and only when nothing
 *  at all was found. */
function pillarNote(p: ReportModel["pillars"][number]): string {
  if (p.note) return p.note;
  if (p.status === "none") return "No agent has reported yet.";
  const parts = [
    p.crit > 0 ? `${p.crit} critical` : null,
    p.high > 0 ? `${p.high} high` : null,
  ].filter(Boolean);
  const counts = parts.length > 0 ? `${parts.join(", ")} outstanding.` : null;
  if (p.status === "failed") {
    return counts ? `Scan did not complete. ${counts}` : "Scan did not complete.";
  }
  if (counts) return counts;
  const clear = p.lesser === 0 ? "Nothing outstanding" : "Nothing critical or high";
  return p.fullyChecked === false ? `${clear} in what was checked.` : `${clear}.`;
}

export function ReportView({
  model,
  accountName,
  backHref = "/reports",
}: {
  model: ReportModel;
  accountName: string;
  backHref?: string;
}) {
  const s = model.stats;
  return (
    <div className="report-root space-y-0 overflow-hidden rounded-2xl border border-line bg-surface">
      {/* Masthead */}
      <div className="report-section border-b border-line bg-linear-to-b from-accent/6 to-transparent p-6">
        <div className="flex items-start gap-3">
          <div>
            {/* Named for what it is. The sidebar, the brief's button and /reports all call this
                the Weekly Report, so this heading does too. */}
            <h1 className="text-xl font-bold tracking-tight text-fg">Weekly Report</h1>
            <p className="mt-1 text-xs text-fg-faint">
              {accountName} &middot; Generated {model.dateLine} &middot; findings from the
              last {model.windowDays} days
            </p>
          </div>
          <div className="no-print ml-auto flex items-center gap-2">
            <Link href={backHref} className="rounded-lg border border-line bg-surface-2 px-3 py-1.5 text-xs font-semibold text-fg-muted hover:text-fg">
              Back
            </Link>
          </div>
        </div>
        <div
          className={`mt-4 flex items-center gap-2 rounded-lg border px-3 py-2.5 text-sm ${
            model.posture.status === "risk" ? "border-status-risk/25 bg-status-risk/8" : "border-line bg-surface-2"
          }`}
        >
          <span className="font-semibold text-fg">{model.executive.verdict}</span>
        </div>
      </div>

      {/* Summary */}
      <section className="report-section border-b border-line p-6">
        <p className="mb-3 text-[0.65625rem] font-bold uppercase tracking-wider text-fg-faint">Summary</p>
        <div className="text-sm leading-relaxed text-fg-muted">
          {model.executive.paragraphs.join(" ")}
          {model.executive.complianceClause ? ` ${model.executive.complianceClause}` : null}
        </div>
        <div className="mt-4 flex flex-wrap gap-6">
          <Stat n={`${s.criticals}`} label="Critical" tone="risk" />
          <Stat n={`${s.highs}`} label="High" tone="attention" />
          {s.costUsd !== null && <Stat n={formatUsdMonthly(s.costUsd)} label="Savings" tone="accent" />}
          <Stat n={`${s.ranCount}/${s.totalAgents}`} label="Agents ran" tone="fg" />
          {typeof s.runCostUsd === "number" && (
            <Stat n={`$${s.runCostUsd.toFixed(2)}`} label="Run cost" tone="fg" />
          )}
          {/* The same bar the Overview's ring measures: in place over what was CHECKED, with
              notVerified and notChecked outside the denominator. Absent on a report composed
              before the field existed, and absent means unknown, so nothing renders rather than
              "0 of 0". */}
          {model.practices && (
            <Stat
              n={`${model.practices.inPlace} of ${
                model.practices.inPlace + model.practices.gaps + model.practices.accepted
              }`}
              label="Practices with no gaps"
              tone="fg"
            />
          )}
        </div>
      </section>

      {/* Posture by pillar */}
      <section className="report-section border-b border-line p-6">
        <p className="mb-3 text-[0.65625rem] font-bold uppercase tracking-wider text-fg-faint">Posture by pillar</p>
        <div className="grid grid-cols-2 gap-2 md:grid-cols-5">
          {model.pillars.map((p) => (
            <div key={p.pillarId} className="rounded-lg border border-line bg-surface-2/40 p-3">
              <div className="flex items-center gap-1.5 text-xs font-bold text-fg">
                <span className={`h-1.5 w-1.5 rounded-full ${dotClass(p.status)}`} />
                {p.label}
              </div>
              <p className="mt-1.5 text-[0.6875rem] leading-snug text-fg-muted">{pillarNote(p)}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Priorities */}
      <section className="report-section border-b border-line p-6">
        <p className="mb-3 text-[0.65625rem] font-bold uppercase tracking-wider text-fg-faint">What to do this week</p>
        <ol className="flex flex-col gap-3">
          {model.priorities.map((p) => (
            <li key={p.rank} className="flex gap-3 rounded-xl border border-line bg-surface-2/40 p-3">
              <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-md bg-accent/15 text-xs font-extrabold text-accent">
                {p.rank}
              </span>
              <div className="min-w-0">
                <div className="text-sm font-semibold text-fg">
                  {p.findingIds.length > 0 ? (
                    // Linked, matching the Overview's copy of these rows (spec section 4). A
                    // priority with nothing behind it stays plain text: a link to an empty scope
                    // lands on "no findings match" with no way to tell why.
                    <Link href={findingsHrefForIds(p.findingIds)} className="hover:underline">
                      {p.title}
                    </Link>
                  ) : (
                    p.title
                  )}
                </div>
                <div className="my-1.5 flex flex-wrap gap-1.5">
                  <span className={`rounded-sm px-1.5 py-0.5 text-[0.625rem] font-bold uppercase ${SEV_CLASS[p.severity]}`}>{p.severity}</span>
                  <span className="rounded-sm bg-surface-2 px-1.5 py-0.5 text-[0.625rem] font-semibold text-fg-muted">{p.agentId}</span>
                </div>
                <p className="text-xs leading-snug text-fg-muted">{p.rationale}</p>
                {p.resources.length > 0 && (
                  <details className="technical-only mt-1.5">
                    <summary className="cursor-pointer text-[0.6875rem] font-semibold text-fg-faint hover:text-fg-muted">
                      {p.resources.length} affected resource{p.resources.length === 1 ? "" : "s"}
                    </summary>
                    <p className="mt-1 wrap-break-word font-mono text-[0.6875rem] leading-relaxed text-fg-faint">
                      {p.resources.join(", ")}
                    </p>
                  </details>
                )}
              </div>
            </li>
          ))}
        </ol>
      </section>

      {/* Technical narrative (Technical only) */}
      {model.technical.paragraphs.length > 0 && (
        <section className="report-section technical-only border-b border-line p-6">
          <p className="mb-3 text-[0.65625rem] font-bold uppercase tracking-wider text-fg-faint">Technical narrative</p>
          <div className="space-y-2 text-sm leading-relaxed text-fg-muted">
            {model.technical.paragraphs.map((p, i) => (
              <p key={i}>{p}</p>
            ))}
          </div>
        </section>
      )}

      {/* Per-pillar detail (Technical only) */}
      <div className="technical-only">
        {model.pillarDetail.map((pd) => (
          <section key={pd.pillarId} className="report-section border-b border-line p-6">
            <p className="mb-3 text-[0.65625rem] font-bold uppercase tracking-wider text-fg-faint">{pd.label} detail</p>
            <table className="w-full border-collapse text-xs">
              <thead>
                <tr className="text-left text-[0.625rem] uppercase tracking-wide text-fg-faint">
                  <th className="border-b border-line px-2 py-1.5">Finding</th>
                  <th className="border-b border-line px-2 py-1.5">Sev</th>
                  <th className="border-b border-line px-2 py-1.5">Resource</th>
                  <th className="border-b border-line px-2 py-1.5">Agent</th>
                </tr>
              </thead>
              <tbody>
                {pd.findings.map((f) => (
                  <tr key={f.findingId}>
                    <td className="border-b border-line/50 px-2 py-1.5 text-fg-muted">{f.title}</td>
                    <td className="border-b border-line/50 px-2 py-1.5">
                      <span className={`rounded-sm px-1.5 py-0.5 text-[0.625rem] font-bold ${SEV_CLASS[f.severity]}`}>{f.severity}</span>
                    </td>
                    <td className="border-b border-line/50 px-2 py-1.5 font-mono text-fg-faint">{f.resources[0] ?? ""}</td>
                    <td className="border-b border-line/50 px-2 py-1.5 text-fg-muted">{f.agentId}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        ))}
      </div>

      <div className="p-4 text-[0.6875rem] text-fg-faint">
        Generated by OpsyBots. Narrative by Claude on Bedrock. All counts and dollar figures computed deterministically.
        {model.degraded && " Narrative was unavailable for this run; showing the mechanical summary."}
      </div>
    </div>
  );
}

function Stat({ n, label, tone }: { n: string; label: string; tone: "risk" | "attention" | "accent" | "fg" }) {
  const cls = { risk: "text-status-risk", attention: "text-status-attention", accent: "text-accent", fg: "text-fg" }[tone];
  return (
    <div>
      <div className={`text-xl font-bold tracking-tight ${cls}`}>{n}</div>
      <div className="text-[0.65625rem] uppercase tracking-wide text-fg-faint">{label}</div>
    </div>
  );
}

function dotClass(status: AgentStatus): string {
  return status === "risk" ? "bg-status-risk" : status === "attention" ? "bg-status-attention" : status === "failed" ? "bg-status-risk" : "bg-status-healthy";
}
