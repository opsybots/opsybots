// SPDX-License-Identifier: Apache-2.0
import type { ReactNode } from "react";
import type { FootprintView, FootprintGroup, FootprintResourceRow } from "@/lib/footprint/view";
import type { CostModel, CostBasis } from "@/lib/footprint/cost";

const CARD = "overflow-x-auto rounded-xl border border-line bg-surface shadow-xs";
const THEAD = "border-b border-line-subtle bg-surface-2 text-left text-xs font-medium text-fg-muted";

/** Pluralised because a stack with one agent enabled declares exactly one. */
export function STACK_ACTIONS_BLURB(n: number): string {
  return `Your stack also declares ${n} one-time action${n === 1 ? "" : "s"}. They run when the stack is created or deleted and leave no lasting resource behind, so you will not find them in your console.`;
}

/**
 * The page's only verdict. Absent on a healthy account, which is the point: it used to cost 63
 * rows of "Cannot confirm" to say nothing was wrong.
 */
export function ExceptionNotice({ view }: { view: FootprintView }) {
  if (!view.exception) return null;
  return (
    <section className="rounded-xl border border-status-risk/40 bg-surface p-4 shadow-xs">
      <h2 className="text-sm font-medium text-status-risk">{view.exception.headline}</h2>
      <ul className="mt-2 space-y-1">
        {view.exception.items.map((item) => (
          <li key={item} className="text-sm text-fg-muted">{item}</li>
        ))}
      </ul>
    </section>
  );
}

function ResourceRows({ rows }: { rows: FootprintResourceRow[] }) {
  return (
    <ul className="space-y-3">
      {rows.map((r) => (
        <li key={r.logicalId}>
          {/* An unresolved name is a CloudFormation logical id, not a string the customer's
              console holds. Muted and monospaced says "this is an identifier from our template"
              without spending a row of prose on it; at full weight it reads as a real resource
              name and sends the reader searching for something that does not exist. */}
          <p className={r.nameResolved ? "text-sm text-fg" : "font-mono text-sm text-fg-muted"}>
            {r.displayName}
          </p>
          <p className="text-xs text-fg-muted">{r.purpose}</p>
        </li>
      ))}
    </ul>
  );
}

function Group({ group, children }: { group: FootprintGroup; children?: ReactNode }) {
  return (
    <details className="rounded-xl border border-line bg-surface p-4 shadow-xs">
      <summary className="cursor-pointer text-sm font-medium text-fg">{group.title}</summary>
      <div className="mt-3 space-y-4">
        <p className="text-xs text-fg-muted">{group.blurb}</p>
        {group.rows.length > 0 ? <ResourceRows rows={group.rows} /> : null}
        {group.subgroups.map((s) => (
          <div key={s.agentId} className="space-y-2">
            <h3 className="text-xs font-medium text-fg">{s.title}</h3>
            <ResourceRows rows={s.rows} />
          </div>
        ))}
        {children}
      </div>
    </details>
  );
}

export function ResourceGroups({ view }: { view: FootprintView }) {
  return (
    <section className="space-y-2">
      {view.groups.map((g) => (
        <Group key={g.id} group={g}>
          {/* The access group's rows name the two roles; the disclosures below them are what a
              security reviewer actually came for, so they live inside the same group rather than
              in a section of their own further down the page. */}
          {g.id === "access" ? <AccessSection view={view} /> : null}
        </Group>
      ))}

      {view.stackActions.length > 0 ? (
        <p className="px-1 text-xs text-fg-muted">{STACK_ACTIONS_BLURB(view.stackActions.length)}</p>
      ) : null}
    </section>
  );
}

function AccessSection({ view }: { view: FootprintView }) {
  return (
    <div className="space-y-2">
      {view.roles.map((role) => (
        <details key={role.logicalId} className="rounded-xl border border-line bg-surface p-4 shadow-xs">
          <summary className="cursor-pointer text-sm font-medium text-fg">
            {role.displayName}
          </summary>
          <div className="mt-3 space-y-3 text-sm">
            <p className="text-fg-muted">{role.claim}</p>
            <p className="text-fg-muted">{role.limit}</p>

            {role.trustPrincipals.length > 0 ? (
              <p className="text-xs text-fg-muted">
                Can be assumed by: <span className="font-mono break-all">{role.trustPrincipals.join(", ")}</span>
                {role.trustConditions.length > 0
                  ? <>, only when <span className="font-mono break-all">{role.trustConditions.join(", ")}</span></>
                  : null}
              </p>
            ) : null}

            {role.managedPolicyArns.length > 0 ? (
              <p className="text-xs text-fg-muted">
                Also carries: {role.managedPolicyArns.join(", ")}
              </p>
            ) : null}

            <div className={CARD}>
              <table className="w-full text-xs">
                <thead>
                  <tr className={THEAD}>
                    <th scope="col" className="px-4 py-2.5">Group</th>
                    <th scope="col" className="px-3 py-2.5">Actions</th>
                    <th scope="col" className="px-3 py-2.5">Scope</th>
                  </tr>
                </thead>
                <tbody>
                  {role.statements.map((st, i) => (
                    <tr key={st.sid ?? `statement-${i}`} className="border-t border-line-subtle align-top">
                      <td className="px-4 py-3 font-medium text-fg">{st.sid ?? "Unnamed group"}</td>
                      <td className="px-3 py-3 font-mono text-fg-muted">{st.actions.join(", ")}</td>
                      <td className="px-3 py-3 font-mono break-all text-fg-muted">
                        {st.resources.join(", ")}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <details>
              <summary className="cursor-pointer text-xs text-fg-muted">
                The policy exactly as the template declares it
              </summary>
              <div className="mt-2 space-y-2">
                <p className="text-xs text-fg-muted">
                  Shown verbatim, unlike the table above. Anything written as {"${"}Like This{"}"}{" "}
                  is a template placeholder the stack fills in at deploy time, not a broken value.
                </p>
                <div className="overflow-x-auto rounded-lg bg-surface-2 p-3">
                  <pre className="text-xs text-fg-muted">{role.policyJson}</pre>
                </div>
              </div>
            </details>
          </div>
        </details>
      ))}
    </div>
  );
}

/** "Measured" vs "Estimated". Never word a derived component so it reads as a bill. */
const BASIS_LABEL: Record<CostBasis, string> = { metered: "Measured", derived: "Estimated" };

/** Two decimals, the exact string the table renders. */
function usd(n: number): string {
  return n.toFixed(2);
}

export function CostSection({ cost }: { cost: CostModel }) {
  // Sum the ROUNDED components, not cost.totalUsd. Each row renders at toFixed(2) while the
  // model's total is the unrounded sum, so three components of $0.004 rendered as three
  // "$0.00" rows above a "$0.01" total: a table whose own numbers do not add up, on the page
  // that exists to be believed. The model keeps the precise total for anything that needs it.
  const displayedTotal = cost.components.reduce((sum, c) => sum + Number(usd(c.usd)), 0);
  return (
    <section className="space-y-2">
      <h2 className="text-sm font-medium text-fg-muted">
        What OpsyBots costs to run, last {cost.windowDays} days
      </h2>
      <div className={CARD}>
        <table className="w-full text-sm">
          <thead>
            <tr className={THEAD}>
              <th scope="col" className="px-4 py-2.5">Component</th>
              <th scope="col" className="px-3 py-2.5">Basis</th>
              <th scope="col" className="px-3 py-2.5 text-right">USD</th>
            </tr>
          </thead>
          <tbody>
            {cost.components.map((c) => (
              <tr key={c.id} className="border-t border-line-subtle align-top">
                <td className="px-4 py-3 text-fg">
                  {c.label}
                  <p className="text-xs text-fg-muted">{c.detail}</p>
                </td>
                <td className="px-3 py-3 text-fg-muted">{BASIS_LABEL[c.basis]}</td>
                <td className="px-3 py-3 text-right tabular-nums text-fg">${usd(c.usd)}</td>
              </tr>
            ))}
            <tr className="border-t border-line bg-surface-2">
              <td className="px-4 py-3 font-medium text-fg">Total</td>
              <td className="px-3 py-3" />
              <td className="px-3 py-3 text-right font-medium tabular-nums text-fg">
                ${usd(displayedTotal)}
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p className="text-xs text-fg-muted">
        Not counted: {cost.omitted.join(", ")}. Estimated components use{" "}
        {cost.priceBasisRegion} list prices as of {cost.pricesAsOf}.
      </p>
    </section>
  );
}
