// SPDX-License-Identifier: Apache-2.0
import Link from "next/link";
import { resolveTenant } from "@/lib/tenancy/current-tenant";
import { ROLE_RANK } from "@/lib/auth/roles";
import { getAccountsRepo, type AccountSummary } from "@/lib/tenancy/accounts-repo";
import { healthForActive } from "@/lib/fleet/account-health";
import { AccountActions } from "./account-actions";
import { AccountSummaryCard } from "./account-summary-card";

export default async function AccountsPage() {
  const { tenantId, role, scope } = await resolveTenant();
  // Connecting is admin-gated in startOnboarding, and /accounts/connect refuses a
  // non-admin with no way onward, so anything less than admin must not be offered it.
  const isAdmin = role === "admin";
  // A viewer has no controls on the detail page, so its card is inert for them.
  const canManage = ROLE_RANK[role] >= ROLE_RANK.editor;
  const accounts = await getAccountsRepo().listSummariesForTenant(tenantId, scope);
  const pending = accounts.filter((a) => a.status === "pending");
  const active = accounts.filter((a) => a.status === "active");
  const removing = accounts.filter((a) => a.status === "tearing_down");
  const disconnecting = accounts.filter((a) => a.status === "disconnecting");

  const health = await healthForActive(
    tenantId,
    active.map((a) => a.accountId),
    scope,
  );

  return (
    <div className="space-y-6">
      <header className="flex flex-col gap-3 border-b border-line pb-5 sm:flex-row sm:items-center sm:justify-between">
        <div className="space-y-1">
          <h2 className="text-base font-semibold text-fg">Your AWS accounts</h2>
          <p className="max-w-prose text-sm text-fg-muted">
            {canManage
              ? "Each account runs its own agents. Open one to run a scan, change a schedule or disconnect it."
              : "Each account runs its own agents."}
          </p>
        </div>
        {isAdmin ? (
          <Link
            href="/accounts/connect"
            className="shrink-0 self-start rounded-md bg-accent px-3 py-1.5 text-sm font-medium text-accent-fg transition-colors hover:bg-accent/90 sm:self-auto"
          >
            Connect account
          </Link>
        ) : null}
      </header>

      {pending.length > 0 ? (
        <section className="space-y-2">
          <h2 className="text-sm font-medium text-fg-muted">Connecting</h2>
          {pending.map((a) => (
            <div key={a.accountId} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 rounded-xl border border-line bg-surface px-4 py-3 text-sm">
              <span>
                {a.label} <code className="text-xs text-fg-muted">{a.accountId}</code>
              </span>
              {/* Check-now and Remove are both admin-gated actions. */}
              {isAdmin ? <AccountActions accountId={a.accountId} pending /> : null}
            </div>
          ))}
        </section>
      ) : null}

      <section className="space-y-3">
        <h2 className="text-sm font-medium text-fg-muted">Active</h2>
        {active.length === 0 ? (
          <p className="text-sm text-fg-muted">
            {isAdmin
              ? "No active accounts yet. Connect one to start scanning."
              : "No active accounts yet. Ask a workspace admin to connect one."}
          </p>
        ) : (
          <div className="space-y-3">
            {active.map((a) => (
              <AccountSummaryCard
                key={a.accountId}
                account={a}
                health={health[a.accountId]}
                manageable={canManage}
                isAdmin={isAdmin}
              />
            ))}
          </div>
        )}
      </section>

      <Leaving title="Tearing down" accounts={removing} />
      <Leaving title="Disconnecting" accounts={disconnecting} />
    </div>
  );
}

/** Accounts on their way out. Each opens the page that finishes it. */
function Leaving({ title, accounts }: { title: string; accounts: AccountSummary[] }) {
  if (accounts.length === 0) return null;
  return (
    <section className="space-y-2">
      <h2 className="text-sm font-medium text-fg-muted">{title}</h2>
      {accounts.map((a) => (
        <Link
          key={a.accountId}
          href={`/accounts/${a.accountId}`}
          className="flex items-center justify-between gap-4 rounded-xl border border-red-300 bg-surface px-4 py-3 text-sm transition-colors hover:bg-surface-2 dark:border-red-900/60"
        >
          <span className="min-w-0">
            {a.label} <code className="text-xs text-fg-muted">{a.accountId}</code>
          </span>
          <span className="shrink-0 text-xs font-medium text-red-700 dark:text-red-300">
            Finish or cancel <span aria-hidden>→</span>
          </span>
        </Link>
      ))}
    </section>
  );
}
