// SPDX-License-Identifier: Apache-2.0
import Link from "next/link";
import { Fragment } from "react";
import type { AccountHealth, AccountBadge } from "@/lib/fleet/account-health";
import { unreachableSummary, type SummaryPart } from "@/lib/fleet/health";
import type { AccountSummary } from "@/lib/tenancy/accounts-repo";
import { openFleetForAccount } from "@/lib/multiaccount/select-action";

// `ok` is OPERATIONAL (every agent deployed, scheduled and reporting), never a claim about
// findings, so it must not say "Healthy": that word sat beside "3 critical, 12 high findings" on
// the same card (#787).
const BADGE: Record<AccountBadge, { label: string; dot: string }> = {
  ok: { label: "Scanning normally", dot: "bg-emerald-500" },
  attention: { label: "Needs attention", dot: "bg-amber-500" },
  disconnected: { label: "Disconnected", dot: "bg-slate-400" },
  upgrade: { label: "Upgrade available", dot: "bg-amber-500" },
};

function HealthBadge({ badge }: { badge: AccountBadge }) {
  const b = BADGE[badge];
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border border-line px-2 py-0.5 text-xs font-medium text-fg-muted">
      <span className={`h-1.5 w-1.5 rounded-full ${b.dot}`} aria-hidden />
      {b.label}
    </span>
  );
}

const TONE: Record<SummaryPart["tone"], string> = {
  muted: "text-fg-muted",
  attention: "text-status-attention",
  risk: "text-status-risk",
};

const ENTRY = "inline-flex shrink-0 items-center gap-1 font-medium text-accent-text hover:underline";

/**
 * Connected-accounts card: what this account IS and how to get at it, not what its agents are
 * doing. Fleet owns fleet state, and this card used to render a nine-row copy of it, once per
 * connected account.
 *
 * Deliberately NOT a card-wide link any more. It carries three entry points, and a link cannot
 * contain links.
 */
export function AccountSummaryCard({
  account,
  health,
  manageable,
  isAdmin,
}: {
  account: AccountSummary;
  health: AccountHealth | undefined;
  manageable: boolean;
  isAdmin: boolean;
}) {
  const badge = health?.badge ?? "disconnected";
  const regions = (health?.deployedConfig.regions || account.region).replace(/,/g, ", ");
  // `health` is undefined only when healthForActive dropped this account's row for an
  // undecryptable ExternalId ciphertext (lib/fleet/account-health.ts): we never looked, so this
  // is not "no agents discovered". disconnectedHealth() uses the same unreachableSummary().
  const summary = health?.summary ?? unreachableSummary();

  return (
    <div className="rounded-xl border border-line bg-surface shadow-xs">
      <div className="flex items-start justify-between gap-3 px-4 py-3">
        <div className="min-w-0">
          <div className="truncate text-sm font-semibold text-fg">{account.label}</div>
          <div className="truncate text-xs text-fg-muted">
            <code>{account.accountId}</code> · {regions}
          </div>
        </div>
        <HealthBadge badge={badge} />
      </div>

      <div className="border-t border-line-subtle px-4 py-2.5 text-xs text-fg-muted">
        {summary.map((part, i) => (
          <Fragment key={i}>
            {i > 0 ? " · " : null}
            <span className={TONE[part.tone]}>{part.text}</span>
          </Fragment>
        ))}
      </div>

      <div className="flex flex-wrap items-center gap-x-5 gap-y-2 border-t border-line-subtle px-4 py-2.5 text-xs">
        {/* Fleet renders whichever account the cookie selects, so this sets it first. */}
        <form action={openFleetForAccount}>
          <input type="hidden" name="accountId" value={account.accountId} />
          <button type="submit" className={ENTRY}>
            Fleet <span aria-hidden>→</span>
          </button>
        </form>
        {isAdmin ? (
          <Link href={`/accounts/${account.accountId}/footprint`} className={ENTRY}>
            What OpsyBots has here <span aria-hidden>→</span>
          </Link>
        ) : null}
        {manageable ? (
          <Link href={`/accounts/${account.accountId}`} className={ENTRY}>
            Manage account <span aria-hidden>→</span>
          </Link>
        ) : null}
      </div>
    </div>
  );
}
