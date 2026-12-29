// SPDX-License-Identifier: Apache-2.0
import Link from "next/link";
import { Fragment } from "react";
import type { AccountHealth } from "@/lib/fleet/account-health";
import { unreachableSummary, type SummaryPart } from "@/lib/fleet/health";
import type { AccountSummary } from "@/lib/tenancy/accounts-repo";
import { FOOTPRINT_TITLE } from "@/lib/footprint/title";
import { openInAccount } from "@/lib/multiaccount/select-action";
import { AccountHealthBadge } from "./account-badge";

const TONE: Record<SummaryPart["tone"], string> = {
  muted: "text-fg-muted",
  attention: "text-status-attention-text",
  risk: "text-status-risk",
};

const ENTRY = "inline-flex shrink-0 items-center gap-1 py-1 font-medium text-accent-text hover:underline";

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
          <h3 className="truncate text-sm font-semibold text-fg">
            {manageable ? (
              <Link href={`/accounts/${account.accountId}`} className="hover:underline">
                {account.label}
              </Link>
            ) : (
              account.label
            )}
          </h3>
          <div className="truncate text-xs text-fg-muted">
            <code>{account.accountId}</code> · {regions}
          </div>
        </div>
        <AccountHealthBadge badge={badge} />
      </div>

      <div className="border-t border-line-subtle px-4 py-2.5 text-xs text-fg-muted">
        {summary.map((part, i) => (
          <Fragment key={i}>
            {i > 0 ? " · " : null}
            {part.tone === "risk" ? (
              // The findings are one click away, in this account whichever one is selected.
              <form action={openInAccount} className="inline">
                <input type="hidden" name="accountId" value={account.accountId} />
                <input type="hidden" name="open" value="findings" />
                <button type="submit" className={`${TONE.risk} py-1 underline`}>{part.text}</button>
              </form>
            ) : (
              <span className={TONE[part.tone]}>{part.text}</span>
            )}
          </Fragment>
        ))}
      </div>

      <div className="flex flex-wrap items-center gap-x-5 gap-y-1 border-t border-line-subtle px-4 py-2 text-xs">
        {/* Fleet renders whichever account the cookie selects, so this sets it first, and says so. */}
        <form action={openInAccount}>
          <input type="hidden" name="accountId" value={account.accountId} />
          <button type="submit" className={ENTRY}>
            Switch to this account in Fleet <span aria-hidden>→</span>
          </button>
        </form>
        {isAdmin ? (
          <Link href={`/accounts/${account.accountId}/footprint`} className={ENTRY}>
            {FOOTPRINT_TITLE} <span aria-hidden>→</span>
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
