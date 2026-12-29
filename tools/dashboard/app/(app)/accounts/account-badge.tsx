// SPDX-License-Identifier: Apache-2.0
import type { AccountBadge } from "@/lib/fleet/account-health";

function Badge({ label, dot }: { label: string; dot: string }) {
  return (
    <span className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full border border-line px-2 py-0.5 text-xs font-medium text-fg-muted">
      <span className={`h-1.5 w-1.5 rounded-full ${dot}`} aria-hidden />
      {label}
    </span>
  );
}

// `ok` is OPERATIONAL (every agent deployed, scheduled and reporting), never a claim about
// findings, so it must not say "Healthy": that word sat beside "3 critical, 12 high findings" on
// the same card (#787).
const HEALTH: Record<AccountBadge, { label: string; dot: string }> = {
  ok: { label: "Scanning normally", dot: "bg-status-healthy" },
  attention: { label: "Needs attention", dot: "bg-status-attention" },
  disconnected: { label: "Disconnected", dot: "bg-status-idle" },
  upgrade: { label: "Upgrade available", dot: "bg-status-attention" },
};

/** How a connected account's agents are doing. The list and the account's own page both show this
 *  one: the page used to say "active" in green for an account the list said needed attention. */
export function AccountHealthBadge({ badge }: { badge: AccountBadge }) {
  return <Badge {...HEALTH[badge]} />;
}

const STATUS: Record<string, { label: string; dot: string }> = {
  pending: { label: "Connecting", dot: "bg-status-attention" },
  tearing_down: { label: "Tearing down", dot: "bg-status-risk" },
  disconnecting: { label: "Disconnecting", dot: "bg-status-risk" },
  disabled: { label: "Disabled", dot: "bg-status-idle" },
};

/** Where an account that is not connected stands, for which there is no health to show. */
export function AccountStatusBadge({ status }: { status: string }) {
  return <Badge {...(STATUS[status] ?? { label: status, dot: "bg-status-idle" })} />;
}
