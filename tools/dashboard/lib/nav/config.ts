// SPDX-License-Identifier: Apache-2.0
export type IconName =
  | "overview" | "findings" | "fleet" | "reports" | "connections" | "settings"
  | "support" | "practices" | "signout";

export interface NavItemDef {
  key: string;
  label: string;
  /** Omit for a non-interactive group label (e.g. the "Agents" parent). */
  href?: string;
  icon?: IconName;
  /** Render a dimmed, non-interactive "soon" placeholder for a planned destination. */
  disabled?: boolean;
  /** Descendant routes that carry their own rail entry, so this one yields them
   *  instead of highlighting alongside. See `isActive`. */
  exclude?: string[];
  /** Extra route prefixes this entry owns even though its href does not prefix them. Additive,
   *  the mirror of `exclude`. Fleet uses it to own /agents/[agent_id]: the agent index moved to
   *  /fleet but agent detail did not, so no rail entry prefixes those routes any more. */
  match?: string[];
}

/** The Profile route, owned by the identity link at the foot of the rail. Shared so the
 *  link and the Settings entry that must yield to it cannot drift apart. */
export const PROFILE_HREF = "/settings/profile";

/** Primary read surfaces. "Fleet" links to the fleet
 *  view; individual agents are reached from there or from an Overview pillar card. */
export const MONITOR_ITEMS: NavItemDef[] = [
  { key: "overview", label: "Overview", href: "/", icon: "overview" },
  { key: "practices", label: "Best Practices", href: "/practices", icon: "practices" },
  { key: "findings", label: "Findings", href: "/findings", icon: "findings" },
  // Fleet owns /agents/[agent_id] and its children: the agent index moved here, but agent
  // DETAIL did not, and no rail entry points at /agents any more. Without `match` the rail
  // goes dark whenever you open an agent.
  { key: "fleet", label: "Fleet", href: "/fleet", icon: "fleet", match: ["/agents", "/schedule"] },
  { key: "reports", label: "Reports", href: "/reports", icon: "reports" },
];

/** Reached from the lower rail cluster, not the Monitor group: it is not a read surface. */
export const SUPPORT_ITEM: NavItemDef = {
  key: "support",
  label: "Help",
  href: "/support",
  icon: "support",
};
