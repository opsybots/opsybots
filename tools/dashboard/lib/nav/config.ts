// SPDX-License-Identifier: Apache-2.0
export type IconName =
  | "overview" | "findings" | "fleet" | "reports" | "connections" | "settings"
  | "support" | "practices" | "profile" | "signout";

export interface NavItemDef {
  key: string;
  label: string;
  href: string;
  icon: IconName;
  /** Extra route prefixes this entry owns even though its href does not prefix them. Fleet uses it
   *  to own /agents/[agent_id]: the agent index moved to /fleet but agent detail did not, so no
   *  rail entry prefixes those routes any more. */
  match?: string[];
}

/** The Profile page: in the top bar's user menu, and under Settings in the rail. */
export const PROFILE_HREF = "/settings/profile";

/** Primary read surfaces. "Fleet" links to the fleet
 *  view; individual agents are reached from there or from an Overview pillar card. */
export const MONITOR_ITEMS: NavItemDef[] = [
  { key: "overview", label: "Dashboard", href: "/", icon: "overview" },
  { key: "findings", label: "Findings", href: "/findings", icon: "findings" },
  { key: "practices", label: "Best Practices", href: "/practices", icon: "practices" },
  // Fleet owns /agents/[agent_id] and its children: the agent index moved here, but agent
  // DETAIL did not, and no rail entry points at /agents any more. Without `match` the rail
  // goes dark whenever you open an agent.
  { key: "fleet", label: "Fleet", href: "/fleet", icon: "fleet", match: ["/agents", "/schedule"] },
  { key: "reports", label: "Reports", href: "/reports", icon: "reports" },
];

/** In the lower rail cluster, not the Monitor group: it is not a read surface. */
export const SUPPORT_ITEM: NavItemDef = {
  key: "support",
  label: "Help",
  href: "/support",
  icon: "support",
};
