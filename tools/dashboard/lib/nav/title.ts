// SPDX-License-Identifier: Apache-2.0
/** Human page title for the top bar, derived from the route. Pure string logic so the
 *  client TopBar can resolve it without server data. Order matters: more specific
 *  patterns are checked before their section prefix. */
export function titleForPath(pathname: string): string {
  if (pathname === "/") return "Overview";
  if (pathname === "/findings") return "Findings";
  if (pathname === "/practices") return "Best Practices";
  if (pathname.startsWith("/reports")) return "Reports";
  if (pathname === "/members") return "Team";
  if (pathname === "/settings") return "Settings";
  if (pathname === "/settings/updates") return "Updates";
  if (pathname === "/support") return "Help";
  if (pathname === "/mfa") return "Two-factor authentication";
  if (pathname === "/accounts/connect") return "Connect account";
  if (/^\/accounts\/[^/]+\/footprint$/.test(pathname)) return "Account footprint";
  if (pathname.startsWith("/accounts")) return "AWS Connections";
  if (pathname.endsWith("/suppressions")) return "Suppressions";
  if (pathname.includes("/runs/")) return "Run";
  if (pathname === "/fleet") return "Fleet";
  // Agent detail lives under /agents/* but belongs to Fleet, and the rail highlights Fleet there.
  // Three names for one location (rail "Fleet", top bar "Agents", breadcrumb the agent's name) was
  // the confusion; the top bar names the SECTION and the breadcrumb names the agent. /schedule is
  // a redirect into /fleet and needs no branch of its own.
  if (pathname.startsWith("/agents") || pathname === "/schedule") return "Fleet";
  return "OpsyBots";
}
