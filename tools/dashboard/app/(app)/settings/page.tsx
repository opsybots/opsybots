// SPDX-License-Identifier: Apache-2.0
import Link from "next/link";
import { hasRole } from "@/lib/auth/rbac";
import type { Role } from "@/lib/auth/roles";

interface SettingsArea {
  key: string;
  label: string;
  desc: string;
  icon: string;
  href?: string;
  soon?: boolean;
  /** Minimum role required to see this card. Omitted = every role (incl. viewer). */
  minRole?: Role;
}

const ICON = {
  workspace: "M3 3h7v7H3z M14 3h7v7h-7z M14 14h7v7h-7z M3 14h7v7H3z",
  accounts:
    "M5 21V4a1 1 0 0 1 1-1h12a1 1 0 0 1 1 1v17 M3 21h18 M9 7h2 M13 7h2 M9 11h2 M13 11h2 M9 15h2 M13 15h2",
  team: "M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2 M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8 M22 21v-2a4 4 0 0 0-3-3.87 M16 3.13a4 4 0 0 1 0 7.75",
  updates: "M21 12a9 9 0 1 1-9-9c2.52 0 4.93 1 6.74 2.74L21 8 M21 3v5h-5",
  agent:
    "M12 8V4H8 M4 8h16v12H4z M2 14h2 M20 14h2 M15 13v2 M9 13v2",
  mfa: "M12 2 4 5v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V5l-8-3z M9.5 12l1.8 1.8 3.2-3.6",
  bell: "M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9 M13.73 21a2 2 0 0 1-3.46 0",
  activity: "M3 12h4l3 8 4-16 3 8h4",
  help: "M12 21a9 9 0 1 0-9-9 M12 17h.01 M9.1 9a3 3 0 0 1 5.8 1c0 2-3 2.5-3 4",
};

// The "non-operational" areas: account/admin surfaces kept out of the main rail.
const AREAS: SettingsArea[] = [
  {
    key: "workspace",
    label: "Workspace",
    desc: "Your workspace name.",
    href: "/settings/workspace",
    icon: ICON.workspace,
  },
  {
    key: "accounts",
    label: "AWS Connections",
    desc: "Connect and manage the AWS accounts the agents scan.",
    href: "/accounts",
    minRole: "editor",
    icon: ICON.accounts,
  },
  {
    key: "team",
    label: "Team",
    desc: "Add members and manage their roles.",
    href: "/members",
    minRole: "admin",
    icon: ICON.team,
  },
  {
    key: "agent-access",
    label: "Agent access",
    desc: "Connect your own AI agent to read your findings.",
    href: "/settings/agent-access",
    icon: ICON.agent,
  },
  {
    key: "updates",
    label: "Updates",
    desc: "Keep OpsyBots up to date.",
    href: "/settings/updates",
    minRole: "admin",
    icon: ICON.updates,
  },
  {
    key: "profile",
    label: "Profile",
    desc: "Your name, password, and two-factor authentication.",
    href: "/settings/profile",
    icon: ICON.mfa,
  },
  {
    key: "notifications",
    label: "Notifications",
    desc: "Manage the emails you receive, including the weekly report.",
    href: "/settings/notifications",
    icon: ICON.bell,
  },
  {
    key: "activity",
    label: "Activity",
    desc: "Who changed what in this workspace, and when.",
    href: "/settings/activity",
    minRole: "admin",
    icon: ICON.activity,
  },
  {
    key: "support",
    label: "Help",
    desc: "Documentation, and how to reach OpsyBots support.",
    href: "/support",
    icon: ICON.help,
  },
];

function AreaIcon({ path }: { path: string }) {
  return (
    <span className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-accent/10 text-accent-text">
      <svg
        width="18"
        height="18"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.75"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden
      >
        <path d={path} />
      </svg>
    </span>
  );
}

export default async function SettingsPage() {
  // hasRole is fail-closed (a session/tenant it can't resolve returns false), so a card whose
  // role can't be determined is hidden rather than shown.
  const areas = (
    await Promise.all(
      AREAS.map(async (a) => ((a.minRole ? await hasRole(a.minRole) : true) ? a : null)),
    )
  ).filter((a): a is SettingsArea => a !== null);
  return (
    <div className="space-y-6">
      <header className="space-y-1 border-b border-line pb-5">
        <h2 className="text-base font-semibold text-fg">Settings</h2>
        <p className="max-w-prose text-sm text-fg-muted">
          Manage connected accounts, your team, updates, and sign-in security.
        </p>
      </header>
      <div className="grid gap-3 sm:grid-cols-2">
        {areas.map((a) =>
          a.soon || !a.href ? (
            <div
              key={a.key}
              className="flex items-start gap-3 rounded-xl border border-line bg-surface p-4 opacity-60"
            >
              <AreaIcon path={a.icon} />
              <div className="min-w-0 flex-1">
                <div className="text-sm font-medium text-fg">{a.label}</div>
                <p className="mt-0.5 text-xs text-fg-muted">{a.desc}</p>
              </div>
              <span className="rounded-sm border border-line px-1.5 py-0.5 text-[0.625rem] font-medium uppercase tracking-wide text-fg-muted">
                soon
              </span>
            </div>
          ) : (
            <Link
              key={a.key}
              href={a.href}
              className="group flex items-start gap-3 rounded-xl border border-line bg-surface p-4 shadow-xs transition-colors hover:border-accent"
            >
              <AreaIcon path={a.icon} />
              <div className="min-w-0 flex-1">
                <div className="text-sm font-medium text-fg">{a.label}</div>
                <p className="mt-0.5 text-xs text-fg-muted">{a.desc}</p>
              </div>
              <span
                aria-hidden
                className="mt-0.5 text-fg-faint transition-transform group-hover:translate-x-0.5"
              >
                →
              </span>
            </Link>
          ),
        )}
      </div>
    </div>
  );
}
