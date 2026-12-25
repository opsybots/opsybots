// SPDX-License-Identifier: Apache-2.0
import { cn } from "@/lib/utils";

export interface AgentVisual {
  path: string;
  /** Icon badge tint. */
  badge: string;
  /** Filled soft button in the agent hue (primary action). */
  primaryBtn: string;
  /** Outline button in the agent hue (secondary action). */
  secondaryBtn: string;
}

/** Per-agent-type visuals, keyed by agentId (NOT pillar — iam and security share the
 *  "security" pillar but are distinct agents). Class strings are written out in full so
 *  Tailwind's content scanner generates them (it scans ./components). */
const VISUAL: Record<string, AgentVisual> = {
  "cost-watchdog": {
    // dollar-sign
    path: "M12 1v22 M17 5H9.5a3.5 3.5 0 0 0 0 7h5a3.5 3.5 0 0 1 0 7H6",
    badge: "bg-emerald-50 text-emerald-600 dark:bg-emerald-950 dark:text-emerald-300",
    primaryBtn:
      "bg-emerald-100 text-emerald-800 hover:bg-emerald-200 dark:bg-emerald-900/50 dark:text-emerald-200 dark:hover:bg-emerald-900",
    secondaryBtn:
      "border border-emerald-200 text-emerald-700 hover:bg-emerald-50 dark:border-emerald-900 dark:text-emerald-300 dark:hover:bg-emerald-950",
  },
  "security-scanner": {
    // shield
    path: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z",
    badge: "bg-indigo-50 text-indigo-600 dark:bg-indigo-950 dark:text-indigo-300",
    primaryBtn:
      "bg-indigo-100 text-indigo-800 hover:bg-indigo-200 dark:bg-indigo-900/50 dark:text-indigo-200 dark:hover:bg-indigo-900",
    secondaryBtn:
      "border border-indigo-200 text-indigo-700 hover:bg-indigo-50 dark:border-indigo-900 dark:text-indigo-300 dark:hover:bg-indigo-950",
  },
  "iam-auditor": {
    // key
    path: "M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4",
    badge: "bg-amber-50 text-amber-600 dark:bg-amber-950 dark:text-amber-300",
    primaryBtn:
      "bg-amber-100 text-amber-800 hover:bg-amber-200 dark:bg-amber-900/50 dark:text-amber-200 dark:hover:bg-amber-900",
    secondaryBtn:
      "border border-amber-200 text-amber-700 hover:bg-amber-50 dark:border-amber-900 dark:text-amber-300 dark:hover:bg-amber-950",
  },
  "drift-watcher": {
    // activity / change-over-time pulse
    path: "M22 12h-4l-3 9L9 3l-3 9H2",
    badge: "bg-sky-50 text-sky-600 dark:bg-sky-950 dark:text-sky-300",
    primaryBtn:
      "bg-sky-100 text-sky-800 hover:bg-sky-200 dark:bg-sky-900/50 dark:text-sky-200 dark:hover:bg-sky-900",
    secondaryBtn:
      "border border-sky-200 text-sky-700 hover:bg-sky-50 dark:border-sky-900 dark:text-sky-300 dark:hover:bg-sky-950",
  },
  "performance-scanner": {
    // gauge / speedometer
    path: "M12 14a2 2 0 1 0 0-4 2 2 0 0 0 0 4z M12 12l4-4 M4.5 19a9 9 0 1 1 15 0",
    badge: "bg-rose-50 text-rose-600 dark:bg-rose-950 dark:text-rose-300",
    primaryBtn:
      "bg-rose-100 text-rose-800 hover:bg-rose-200 dark:bg-rose-900/50 dark:text-rose-200 dark:hover:bg-rose-900",
    secondaryBtn:
      "border border-rose-200 text-rose-700 hover:bg-rose-50 dark:border-rose-900 dark:text-rose-300 dark:hover:bg-rose-950",
  },
  "commitment-scanner": {
    // percent-in-circle (discount / commitment)
    path: "M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20z M15 9l-6 6 M9 9h.01 M15 15h.01",
    badge: "bg-teal-50 text-teal-600 dark:bg-teal-950 dark:text-teal-300",
    primaryBtn:
      "bg-teal-100 text-teal-800 hover:bg-teal-200 dark:bg-teal-900/50 dark:text-teal-200 dark:hover:bg-teal-900",
    secondaryBtn:
      "border border-teal-200 text-teal-700 hover:bg-teal-50 dark:border-teal-900 dark:text-teal-300 dark:hover:bg-teal-950",
  },
  "sunset-scanner": {
    // sun over horizon (sunset)
    path: "M17 18a5 5 0 0 0-10 0 M12 2v7 M4.2 10.2l1.4 1.4 M1 18h2 M21 18h2 M18.4 11.6l1.4-1.4 M23 22H1 M16 5l-4 4-4-4",
    badge: "bg-orange-50 text-orange-600 dark:bg-orange-950 dark:text-orange-300",
    primaryBtn:
      "bg-orange-100 text-orange-800 hover:bg-orange-200 dark:bg-orange-900/50 dark:text-orange-200 dark:hover:bg-orange-900",
    secondaryBtn:
      "border border-orange-200 text-orange-700 hover:bg-orange-50 dark:border-orange-900 dark:text-orange-300 dark:hover:bg-orange-950",
  },
  "threat-scanner": {
    // crosshair / target (threat detection)
    path: "M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20z M22 12h-4 M6 12H2 M12 6V2 M12 22v-4",
    badge: "bg-red-50 text-red-600 dark:bg-red-950 dark:text-red-300",
    primaryBtn:
      "bg-red-100 text-red-800 hover:bg-red-200 dark:bg-red-900/50 dark:text-red-200 dark:hover:bg-red-900",
    secondaryBtn:
      "border border-red-200 text-red-700 hover:bg-red-50 dark:border-red-900 dark:text-red-300 dark:hover:bg-red-950",
  },
  "quantum-scanner": {
    // atom: a nucleus and three orbits
    path: "M12 13a1 1 0 1 0 0-2 1 1 0 0 0 0 2z M2 12a10 4 0 1 0 20 0 10 4 0 1 0-20 0 M7 3.34a10 4 60 1 0 10 17.32 10 4 60 1 0-10-17.32 M17 3.34a10 4 120 1 0-10 17.32 10 4 120 1 0 10-17.32",
    badge: "bg-violet-50 text-violet-600 dark:bg-violet-950 dark:text-violet-300",
    primaryBtn:
      "bg-violet-100 text-violet-800 hover:bg-violet-200 dark:bg-violet-900/50 dark:text-violet-200 dark:hover:bg-violet-900",
    secondaryBtn:
      "border border-violet-200 text-violet-700 hover:bg-violet-50 dark:border-violet-900 dark:text-violet-300 dark:hover:bg-violet-950",
  },
};

const FALLBACK: AgentVisual = {
  // generic agent cube
  path: "M12 2 3 7v10l9 5 9-5V7l-9-5z M3 7l9 5 9-5 M12 12v10",
  badge: "bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300",
  primaryBtn:
    "bg-slate-100 text-slate-800 hover:bg-slate-200 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700",
  secondaryBtn: "border border-line text-fg-muted hover:bg-surface-2",
};

export function agentVisual(agentId: string): AgentVisual {
  return VISUAL[agentId] ?? FALLBACK;
}

export function AgentIcon({ agentId, className }: { agentId: string; className?: string }) {
  const v = agentVisual(agentId);
  return (
    <span
      className={cn(
        "inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg",
        v.badge,
        className,
      )}
    >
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
        <path d={v.path} />
      </svg>
    </span>
  );
}
