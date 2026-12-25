// SPDX-License-Identifier: Apache-2.0
/**
 * The onboarding stage a tenant is at, derived from live state and nothing else.
 *
 * There is deliberately no "dismissed" or "seen" flag anywhere: the card renders
 * exactly when `buildGettingStarted` returns non-null, so it can never go stale or
 * lie. That is the whole reason this is a derived card rather than a one-shot
 * welcome modal.
 *
 * Pure leaf: no db, no server-only, no app imports.
 */

/** Mirrors lib/auth/roles's Role. Duplicated on purpose to keep this a dependency-free leaf: even
 *  though lib/auth/roles itself has zero imports and would be safe to pull in, this
 *  file's own contract is "no app imports" full stop, so nothing outside this file can
 *  change what it compiles against. */
export type Role = "viewer" | "editor" | "admin";

export type Stage = "connect" | "first-scan";

export interface Step {
  key: Stage;
  label: string;
  /** null for a step that is a wait rather than an action. */
  href: string | null;
  state: "done" | "current" | "todo";
}

export interface GettingStartedView {
  stage: Stage;
  steps: Step[];
}

export interface GettingStartedInput {
  /** The caller's role in the tenant. Connecting an account is admin-only
   *  (/accounts/connect refuses everyone else), so a non-admin needs a different
   *  connect step than an admin does. */
  role: Role;
  /** Active OR pending. Pending counts: the stack is launched, the sweep just has
   *  not activated it yet, so the user has already done the connecting. */
  accountCount: number;
  hasRuns: boolean;
}

/** The funnel, in order: the one action a new user can take, plus the payoff they are
 *  waiting for. */
const ORDER: { key: Stage; label: string; href: string | null }[] = [
  { key: "connect", label: "Connect your AWS account", href: "/accounts/connect" },
  { key: "first-scan", label: "First scan lands", href: null },
];

function stageOf(input: GettingStartedInput): Stage | null {
  if (input.accountCount === 0) return "connect";
  if (!input.hasRuns) return "first-scan";
  return null;
}

export function buildGettingStarted(input: GettingStartedInput): GettingStartedView | null {
  const stage = stageOf(input);
  if (stage === null) return null;
  const at = ORDER.findIndex((s) => s.key === stage);
  // Only an admin can act on the connect step (/accounts/connect refuses everyone
  // else), so a non-admin gets no link there: it renders as plain text instead of
  // a dead end. Every other step's href is unchanged for every role.
  const isAdmin = input.role === "admin";
  return {
    stage,
    steps: ORDER.map((s, i) => ({
      ...s,
      href: s.key === "connect" && !isAdmin ? null : s.href,
      state: i < at ? "done" : i === at ? "current" : "todo",
    })),
  };
}
