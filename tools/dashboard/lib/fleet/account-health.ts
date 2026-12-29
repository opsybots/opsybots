// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { cache } from "react";
import { cookies } from "next/headers";
import { discoverAgents, type AgentSummary } from "@/lib/discover";
import { aggregateAgentRuns } from "@/lib/pillars";
import type { SeverityCounts } from "@/lib/schema/findings";
import { SELECTED_ACCOUNT_COOKIE } from "@/lib/multiaccount/cookie";
import { contextForAccount } from "@/lib/multiaccount/context";
import type { Account } from "@/lib/multiaccount/registry";
import { resolveTenant } from "@/lib/tenancy/current-tenant";
import { getAccountsRepo } from "@/lib/tenancy/accounts-repo";
import type { ViewerScope } from "@/lib/auth/viewer-scope";
import {
  buildAgentHealth,
  rollupAccountBadge,
  accountSummaryParts,
  unreachableSummary,
  type AgentHealthRow,
  type SummaryPart,
  type AccountBadge,
} from "./health";
import { deployedConfig, type DeployedConfig } from "./reconfigure";
import { inferenceFindingFor, type InferenceFinding } from "./inference-health";

export type { AccountBadge };

export interface AccountHealth {
  rows: AgentHealthRow[];
  badge: AccountBadge;
  /** The roll-up under the account's name, as clauses the card colours one by one (#787). */
  summary: SummaryPart[];
  /**
   * Severity totals across every agent and every region on this account.
   *
   * Rolled up HERE, from the `AgentSummary[]` this function already fetched, because
   * `AgentHealthRow` deliberately carries no severity input and the summaries are discarded once
   * the rows are built. So this costs no additional AWS read, and it cannot be recovered from
   * `rows` afterwards.
   *
   * All-zero on an account we could not reach, which is indistinguishable from a genuinely clean
   * one. Never render this as evidence of health; pair it with `badge`.
   */
  severity: SeverityCounts;
  deployedConfig: DeployedConfig;
  /**
   * Silent inference degradation, read from provenance already on the runs. Null when there is
   * nothing to report, or nothing yet to judge.
   *
   * `briefModelId` is deliberately not supplied here. The report lives in the customer's own S3
   * and reading it would be a new AWS call on every /accounts render, which is exactly what the
   * passive check exists to avoid. The brief half is judged where a report is already in hand.
   */
  inference: InferenceFinding | null;
}

/** The health shape rendered for an account that cannot be reached: a role that's gone or
 *  revoked, discovery throwing, or (in healthForActive's worker) a health() call rejecting
 *  outright. Extracted to one place so the two call sites cannot drift. Returns a fresh
 *  object each call so callers are never handed a shared reference. */
function disconnectedHealth(): AccountHealth {
  return {
    rows: [],
    badge: "disconnected",
    summary: unreachableSummary(),
    severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    deployedConfig: { agentIds: [], regions: null, orgContext: null },
    inference: null,
  };
}

export interface AccountHealthDeps {
  discover(account: Account): Promise<AgentSummary[]>;
  now(): number;
}

const liveDeps: AccountHealthDeps = {
  discover: (account) => discoverAgents(contextForAccount(account)),
  now: () => Date.now(),
};

/**
 * Read one connected account's per-agent health via its assumed read-only role.
 *
 * `cache()`-memoized per request, mirroring `resolveTenant`. This is the expensive call in this
 * module: `deps.discover` (in production, `discoverAgents`) fans out a describe/list per agent per
 * region behind a fresh STS assume-role, and several render paths can end up asking for the SAME
 * account's health on the SAME request (Fleet's agent grid and its schedule roll-up are two
 * independent Suspense siblings that both need it; `/accounts/[accountId]` and its footprint page
 * are two more surfaces that could). Without this, each asker paid for the whole fan-out again.
 *
 * The memo is keyed by React's `cache()` on argument IDENTITY, not by value: a WeakMap under an
 * object argument, so two `Account` objects carrying identical data are two different cache
 * entries. `deps` defaults to the shared module-level `liveDeps` constant precisely so repeat
 * production calls share that identity too; passing a fresh object literal as `deps` (as the tests
 * in `account-health.test.ts` do, deliberately, to inject per-test behavior) defeats the memo,
 * which is correct for a test but would be a bug in a real call site. For the memo to actually
 * fire across two independent callers, they also need the SAME `Account` reference, which is what
 * `currentTenantAccount` below exists to guarantee.
 */
export const getAccountHealth = cache(async function getAccountHealth(
  account: Account,
  deps: AccountHealthDeps = liveDeps,
): Promise<AccountHealth> {
  let summaries: AgentSummary[];
  try {
    summaries = await deps.discover(account);
  } catch {
    return disconnectedHealth();
  }
  const nowMs = deps.now();
  const rows = summaries.map((s) => buildAgentHealth(s, nowMs));
  // One pass over every region run of every agent. `aggregateAgentRuns` reads only `summary`,
  // `scope` and `run_started_at`, so this stays on the header tier the whole way.
  //
  // aggregateAgentRuns's own doc comment says to group with latestRunPerRegion first or it
  // double-counts, and this flatMaps every agent's region_runs straight in with no grouping. That
  // is safe: each AgentSummary.region_runs is ALREADY `latestRunPerRegion(runs)` (see
  // loadAgent/loadAgentFull in lib/agent-runs.ts), so this flatMap is just concatenating
  // already-deduped per-region lists across agents, the same way buildAgentView relies on it one
  // layer up. Do not "fix" this into `latestRunPerRegion(summaries.flatMap(...))`: grouping again
  // across agents would collapse same-region runs from DIFFERENT agents onto one another.
  const severity = aggregateAgentRuns(summaries.flatMap((s) => s.region_runs)).severityCounts;
  const cfg = deployedConfig(
    summaries.map((s) => ({
      agentId: s.agent_id,
      deployed: s.lambda.exists,
      regions: s.lambda.regions ?? null,
      orgContext: s.lambda.org_context ?? null,
    })),
  );
  const inference = inferenceFindingFor({
    accountRegion: account.region,
    runStatuses: rows.map((r) => r.llmStatus),
    briefModelId: null,
  });
  return {
    rows,
    badge: rollupAccountBadge(rows, inference),
    summary: accountSummaryParts(rows, severity, inference),
    severity,
    deployedConfig: cfg,
    inference,
  };
});

/**
 * The connected account the current tenant is LOOKING AT, `cache()`-memoized per request
 * (mirroring `resolveTenant` and `resolveRequestContext`).
 *
 * The selection logic is deliberately the same as `resolveContext`'s (`lib/tenancy/
 * request-context.ts`): the `SELECTED_ACCOUNT_COOKIE` account first, then the tenant's first
 * active account, and a stale cookie (the account was removed or disabled, so `getForTenant`
 * returns null) falls through to that default rather than resolving to nothing. It has to be the
 * same, because every surface that pairs this account's data with findings gets its findings
 * through `resolveRequestContext`. While this resolved straight to `firstActiveForTenant`, a
 * tenant with two connected accounts who switched to account B saw B's agents with every card's
 * cadence, the whole Schedules section and its "Manage agent schedules" link describing account A.
 * Nothing failed, because agent ids are identical across accounts.
 *
 * It also exists so that two independent callers on the same render resolve to the exact SAME
 * `Account` object, not merely the same data: Fleet's agent grid (cadence) and its schedule
 * roll-up are separate Suspense-sibling server components, each of which used to call
 * `getAccountsRepo().firstActiveForTenant(tenantId)` on its own, paying for a Postgres read + KMS
 * Decrypt twice and, worse, handing `getAccountHealth` two DIFFERENT (if data-identical) `Account`
 * objects, which its own object-identity cache above cannot dedupe. Route every "the current
 * tenant's account" read through this function instead of resolving one yourself, or a caller's
 * own object breaks that chain.
 */
export const currentTenantAccount = cache(async (): Promise<Account | null> => {
  const { tenantId, scope } = await resolveTenant();
  const repo = getAccountsRepo();
  const selectedId = (await cookies()).get(SELECTED_ACCOUNT_COOKIE)?.value ?? null;
  if (selectedId) {
    const selected = await repo.getForTenant(tenantId, selectedId, scope);
    if (selected) return selected;
    // Stale cookie (account removed, disabled, or now out of scope) -> fall through to the
    // default below, exactly as resolveContext does for the same case.
  }
  return repo.firstActiveForTenant(tenantId, scope);
});

/**
 * Bound on concurrent per-account discoveries. One discovery is a fan-out of its own across every
 * agent, and the web function has a fixed memory size and timeout, so an unbounded map over a
 * tenant with very many accounts puts thousands of AWS calls in flight from one process: the
 * largest tenant degrades worst.
 */
export const ACCOUNT_FANOUT_LIMIT = 4;

export interface HealthForActiveDeps {
  listAccounts(tenantId: string, accountIds: string[], scope: ViewerScope): Promise<Account[]>;
  health(account: Account): Promise<AccountHealth>;
}

const liveHealthForActiveDeps: HealthForActiveDeps = {
  listAccounts: (tenantId, ids, scope) => getAccountsRepo().listForTenantIds(tenantId, ids, scope),
  health: (account) => getAccountHealth(account),
};

/** Full per-agent health per active account id, for the /accounts roll-up. Best-effort:
 *  an account whose role can't be assumed is simply absent from the map (the card then
 *  renders a "disconnected" badge), and so is an account the batched row load dropped
 *  (an undecryptable ciphertext).
 *
 *  `scope` is required rather than chosen internally: this function is reached from both a
 *  request (the /accounts page) and could be reached from background work in the future, and
 *  neither this module nor `liveHealthForActiveDeps` is in a position to guess which. */
export async function healthForActive(
  tenantId: string,
  accountIds: string[],
  scope: ViewerScope,
  deps: HealthForActiveDeps = liveHealthForActiveDeps,
): Promise<Record<string, AccountHealth>> {
  const accounts = await deps.listAccounts(tenantId, accountIds, scope);
  const out: Record<string, AccountHealth> = {};
  let i = 0;
  async function worker() {
    while (i < accounts.length) {
      const acct = accounts[i++];
      if (!acct) continue;
      try {
        // In production deps.health is getAccountHealth, which already catches around
        // deps.discover() and returns a "disconnected" shape. But that catch covers only
        // discovery: the code after it (buildAgentHealth, rollupAccountBadge, deployedConfig)
        // runs outside that try, so a change there, or any other health() implementation,
        // could still reject. Isolate it here rather than depending on a guarantee that
        // lives in a different function.
        out[acct.accountId] = await deps.health(acct);
      } catch {
        out[acct.accountId] = disconnectedHealth();
      }
    }
  }
  await Promise.all(
    Array.from({ length: Math.min(ACCOUNT_FANOUT_LIMIT, accounts.length) }, worker),
  );
  return out;
}
