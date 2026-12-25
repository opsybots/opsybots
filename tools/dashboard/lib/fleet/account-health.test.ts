// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";
import type { Account } from "@/lib/multiaccount/registry";
import type { AgentSummary } from "@/lib/discover";
import type { RunHeader, SeverityCounts } from "@/lib/schema/findings";
import { SELECTED_ACCOUNT_COOKIE } from "@/lib/multiaccount/cookie";
import { scopeAllows, type ViewerScope } from "@/lib/auth/viewer-scope";
import {
  getAccountHealth,
  healthForActive,
  currentTenantAccount,
  ACCOUNT_FANOUT_LIMIT,
  type AccountHealthDeps,
  type HealthForActiveDeps,
} from "./account-health";

// `currentTenantAccount` is the one function in this module that reaches the request itself: the
// tenant (including its scope, SF-07), the account-selection cookie and the real repo. All three
// are mocked so the tests below can drive the selection, which is the whole subject. Read lazily
// inside the mock bodies, so the bindings are initialized by the time a test calls them (vi.mock
// is hoisted above these lets, but the closures only run when a test calls the mocked function).
let selectedCookie: string | null = null;
let repoCalls: string[] = [];
let selectedInRepo: Account | null = null;
let firstActiveInRepo: Account | null = null;
// SF-07: the tenant's ViewerScope, as `resolveTenant()` would return it. Defaults to unscoped so
// every pre-existing test (written before scope existed) keeps its original meaning unchanged.
let tenantScope: ViewerScope = { kind: "all" };

vi.mock("next/headers", () => ({
  cookies: async () => ({
    get: (name: string) =>
      name === "opsybots_selected_account" && selectedCookie
        ? { value: selectedCookie }
        : undefined,
  }),
}));
vi.mock("@/lib/tenancy/current-tenant", () => ({
  resolveTenant: async () => ({ tenantId: "tenant-1", scope: tenantScope }),
}));
// Honors the `scope` argument via the real `scopeAllows()` helper rather than ignoring it, so a
// regression that stops `currentTenantAccount` from threading scope through to these calls makes
// the SF-07 tests below fail, instead of passing silently against a fake that never checked.
vi.mock("@/lib/tenancy/accounts-repo", () => ({
  getAccountsRepo: () => ({
    async getForTenant(tenantId: string, accountId: string, scope: ViewerScope) {
      repoCalls.push(`getForTenant:${tenantId}:${accountId}`);
      if (!scopeAllows(scope, accountId)) return null;
      return selectedInRepo;
    },
    async firstActiveForTenant(tenantId: string, scope: ViewerScope) {
      repoCalls.push(`firstActiveForTenant:${tenantId}`);
      if (firstActiveInRepo && !scopeAllows(scope, firstActiveInRepo.accountId)) return null;
      return firstActiveInRepo;
    },
  }),
}));

const account: Account = {
  accountId: "111122223333",
  label: "Prod",
  roleArn: "arn:aws:iam::111122223333:role/opsybots-dashboard-reader",
  externalId: "x",
  region: "us-east-1",
  resourcePrefix: "opsybots",
};

const NOW = 1_800_000_000_000;
const DAY = 86_400_000;

function summary(
  over: Partial<AgentSummary> & { last_run?: AgentSummary["region_runs"][number] | null } = {},
): AgentSummary {
  const { last_run, ...rest } = over;
  return {
    agent_id: "cost-watchdog",
    agent_version: "v0.4.0",
    artifact_version: null,
    region_runs: last_run ? [last_run] : [],
    runs_read_failed: false,
    state_read_failed: false,
    lambda: { exists: true, function_name: "opsybots-cost-watchdog" },
    schedules: [{ name: "n", schedule_expression: "cron(0 13 ? * MON *)", state: "ENABLED" }],
    ...rest,
  };
}

/** Minimal RunHeader factory for the severity roll-up tests: everything but the severity counts
 *  is incidental to what's being summed. */
function runHeader(severity: Partial<SeverityCounts> = {}): RunHeader {
  return {
    schema_version: "1.0",
    agent_id: "cost-watchdog",
    agent_version: "v0.4.0",
    run_id: "r1",
    run_started_at: new Date(NOW - DAY).toISOString(),
    run_completed_at: new Date(NOW - DAY).toISOString(),
    run_status: "success",
    run_error: null,
    scope: { aws_account_id: "111122223333", aws_region: "us-east-1", environment: "prod" },
    summary: {
      findings_count: 0,
      severity_counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0, ...severity },
      headline: "ok",
    },
    metrics: { tokens_input: 0, tokens_output: 0, model_cost_usd: 0, duration_seconds: 0 },
  };
}

describe("getAccountHealth", () => {
  it("assembles rows + badge + summary line from discovered agents", async () => {
    const deps: AccountHealthDeps = {
      discover: async () => [summary()],
      now: () => NOW,
    };
    const h = await getAccountHealth(account, deps);
    expect(h.rows).toHaveLength(1);
    expect(h.rows[0]!.deployed).toBe(true);
    expect(h.badge).toBe("upgrade"); // deployed, never-run => no attention => upgrade (artifact_version null = pre-C)
    expect(h.summary.map((p) => p.text).join(" · ")).toBe("1 agent · no scans yet");
  });

  it("returns a disconnected health when discovery throws (role gone / no access)", async () => {
    const deps: AccountHealthDeps = {
      discover: async () => {
        throw new Error("AccessDenied");
      },
      now: () => NOW,
    };
    const h = await getAccountHealth(account, deps);
    expect(h.rows).toEqual([]);
    expect(h.badge).toBe("disconnected");
    expect(h.summary).toEqual([{ text: "can't reach this account", tone: "muted" }]);
  });

  it("sums severity across every agent and region, from summaries it already read", async () => {
    const health = await getAccountHealth(account, {
      discover: async () => [
        summary({ agent_id: "cost-watchdog", region_runs: [runHeader({ critical: 1, high: 2 })] }),
        summary({
          agent_id: "iam-auditor",
          region_runs: [runHeader({ critical: 2 }), runHeader({ high: 1 })],
        }),
      ],
      now: () => NOW,
    });
    expect(health.severity.critical).toBe(3);
    expect(health.severity.high).toBe(3);
  });

  it("reports all-zero severity for an account it could not reach", async () => {
    const health = await getAccountHealth(account, {
      discover: async () => {
        throw new Error("denied");
      },
      now: () => NOW,
    });
    expect(health.severity).toEqual({ critical: 0, high: 0, medium: 0, low: 0, info: 0 });
    expect(health.badge).toBe("disconnected");
  });
});

// Injected deps, not vi.mock. getAccountHealth is called from healthForActive in the SAME
// module, and an ESM import binding resolves locally, so vi.spyOn on the module namespace
// would never intercept it. The codebase already uses this shape (AccountHealthDeps,
// SweepDeps, PrewarmDeps), so it also keeps the file free of module-mocking order hazards.
function acct(accountId: string): Account {
  return {
    accountId,
    label: accountId,
    roleArn: "arn:role",
    externalId: "e",
    region: "us-east-1",
    resourcePrefix: "p",
  };
}

const EMPTY_HEALTH = {
  rows: [],
  badge: "ok" as const,
  summary: [],
  severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
  deployedConfig: { agentIds: [], regions: null, orgContext: null },
  inference: null,
};

describe("healthForActive", () => {
  it("never exceeds the fan-out limit", async () => {
    let inFlight = 0;
    let peak = 0;
    const deps: HealthForActiveDeps = {
      listAccounts: async (_t, ids) => ids.map(acct),
      health: async () => {
        inFlight++;
        peak = Math.max(peak, inFlight);
        await new Promise((r) => setTimeout(r, 5));
        inFlight--;
        return EMPTY_HEALTH;
      },
    };

    const ids = Array.from({ length: 20 }, (_, i) => `acct-${i}`);
    const out = await healthForActive("t1", ids, { kind: "all" }, deps);

    expect(Object.keys(out)).toHaveLength(20);
    expect(peak).toBeLessThanOrEqual(ACCOUNT_FANOUT_LIMIT);
    // Prove the assertion has teeth: with 20 accounts and a 5ms hold, an unbounded map
    // would peak at 20, so this must be strictly below the input size.
    expect(peak).toBeLessThan(ids.length);
  });

  it("loads the account rows in one call, not one per id", async () => {
    const listAccounts = vi.fn(async (_t: string, ids: string[]) => ids.map(acct));
    await healthForActive(
      "t1",
      ["a", "b", "c"],
      { kind: "all" },
      {
        listAccounts,
        health: async () => EMPTY_HEALTH,
      },
    );
    expect(listAccounts).toHaveBeenCalledTimes(1);
    expect(listAccounts).toHaveBeenCalledWith("t1", ["a", "b", "c"], { kind: "all" });
  });

  it("omits an account the repo did not return rather than failing the batch", async () => {
    // listForTenantIds uses allSettled and drops undecryptable rows, so a requested id can
    // legitimately be absent. The page renders that account's card as disconnected.
    const out = await healthForActive(
      "t1",
      ["a", "bad"],
      { kind: "all" },
      {
        listAccounts: async () => [acct("a")],
        health: async () => EMPTY_HEALTH,
      },
    );
    expect(Object.keys(out)).toEqual(["a"]);
  });

  it("isolates a health() rejection to just that account, not the whole pool", async () => {
    // Unlike the previous test (the repo dropping a row), this is deps.health() itself
    // rejecting. The worker must catch it locally rather than relying on getAccountHealth's
    // internal catch, which does not cover every path (see the comment in the worker).
    const health = vi.fn(async (a: Account) => {
      if (a.accountId === "bad") throw new Error("boom");
      return EMPTY_HEALTH;
    });
    const out = await healthForActive(
      "t1",
      ["a", "bad", "c"],
      { kind: "all" },
      {
        listAccounts: async (_t, ids) => ids.map(acct),
        health,
      },
    );
    expect(Object.keys(out).sort()).toEqual(["a", "bad", "c"]);
    expect(out.a).toEqual(EMPTY_HEALTH);
    expect(out.c).toEqual(EMPTY_HEALTH);
    expect(out.bad).toEqual({
      rows: [],
      badge: "disconnected",
      summary: [{ text: "can't reach this account", tone: "muted" }],
      severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      deployedConfig: { agentIds: [], regions: null, orgContext: null },
      inference: null,
    });
  });
});

/**
 * An agent whose version is not a CFN ArtifactVersion reads unknown, and unknown claims an upgrade:
 * the template is the only deploy track, so no account has a version that somebody else manages.
 */
describe("getAccountHealth claims an upgrade for an unknown version", () => {
  const account = {
    accountId: "444455556666",
    label: "prod",
    roleArn: "arn:aws:iam::444455556666:role/r",
    externalId: "x",
    region: "us-east-1",
    resourcePrefix: "example",
  };

  function summaryWith(artifact: string): AgentSummary {
    return {
      agent_id: "cost-watchdog",
      agent_version: null,
      artifact_version: artifact,
      region_runs: [],
      runs_read_failed: false,
      state_read_failed: false,
      lambda: { exists: true, function_name: "example-cost-watchdog", artifact_version: artifact },
      schedules: [],
    };
  }

  it("claims an upgrade on an unknown version", async () => {
    const health = await getAccountHealth(account, {
      discover: async () => [summaryWith("git-97bf644")],
      now: () => Date.now(),
    });
    expect(health.rows[0]?.upgradeAvailable).toBe(true);
  });
});

/**
 * The bug this covers: the Fleet grid's own views come from `resolveRequestContext`, which honours
 * the account-selection cookie, while `currentTenantAccount` resolved straight to
 * `firstActiveForTenant`. On a tenant with two connected accounts,
 * switching to account B showed B's agents while every card's cadence, the whole Schedules section
 * and its "Manage agent schedules" link described account A. Nothing failed: agent ids are
 * identical across accounts, so the join succeeded silently.
 */
describe("currentTenantAccount", () => {
  const A = acct("111111111111");
  const B = acct("222222222222");

  beforeEach(() => {
    selectedCookie = null;
    selectedInRepo = null;
    firstActiveInRepo = null;
    repoCalls = [];
    tenantScope = { kind: "all" };
  });

  it("resolves the SELECTED account, not the first active one, when a selection is live", async () => {
    selectedCookie = B.accountId;
    selectedInRepo = B;
    firstActiveInRepo = A;

    expect(await currentTenantAccount()).toBe(B);
    expect(repoCalls).toEqual([`getForTenant:tenant-1:${B.accountId}`]);
  });

  it("falls back to the first active account when nothing is selected", async () => {
    firstActiveInRepo = A;

    expect(await currentTenantAccount()).toBe(A);
    expect(repoCalls).toEqual(["firstActiveForTenant:tenant-1"]);
  });

  /** A stale cookie (the account was removed or disabled) must not resolve to null and blank the
   *  schedule section: `resolveContext` falls through to the default in exactly this case, and the
   *  two have to agree or the page describes an account the grid is not showing. */
  it("falls through to the first active account when the selection is stale", async () => {
    selectedCookie = "999999999999";
    selectedInRepo = null;
    firstActiveInRepo = A;

    expect(await currentTenantAccount()).toBe(A);
    expect(repoCalls).toEqual([
      "getForTenant:tenant-1:999999999999",
      "firstActiveForTenant:tenant-1",
    ]);
  });

  it("returns null for a tenant with no connected accounts", async () => {
    expect(await currentTenantAccount()).toBeNull();
  });

  /** The mock above matches on the cookie NAME as a literal (a hoisted vi.mock factory cannot
   *  safely close over an import), so pin that literal against the shared constant: this function
   *  and `resolveContext` have to read the same cookie or they resolve different accounts. */
  it("reads the same selection cookie the request context reads", () => {
    expect(SELECTED_ACCOUNT_COOKIE).toBe("opsybots_selected_account");
  });
});

/**
 * `currentTenantAccount` threads `resolveTenant()`'s `scope` into both `getForTenant` and
 * `firstActiveForTenant`. The repo mock above honors `scope` via the real `scopeAllows()`, so
 * replacing the threaded `scope` with a hardcoded `{ kind: "all" }` must fail at least one of
 * these.
 */
describe("currentTenantAccount honors scope (SF-07)", () => {
  const A = acct("111111111111");
  const B = acct("222222222222");

  beforeEach(() => {
    selectedCookie = null;
    selectedInRepo = null;
    firstActiveInRepo = null;
    repoCalls = [];
    tenantScope = { kind: "all" };
  });

  it("resolves the selected account when it is in scope", async () => {
    tenantScope = { kind: "accounts", accountIds: [B.accountId] };
    selectedCookie = B.accountId;
    selectedInRepo = B;
    firstActiveInRepo = A; // out of scope; must not be reached

    expect(await currentTenantAccount()).toBe(B);
    expect(repoCalls).toEqual([`getForTenant:tenant-1:${B.accountId}`]);
  });

  // THE INVARIANT SF-07 EXISTS TO ESTABLISH: a cookie naming an account outside the caller's
  // scope must behave exactly like a stale cookie naming a removed account, and fall through to
  // the in-scope fallback. It must NEVER resolve the out-of-scope account, even though the repo
  // itself still holds a live row for it (distinct from a removed/disabled account).
  it("falls through to the first active account when the selected account is out of scope", async () => {
    tenantScope = { kind: "accounts", accountIds: [A.accountId] };
    selectedCookie = B.accountId;
    selectedInRepo = B; // exists in the datastore, but outside this caller's scope
    firstActiveInRepo = A;

    expect(await currentTenantAccount()).toBe(A);
    expect(repoCalls).toEqual([
      `getForTenant:tenant-1:${B.accountId}`,
      "firstActiveForTenant:tenant-1",
    ]);
  });

  it("resolves null when scope excludes every account, including the first active one", async () => {
    tenantScope = { kind: "accounts", accountIds: [] };
    firstActiveInRepo = A; // exists, but the empty allowlist excludes it too

    expect(await currentTenantAccount()).toBeNull();
    expect(repoCalls).toEqual(["firstActiveForTenant:tenant-1"]);
  });

  it('is unchanged for an unscoped ({ kind: "all" }) caller', async () => {
    tenantScope = { kind: "all" };
    firstActiveInRepo = A;

    expect(await currentTenantAccount()).toBe(A);
  });
});
