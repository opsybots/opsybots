// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { and, asc, eq, inArray, count, sql } from "drizzle-orm";
import { connectedAccounts, agentSchedules } from "./schema";
import { rowToAccount } from "./to-account";
import type { TenancyDb } from "./db";
import type { SecretCrypto } from "./crypto";
import { WRITE_BATCH } from "./dsql-limits";
import type { Account, AccountOption } from "@/lib/multiaccount/registry";
import { getDb, withTx } from "./db";
import { kmsCrypto } from "./crypto";
import { logOpsError, OPS_EVENTS } from "@/lib/observability/ops-event";
import { type ViewerScope } from "@/lib/auth/viewer-scope";

/**
 * The scope's contribution to a WHERE clause, or undefined when it constrains nothing.
 *
 * Filtering in SQL rather than in JavaScript is deliberate: a scoped member's query must never
 * MATERIALIZE a row they may not see, so no future logging, error or serialization path can
 * surface one by accident.
 *
 * An empty allowlist yields `inArray(col, [])`, which matches nothing. That is the correct
 * reading of "scoped to no accounts" and it is the case account-disconnect produces on its own.
 */
function scopeFilter(scope: ViewerScope) {
  return scope.kind === "all" ? undefined : inArray(connectedAccounts.accountId, scope.accountIds);
}

export type AccountStatus = "pending" | "active" | "disabled" | "tearing_down" | "disconnecting";

/** The statuses that mean an account is connected, or on its way. Any surface that needs to know
 *  "has this tenant connected an account" must count against this same set, not every row, or two of
 *  them will disagree. */
export const CONNECTED_ACCOUNT_STATUSES = ["active", "pending"] as const;

export interface SweepRow {
  /** The row's primary key. Carried so markSwept can stamp by id after the probe (#183). */
  id: string;
  tenantId: string;
  accountId: string;
  label: string;
  status: "pending" | "active" | "tearing_down";
  roleArn: string;
  externalId: string;
  region: string;
  bucket: string | null;
  resourcePrefix: string;
}

export interface AccountSummary {
  accountId: string;
  label: string;
  status: string;
  region: string;
  enabledAgents: string[] | null;
  /** The dashboard stack's ARN when its own nested stack runs this account's agents, else null. */
  managedByStack: string | null;
}

export interface StackManagedInput {
  accountId: string;
  label: string;
  roleArn: string;
  externalId: string;
  region: string;
  resourcePrefix: string;
  enabledAgents: string[];
  stackName: string;
  managedByStack: string;
}

export interface AccountInput {
  accountId: string;
  label: string;
  roleArn: string;
  externalId: string;
  region: string;
  resourcePrefix: string;
  bucket?: string | null;
  enabledAgents?: string[] | null;
  stackName?: string | null;
  status?: AccountStatus;
}

export interface TeardownInfo {
  accountId: string;
  status: string;
  region: string;
  resourcePrefix: string;
  bucket: string | null;
  roleArn: string;
  externalId: string;
  stackName: string | null;
  /** The dashboard stack's ARN when its own nested stack runs this account's agents, else null. */
  managedByStack: string | null;
}

/**
 * Rows decrypted per wave in listForSweep. Bounds the KMS burst a large fleet would otherwise
 * fire every ten minutes; see that method's comment for why fail-fast plus unbounded was the
 * combination that lets one bad row fail the whole pass (#183).
 */
export const SWEEP_DECRYPT_CONCURRENCY = 16;

/**
 * Rows the connected-account probe pass CLAIMS per invocation (#183).
 *
 * This is the memory/KMS bound, and it is not the same thing as the wall-clock bound in
 * lib/onboarding/sweep.ts. Both are needed and neither substitutes for the other: this one caps
 * what a pass pulls into memory and decrypts BEFORE any probing happens, the deadline caps how
 * long probing may run once it has. A deadline alone still loads and decrypts every row in the
 * fleet first; a row cap alone cannot know that today's rows are slower than yesterday's.
 *
 * Sized against the 30s probe-phase ceiling (PROBE_PHASE_CEILING_MS, lib/onboarding/sweep.ts; the
 * pass runs in the scheduled jobs Lambda, with no request in front of it). A probe is two
 * sequential AWS round trips, so figure 150-350ms per row depending on the customer's region: 60
 * rows is roughly 9-21s of probing, inside the budget with room for the prunes. The deadline is
 * what holds when that estimate is wrong, which is the assumption to distrust here: read-cost
 * estimates tend to be optimistic.
 *
 * At a fleet larger than this, a pass sweeps the stalest 60 and the rest wait their turn, so
 * full-fleet coverage degrades to (fleet / 60) x 10 minutes instead of falling off a cliff.
 */
export const SWEEP_ROW_LIMIT = 60;

/**
 * Rows the weekly-report prewarm claims per invocation (#183).
 *
 * Larger than SWEEP_ROW_LIMIT because this job is not racing the probe-phase ceiling (it is a
 * separate job in the pass, after the probe phase) and because a miss is far cheaper to defer: a
 * report needs warming once per account per WEEK, and the sweep fires ~1008 times a week, so even
 * this bound covers a fleet two orders of magnitude beyond anything plausible. What it prevents is
 * the per-pass AWS call volume, which is the real cost here: each account costs a header-tier read
 * of every agent, roughly 37 AWS calls, so an unbounded pass over a four-figure fleet is tens of
 * thousands of calls every ten minutes.
 *
 * It shares `last_swept_at` with the probe pass rather than keeping its own cursor. That means
 * the two rotate through the fleet at the same rate, offset by a page, which is harmless: both
 * reach every account, and a second cursor column for a job that needs to run weekly would be
 * machinery bought for nothing.
 */
export const PREWARM_ROW_LIMIT = 200;

export function makeAccountsRepo(deps: { db: TenancyDb; crypto: SecretCrypto }) {
  const { db, crypto } = deps;

  /**
   * Stamp `last_swept_at = now()` on the given rows (#183).
   *
   * Raw SQL, deliberately: drizzle's `.update()` fires the `$onUpdate` hook on
   * `connected_accounts.updated_at`, and that column means "this row's configuration changed".
   * Bumping it every ten minutes for every account would make it useless for the question it
   * exists to answer.
   *
   * Called after a probe REGARDLESS of outcome. Stamping only on success would leave an account
   * whose assume-role always throws permanently stalest, so it would be re-probed at the head of
   * every pass and the rest of the fleet behind it would starve.
   *
   * A free function rather than a method so listForSweep can call it without `this`, which would
   * otherwise make the invariant depend on the repo never being destructured.
   */
  async function markSwept(ids: string[]): Promise<void> {
    // One statement per WRITE_BATCH ids, because Aurora DSQL rejects a statement that modifies
    // more than 3,000 rows. An empty list issues nothing.
    for (let i = 0; i < ids.length; i += WRITE_BATCH) {
      const chunk = ids.slice(i, i + WRITE_BATCH);
      await db.execute(
        sql`update ${connectedAccounts} set last_swept_at = now() where ${inArray(connectedAccounts.id, chunk)}`,
      );
    }
  }

  return {
    markSwept,
    /** Active accounts for a tenant, ExternalIds decrypted (for assume-role). */
    async listForTenant(tenantId: string, scope: ViewerScope): Promise<Account[]> {
      const rows = await db
        .select()
        .from(connectedAccounts)
        .where(
          and(
            eq(connectedAccounts.tenantId, tenantId),
            eq(connectedAccounts.status, "active"),
            scopeFilter(scope),
          ),
        );
      // Fail-fast: if any row's ExternalId can't be decrypted we reject the whole
      // list rather than silently drop an account (a missing secret is a real error).
      return Promise.all(rows.map(async (r) => rowToAccount(r, await crypto.decrypt(r.externalIdCipher))));
    },

    /** Lightweight switcher options — no decrypt. */
    async listOptionsForTenant(tenantId: string, scope: ViewerScope): Promise<AccountOption[]> {
      const rows = await db
        .select({ accountId: connectedAccounts.accountId, label: connectedAccounts.label })
        .from(connectedAccounts)
        .where(
          and(
            eq(connectedAccounts.tenantId, tenantId),
            eq(connectedAccounts.status, "active"),
            scopeFilter(scope),
          ),
        );
      return rows;
    },

    async getForTenant(tenantId: string, accountId: string, scope: ViewerScope): Promise<Account | null> {
      const [r] = await db
        .select()
        .from(connectedAccounts)
        .where(
          and(
            eq(connectedAccounts.tenantId, tenantId),
            eq(connectedAccounts.accountId, accountId),
            eq(connectedAccounts.status, "active"),
            scopeFilter(scope),
          ),
        );
      if (!r) return null;
      return rowToAccount(r, await crypto.decrypt(r.externalIdCipher));
    },

    /** Several active accounts for one tenant in ONE query. Rows whose decrypt fails are
     *  dropped rather than failing the batch: one bad ciphertext must not blank the page. */
    async listForTenantIds(tenantId: string, accountIds: string[], scope: ViewerScope): Promise<Account[]> {
      if (accountIds.length === 0) return [];
      const rows = await db
        .select()
        .from(connectedAccounts)
        .where(
          and(
            eq(connectedAccounts.tenantId, tenantId),
            inArray(connectedAccounts.accountId, accountIds),
            eq(connectedAccounts.status, "active"),
            scopeFilter(scope),
          ),
        );
      const settled = await Promise.allSettled(
        rows.map(async (r) => rowToAccount(r, await crypto.decrypt(r.externalIdCipher))),
      );
      return settled.flatMap((s, i) => {
        if (s.status === "fulfilled") return [s.value];
        // Never log the ciphertext, the decrypted ExternalId, or the rejection's full payload
        // (either could carry them); only the account id and the error's name/label, matching
        // the ops-event convention elsewhere in this codebase.
        logOpsError(OPS_EVENTS.accountDecryptFailure, {
          accountId: rows[i]?.accountId ?? "unknown",
          error: s.reason instanceof Error ? s.reason.name : "unknown",
        });
        return [];
      });
    },

    /**
     * Rename a connection (its display label). Any status: a disabled or pending
     * connection is exactly the one you may want to relabel, and the label touches
     * nothing in AWS — every lookup keys off the account id.
     */
    async updateLabel(tenantId: string, accountId: string, label: string): Promise<void> {
      await db
        .update(connectedAccounts)
        .set({ label })
        .where(
          and(
            eq(connectedAccounts.tenantId, tenantId),
            eq(connectedAccounts.accountId, accountId),
          ),
        );
    },

    /** Overwrite the recorded enabled-agents list after a reconfigure. No-op unless active. */
    async updateEnabledAgents(tenantId: string, accountId: string, agents: string[]): Promise<void> {
      await db
        .update(connectedAccounts)
        .set({ enabledAgents: agents })
        .where(
          and(
            eq(connectedAccounts.tenantId, tenantId),
            eq(connectedAccounts.accountId, accountId),
            eq(connectedAccounts.status, "active"),
          ),
        );
    },

    /**
     * The tenant's default account when none is selected: the oldest active account,
     * ExternalId decrypted. Null when the tenant has no active accounts. Lets a
     * single-account tenant land on its account instead of the ambient bucket.
     */
    async firstActiveForTenant(tenantId: string, scope: ViewerScope): Promise<Account | null> {
      const [r] = await db
        .select()
        .from(connectedAccounts)
        .where(
          and(
            eq(connectedAccounts.tenantId, tenantId),
            eq(connectedAccounts.status, "active"),
            scopeFilter(scope),
          ),
        )
        .orderBy(connectedAccounts.createdAt)
        .limit(1);
      if (!r) return null;
      return rowToAccount(r, await crypto.decrypt(r.externalIdCipher));
    },

    /** Pending (not-yet-verified) account for a tenant, ExternalId decrypted. */
    async getPendingForTenant(tenantId: string, accountId: string): Promise<Account | null> {
      const [r] = await db
        .select()
        .from(connectedAccounts)
        .where(
          and(
            eq(connectedAccounts.tenantId, tenantId),
            eq(connectedAccounts.accountId, accountId),
            eq(connectedAccounts.status, "pending"),
          ),
        );
      if (!r) return null;
      return rowToAccount(r, await crypto.decrypt(r.externalIdCipher));
    },

    /** Flip a pending row to active (verified). No-op if not pending (active/disabled/missing). */
    async activate(tenantId: string, accountId: string): Promise<void> {
      await db
        .update(connectedAccounts)
        .set({ status: "active" })
        .where(
          and(
            eq(connectedAccounts.tenantId, tenantId),
            eq(connectedAccounts.accountId, accountId),
            eq(connectedAccounts.status, "pending"),
          ),
        );
    },

    /** Flip an active row to disabled (broken/revoked role). No-op unless active. */
    async disable(tenantId: string, accountId: string): Promise<void> {
      await db
        .update(connectedAccounts)
        .set({ status: "disabled" })
        .where(
          and(
            eq(connectedAccounts.tenantId, tenantId),
            eq(connectedAccounts.accountId, accountId),
            eq(connectedAccounts.status, "active"),
          ),
        );
    },

    /** True if a disabled row exists for this tenant+account (re-onboard guard). */
    async hasDisabled(tenantId: string, accountId: string): Promise<boolean> {
      const [r] = await db
        .select({ id: connectedAccounts.id })
        .from(connectedAccounts)
        .where(
          and(
            eq(connectedAccounts.tenantId, tenantId),
            eq(connectedAccounts.accountId, accountId),
            eq(connectedAccounts.status, "disabled"),
          ),
        );
      return Boolean(r);
    },

    /**
     * All pending+active+tearing_down accounts across ALL tenants, ExternalId decrypted.
     * Background-sweep only.
     *
     * Fail-soft and bounded, both deliberately (#183). This is the one cross-tenant read in the
     * sweep, so a fail-fast `Promise.all` here would let ONE undecryptable ciphertext reject the
     * whole array and stop weekly report delivery for every account. Skipping one account is strictly better than skipping all of them,
     * so a row whose decrypt fails is dropped and logged rather than propagated.
     *
     * The concurrency bound is the other half: at a few thousand connected accounts an unbounded
     * map fires that many simultaneous KMS Decrypts every ten minutes, which is where the
     * throttle that triggered the fail-fast came from in the first place. KMS Decrypt is memoized
     * by ciphertext (lib/tenancy/crypto.ts), but do NOT assume the sweep rides that memo: its TTL
     * is ten minutes and the sweep's cadence is ten minutes, so whether a pass hits or misses is
     * decided by EventBridge's schedule jitter. Treat the decrypt cost as paid every pass; the
     * memo is what keeps the SECOND listForSweep of the same pass (the report prewarm's) free.
     *
     * Contrast listForTenant above, which is deliberately still fail-fast: that one serves a
     * single tenant's own request, where a missing secret IS the answer to their question.
     *
     * BOUNDED AND ORDERED (#183). `limit` caps how many rows one pass claims, and the ordering is
     * what makes a capped pass still reach every account:
     *
     *  - pending and tearing_down rows sort BEFORE active ones. Both are transient states a human
     *    is watching (the connect wizard polls for pending→active; teardown waits for the stack to
     *    go), and both are rare by construction, so giving them the head of the queue costs the
     *    bulk almost nothing and keeps onboarding latency off the fleet size.
     *  - within a priority band, stalest first, NULLs (never swept) first of all.
     *
     * Because markSwept stamps whether or not the probe succeeded, a permanently failing account
     * goes to the back of the queue like any other and cannot wedge the head of the line.
     *
     * `limit` is OPTIONAL and unbounded by default, deliberately. Four jobs call this per sweep
     * pass and they do not want the same bound: the probe pass takes SWEEP_ROW_LIMIT and the
     * report prewarm takes PREWARM_ROW_LIMIT, but the two delivery passes
     * (lib/reports/deliver{,-slack}.ts) stay unbounded because their per-row cost is a couple of
     * indexed DB reads that mostly short-circuit on the delivery ledger, and bounding them would
     * trade nothing for a customer-visible symptom: a weekly report email arriving days late.
     * Defaulting the bound here would have applied it to all four silently.
     */
    async listForSweep(limit?: number): Promise<SweepRow[]> {
      const query = db
        .select()
        .from(connectedAccounts)
        .where(inArray(connectedAccounts.status, ["pending", "active", "tearing_down"]))
        .orderBy(
          // `status = 'active'` is false (sorts first) for pending/tearing_down. Written as a
          // boolean rather than a CASE so the intent survives a fourth sweepable status being
          // added: anything that is not steady-state active is treated as latency-sensitive.
          asc(sql`${connectedAccounts.status} = 'active'`),
          sql`${connectedAccounts.lastSweptAt} ASC NULLS FIRST`,
        );
      const rows = await (limit === undefined ? query : query.limit(limit));

      const out: SweepRow[] = [];
      const undecryptable: string[] = [];
      for (let i = 0; i < rows.length; i += SWEEP_DECRYPT_CONCURRENCY) {
        const chunk = rows.slice(i, i + SWEEP_DECRYPT_CONCURRENCY);
        const settled = await Promise.allSettled(
          chunk.map(async (r) => ({
            id: r.id,
            tenantId: r.tenantId,
            accountId: r.accountId,
            label: r.label,
            status: r.status as "pending" | "active" | "tearing_down",
            roleArn: r.roleArn,
            externalId: await crypto.decrypt(r.externalIdCipher),
            region: r.region,
            bucket: r.bucket,
            resourcePrefix: r.resourcePrefix,
          })),
        );
        settled.forEach((s, j) => {
          if (s.status === "fulfilled") {
            out.push(s.value);
            return;
          }
          // tenantId as well as accountId, unlike listForTenantIds: this read spans tenants, so
          // the tenant is what makes a bad row findable. Never the ciphertext, the decrypted
          // ExternalId, or the rejection's message, only the error's name (an AWS SDK error puts
          // its service error code there, which is the diagnostic bit).
          logOpsError(OPS_EVENTS.accountDecryptFailure, {
            tenantId: chunk[j]?.tenantId ?? "unknown",
            accountId: chunk[j]?.accountId ?? "unknown",
            error: s.reason instanceof Error ? s.reason.name : "unknown",
          });
          const id = chunk[j]?.id;
          if (id) undecryptable.push(id);
        });
      }
      // A dropped row still consumed one of this pass's `limit` slots, and it never reaches the
      // caller, so nothing downstream can stamp it. Left unstamped it keeps its NULL
      // last_swept_at, sorts first forever, and burns a slot of EVERY pass while never being
      // probed. Stamping it here is what keeps a bad ciphertext costing one account instead of
      // wedging the head of the queue. This is a write inside a read for exactly that reason;
      // the alternative is leaking dropped ids out through the return type so the caller can do
      // it, which spreads the invariant across two modules.
      if (undecryptable.length > 0) await markSwept(undecryptable);
      return out;
    },

    /** One (tenant, account) sweep-shaped row, ExternalId decrypted. Report delivery lookup. */
    async getSweepRow(tenantId: string, accountId: string): Promise<SweepRow | null> {
      const [r] = await db
        .select()
        .from(connectedAccounts)
        .where(and(eq(connectedAccounts.tenantId, tenantId), eq(connectedAccounts.accountId, accountId)));
      if (!r) return null;
      return {
        id: r.id,
        tenantId: r.tenantId,
        accountId: r.accountId,
        label: r.label,
        status: r.status as "pending" | "active" | "tearing_down",
        roleArn: r.roleArn,
        externalId: await crypto.decrypt(r.externalIdCipher),
        region: r.region,
        bucket: r.bucket,
        resourcePrefix: r.resourcePrefix,
      };
    },

    /** All accounts (any status) for the Connected Accounts page. No decrypt; safe fields only. */
    async listSummariesForTenant(tenantId: string, scope: ViewerScope): Promise<AccountSummary[]> {
      return db
        .select({
          accountId: connectedAccounts.accountId,
          label: connectedAccounts.label,
          status: connectedAccounts.status,
          region: connectedAccounts.region,
          enabledAgents: connectedAccounts.enabledAgents,
          managedByStack: connectedAccounts.managedByStack,
        })
        .from(connectedAccounts)
        .where(and(eq(connectedAccounts.tenantId, tenantId), scopeFilter(scope)));
    },

    /** Count of accounts connected or on their way (active or pending). */
    async countActiveOrPending(tenantId: string): Promise<number> {
      const [r] = await db
        .select({ n: count() })
        .from(connectedAccounts)
        .where(
          and(
            eq(connectedAccounts.tenantId, tenantId),
            inArray(connectedAccounts.status, CONNECTED_ACCOUNT_STATUSES),
          ),
        );
      return Number(r?.n ?? 0);
    },

    async create(tenantId: string, input: AccountInput): Promise<Account> {
      const cipher = await crypto.encrypt(input.externalId);
      const [r] = await db
        .insert(connectedAccounts)
        .values({
          tenantId,
          accountId: input.accountId,
          label: input.label,
          roleArn: input.roleArn,
          externalIdCipher: cipher,
          region: input.region,
          resourcePrefix: input.resourcePrefix,
          bucket: input.bucket ?? null,
          enabledAgents: input.enabledAgents ?? null,
          stackName: input.stackName ?? null,
          status: input.status ?? "active",
        })
        .returning();
      return rowToAccount(r!, input.externalId);
    },

    /**
     * Register (or refresh) the dashboard's own account as managed by the dashboard stack.
     * Insert sets every field; update replaces everything except label, last_swept_at and created_at,
     * clears an explicit bucket (a nested stack's findings bucket is always `<prefix>-agent-findings`,
     * so a bucket the wizard stored for an earlier stack would point the reads elsewhere), and
     * reactivates the row. Select then insert or update, never ON CONFLICT.
     * The ExternalId is encrypted BEFORE the transaction: a withTx callback may be retried, so it
     * must make no AWS call.
     */
    async upsertStackManaged(
      tenantId: string,
      input: StackManagedInput,
    ): Promise<"created" | "updated"> {
      const cipher = await crypto.encrypt(input.externalId);
      return withTx(async (tx) => {
        const [existing] = await tx
          .select({ id: connectedAccounts.id })
          .from(connectedAccounts)
          .where(
            and(
              eq(connectedAccounts.tenantId, tenantId),
              eq(connectedAccounts.accountId, input.accountId),
            ),
          );
        if (!existing) {
          await tx.insert(connectedAccounts).values({
            tenantId,
            accountId: input.accountId,
            label: input.label,
            roleArn: input.roleArn,
            externalIdCipher: cipher,
            region: input.region,
            resourcePrefix: input.resourcePrefix,
            bucket: null,
            enabledAgents: input.enabledAgents,
            stackName: input.stackName,
            managedByStack: input.managedByStack,
            status: "active",
          });
          return "created" as const;
        }
        await tx
          .update(connectedAccounts)
          .set({
            roleArn: input.roleArn,
            externalIdCipher: cipher,
            region: input.region,
            resourcePrefix: input.resourcePrefix,
            bucket: null,
            enabledAgents: input.enabledAgents,
            stackName: input.stackName,
            managedByStack: input.managedByStack,
            status: "active",
          })
          .where(eq(connectedAccounts.id, existing.id));
        return "updated" as const;
      }, db);
    },

    /** Null the marker only where it equals `managedByStack`; true when a row changed. */
    async clearStackManaged(
      tenantId: string,
      accountId: string,
      managedByStack: string,
    ): Promise<boolean> {
      const rows = await db
        .update(connectedAccounts)
        .set({ managedByStack: null })
        .where(
          and(
            eq(connectedAccounts.tenantId, tenantId),
            eq(connectedAccounts.accountId, accountId),
            eq(connectedAccounts.managedByStack, managedByStack),
          ),
        )
        .returning({ id: connectedAccounts.id });
      return rows.length > 0;
    },

    /** Any-status row + decrypted ExternalId + stack info, for the teardown flow. */
    async getForTeardown(tenantId: string, accountId: string): Promise<TeardownInfo | null> {
      const [r] = await db
        .select()
        .from(connectedAccounts)
        .where(
          and(
            eq(connectedAccounts.tenantId, tenantId),
            eq(connectedAccounts.accountId, accountId),
          ),
        );
      if (!r) return null;
      return {
        accountId: r.accountId,
        status: r.status,
        region: r.region,
        resourcePrefix: r.resourcePrefix,
        bucket: r.bucket,
        roleArn: r.roleArn,
        externalId: await crypto.decrypt(r.externalIdCipher),
        stackName: r.stackName,
        managedByStack: r.managedByStack,
      };
    },

    /** Flip an active row to tearing_down (teardown initiated). No-op unless active. */
    async markTearingDown(tenantId: string, accountId: string): Promise<void> {
      await db
        .update(connectedAccounts)
        .set({ status: "tearing_down" })
        .where(
          and(
            eq(connectedAccounts.tenantId, tenantId),
            eq(connectedAccounts.accountId, accountId),
            eq(connectedAccounts.status, "active"),
          ),
        );
    },

    /** Restore a tearing_down row to active (teardown cancelled). No-op otherwise. */
    async reactivate(tenantId: string, accountId: string): Promise<void> {
      await db
        .update(connectedAccounts)
        .set({ status: "active" })
        .where(
          and(
            eq(connectedAccounts.tenantId, tenantId),
            eq(connectedAccounts.accountId, accountId),
            eq(connectedAccounts.status, "tearing_down"),
          ),
        );
    },

    /** active → disconnecting (disconnect-keep-data initiated). No-op unless active. */
    async markDisconnecting(tenantId: string, accountId: string): Promise<void> {
      await db
        .update(connectedAccounts)
        .set({ status: "disconnecting" })
        .where(
          and(
            eq(connectedAccounts.tenantId, tenantId),
            eq(connectedAccounts.accountId, accountId),
            eq(connectedAccounts.status, "active"),
          ),
        );
    },

    /** disconnecting → disabled (agents removed; findings kept). No-op unless disconnecting. */
    async finishDisconnect(tenantId: string, accountId: string): Promise<void> {
      await db
        .update(connectedAccounts)
        .set({ status: "disabled" })
        .where(
          and(
            eq(connectedAccounts.tenantId, tenantId),
            eq(connectedAccounts.accountId, accountId),
            eq(connectedAccounts.status, "disconnecting"),
          ),
        );
    },

    /** disconnecting → active (disconnect cancelled). No-op unless disconnecting. */
    async cancelDisconnecting(tenantId: string, accountId: string): Promise<void> {
      await db
        .update(connectedAccounts)
        .set({ status: "active" })
        .where(
          and(
            eq(connectedAccounts.tenantId, tenantId),
            eq(connectedAccounts.accountId, accountId),
            eq(connectedAccounts.status, "disconnecting"),
          ),
        );
    },

    async remove(tenantId: string, accountId: string): Promise<void> {
      await db
        .delete(agentSchedules)
        .where(and(eq(agentSchedules.tenantId, tenantId), eq(agentSchedules.accountId, accountId)));
      await db
        .delete(connectedAccounts)
        .where(
          and(eq(connectedAccounts.tenantId, tenantId), eq(connectedAccounts.accountId, accountId)),
        );
    },
  };
}

export type AccountsRepo = ReturnType<typeof makeAccountsRepo>;

/** The app-wired repo (real Postgres + KMS). Use in server actions / RSC. */
export function getAccountsRepo(): AccountsRepo {
  return makeAccountsRepo({ db: getDb(), crypto: kmsCrypto });
}
