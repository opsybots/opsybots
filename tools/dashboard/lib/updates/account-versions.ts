// SPDX-License-Identifier: Apache-2.0
/**
 * Each connected account's deployed agent version, read through its reader role (customer-edition
 * check-in and updates spec 4.4, "Why the account versions are stored").
 *
 * The jobs pass records these so the update notice can say "2 accounts left" on every page without a
 * cross-account call per render. This module is the read: one `GetFunction` per agent per account,
 * through a `describe` the caller supplies (the live one is `describeAgentLambda` over
 * `contextForAccount`), so the logic here stays pure and testable.
 *
 * Imported by the jobs bundle, so it imports nothing from `next/*` and only types from the AWS and
 * registry modules.
 */
import type { LambdaState } from "@/lib/aws/lambda";
import type { Account } from "@/lib/multiaccount/registry";
import { compareRelease, parseRelease, type Release } from "@/lib/install/versions";

/**
 * The cached result of reading one connected account's deployed agent version (customer-edition
 * check-in and updates spec 4.4). The release_check repo stores this shape; `readAccountVersions`
 * below produces it.
 */
export interface StoredAccountVersion {
  connectedAccountId: string;
  awsAccountId: string;
  /** The lowest agent version across the account's stacks, "unknown" when unreadable, "none" when it has no stack. */
  lowest: string | "unknown" | "none";
  /** The instant of the read, as `Date.prototype.toISOString` writes it. */
  readAt: string;
}

/**
 * The most `describe` calls in flight at once. It is the same bound as `ACCOUNT_FANOUT_LIMIT` in
 * `lib/fleet/account-health.ts`, which is not imported because that module imports `next/headers`
 * and this one must stay loadable by the jobs bundle. Keep the two equal.
 */
export const ACCOUNT_VERSIONS_FANOUT = 4;

/** One account's progress: set `unknown` once anything about it cannot be read. */
interface Progress {
  unknown: boolean;
  /** The existing agents' versions, each with its place in `agentIds` so ties resolve in a fixed order. */
  found: { index: number; raw: string; release: Release }[];
}

/**
 * For every account, the lowest `artifact_version` among its agents whose Lambda exists, as that
 * agent's own string (a `-main.<sha>` suffix kept, though ignored when comparing). `"none"` when no
 * agent exists there. `"unknown"` when an existing agent's version is missing or does not parse, or
 * `describe` throws for any agent: a partial read must never pass for "everything is current".
 *
 * Output follows `accounts`, one entry per account. A connected account's `accountId` is both its
 * identifier within the install and its 12-digit AWS account id, so it fills both fields.
 *
 * At most `ACCOUNT_VERSIONS_FANOUT` `describe` calls run at once, across all accounts together. Once
 * an account is unknown, its remaining agents are not asked about, so a revoked reader role costs
 * a few failed calls instead of one per agent.
 */
export async function readAccountVersions(
  accounts: readonly Account[],
  agentIds: readonly string[],
  describe: (account: Account, agentId: string) => Promise<LambdaState>,
  now: Date,
): Promise<StoredAccountVersion[]> {
  const progress: Progress[] = accounts.map(() => ({ unknown: false, found: [] }));
  // Account-major, so a worker finishes an account's agents before the queue reaches the next one.
  const tasks = accounts.flatMap((_, accountIndex) =>
    agentIds.map((agentId, index) => ({ accountIndex, agentId, index })),
  );

  let next = 0;
  async function worker(): Promise<void> {
    for (;;) {
      const task = tasks[next++];
      if (!task) return;
      const state = progress[task.accountIndex]!;
      if (state.unknown) continue;
      let lambda: LambdaState;
      try {
        lambda = await describe(accounts[task.accountIndex]!, task.agentId);
      } catch {
        state.unknown = true;
        continue;
      }
      if (!lambda.exists) continue;
      const raw = lambda.artifact_version;
      const release = parseRelease(raw);
      if (typeof raw !== "string" || release === null) {
        state.unknown = true;
        continue;
      }
      state.found.push({ index: task.index, raw, release });
    }
  }
  await Promise.all(
    Array.from({ length: Math.min(ACCOUNT_VERSIONS_FANOUT, tasks.length) }, worker),
  );

  const readAt = now.toISOString();
  return accounts.map((account, i) => {
    const state = progress[i]!;
    let lowest: string;
    if (state.unknown) {
      lowest = "unknown";
    } else if (state.found.length === 0) {
      lowest = "none";
    } else {
      const sorted = [...state.found].sort(
        (a, b) => compareRelease(a.release, b.release) || a.index - b.index,
      );
      lowest = sorted[0]!.raw;
    }
    return { connectedAccountId: account.accountId, awsAccountId: account.accountId, lowest, readAt };
  });
}
