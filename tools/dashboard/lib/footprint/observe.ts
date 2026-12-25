// SPDX-License-Identifier: Apache-2.0
import "server-only";
import type { Account } from "@/lib/multiaccount/registry";
import { contextForAccount } from "@/lib/multiaccount/context";
import { describeAgentLambda, listPrefixedFunctions, roleNameFromArn, type LambdaState } from "@/lib/aws/lambda";
import { listAgentSchedules, type ScheduleRule } from "@/lib/aws/eventbridge";
import { cachedListRunKeys, cachedFetchRunHeaders, cachedListAgentIds } from "@/lib/aws/s3-cache";
import { GetCallerIdentityCommand } from "@aws-sdk/client-sts";
import { managerContextForAccount } from "@/lib/fleet/manager-context";
import type { RunKeyMeta } from "@/lib/aws/s3";
import type { RunHeader } from "@/lib/schema/findings";
import type { AgentScheduleState, Observed } from "./reconcile";
import { COST_WINDOW_DAYS, type CostInputs, type CostRun } from "./cost";

/** Upper bound on run headers read for the cost total. Headers are cached and a run object is
 *  immutable, so repeat renders are cheap, but a long-lived daily fleet should not be able to
 *  turn one page load into an unbounded number of S3 reads. When the window holds more than this
 *  many runs, `CostInputs.runsCapped` is set so the page can say the total is partial. */
export const RUN_HEADER_CAP = 400;

const DAY_MS = 86_400_000;
/** Wide enough to cover the cost window with room to spare; the window filter does the real work.
 *  Exported so a listing that comes back AT this size can be treated as possibly truncated, both
 *  here and in a test that wants to construct that condition without hard-coding the number. */
export const KEY_LIMIT = 2000;

/** Header fetches are chunked at this size so one bad or throttled object loses only its own
 *  chunk of the cost total rather than the whole thing (`fetchRunHeaders`'s underlying
 *  `Promise.all` fails the entire batched read on a single rejection). */
const HEADER_CHUNK_SIZE = 50;

/** Upper bound on header-fetch chunks in flight at once.
 *
 *  Each chunk is HEADER_CHUNK_SIZE keys, and `fetchRunHeaders` delegates to `fetchEach`
 *  (lib/aws/s3.ts), whose default concurrency already caps a single chunk at 8 GetObject calls,
 *  each with its own KMS Decrypt, in flight. Firing every chunk through one `Promise.all` still
 *  let up to 8 chunks (400 / HEADER_CHUNK_SIZE) run at once, so the ceiling was 8 chunks x 8
 *  workers, about 64 concurrent reads, from one process. This bound cuts that to 3 x 8, about
 *  24, trading full parallel chunks for three chunks at a time. The codebase already learned a
 *  version of this lesson: see ACCOUNT_FANOUT_LIMIT in lib/fleet/account-health.ts. Exported so a
 *  test derives the bound from here rather than keeping its own copy. */
export const HEADER_CHUNK_CONCURRENCY = 3;

export interface FootprintInputs {
  observed: Observed;
  cost: CostInputs;
}

export interface ObserveDeps {
  listPrefixedFunctions(): Promise<string[]>;
  describeAgent(agentId: string): Promise<LambdaState>;
  listRules(agentId: string): Promise<ScheduleRule[]>;
  listRunKeys(agentId: string): Promise<RunKeyMeta[]>;
  fetchRunHeaders(keys: string[]): Promise<RunHeader[]>;
  /** Root-level `agent_id=` listing of the findings bucket. The ONE bucket read that always
   *  runs, whatever `agentIds` holds, which is what makes it usable as the bucket's proof of
   *  life on an account that has no runs yet. */
  listAgentIds(): Promise<string[]>;
  /** Resolves when the manager role was ACTUALLY assumed, and REJECTS when it could not be.
   *  There is deliberately no `false` resolution, and a stub that resolves one is lying about
   *  what the real probe can do: lib/fleet's `managerAvailable()` swallows its own errors and
   *  resolves false, so `settled()` below saw ok:true on a probe that had in fact failed and
   *  `anyReadSucceeded` could never be false in production. */
  probeManagerRole(): Promise<void>;
  now(): number;
}

/** The production wiring. Exported as a test seam: the manager probe's rejection is the whole
 *  point of finding 1 and it lives here, not in the pure part below. */
export function liveDeps(account: Account): ObserveDeps {
  const ctx = contextForAccount(account);
  return {
    listPrefixedFunctions: () => listPrefixedFunctions(ctx),
    describeAgent: (id) => describeAgentLambda(id, ctx),
    listRules: (id) => listAgentSchedules(id, ctx),
    listRunKeys: (id) => cachedListRunKeys(id, KEY_LIMIT, ctx, { window: true }),
    fetchRunHeaders: (keys) => cachedFetchRunHeaders(keys, ctx),
    listAgentIds: () => cachedListAgentIds(ctx),
    // Deliberately NOT lib/fleet's managerAvailable(): it catches its own errors and resolves
    // false, which collapses "the role is not assumable" into "we could not look" and made the
    // ok flag below meaningless. Calling the STS probe directly lets the failure propagate.
    probeManagerRole: async () => {
      await managerContextForAccount(account).clients.sts.send(new GetCallerIdentityCommand({}));
    },
    now: () => Date.now(),
  };
}

/** Never let one unreadable agent blank the page: a per-agent read that throws contributes
 *  nothing and the rest still render. Mirrors how getAccountHealth degrades.
 *
 *  `ok` is what separates "read succeeded and found nothing" from "read failed". Collapsing the
 *  two is how a healthy but idle account gets told its resources are missing. */
async function settled<T>(p: Promise<T>, fallback: T): Promise<{ value: T; ok: boolean }> {
  try {
    return { value: await p, ok: true };
  } catch {
    return { value: fallback, ok: false };
  }
}

/** Split `items` into chunks of at most `size`. */
function chunk<T>(items: T[], size: number): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += size) out.push(items.slice(i, i + size));
  return out;
}

export async function gatherFootprintInputs(
  account: Account,
  agentIds: string[],
  deps: ObserveDeps = liveDeps(account),
): Promise<FootprintInputs> {
  const now = deps.now();
  const since = now - COST_WINDOW_DAYS * DAY_MS;

  const [functions, agentIdListing, manager, perAgent] = await Promise.all([
    settled(deps.listPrefixedFunctions(), [] as string[]),
    // ALWAYS runs, unlike every per-agent read below, which is the whole reason it is here: it
    // is s3:ListBucket at the bucket root, already granted, already made by the health path in
    // the same render, and 60s-cached, so it costs next to nothing and it is the only bucket
    // read an account with no discovered agents makes at all.
    settled(deps.listAgentIds(), [] as string[]),
    settled(deps.probeManagerRole(), undefined),
    Promise.all(
      agentIds.map(async (agentId) => {
        // The three reads for one agent are independent of each other, so they run in parallel;
        // only the cross-agent Promise.all above existed before, leaving every agent's three
        // reads serialized behind one another for no reason.
        const [lambda, rules, keys] = await Promise.all([
          settled(deps.describeAgent(agentId), { exists: false, function_name: "" }),
          settled(deps.listRules(agentId), [] as ScheduleRule[]),
          settled(deps.listRunKeys(agentId), [] as RunKeyMeta[]),
        ]);
        return { agentId, lambda, rules, keys };
      }),
    ),
  ]);

  const referencedRoleNames: string[] = [];
  const ruleNames: string[] = [];
  const agentScheduleStates: Record<string, AgentScheduleState> = {};
  const memoryMbByAgent: Record<string, number> = {};
  let storageBytes = 0;
  // Only what the cap and the chunked fetch actually need: which key, and how recent it is. Not
  // which agent it belongs to, since nothing downstream reads that once the list is built.
  const windowKeys: { key: string; lastModified: Date }[] = [];

  // "The bucket is readable" means a LISTING SUCCEEDED. An account connected an hour ago has a
  // healthy bucket and zero runs. The root listing is the load-bearing half: the per-agent
  // listings below are driven by `agentIds`, so on an account with no discovered agents they
  // never run, and deriving this flag from them alone told a brand-new customer that the
  // findings bucket their stack had just created was missing.
  let bucketReadable = agentIdListing.ok;
  // A read made with the READER role succeeded. Deliberately narrower than anyReadSucceeded: the
  // manager probe assumes a DIFFERENT role, so it is no evidence at all about the reader one.
  let readerRoleAssumed = functions.ok || agentIdListing.ok;
  // At least one events:ListRules call actually RAN and came back. False covers "we never made
  // one" as well as "it failed", which is exactly what a rule row needs: with no discovered
  // agents nothing lists rules, and calling every schedule missing on the strength of a
  // listing that never happened is the same false claim in a different column.
  let rulesListed = false;
  // A per-agent key listing that came back AT the cap may have more keys past it: the same
  // shape of truncation RUN_HEADER_CAP guards below, just one step earlier in the pipeline.
  // Storage is billed on every stored object, so this understates a real bill rather than
  // merely sampling it, and the page must say so rather than render a floor as a total.
  let storageIncomplete = false;

  for (const { agentId, lambda, rules, keys } of perAgent) {
    if (lambda.ok || rules.ok || keys.ok) readerRoleAssumed = true;
    if (rules.ok) rulesListed = true;
    // Recorded PER AGENT, from this agent's own `ok`, rather than inferred from the rules it
    // returned: `rules.value` is settled()'s [] fallback when the listing threw, so a failure and
    // a genuinely unscheduled agent produce the identical empty list. `rulesListed` is ORed across
    // every agent and cannot tell them apart either.
    //
    // Any rule that is not explicitly DISABLED counts. `state` is optional on ScheduleRule, and
    // this feeds a gate that SUPPRESSES a false "not found", so an unknown state must not cost the
    // agent its evidence: being permissive here can only ever soften a claim, never make one.
    agentScheduleStates[agentId] = !rules.ok
      ? "unknown"
      : rules.value.some((r) => r.state !== "DISABLED")
        ? "scheduled"
        : "none";
    if (keys.ok) bucketReadable = true;
    if (keys.value.length >= KEY_LIMIT) storageIncomplete = true;
    const roleName = roleNameFromArn(lambda.value.role_arn);
    if (roleName) referencedRoleNames.push(roleName);
    if (lambda.value.memory_mb) memoryMbByAgent[agentId] = lambda.value.memory_mb;
    for (const r of rules.value) ruleNames.push(r.name);
    for (const k of keys.value) {
      // Storage is a STOCK: every stored object counts, whatever its age. Guard the addend the
      // same way the cost model guards its run fields: an object size is AWS-provided but its
      // type permits anything, and one bad value would put $NaN on a page making a financial
      // claim.
      if (typeof k.size === "number" && Number.isFinite(k.size) && k.size > 0) {
        storageBytes += k.size;
      }
      if (k.last_modified && k.last_modified.getTime() >= since) {
        windowKeys.push({ key: k.key, lastModified: k.last_modified });
      }
    }
  }

  // Newest first, THEN cap: an agent with a large recent history must not crowd a lighter
  // agent's own recent runs out of the total just by sorting earlier in `agentIds` and filling
  // the cap first. Sort is stable, so keys with the exact same timestamp keep their relative
  // order rather than reshuffling on every render.
  windowKeys.sort((a, b) => b.lastModified.getTime() - a.lastModified.getTime());

  // This is its own, complete signal: a listing longer than the cap is ALREADY a partial total
  // before a single header fetch runs. Kept separate from runsUnreadable below on purpose (see
  // CostInputs): "the window held more than we read" and "we tried to read N runs and could not"
  // are different facts about different failures, and collapsing them into one flag would leave a
  // customer unable to tell a three-run outage from a three-hundred-run cap.
  const runsCapped = windowKeys.length > RUN_HEADER_CAP;
  const capped = windowKeys.slice(0, RUN_HEADER_CAP);

  // Chunked rather than one call: fetchRunHeaders batches every key into a single Promise.all,
  // so ONE bad object (AccessDenied, a throttle, a body that fails RunHeader.parse) fails the
  // WHOLE batch, and a single settled() around that one call would then zero every agent's cost
  // total on the strength of one corrupt run. A chunk that fails loses only its own keys.
  const chunks = chunk(capped, HEADER_CHUNK_SIZE);
  // Bounded rather than one Promise.all over every chunk: fetchRunHeaders already caps a chunk's
  // own keys at 8 in flight (fetchEach's default concurrency, lib/aws/s3.ts), so the unbounded
  // form put about 8 chunks x 8 workers, roughly 64 concurrent reads, in flight at once. This
  // bound cuts that to roughly 3 x 8, about 24, trading full parallel chunks for three at a time.
  // Results are written by INDEX, not appended, so the completion order of a bounded pool cannot
  // disturb the `chunks[i]`/`chunkResults[i]` pairing the unreadable count depends on.
  const chunkResults: { value: RunHeader[]; ok: boolean }[] = new Array(chunks.length);
  let nextChunk = 0;
  async function chunkWorker(): Promise<void> {
    while (nextChunk < chunks.length) {
      const i = nextChunk++;
      const batch = chunks[i];
      if (!batch) continue;
      chunkResults[i] = await settled(
        deps.fetchRunHeaders(batch.map((k) => k.key)),
        [] as RunHeader[],
      );
    }
  }
  await Promise.all(
    Array.from({ length: Math.min(HEADER_CHUNK_CONCURRENCY, chunks.length) }, chunkWorker),
  );
  const headers: RunHeader[] = [];
  // The count of runs a failed chunk cost us, carried all the way to the rendered detail string
  // (buildCostModel) so a degraded total says HOW degraded, not just that it is. Reading a chunk's
  // own length rather than counting failures is what keeps this exact: `chunks[i]` and
  // `chunkResults[i]` are built from the same `chunks` array in the same order.
  let runsUnreadable = 0;
  chunkResults.forEach((result, i) => {
    if (!result) return;
    if (!result.ok) runsUnreadable += chunks[i]?.length ?? 0;
    headers.push(...result.value);
  });

  const runs: CostRun[] = headers.map((h) => ({
    agentId: h.agent_id,
    modelCostUsd: h.metrics.model_cost_usd,
    durationSeconds: h.metrics.duration_seconds,
  }));

  return {
    observed: {
      functionNames: functions.value,
      functionsListed: functions.ok,
      referencedRoleNames: referencedRoleNames.sort(),
      ruleNames: ruleNames.sort(),
      rulesListed,
      agentScheduleStates,
      bucketReadable,
      readerRoleAssumed,
      // The probe either assumed the role or it did not; there is no third outcome to record.
      // `ok` rather than a returned boolean is what keeps a failed probe from reading as a
      // successful "no" (see ObserveDeps.probeManagerRole).
      managerAssumable: manager.ok,
      anyReadSucceeded: readerRoleAssumed || manager.ok,
    },
    cost: {
      runs,
      memoryMbByAgent,
      storageBytes,
      windowDays: COST_WINDOW_DAYS,
      storageIncomplete,
      runsCapped,
      runsUnreadable,
    },
  };
}
