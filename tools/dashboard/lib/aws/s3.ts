// SPDX-License-Identifier: Apache-2.0
import "server-only";
import {
  ListObjectsV2Command,
  PutObjectCommand,
} from "@aws-sdk/client-s3";
import { ambientContext, type AccountContext } from "./client";
import { readObjectText, refuseEndlessListing } from "./read-object";
import { isAgentId } from "@/lib/agent-ids";
import { AgentRun, RunHeader } from "@/lib/schema/findings";
import {
  EMPTY_SUPPRESSION_FILE,
  SuppressionFile,
} from "@/lib/schema/suppressions";

export { AwsAccessError, asAwsError, asAwsAccessError } from "./errors";
import { AwsAccessError, asAwsError } from "./errors";

const AGENT_PREFIX_RE = /^agent_id=([^/]+)\/$/;
// account_id is optional: runs written before the multi-account partition change
// have no account_id= segment (agent_id=<id>/year=...). New runs are
// agent_id=<id>/account_id=<acct>/year=...
const RUN_KEY_RE =
  /^agent_id=([^/]+)\/(?:account_id=([^/]+)\/)?year=(\d{4})\/month=(\d{2})\/day=(\d{2})\/run_id=([^/]+)\.json$/;

/** Agents this dashboard does not know yet, from a newer agents stack: some are read, not any number. */
export const MAX_UNKNOWN_AGENTS = 10;

export async function listAgentIds(
  ctx: AccountContext = ambientContext(),
): Promise<string[]> {
  if (ctx.source) return ctx.source.listAgentIds();
  try {
    const ids: string[] = [];
    let token: string | undefined;
    let page = 0;
    do {
      refuseEndlessListing(++page);
      const out = await ctx.clients.s3.send(
        new ListObjectsV2Command({
          Bucket: ctx.bucket,
          Prefix: "",
          Delimiter: "/",
          ContinuationToken: token,
        }),
      );
      for (const cp of out.CommonPrefixes ?? []) {
        const m = cp.Prefix?.match(AGENT_PREFIX_RE);
        if (m && m[1]) ids.push(m[1]);
      }
      token = out.IsTruncated ? out.NextContinuationToken : undefined;
    } while (token);
    // The names come from the bucket's own folders, and each one is an agent whose runs are then read.
    const others = ids.filter((id) => !isAgentId(id)).sort().slice(0, MAX_UNKNOWN_AGENTS);
    return [...ids.filter(isAgentId), ...others].sort();
  } catch (err) {
    const { code, message } = asAwsError(err);
    throw new AwsAccessError(`s3://${ctx.bucket}/`, code, message);
  }
}

export interface RunKeyMeta {
  agent_id: string;
  account_id: string | null;
  run_id: string;
  key: string;
  year: string;
  month: string;
  day: string;
  size: number;
  last_modified: Date | undefined;
}

/**
 * Lookback for the windowed listing (see `listRunKeys`'s `window` option). Deliberately much
 * longer than any agent's cadence: at 400 days even a monthly agent has more runs than
 * RUN_WINDOW_CAP, so the hot path is satisfied inside the window and never falls back.
 */
export const RUN_KEY_WINDOW_DAYS = 400;
const DAY_MS = 24 * 60 * 60 * 1000;

/** One paginated listing of a single prefix, optionally starting after a key. */
async function listRunPrefix(
  agent_id: string,
  prefix: string,
  startAfter: string | undefined,
  ctx: AccountContext,
): Promise<RunKeyMeta[]> {
  const items: RunKeyMeta[] = [];
  let token: string | undefined;
  let page = 0;
  do {
    refuseEndlessListing(++page);
    const out = await ctx.clients.s3.send(
      new ListObjectsV2Command({
        Bucket: ctx.bucket,
        Prefix: prefix,
        // StartAfter is ignored by S3 once ContinuationToken is set, which is what we want:
        // it positions the first page only, and the token carries the position after that.
        StartAfter: startAfter,
        ContinuationToken: token,
      }),
    );
    for (const obj of out.Contents ?? []) {
      if (!obj.Key) continue;
      const m = obj.Key.match(RUN_KEY_RE);
      if (!m) continue;
      const [, , account_id, year, month, day, run_id] = m;
      if (!year || !month || !day || !run_id) continue;
      items.push({
        agent_id,
        account_id: account_id ?? null,
        run_id,
        key: obj.Key,
        year,
        month,
        day,
        size: obj.Size ?? 0,
        last_modified: obj.LastModified,
      });
    }
    token = out.IsTruncated ? out.NextContinuationToken : undefined;
  } while (token);
  return items;
}

/**
 * May `ctx` read runs filed under `accountId` (null: the pre-multi-account layout, whose keys carry
 * no account)? (#540)
 *
 * A connection selects the BUCKET, but the `account_id=` partitions inside it come from the bucket's
 * contents, so the read path used to show whatever partitions it found there under the connected
 * account. Now a connected account reads its own partition and nothing filed under another account:
 * no supported setup writes one (each account's agents write only their own account's partition,
 * into that account's bucket), so one that appears is ignored rather than shown or treated as an
 * error. The pre-multi-account layout is still read: those runs predate account partitions, and
 * only the bucket's own agents could have written them, which is the one place this still trusts
 * the bucket. The ambient context (`accountId` null: local development and scripts, never a
 * tenant) reads every partition, as before.
 */
function readsPartitionOf(ctx: AccountContext, accountId: string | null): boolean {
  return ctx.accountId === null || accountId === null || accountId === ctx.accountId;
}

/**
 * The partitions holding this agent's runs that `ctx` may read: the connected account's own
 * `account_id=<acct>/` prefix (every account's, for the ambient context), and the agent prefix
 * itself for the pre-multi-account layout (`agent_id=<id>/year=`). See readsPartitionOf.
 *
 * Needed because a date window is expressed as StartAfter on a whole key, and the account_id
 * segment sits between the agent prefix and the date segments, so one StartAfter cannot bound
 * every partition at once.
 */
export async function listRunPartitions(
  agent_id: string,
  ctx: AccountContext,
): Promise<string[]> {
  const base = `agent_id=${agent_id}/`;
  const found = new Set<string>();
  let token: string | undefined;
  let page = 0;
  do {
    refuseEndlessListing(++page);
    const out = await ctx.clients.s3.send(
      new ListObjectsV2Command({
        Bucket: ctx.bucket,
        Prefix: base,
        Delimiter: "/",
        ContinuationToken: token,
      }),
    );
    for (const cp of out.CommonPrefixes ?? []) {
      const p = cp.Prefix;
      if (!p) continue;
      if (p.startsWith(`${base}account_id=`)) {
        const accountId = p.slice(`${base}account_id=`.length, -1);
        if (readsPartitionOf(ctx, accountId)) found.add(p);
      } else if (p.startsWith(`${base}year=`)) found.add(base);
    }
    token = out.IsTruncated ? out.NextContinuationToken : undefined;
  } while (token);
  return [...found];
}

/** The StartAfter for `partition`, positioned just before `since`'s day partition. */
export function runKeyBoundary(partition: string, since: Date): string {
  const y = since.getUTCFullYear();
  const m = String(since.getUTCMonth() + 1).padStart(2, "0");
  const d = String(since.getUTCDate()).padStart(2, "0");
  // StartAfter is exclusive, and every run key under that day sorts strictly after this string,
  // so the boundary day is kept in full and the day before it is dropped.
  return `${partition}year=${y}/month=${m}/day=${d}`;
}

/** Most recent first. ULIDs sort by time, but LastModified is more reliable. */
function newestFirst(items: RunKeyMeta[]): RunKeyMeta[] {
  return items.sort((a, b) => {
    const at = a.last_modified?.getTime() ?? 0;
    const bt = b.last_modified?.getTime() ?? 0;
    return bt - at;
  });
}

/**
 * Run keys for one agent, newest first.
 *
 * `window: true` bounds the read to the last RUN_KEY_WINDOW_DAYS instead of listing the agent's
 * entire history. This matters because run objects never expire and the keys sort chronologically
 * (date partitions, then a time-sorted ULID), so an unwindowed listing walks the OLDEST keys
 * first and pages through every run ever written to reach the newest ones. That cost grows
 * forever while every caller that sets this option wants only the newest handful.
 *
 * It is strictly-no-worse rather than a behavior change: a windowed read that comes back short
 * of `limit` is discarded and the full listing is done anyway, so the result is always exactly
 * what an unwindowed read would have returned. That fallback is what keeps an agent whose last
 * run predates the window from silently losing a region on the dashboard, and it is cheap
 * precisely when it fires, since an account too sparse to fill the window has little history.
 *
 * The cost is one extra list call for the partition enumeration, which is why this is opt-in:
 * callers that want deep history (the runs page, fetchRunById) would pay it and then fall back
 * every time. Wrapped by lib/aws/s3-cache.ts for the read path.
 */
export async function listRunKeys(
  agent_id: string,
  limit = 200,
  ctx: AccountContext = ambientContext(),
  opts: { window?: boolean } = {},
): Promise<RunKeyMeta[]> {
  if (ctx.source) return ctx.source.listRunKeys(agent_id, limit);
  const base = `agent_id=${agent_id}/`;
  try {
    if (opts.window) {
      const since = new Date(Date.now() - RUN_KEY_WINDOW_DAYS * DAY_MS);
      const partitions = await listRunPartitions(agent_id, ctx);
      const batches = await Promise.all(
        partitions.map((p) => listRunPrefix(agent_id, p, runKeyBoundary(p, since), ctx)),
      );
      const windowed = newestFirst(batches.flat().filter((k) => readsPartitionOf(ctx, k.account_id)));
      if (windowed.length >= limit) return windowed.slice(0, limit);
    }
    // Filtered BEFORE the limit, so another account's newer runs cannot crowd out this one's.
    const all = await listRunPrefix(agent_id, base, undefined, ctx);
    return newestFirst(all.filter((k) => readsPartitionOf(ctx, k.account_id))).slice(0, limit);
  } catch (err) {
    const { code, message } = asAwsError(err);
    throw new AwsAccessError(`s3://${ctx.bucket}/${base}`, code, message);
  }
}

async function readJson(key: string, ctx: AccountContext): Promise<unknown> {
  const body = await readObjectText(ctx, key);
  if (!body) throw new Error(`empty body for s3://${ctx.bucket}/${key}`);
  return JSON.parse(body);
}

export async function fetchRun(
  key: string,
  ctx: AccountContext = ambientContext(),
): Promise<AgentRun> {
  if (ctx.source) return ctx.source.fetchRun(key);
  try {
    const json = await readJson(key, ctx);
    return AgentRun.parse(json);
  } catch (err) {
    const { code, message } = asAwsError(err);
    throw new AwsAccessError(`s3://${ctx.bucket}/${key}`, code, message);
  }
}

/** Bounded-concurrency map over keys, preserving input order. One place to tune the knob. */
async function fetchEach<T>(
  keys: string[],
  read: (key: string) => Promise<T>,
  concurrency = 8,
): Promise<T[]> {
  const out: T[] = [];
  let i = 0;
  async function worker() {
    while (i < keys.length) {
      const idx = i++;
      const key = keys[idx];
      if (!key) continue;
      out[idx] = await read(key);
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, keys.length) }, worker));
  return out.filter((r): r is T => r !== undefined);
}

export async function fetchRuns(
  keys: string[],
  ctx: AccountContext = ambientContext(),
): Promise<AgentRun[]> {
  if (ctx.source) return ctx.source.fetchRuns(keys);
  return fetchEach(keys, (key) => fetchRun(key, ctx));
}

/**
 * Header-tier read: same objects, without validating findings[]. For every caller that
 * renders a roll-up (Overview, /accounts, /schedule, posture, pillars, stance), which reads
 * only summary/scope/run_started_at via aggregateAgentRuns.
 *
 * The ctx.source branch re-parses through RunHeader rather than returning the source's
 * AgentRun objects as-is. AgentRun is assignable to RunHeader, so TypeScript would accept
 * them, but the findings would still be present at runtime and would be serialized into the
 * RSC payload by a caller whose type says they are not there.
 */
export async function fetchRunHeaders(
  keys: string[],
  ctx: AccountContext = ambientContext(),
): Promise<RunHeader[]> {
  if (ctx.source) return (await ctx.source.fetchRuns(keys)).map((r) => RunHeader.parse(r));
  return fetchEach(keys, async (key) => {
    try {
      return RunHeader.parse(await readJson(key, ctx));
    } catch (err) {
      const { code, message } = asAwsError(err);
      throw new AwsAccessError(`s3://${ctx.bucket}/${key}`, code, message);
    }
  });
}

export async function readSuppressions(
  agent_id: string,
  ctx: AccountContext = ambientContext(),
): Promise<SuppressionFile> {
  if (ctx.source) return ctx.source.readSuppressions(agent_id);
  const key = `_config/${agent_id}/suppressions.json`;
  try {
    const json = await readJson(key, ctx);
    return SuppressionFile.parse(json);
  } catch (err) {
    const { code, message } = asAwsError(err);
    if (code === "NoSuchKey" || code === "NotFound" || code === "404") {
      return EMPTY_SUPPRESSION_FILE;
    }
    if (code === "AccessDenied") {
      throw new AwsAccessError(`s3://${ctx.bucket}/${key}`, code, message);
    }
    throw new AwsAccessError(`s3://${ctx.bucket}/${key}`, code, message);
  }
}

export async function writeSuppressions(
  agent_id: string,
  doc: SuppressionFile,
  ctx: AccountContext = ambientContext(),
): Promise<void> {
  if (ctx.source) throw new Error("suppressions are read-only without a connected account");
  const key = `_config/${agent_id}/suppressions.json`;
  const payload: SuppressionFile = {
    ...doc,
    updated_at: new Date().toISOString(),
  };
  const body = JSON.stringify(payload, null, 2);
  try {
    await ctx.clients.s3.send(
      new PutObjectCommand({
        Bucket: ctx.bucket,
        Key: key,
        Body: body,
        ContentType: "application/json",
      }),
    );
  } catch (err) {
    const { code, message } = asAwsError(err);
    throw new AwsAccessError(`s3://${ctx.bucket}/${key}`, code, message);
  }
}
