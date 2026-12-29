// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { Pool, type PoolConfig } from "pg";
import { drizzle, type NodePgDatabase } from "drizzle-orm/node-postgres";
import { drizzle as drizzleDsql } from "@aws/aurora-dsql-drizzle";
import { logOpsError, logOpsInfo, OPS_EVENTS } from "@/lib/observability/ops-event";
import * as schema from "./schema";

/**
 * The control-plane database type (serverless Phase 1, plan ruling R1).
 *
 * Kept as node-postgres's database type rather than drizzle's base PgDatabase: the Aurora DSQL
 * adapter's database extends PgDatabase with the SAME node-postgres result type, so it is assignable
 * here, while the base type would leave `db.execute(...).rows` untyped at every caller. The PGlite
 * test harness has a different result type and keeps its explicit cast (lib/tenancy/test/db.ts).
 */
export type TenancyDb = NodePgDatabase<typeof schema>;

/**
 * Connections per process for the app database when DB_POOL_MAX is unset or invalid. The jobs
 * function runs on this; the web Lambda sets DB_POOL_MAX=3 (serverless Phase 3, spec 5.4 item 2).
 */
export const POOL_MAX = 10;
/**
 * An idle connection is closed after this long when DB_POOL_IDLE_TIMEOUT_MS is unset or invalid, so
 * a quiet process does not hold DSQL sessions. The web Lambda sets 0, no idle timeout, per AWS's
 * DSQL-from-Lambda guidance: a frozen environment cannot run the timer anyway, and a thawed one
 * would otherwise reconnect after every quiet spell.
 */
export const POOL_IDLE_TIMEOUT_MS = 10_000;
/** A connect (including the IAM token signing) that has not completed by now fails, rather than waiting forever. */
export const POOL_CONNECTION_TIMEOUT_MS = 10_000;
/**
 * A connection is retired after at most this long, under DSQL's 60-minute connection cap. 55 minutes
 * is the DSQL connector's own default (@aws/aurora-dsql-node-postgres-connector 0.1.9, parsePgConfig)
 * and AWS's DSQL-from-Lambda guidance.
 */
export const POOL_MAX_LIFETIME_BASE_SECONDS = 55 * 60;
/**
 * Up to this much is taken OFF the base lifetime, drawn once per pool, so a pool retires its
 * connections after 50 to 55 minutes: never later than the connector's default. Per POOL, not per connection, because pg-pool applies one
 * maxLifetimeSeconds to every client it opens and neither pg-pool nor the connector has a jitter
 * option. The jitter is for instances started together (a deploy, a burst of prefetches waking
 * several Lambda environments), which would otherwise recycle together; one pool's own connections
 * already open at different times.
 */
export const POOL_MAX_LIFETIME_JITTER_SECONDS = 5 * 60;

export interface PoolSettings {
  max: number;
  idleTimeoutMillis: number;
  maxLifetimeSeconds: number;
}

/**
 * The tunable pool settings (serverless Phase 3, spec 5.4 item 2).
 *
 * DB_POOL_MAX must be a positive integer and DB_POOL_IDLE_TIMEOUT_MS a non-negative one; 0 means no
 * idle timeout, because pg-pool schedules the idle close only for a truthy value. Unset or empty
 * means the default. Anything else ALSO means the default, and emits db_pool_error with reason
 * invalid_setting and the variable's NAME: a mistyped value degrades to the defaults above,
 * which are safe on every runtime, instead of failing every request.
 *
 * The lifetime is drawn here, so each call is a fresh draw; open() calls this once per pool.
 */
export function poolSettings(env: NodeJS.ProcessEnv = process.env): PoolSettings {
  return {
    max: intSetting(env, "DB_POOL_MAX", POOL_MAX, 1),
    idleTimeoutMillis: intSetting(env, "DB_POOL_IDLE_TIMEOUT_MS", POOL_IDLE_TIMEOUT_MS, 0),
    maxLifetimeSeconds:
      POOL_MAX_LIFETIME_BASE_SECONDS -
      Math.floor(Math.random() * (POOL_MAX_LIFETIME_JITTER_SECONDS + 1)),
  };
}

function intSetting(env: NodeJS.ProcessEnv, name: string, fallback: number, min: number): number {
  const raw = env[name]?.trim();
  if (!raw) return fallback;
  const value = /^\d+$/.test(raw) ? Number(raw) : Number.NaN;
  if (Number.isSafeInteger(value) && value >= min) return value;
  logOpsError(OPS_EVENTS.dbPoolError, { reason: "invalid_setting", setting: name });
  return fallback;
}

export type DbTarget =
  | { kind: "dsql"; host: string; user: string }
  | { kind: "postgres"; connectionString: string };

const DEFAULT_APP_ROLE = "opsybots_app";
const DEFAULT_PURGE_ROLE = "opsybots_purge";

/**
 * Where a database role connects.
 *
 * DSQL_ENDPOINT wins wherever it is set: the connector signs an IAM token per connection as `role`,
 * so there is no password anywhere. DATABASE_URL (local Docker Postgres, and scripts pointed at it)
 * is accepted only outside production, and `role` does not apply to it: the URL names its own user.
 * In production a missing DSQL_ENDPOINT throws, so a misconfigured web function fails loudly instead
 * of quietly reaching whatever database a leftover DATABASE_URL names. Only the web function runs
 * with NODE_ENV=production (the dashboard template sets none; OpenNext's server adapter defaults
 * it). The jobs and install functions set no NODE_ENV and are guarded differently: the template
 * sets DSQL_ENDPOINT on all three functions and DATABASE_URL on none.
 */
export function resolveDbTarget(env: NodeJS.ProcessEnv, role: string): DbTarget {
  if (env.DSQL_ENDPOINT) return { kind: "dsql", host: env.DSQL_ENDPOINT, user: role };
  if (env.NODE_ENV === "production") {
    throw new Error(
      "DSQL_ENDPOINT is not set. Production connects only to Aurora DSQL; DATABASE_URL is for local Postgres.",
    );
  }
  if (env.DATABASE_URL) return { kind: "postgres", connectionString: env.DATABASE_URL };
  throw new Error("Neither DSQL_ENDPOINT nor DATABASE_URL is set (tenancy datastore)");
}

interface Handle {
  pool: Pool;
  db: TenancyDb;
}

type PoolKind = "app" | "purge";

let app: Handle | null = null;
let purge: Handle | null = null;

function open(role: string, kind: PoolKind): Handle {
  const target = resolveDbTarget(process.env, role);
  const tuned = poolSettings(process.env);
  const settings = {
    // The purge pool stays at ONE connection whatever DB_POOL_MAX says: only the audit retention
    // prune uses it, one statement at a time.
    max: kind === "purge" ? 1 : tuned.max,
    idleTimeoutMillis: tuned.idleTimeoutMillis,
    connectionTimeoutMillis: POOL_CONNECTION_TIMEOUT_MS,
    maxLifetimeSeconds: tuned.maxLifetimeSeconds,
  } satisfies PoolConfig;
  let handle: Handle;
  if (target.kind === "dsql") {
    const db = drizzleDsql({ connection: { host: target.host, user: target.user, ...settings }, schema });
    handle = { pool: db.$client, db };
    retrySchemaChange(handle.pool, settings.max);
  } else {
    const pool = new Pool({ connectionString: target.connectionString, ...settings });
    handle = { pool, db: drizzle(pool, { schema }) };
  }
  watchClientErrors(handle.pool, kind);
  return handle;
}

/** DSQL's answer to a statement on a connection whose copy of the schema is out of date. */
function isSchemaChange(err: unknown): boolean {
  const e = err as { code?: unknown; message?: unknown } | null;
  return e?.code === "40001" && typeof e.message === "string" && e.message.includes("(OC001)");
}

/**
 * Send a single statement again when DSQL refuses it because the schema changed (OC001).
 *
 * Every stack update re-applies the grants, which changes the schema, and a connection that was
 * already open then has its next statement refused once, so a page could fail right after an update.
 * AWS's guidance is to retry. A refused statement did nothing, so a write is as safe to repeat as a
 * read. pg-pool closes a connection whose statement failed, so each retry runs on another one, which
 * can be out of date too: after `retries` of them, the pool's size, the next is new.
 *
 * Only OC001. A lost race for a row (OC000) is the caller's to handle, and lib/tenancy/job-lock.ts
 * reads it as busy. Transactions do not come through here: withTx repeats the whole callback.
 */
export function retrySchemaChange(pool: Pool, retries: number): void {
  const query = pool.query.bind(pool) as (...args: unknown[]) => Promise<unknown>;
  pool.query = (async (...args: unknown[]) => {
    for (let retry = 0; ; retry++) {
      try {
        return await query(...args);
      } catch (err) {
        if (retry >= retries || !isSchemaChange(err)) throw err;
      }
    }
  }) as unknown as Pool["query"];
}

/**
 * Catch every pooled connection's 'error' event (serverless Phase 3, spec finding F3).
 *
 * A pg client emits 'error' when its socket dies: DSQL ended it at its 60-minute cap, the network
 * reset it, or a Lambda environment thawed after it died while frozen. An EventEmitter 'error' with
 * no listener THROWS, from a socket callback, which is an uncaught exception that kills the process.
 * pg-pool handles only part of that, and neither the connector's AuroraDSQLPool nor Drizzle adds
 * anything (Drizzle's transactions, so every withTx, check a client out with pool.connect()):
 *
 *   - IDLE in the pool: pg-pool's own idle listener removes the client and re-raises the error as
 *     the POOL's 'error' event, caught below. Nothing failed; the next query opens a new connection.
 *   - CHECKED OUT, inside a query or a transaction: pg-pool removes its idle listener while a client
 *     is lent out (pg-pool index.js _acquireClient), so the CLIENT's 'error' reaches only the
 *     per-client listener added here on 'connect'. The query in flight rejects too and its caller
 *     sees that failure; this listener stops the crash, not the failure.
 *
 * One dead connection is one marker, by whichever path owns it: the per-client listener stays silent
 * unless the client is checked out, which 'acquire' and 'release' track, and marks a client at most
 * once, because a socket reset while checked out emits 'error' TWICE before the caller releases it
 * (the reset, then "Connection terminated unexpectedly" when the close arrives; pg client.js
 * con.once('end') and _handleErrorEvent). The idle path needs no such guard: pg-pool's idle listener
 * removes itself on the first error and ends the client. INFO, not error: one occurrence is a dead
 * connection replaced, and only a sustained run of them is a signal. Nothing here may throw, or it
 * becomes the crash it exists to prevent.
 */
function watchClientErrors(pool: Pool, kind: PoolKind): void {
  const checkedOut = new WeakSet<object>();
  const markedCheckedOut = new WeakSet<object>();
  pool.on("acquire", (client) => checkedOut.add(client));
  pool.on("release", (_err, client) => checkedOut.delete(client));
  pool.on("error", (err) => markClientError(kind, "idle", err));
  pool.on("connect", (client) => {
    client.on("error", (err) => {
      if (!checkedOut.has(client) || markedCheckedOut.has(client)) return;
      markedCheckedOut.add(client);
      markClientError(kind, "checked_out", err);
    });
  });
}

function markClientError(kind: PoolKind, state: "idle" | "checked_out", err: unknown): void {
  try {
    const name = err instanceof Error ? err.name : undefined;
    const code = (err as { code?: unknown } | null)?.code;
    logOpsInfo(OPS_EVENTS.dbPoolError, {
      reason: "client_error",
      pool: kind,
      state,
      error: name || "unknown",
      code: typeof code === "string" ? code.slice(0, 32) : undefined,
    });
  } catch {
    // Swallowed on purpose: see watchClientErrors.
  }
}

/** The app database, as DATABASE_ROLE (default opsybots_app): the web tier and the jobs pass. */
export function getDb(): TenancyDb {
  app ??= open(process.env.DATABASE_ROLE || DEFAULT_APP_ROLE, "app");
  return app.db;
}

/**
 * The purge database, as DATABASE_PURGE_ROLE (default opsybots_purge), on its own one-connection
 * pool. That role holds SELECT and DELETE on audit_events and nothing else, and only the audit
 * retention prune may use it. Both database roles map to the dashboard's one IAM role, so this keeps
 * code paths apart, not identities.
 */
export function getPurgeDb(): TenancyDb {
  purge ??= open(process.env.DATABASE_PURGE_ROLE || DEFAULT_PURGE_ROLE, "purge");
  return purge.db;
}

/**
 * End both pools and clear both singletons.
 *
 * Callers: scripts/run-jobs.ts and scripts/install-bootstrap.ts, which run once and exit, and the
 * `finally` blocks of the jobs function (scripts/lambda-jobs.ts and lib/jobs/brief-regenerate.ts).
 * For a script it is what lets the process exit: an idle pg Pool keeps its connections, so without
 * this the script hangs at its last line until someone kills it. For the jobs function it releases
 * the DSQL sessions at the end of each invocation and clears the singletons, so the next invocation
 * in the same warm environment opens fresh pools. The web function never calls it, and the db:*
 * operator scripts close the pool they open themselves (lib/tenancy/admin-db.ts). Both pools are
 * ended even if one of them fails to end.
 */
export async function closePool(): Promise<void> {
  const handles = [app, purge].filter((h): h is Handle => h !== null);
  app = null;
  purge = null;
  const results = await Promise.allSettled(handles.map((h) => h.pool.end()));
  const failure = results.find((r): r is PromiseRejectedResult => r.status === "rejected");
  if (failure) throw failure.reason;
}

type RetryingDb = TenancyDb & {
  transactionWithRetry?: <T>(transaction: (tx: unknown) => Promise<T>) => Promise<T>;
};

/**
 * Run `fn` inside one database transaction, so a mutation and its audit row commit or roll back
 * together (spec section 7.3).
 *
 * On Aurora DSQL a transaction can fail at COMMIT with an optimistic-concurrency conflict
 * (SQLSTATE 40001). The adapter's transactionWithRetry re-runs the WHOLE callback on that
 * conflict (3 retries, 50 ms base delay, equal jitter), which is safe only because no callback
 * has a side effect outside the database and none nests a transaction. Keep it that way: a
 * callback that sends an email or calls AWS would repeat it on every retry. PGlite and local
 * Postgres have no transactionWithRetry and take the plain transaction.
 *
 * The db is a parameter rather than always getDb() so tests can pass a PGlite instance. It is
 * evaluated lazily by the default, so importing this module still does not require any database
 * environment variable.
 */
export async function withTx<T>(
  fn: (tx: TenancyDb) => Promise<T>,
  db?: TenancyDb,
): Promise<T> {
  const target = (db ?? getDb()) as RetryingDb;
  if (typeof target.transactionWithRetry === "function") {
    return target.transactionWithRetry(async (tx) => fn(tx as TenancyDb));
  }
  return target.transaction(async (tx) => fn(tx as TenancyDb));
}
