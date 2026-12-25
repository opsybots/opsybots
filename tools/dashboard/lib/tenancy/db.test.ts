// SPDX-License-Identifier: Apache-2.0
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { EventEmitter } from "node:events";
import { sql } from "drizzle-orm";
import type { Pool } from "pg";
import {
  POOL_CONNECTION_TIMEOUT_MS,
  POOL_IDLE_TIMEOUT_MS,
  POOL_MAX,
  POOL_MAX_LIFETIME_BASE_SECONDS,
  POOL_MAX_LIFETIME_JITTER_SECONDS,
  closePool,
  getDb,
  getPurgeDb,
  poolSettings,
  resolveDbTarget,
  withTx,
  type TenancyDb,
} from "./db";

// Real pools, no module mocks. Constructing a pg Pool or the connector's AuroraDSQLPool opens no
// connection and signs no token, and the adapter is CommonJS loaded outside vitest's module graph,
// so a vi.mock("pg") could not reach the pool it builds anyway. Asserting on the real pool's
// resolved options is what proves the connector honours these settings.
const ENDPOINT = "abcdefghijklmnopqrstuvwxyz.dsql.us-east-1.on.aws";

const env = (vars: Record<string, string>) => vars as unknown as NodeJS.ProcessEnv;
const poolOf = (db: TenancyDb) => (db as unknown as { $client: Pool }).$client;

function onlyDsql(): void {
  vi.stubEnv("DSQL_ENDPOINT", ENDPOINT);
  vi.stubEnv("DATABASE_URL", undefined);
  vi.stubEnv("DATABASE_ROLE", undefined);
  vi.stubEnv("DATABASE_PURGE_ROLE", undefined);
}

// A developer shell that exports DB_POOL_* must not change what these tests assert.
beforeEach(() => {
  vi.stubEnv("DB_POOL_MAX", undefined);
  vi.stubEnv("DB_POOL_IDLE_TIMEOUT_MS", undefined);
});

afterEach(async () => {
  await closePool();
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

/** The lifetime is drawn once per pool (spec 5.4 item 2), so tests assert its RANGE. */
function expectJitteredLifetime(seconds: number): void {
  expect(seconds).toBeGreaterThanOrEqual(POOL_MAX_LIFETIME_BASE_SECONDS - POOL_MAX_LIFETIME_JITTER_SECONDS);
  expect(seconds).toBeLessThanOrEqual(POOL_MAX_LIFETIME_BASE_SECONDS);
  expect(seconds).toBeLessThan(60 * 60); // DSQL's connection cap
}

/** Parsed ops markers written to stderr while the returned reader is live. */
function captureMarkers(): () => Array<Record<string, unknown>> {
  const spy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
  return () => spy.mock.calls.map((c) => JSON.parse(String(c[0])) as Record<string, unknown>);
}

describe("resolveDbTarget", () => {
  it("targets DSQL as the given role whenever DSQL_ENDPOINT is set, in any environment", () => {
    for (const NODE_ENV of ["production", "development", "test"]) {
      expect(resolveDbTarget(env({ NODE_ENV, DSQL_ENDPOINT: ENDPOINT }), "opsybots_app")).toEqual({
        kind: "dsql",
        host: ENDPOINT,
        user: "opsybots_app",
      });
    }
  });

  it("prefers DSQL_ENDPOINT over DATABASE_URL", () => {
    const target = resolveDbTarget(
      env({ NODE_ENV: "development", DSQL_ENDPOINT: ENDPOINT, DATABASE_URL: "postgres://u:p@localhost/db" }),
      "opsybots_purge",
    );
    expect(target).toEqual({ kind: "dsql", host: ENDPOINT, user: "opsybots_purge" });
  });

  it("refuses DATABASE_URL in production, so a missing endpoint can never fall back to Postgres", () => {
    expect(() =>
      resolveDbTarget(env({ NODE_ENV: "production", DATABASE_URL: "postgres://u:p@rds.invalid/db" }), "opsybots_app"),
    ).toThrow(/DSQL_ENDPOINT is not set/);
  });

  it("uses DATABASE_URL outside production", () => {
    expect(
      resolveDbTarget(env({ NODE_ENV: "development", DATABASE_URL: "postgres://u:p@localhost/db" }), "opsybots_app"),
    ).toEqual({ kind: "postgres", connectionString: "postgres://u:p@localhost/db" });
  });

  it("throws when neither is set", () => {
    expect(() => resolveDbTarget(env({ NODE_ENV: "test" }), "opsybots_app")).toThrow(
      /Neither DSQL_ENDPOINT nor DATABASE_URL is set/,
    );
  });
});

describe("getDb and getPurgeDb", () => {
  it("connects the app database as DATABASE_ROLE through the DSQL connector, with explicit pool settings", () => {
    onlyDsql();
    vi.stubEnv("DATABASE_ROLE", "admin");
    const db = getDb();
    expect(getDb()).toBe(db);
    expect(poolOf(db).options).toMatchObject({
      host: ENDPOINT,
      user: "admin",
      port: 5432,
      database: "postgres",
      ssl: { rejectUnauthorized: true },
      max: POOL_MAX,
      idleTimeoutMillis: POOL_IDLE_TIMEOUT_MS,
      connectionTimeoutMillis: POOL_CONNECTION_TIMEOUT_MS,
    });
    expectJitteredLifetime(poolOf(db).options.maxLifetimeSeconds);
  });

  // A range check alone (expectJitteredLifetime) cannot tell "the jitter reached the pool" apart
  // from "the connector's own default (3300 s) applied instead", because 3300 s sits inside the
  // range too. Pinning Math.random forces a draw (3000 s) the connector's default cannot produce,
  // so only a pool that actually carries poolSettings()'s computed value can satisfy this exactly.
  it("carries the drawn jitter through to the real DSQL pool, not just a value inside its range", () => {
    onlyDsql();
    const random = vi.spyOn(Math, "random").mockReturnValue(0.999_999_9);
    expect(poolOf(getDb()).options.maxLifetimeSeconds).toBe(50 * 60);
    random.mockRestore();
  });

  it("defaults the app role to opsybots_app, and keeps connections under DSQL's 60-minute cap", () => {
    onlyDsql();
    expect(poolOf(getDb()).options).toMatchObject({ user: "opsybots_app", max: 10 });
    expect(POOL_MAX_LIFETIME_BASE_SECONDS).toBeLessThan(60 * 60);
  });

  // DATABASE_ROLE and DATABASE_PURGE_ROLE read with `||`, not `??`, on purpose: an empty string
  // set by a misconfigured function configuration (as opposed to the var being absent entirely) must
  // still fall back to the default role, not connect as a role named "".
  it("treats an empty-string role env var as unset and falls back to its default role", () => {
    onlyDsql();
    vi.stubEnv("DATABASE_ROLE", "");
    vi.stubEnv("DATABASE_PURGE_ROLE", "");
    expect(poolOf(getDb()).options).toMatchObject({ user: "opsybots_app" });
    expect(poolOf(getPurgeDb()).options).toMatchObject({ user: "opsybots_purge" });
  });

  it("opens the purge database as its own role on a separate one-connection pool", async () => {
    onlyDsql();
    const purge = getPurgeDb();
    expect(getPurgeDb()).toBe(purge);
    expect(purge).not.toBe(getDb());
    expect(poolOf(purge).options).toMatchObject({ host: ENDPOINT, user: "opsybots_purge", max: 1 });

    await closePool();
    vi.stubEnv("DATABASE_PURGE_ROLE", "ci_purge");
    expect(poolOf(getPurgeDb()).options).toMatchObject({ user: "ci_purge", max: 1 });
  });

  it("uses DATABASE_URL with the same pool settings outside production", () => {
    vi.stubEnv("NODE_ENV", "development");
    vi.stubEnv("DSQL_ENDPOINT", undefined);
    vi.stubEnv("DATABASE_URL", "postgres://u:p@localhost:5432/opsybots");
    const options = poolOf(getDb()).options;
    expect(options).toMatchObject({
      connectionString: "postgres://u:p@localhost:5432/opsybots",
      max: POOL_MAX,
      connectionTimeoutMillis: POOL_CONNECTION_TIMEOUT_MS,
    });
    expectJitteredLifetime(options.maxLifetimeSeconds);
  });

  it("exposes transactionWithRetry on the DSQL database, which is what makes withTx retry", () => {
    onlyDsql();
    expect(typeof (getDb() as unknown as { transactionWithRetry?: unknown }).transactionWithRetry).toBe(
      "function",
    );
  });

  it("applies DB_POOL_MAX and DB_POOL_IDLE_TIMEOUT_MS through the DSQL connector, and 0 survives it", () => {
    onlyDsql();
    vi.stubEnv("DB_POOL_MAX", "3");
    vi.stubEnv("DB_POOL_IDLE_TIMEOUT_MS", "0");
    // The connector fills in its OWN idle default (10 minutes) for an option left undefined, so a 0
    // reaching the pool is what proves the web Lambda really runs with no idle timeout.
    const options = poolOf(getDb()).options;
    expect(options).toMatchObject({ max: 3, idleTimeoutMillis: 0 });
    expectJitteredLifetime(options.maxLifetimeSeconds);
  });

  it("keeps the purge pool at one connection whatever DB_POOL_MAX says", () => {
    onlyDsql();
    vi.stubEnv("DB_POOL_MAX", "3");
    vi.stubEnv("DB_POOL_IDLE_TIMEOUT_MS", "0");
    expect(poolOf(getPurgeDb()).options).toMatchObject({ max: 1, idleTimeoutMillis: 0 });
  });
});

describe("closePool", () => {
  it("ends BOTH pools and clears both singletons", async () => {
    onlyDsql();
    const app = getDb();
    const purge = getPurgeDb();
    const appEnd = vi.spyOn(poolOf(app), "end");
    const purgeEnd = vi.spyOn(poolOf(purge), "end");

    await closePool();

    expect(appEnd).toHaveBeenCalledTimes(1);
    expect(purgeEnd).toHaveBeenCalledTimes(1);
    expect(getDb()).not.toBe(app);
    expect(getPurgeDb()).not.toBe(purge);
  });

  // Regression test for a "simplify Promise.allSettled to Promise.all" edit. Promise.all rejects
  // as soon as the first promise in the array rejects, without waiting for the others to settle;
  // Promise.allSettled always waits for every promise to settle first. Both APIs call every
  // handle's end() synchronously (Array.map runs its callback eagerly, before any await), so
  // "was end() called" alone cannot tell the two APIs apart, only "was end() actually let finish"
  // can. The purge pool's end() here is a deliberately slow mock so that distinction is
  // observable: purgeEndSettled can only be true by the time closePool() rejects if closePool()
  // waited for it, which only Promise.allSettled does.
  it("still ends the other pool and rethrows the failure when one pool's end() rejects", async () => {
    onlyDsql();
    const app = getDb();
    const purge = getPurgeDb();
    const boom = new Error("boom");
    vi.spyOn(poolOf(app), "end").mockRejectedValueOnce(boom);

    let purgeEndSettled = false;
    const purgeEnd = vi.spyOn(poolOf(purge), "end").mockImplementationOnce(
      () =>
        new Promise<void>((resolve) => {
          setTimeout(() => {
            purgeEndSettled = true;
            resolve();
          }, 10);
        }),
    );

    await expect(closePool()).rejects.toBe(boom);

    expect(purgeEnd).toHaveBeenCalledTimes(1);
    expect(purgeEndSettled).toBe(true);
    expect(getDb()).not.toBe(app);
    expect(getPurgeDb()).not.toBe(purge);
  });

  // The two pools are checked in [app, purge] order (results.find takes the first rejected entry
  // in that array), so when both fail the app pool's failure is the one that surfaces, regardless
  // of which one's promise happens to settle first in real time.
  it("rethrows the app pool's failure first when both pools fail to end", async () => {
    onlyDsql();
    const app = getDb();
    const purge = getPurgeDb();
    const appError = new Error("app boom");
    const purgeError = new Error("purge boom");
    vi.spyOn(poolOf(app), "end").mockRejectedValueOnce(appError);
    vi.spyOn(poolOf(purge), "end").mockRejectedValueOnce(purgeError);

    await expect(closePool()).rejects.toBe(appError);
  });

  it("is safe to call when no pool was ever created", async () => {
    await expect(closePool()).resolves.toBeUndefined();
  });
});

/**
 * Every stack update re-applies the grants, so a connection opened before it can hold an old schema.
 * DSQL refuses its next statement once, with OC001, and the page reading it used to fail.
 */
describe("a statement refused because the schema changed", () => {
  const refusal = (message: string) => Object.assign(new Error(message), { code: "40001" });
  const SCHEMA_CHANGED = "schema has been updated by another transaction (OC001)";

  /** Answer each statement the app pool sends with the next answer. Only connect() is replaced, so
   *  the real pool.query and Drizzle run. */
  function answers(...queue: (Error | { rows: unknown[] })[]): { sent: () => number } {
    let sent = 0;
    const connect = (cb: (err: Error | undefined, client: unknown) => void) =>
      cb(
        undefined,
        Object.assign(new EventEmitter(), {
          release: () => {},
          query: (_q: unknown, _values: unknown, done: (err?: Error, res?: unknown) => void) => {
            sent += 1;
            const next = queue.shift();
            if (next instanceof Error) done(next);
            else done(undefined, next);
          },
        }),
      );
    vi.spyOn(poolOf(getDb()), "connect").mockImplementation(connect as never);
    return { sent: () => sent };
  }

  beforeEach(() => onlyDsql());

  it("is sent again, and the caller gets the answer", async () => {
    const asked = answers(refusal(SCHEMA_CHANGED), { rows: [{ n: 1 }] });
    const { rows } = await getDb().execute(sql`select 1 as n`);
    expect(rows).toEqual([{ n: 1 }]);
    expect(asked.sent()).toBe(2);
  });

  it("is sent again once for each connection the pool may hold, and then fails with DSQL's own error", async () => {
    vi.stubEnv("DB_POOL_MAX", "3");
    const asked = answers(...Array.from({ length: 9 }, () => refusal(SCHEMA_CHANGED)));
    await expect(getDb().execute(sql`select 1`)).rejects.toMatchObject({ cause: { code: "40001" } });
    expect(asked.sent()).toBe(4);
  });

  it("is not repeated when it lost a race for the same row, which job leases read as busy", async () => {
    const asked = answers(refusal("change conflicts with another transaction (OC000)"));
    await expect(getDb().execute(sql`select 1`)).rejects.toMatchObject({ cause: { code: "40001" } });
    expect(asked.sent()).toBe(1);
  });
});

describe("withTx", () => {
  it("runs the callback through transactionWithRetry when the database has it", async () => {
    const tx = { name: "tx" };
    const transactionWithRetry = vi.fn(async (cb: (t: unknown) => Promise<unknown>) => cb(tx));
    const transaction = vi.fn();
    const db = { transactionWithRetry, transaction } as unknown as TenancyDb;

    await expect(withTx(async (t) => t, db)).resolves.toBe(tx);
    expect(transactionWithRetry).toHaveBeenCalledTimes(1);
    expect(transaction).not.toHaveBeenCalled();
  });

  it("falls back to transaction when it does not, as on the PGlite harness", async () => {
    const tx = { name: "tx" };
    const transaction = vi.fn(async (cb: (t: unknown) => Promise<unknown>) => cb(tx));
    const db = { transaction } as unknown as TenancyDb;

    await expect(withTx(async (t) => t, db)).resolves.toBe(tx);
    expect(transaction).toHaveBeenCalledTimes(1);
  });
});

describe("poolSettings (serverless Phase 3, spec 5.4 item 2)", () => {
  it("uses today's defaults when DB_POOL_MAX and DB_POOL_IDLE_TIMEOUT_MS are unset or empty", () => {
    expect(poolSettings(env({}))).toMatchObject({ max: POOL_MAX, idleTimeoutMillis: POOL_IDLE_TIMEOUT_MS });
    expect(poolSettings(env({ DB_POOL_MAX: "", DB_POOL_IDLE_TIMEOUT_MS: "" }))).toMatchObject({
      max: 10,
      idleTimeoutMillis: 10_000,
    });
  });

  it("reads the web Lambda's values, where 0 means NO idle timeout, and reports nothing", () => {
    const read = captureMarkers();
    expect(poolSettings(env({ DB_POOL_MAX: "3", DB_POOL_IDLE_TIMEOUT_MS: "0" }))).toMatchObject({
      max: 3,
      idleTimeoutMillis: 0,
    });
    expect(read()).toEqual([]);
  });

  it("falls back to the default for an invalid value and reports the variable by NAME", () => {
    const cases = [
      ["DB_POOL_MAX", "0", "max", 10],
      ["DB_POOL_MAX", "-3", "max", 10],
      ["DB_POOL_MAX", "3.5", "max", 10],
      ["DB_POOL_MAX", "three", "max", 10],
      ["DB_POOL_IDLE_TIMEOUT_MS", "-1", "idleTimeoutMillis", 10_000],
      ["DB_POOL_IDLE_TIMEOUT_MS", "1e3", "idleTimeoutMillis", 10_000],
      ["DB_POOL_IDLE_TIMEOUT_MS", "10s", "idleTimeoutMillis", 10_000],
    ] as const;
    for (const [name, bad, key, fallback] of cases) {
      const spy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
      expect(poolSettings(env({ [name]: bad }))[key], `${name}=${bad}`).toBe(fallback);
      expect(spy.mock.calls.map((c) => JSON.parse(String(c[0]))), `${name}=${bad}`).toEqual([
        { opsEvent: "db_pool_error", level: "error", reason: "invalid_setting", setting: name },
      ]);
      spy.mockRestore();
    }
  });

  it("draws the lifetime per call between 50 and 55 minutes, under DSQL's 60-minute cap", () => {
    const random = vi.spyOn(Math, "random");
    random.mockReturnValue(0);
    expect(poolSettings(env({})).maxLifetimeSeconds).toBe(55 * 60);
    random.mockReturnValue(0.999_999_9);
    expect(poolSettings(env({})).maxLifetimeSeconds).toBe(50 * 60);
    random.mockRestore();

    const draws = Array.from({ length: 200 }, () => poolSettings(env({})).maxLifetimeSeconds);
    for (const d of draws) {
      expect(Number.isInteger(d)).toBe(true);
      expect(d).toBeGreaterThanOrEqual(50 * 60);
      expect(d).toBeLessThanOrEqual(55 * 60);
    }
    expect(new Set(draws).size).toBeGreaterThan(1);
  });
});

describe("every pooled connection's 'error' event is caught (serverless Phase 3, finding F3)", () => {
  const socketError = () =>
    Object.assign(new Error("Connection terminated unexpectedly"), { code: "ECONNRESET" });

  /** A stand-in pg client. pg-pool hands its pool events a client, and a client is an EventEmitter. */
  const fakeClient = () => new EventEmitter();

  /** What pg-pool does when it lends out a NEW client: 'connect', then 'acquire', then it removes its
   *  own idle listener, so the client's 'error' has no listener but ours (pg-pool index.js:335-344). */
  function checkOut(pool: Pool, client: EventEmitter): void {
    pool.emit("connect", client);
    pool.emit("acquire", client);
  }

  it("catches an IDLE client's error on the app pool instead of crashing, and marks it once at info", () => {
    onlyDsql();
    const pool = poolOf(getDb());
    const read = captureMarkers();
    // pg-pool re-raises an idle client's error as the POOL's 'error'. With no listener,
    // EventEmitter.emit("error") THROWS; from a socket callback that is an uncaught exception, which
    // is the crash these listeners exist to prevent.
    expect(() => pool.emit("error", socketError(), {} as never)).not.toThrow();
    expect(read()).toEqual([
      {
        opsEvent: "db_pool_error",
        level: "info",
        reason: "client_error",
        pool: "app",
        state: "idle",
        error: "Error",
        code: "ECONNRESET",
      },
    ]);
  });

  it("catches a CHECKED-OUT client's error, which pg-pool leaves unhandled, and marks it once", () => {
    onlyDsql();
    const pool = poolOf(getDb());
    const client = fakeClient();
    checkOut(pool, client);
    const read = captureMarkers();
    // A socket dying inside a query or a withTx transaction: the error is on the CLIENT only.
    expect(() => client.emit("error", socketError())).not.toThrow();
    expect(read()).toEqual([
      {
        opsEvent: "db_pool_error",
        level: "info",
        reason: "client_error",
        pool: "app",
        state: "checked_out",
        error: "Error",
        code: "ECONNRESET",
      },
    ]);
  });

  // A socket reset on a checked-out client with no query in flight emits 'error' TWICE before the
  // caller releases it: the reset, then "Connection terminated unexpectedly" when the socket's close
  // arrives (pg client.js :203-222, :416-423). One dead connection is one marker.
  it("marks a checked-out client ONCE even when its dying socket emits 'error' twice", () => {
    onlyDsql();
    const pool = poolOf(getDb());
    const client = fakeClient();
    checkOut(pool, client);
    const read = captureMarkers();
    client.emit("error", socketError());
    expect(() => client.emit("error", new Error("Connection terminated unexpectedly"))).not.toThrow();
    expect(read()).toEqual([expect.objectContaining({ state: "checked_out", code: "ECONNRESET" })]);
  });

  it("marks an error on a client that went back to the pool ONCE, through the pool, not twice", () => {
    onlyDsql();
    const pool = poolOf(getDb());
    const client = fakeClient();
    checkOut(pool, client);
    pool.emit("release", undefined, client);
    // pg-pool re-attaches its idle listener on release (index.js:385), which re-raises on the pool.
    client.on("error", (err: Error) => pool.emit("error", err, client));
    const read = captureMarkers();
    client.emit("error", socketError());
    expect(read()).toMatchObject([{ opsEvent: "db_pool_error", state: "idle" }]);
    expect(read()).toHaveLength(1);
  });

  it("does the same on the purge pool, labelled purge", () => {
    onlyDsql();
    const pool = poolOf(getPurgeDb());
    const client = fakeClient();
    checkOut(pool, client);
    const read = captureMarkers();
    expect(() => client.emit("error", socketError())).not.toThrow();
    expect(() => pool.emit("error", socketError(), {} as never)).not.toThrow();
    expect(read()).toMatchObject([
      { opsEvent: "db_pool_error", pool: "purge", state: "checked_out" },
      { opsEvent: "db_pool_error", pool: "purge", state: "idle" },
    ]);
  });

  it("is attached on the local Postgres path too", () => {
    vi.stubEnv("NODE_ENV", "development");
    vi.stubEnv("DSQL_ENDPOINT", undefined);
    vi.stubEnv("DATABASE_URL", "postgres://u:p@localhost:5432/opsybots");
    const pool = poolOf(getDb());
    const client = fakeClient();
    checkOut(pool, client);
    const read = captureMarkers();
    expect(() => client.emit("error", socketError())).not.toThrow();
    expect(() => pool.emit("error", socketError(), {} as never)).not.toThrow();
    expect(read()).toMatchObject([
      { opsEvent: "db_pool_error", pool: "app", state: "checked_out" },
      { opsEvent: "db_pool_error", pool: "app", state: "idle" },
    ]);
  });

  // The same property through pg-pool's REAL checkout and release rather than a hand-played event
  // sequence. pg-pool builds each client with `new this.Client(...)`, so a stand-in Client class runs
  // its real idle-listener bookkeeping (index.js:270, :344, :385) with no database behind it.
  it("holds against pg-pool's real checkout and release (local Postgres path)", async () => {
    class StandInClient extends EventEmitter {
      _queryable = true;
      _ending = false;
      connect(callback: (err?: Error) => void): void {
        setImmediate(() => callback());
      }
      end(callback?: () => void): Promise<void> {
        this._ending = true;
        callback?.();
        return Promise.resolve();
      }
    }
    vi.stubEnv("NODE_ENV", "development");
    vi.stubEnv("DSQL_ENDPOINT", undefined);
    vi.stubEnv("DATABASE_URL", "postgres://u:p@localhost:5432/opsybots");
    const pool = poolOf(getDb());
    (pool as unknown as { Client: unknown }).Client = StandInClient;
    const read = captureMarkers();

    const lent = await pool.connect();
    expect(() => lent.emit("error", socketError())).not.toThrow(); // dies mid-query
    lent.release();
    const idle = await pool.connect(); // the same client, reused
    idle.release();
    expect(() => idle.emit("error", socketError())).not.toThrow(); // dies back in the pool

    expect(read().map((m) => m.state)).toEqual(["checked_out", "idle"]);
  });

  // Every earlier test in this file errors exactly ONE client on exactly ONE pool per test, so
  // pool.once("error"|"connect"|"acquire"|"release") in place of pool.on(...) would still pass all
  // of them: the process's SECOND idle socket death (pool.once("error")), a SECOND client's
  // checkout (pool.once("connect"|"acquire")), or a SECOND release (pool.once("release")) is what
  // exposes a .once bug, and a client listener attached on every 'acquire' (rather than once, on
  // 'connect') leaks one extra listener per checkout on a connection that can live up to 55 minutes.
  // This test checks out multiple clients on the SAME pool, through pg-pool's real bookkeeping.
  it("tracks several concurrently checked-out clients independently, and does not re-add the listener on reacquire", async () => {
    class StandInClient extends EventEmitter {
      _queryable = true;
      _ending = false;
      connect(callback: (err?: Error) => void): void {
        setImmediate(() => callback());
      }
      end(callback?: () => void): Promise<void> {
        this._ending = true;
        callback?.();
        return Promise.resolve();
      }
    }
    vi.stubEnv("NODE_ENV", "development");
    vi.stubEnv("DSQL_ENDPOINT", undefined);
    vi.stubEnv("DATABASE_URL", "postgres://u:p@localhost:5432/opsybots");
    const pool = poolOf(getDb());
    (pool as unknown as { Client: unknown }).Client = StandInClient;
    const read = captureMarkers();

    // Check out two clients at once: A is still checked out when B is requested, so pg-pool builds
    // a second, distinct client rather than handing back A.
    const clientA = await pool.connect();
    const clientB = await pool.connect();
    expect(clientA).not.toBe(clientB);
    const baseline = clientA.listenerCount("error");
    expect(baseline).toBeGreaterThan(0);
    // pool.once("connect") would leave B with NO per-client listener at all (checked out strips
    // pg-pool's own listener too), so this count would fall short of A's.
    expect(clientB.listenerCount("error")).toBe(baseline);

    // Error one while it is checked out.
    expect(() => clientA.emit("error", socketError())).not.toThrow();
    // Error the OTHER one while it is ALSO still checked out: pool.once("connect") throws here (B
    // has no listener), and pool.once("acquire") leaves B untracked as checked out (silently no
    // marker, not a throw).
    expect(() => clientB.emit("error", socketError())).not.toThrow();

    // Release both, then re-acquire one: pg-pool's idle stack hands back a client it already built.
    clientA.release();
    clientB.release();
    const reacquired = await pool.connect();
    expect([clientA, clientB]).toContain(reacquired);
    // NOT doubled by the second 'acquire': a listener attached on every acquire (instead of once, on
    // 'connect'), or on BOTH 'connect' and 'acquire', would grow this count.
    expect(reacquired.listenerCount("error")).toBe(baseline);
    const rest = reacquired === clientA ? clientB : clientA;
    reacquired.release();
    // Error the rest while idle: the pool's FIRST idle-path error in this test.
    expect(() => rest.emit("error", socketError())).not.toThrow();

    // A THIRD client, checked out and released cleanly, then errored while idle: the pool's SECOND
    // idle-path error in this test. A pool.once("error") listener has already fired once (for
    // `rest`, above) and removed itself, so re-raising 'error' on the pool with no listener left
    // throws.
    const clientC = await pool.connect();
    clientC.release();
    expect(() => clientC.emit("error", socketError())).not.toThrow();

    expect(read().map((m) => m.state)).toEqual(["checked_out", "checked_out", "idle", "idle"]);
  });

  // A dedicated, minimal case for pool.once("release"): the property above does not exercise it,
  // because pg-pool's idle stack is LIFO, so whichever client the "reacquire one" step there hands
  // back is always the one released MOST RECENTLY, never the one whose release() call a dropped
  // .once callback would miss; and a client that already earned a checked_out marker earlier in the
  // test masks the bug behind the once-per-client guard even if it is later left idle. Neither
  // `decoy` nor `probe` below error while checked out, so this failure mode is isolated from both.
  it("clears the checked-out flag on EVERY release, not just the first, so a later idle client is not double-marked", async () => {
    class StandInClient extends EventEmitter {
      _queryable = true;
      _ending = false;
      connect(callback: (err?: Error) => void): void {
        setImmediate(() => callback());
      }
      end(callback?: () => void): Promise<void> {
        this._ending = true;
        callback?.();
        return Promise.resolve();
      }
    }
    vi.stubEnv("NODE_ENV", "development");
    vi.stubEnv("DSQL_ENDPOINT", undefined);
    vi.stubEnv("DATABASE_URL", "postgres://u:p@localhost:5432/opsybots");
    const pool = poolOf(getDb());
    (pool as unknown as { Client: unknown }).Client = StandInClient;
    const read = captureMarkers();

    // `decoy` is checked out first and stays checked out while `probe` is requested, so pg-pool has
    // no idle candidate and must build a genuinely distinct second client for `probe`.
    const decoy = await pool.connect();
    const probe = await pool.connect();
    expect(decoy).not.toBe(probe);

    decoy.release(); // The pool's first-ever release call: succeeds even under pool.once("release").
    probe.release(); // The SECOND release call: a dropped pool.once("release") would silently skip
    // this one, leaving `probe` falsely tracked as still checked out even though pg-pool's own
    // bookkeeping (unaffected by our bug) has it genuinely idle.

    // `probe` never errored while checked out, so nothing has added it to the once-per-client
    // guard: a stale "checked out" flag here is not masked by that guard, the way it would be for a
    // client reused from earlier in a test. A single idle-path error should produce exactly one
    // "idle" marker; the stale flag would wrongly add a "checked_out" one too.
    expect(() => probe.emit("error", socketError())).not.toThrow();
    expect(read().map((m) => m.state)).toEqual(["idle"]);
  });

  it("never throws, even when writing the marker fails", () => {
    onlyDsql();
    const pool = poolOf(getDb());
    const client = fakeClient();
    checkOut(pool, client);
    vi.spyOn(process.stderr, "write").mockImplementation(() => {
      throw new Error("EPIPE");
    });
    expect(() => pool.emit("error", socketError(), {} as never)).not.toThrow();
    expect(() => client.emit("error", socketError())).not.toThrow();
  });
});
