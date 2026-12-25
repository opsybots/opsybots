// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import type { Pool } from "pg";
import { openAdminDb } from "./admin-db";
import { POOL_CONNECTION_TIMEOUT_MS, type TenancyDb } from "./db";

// Real pools, no module mocks, as in db.test.ts: constructing a pg Pool or the connector's
// AuroraDSQLPool opens no connection and signs no token, so the resolved options are the proof.
const ENDPOINT = "abcdefghijklmnopqrstuvwxyz.dsql.us-east-1.on.aws";
// A DATABASE_URL left in an operator's shell. An operator is expected to unset it, and
// DSQL_ENDPOINT wins over it anyway.
const STRAY_URL = "postgres://admin:pw@stray.invalid:5432/opsybots";
const LOCAL_URL = "postgres://u:p@localhost:5432/opsybots";

const env = (vars: Record<string, string>) => vars as unknown as NodeJS.ProcessEnv;
const poolOf = (db: TenancyDb) => (db as unknown as { $client: Pool & { ended: boolean } }).$client;

describe("openAdminDb", () => {
  it("connects to DSQL as admin whenever DSQL_ENDPOINT is set, even beside a DATABASE_URL", async () => {
    // An operator's shell may carry both, and a laptop sets no NODE_ENV.
    const admin = openAdminDb(env({ DSQL_ENDPOINT: ENDPOINT, DATABASE_URL: STRAY_URL }));
    try {
      const options = poolOf(admin.db).options;
      expect(options).toMatchObject({
        host: ENDPOINT,
        user: "admin",
        ssl: { rejectUnauthorized: true },
        // A connect that hangs (IAM signing, network) fails instead of holding the script open.
        connectionTimeoutMillis: POOL_CONNECTION_TIMEOUT_MS,
      });
      expect(options.connectionString).toBeUndefined();
    } finally {
      await admin.close();
    }
  });

  it("gives the DSQL database transactionWithRetry, so withTx retries a commit conflict", async () => {
    const admin = openAdminDb(env({ DSQL_ENDPOINT: ENDPOINT }));
    try {
      expect(typeof (admin.db as unknown as { transactionWithRetry?: unknown }).transactionWithRetry).toBe(
        "function",
      );
    } finally {
      await admin.close();
    }
  });

  it("uses DATABASE_URL for local Docker Postgres when DSQL_ENDPOINT is absent", async () => {
    const admin = openAdminDb(env({ NODE_ENV: "development", DATABASE_URL: LOCAL_URL }));
    try {
      expect(poolOf(admin.db).options).toMatchObject({
        connectionString: LOCAL_URL,
        connectionTimeoutMillis: POOL_CONNECTION_TIMEOUT_MS,
      });
    } finally {
      await admin.close();
    }
  });

  it("refuses DATABASE_URL alone in production rather than reaching whatever database it names", () => {
    expect(() => openAdminDb(env({ NODE_ENV: "production", DATABASE_URL: STRAY_URL }))).toThrow(
      /DSQL_ENDPOINT is not set/,
    );
  });

  it("throws before opening anything when neither is set", () => {
    expect(() => openAdminDb(env({}))).toThrow(/Neither DSQL_ENDPOINT nor DATABASE_URL is set/);
  });

  it("close() ends the pool it opened, on both paths", async () => {
    const cases: Array<Record<string, string>> = [{ DSQL_ENDPOINT: ENDPOINT }, { DATABASE_URL: LOCAL_URL }];
    for (const vars of cases) {
      const admin = openAdminDb(env(vars));
      const pool = poolOf(admin.db);
      expect(pool.ended).toBe(false);
      await admin.close();
      expect(pool.ended).toBe(true);
    }
  });
});
