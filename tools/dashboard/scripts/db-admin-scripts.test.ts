// SPDX-License-Identifier: Apache-2.0
import { beforeEach, describe, expect, it, vi, type MockInstance } from "vitest";
import { execFile } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const { dsqlDrizzle, pgPool, cognitoSend } = vi.hoisted(() => ({
  dsqlDrizzle: vi.fn(),
  pgPool: vi.fn(),
  cognitoSend: vi.fn(),
}));

// The DSQL adapter's drizzle() stands in for the cluster: it records how it was asked to connect and
// hands back the PGlite database, so whatever a script writes can be read back. The rest of the
// adapter stays real (spread first; a wholesale factory would drop every export it does not list).
vi.mock("@aws/aurora-dsql-drizzle", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@aws/aurora-dsql-drizzle")>()),
  drizzle: (...a: unknown[]) => dsqlDrizzle(...a),
}));
// These scripts must never open a node-postgres Pool on DATABASE_URL themselves (#618). Opening one
// fails the run outright.
vi.mock("pg", async (importOriginal) => ({
  ...(await importOriginal<typeof import("pg")>()),
  Pool: vi.fn(function (config: unknown) {
    pgPool(config);
    throw new Error("opened a node-postgres Pool on DATABASE_URL instead of connecting to DSQL");
  }),
}));
// No test reaches Cognito. The command classes stay real, so a stub can tell them apart.
vi.mock("@aws-sdk/client-cognito-identity-provider", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@aws-sdk/client-cognito-identity-provider")>()),
  CognitoIdentityProviderClient: vi.fn(function () {
    return { send: (...a: unknown[]) => cognitoSend(...a) };
  }),
}));

import { AdminCreateUserCommand, AdminGetUserCommand } from "@aws-sdk/client-cognito-identity-provider";
import { makeTestDb, stubCrypto } from "@/lib/tenancy/test/db";
import {
  connectedAccounts,
  memberships,
  slackDestinationAccounts,
  slackDestinations,
  tenants,
  users,
} from "@/lib/tenancy/schema";
import type { TenancyDb } from "@/lib/tenancy/db";
import type { CognitoAdmin } from "@/lib/people/cognito-admin";
import { ensureInstall } from "@/lib/install/bootstrap";
import { INSTALL_TENANT_ID } from "@/lib/install/constants";
import { main as addMember } from "./db-add-member";
import { main as importAccounts } from "./db-import";
import { main as removeAccount } from "./db-remove-account";
import { main as seed } from "./db-seed";

const ENDPOINT = "abcdefghijklmnopqrstuvwxyz.dsql.us-east-1.on.aws";
const STRAY_URL = "postgres://u:p@localhost:5432/opsybots";
const ACCOUNT = "123456789012";
const SCRIPTS = dirname(fileURLToPath(import.meta.url));
/** One account in the shape db:import reads from OPSYBOTS_ACCOUNTS. */
const OPSYBOTS_ACCOUNTS = JSON.stringify([
  {
    accountId: ACCOUNT,
    label: "prod",
    roleArn: `arn:aws:iam::${ACCOUNT}:role/example-dashboard-reader`,
    externalId: "external-id",
    region: "us-east-1",
    resourcePrefix: "example",
  },
]);

/**
 * What an operator's shell gives an operator script: the DSQL endpoint and the admin role. A laptop
 * sets no NODE_ENV, so resolveDbTarget's production guard does not apply. An operator is expected
 * to leave DATABASE_URL unset; one left in a developer's shell is set here anyway, to prove
 * DSQL_ENDPOINT still wins over it.
 */
const OPERATOR_ENV = {
  DSQL_ENDPOINT: ENDPOINT,
  DATABASE_ROLE: "admin",
  DATABASE_URL: STRAY_URL,
  COGNITO_REGION: "us-east-1",
  COGNITO_USER_POOL_ID: "us-east-1_TestPool",
} as unknown as NodeJS.ProcessEnv;

const argv = (...args: string[]) => ["node", "script.ts", ...args];

let ends = 0;
let retryingTxs = 0;
let log: MockInstance<typeof console.log>;

beforeEach(() => {
  dsqlDrizzle.mockReset();
  pgPool.mockReset();
  cognitoSend.mockReset();
  ends = 0;
  retryingTxs = 0;
  log = vi.spyOn(console, "log").mockImplementation(() => {});
  return () => log.mockRestore();
});

/** Every DSQL connection a run opens gets the PGlite database behind it. */
function dsqlServes(db: TenancyDb): void {
  dsqlDrizzle.mockImplementation(() =>
    // Inherits every query method from the PGlite database and adds only what the DSQL database
    // has on top: a client to end, and the transactionWithRetry that withTx takes when present.
    Object.assign(Object.create(db) as object, {
      $client: {
        end: async () => {
          ends += 1;
        },
      },
      transactionWithRetry: <T>(fn: (tx: unknown) => Promise<T>) => {
        retryingTxs += 1;
        return db.transaction(fn as never);
      },
    }),
  );
}

/** Each of `runs` runs connected to DSQL as admin, never opened a Pool, and ended its connection. */
function expectOnlyDsqlAsAdmin(runs: number): void {
  expect(pgPool).not.toHaveBeenCalled();
  expect(dsqlDrizzle).toHaveBeenCalledTimes(runs);
  for (const [config] of dsqlDrizzle.mock.calls) {
    expect(config).toMatchObject({ connection: { host: ENDPOINT, user: "admin" } });
  }
  expect(ends).toBe(runs);
}

const logged = () => log.mock.calls.map((c) => c.join(" "));

async function seedAccount(db: TenancyDb): Promise<string> {
  const [t] = await db.insert(tenants).values({ name: "Hub" }).returning();
  await db.insert(connectedAccounts).values({
    tenantId: t!.id,
    accountId: ACCOUNT,
    label: "hub",
    roleArn: `arn:aws:iam::${ACCOUNT}:role/example-dashboard-reader`,
    externalIdCipher: Buffer.from([1, 2, 3, 250]),
    region: "us-east-1",
    resourcePrefix: "example",
    enabledAgents: ["cost-watchdog"],
  });
  return t!.id;
}

describe("operator scripts with an operator's environment write to DSQL, never a DATABASE_URL", () => {
  it("db:add-member writes the user and membership to DSQL, the database the app reads, so the member has access", async () => {
    const db = await makeTestDb();
    const [t] = await db.insert(tenants).values({ name: "Hub" }).returning();
    dsqlServes(db);
    cognitoSend.mockImplementation(async (command: unknown) => {
      if (command instanceof AdminCreateUserCommand) return {};
      if (command instanceof AdminGetUserCommand) {
        return { UserAttributes: [{ Name: "sub", Value: "sub-new" }] };
      }
      throw new Error("unexpected Cognito command");
    });

    await addMember(
      argv("--email", "new@example.com", "--role", "admin", "--name", "New Person"),
      OPERATOR_ENV,
    );

    expectOnlyDsqlAsAdmin(1);
    const [u] = await db.select().from(users);
    expect(u).toMatchObject({ cognitoSub: "sub-new", email: "new@example.com", name: "New Person" });
    const [m] = await db.select().from(memberships);
    expect(m).toMatchObject({ userId: u!.id, tenantId: t!.id, role: "admin" });
    // The membership upsert went through withTx, which retries a DSQL commit conflict.
    expect(retryingTxs).toBe(1);
    expect(logged()).toEqual([
      "✓ created Cognito user new@example.com",
      `✓ new@example.com is admin on tenant ${t!.id}`,
    ]);
  });

  it("db:add-member fails before creating a Cognito user when no control-plane database is configured", async () => {
    const env = { COGNITO_REGION: "us-east-1", COGNITO_USER_POOL_ID: "us-east-1_TestPool" };

    await expect(
      addMember(argv("--email", "new@example.com"), env as unknown as NodeJS.ProcessEnv),
    ).rejects.toThrow(/Neither DSQL_ENDPOINT nor DATABASE_URL is set/);

    expect(cognitoSend).not.toHaveBeenCalled();
  });

  it("db:remove-account's dry run reads the account from DSQL and removes nothing", async () => {
    const db = await makeTestDb();
    const tenantId = await seedAccount(db);
    dsqlServes(db);

    await removeAccount(argv("--account", ACCOUNT), OPERATOR_ENV);

    expectOnlyDsqlAsAdmin(1);
    expect(await db.select().from(connectedAccounts)).toHaveLength(1);
    expect(logged()).toEqual([expect.stringMatching(new RegExp(`^DRY RUN: would remove ${ACCOUNT} "hub" from tenant ${tenantId}: `))]);
  });

  it("db:remove-account --apply removes the account from DSQL, and --restore puts it back there", async () => {
    const db = await makeTestDb();
    const tenantId = await seedAccount(db);
    dsqlServes(db);

    await removeAccount(argv("--account", ACCOUNT, "--apply"), OPERATOR_ENV);

    expect(await db.select().from(connectedAccounts)).toHaveLength(0);
    const [removed, backupLine] = logged();
    expect(removed).toBe(`✓ removed ${ACCOUNT} from tenant ${tenantId}`);
    expect(backupLine).toMatch(/^ACCOUNT_BACKUP=/);

    await removeAccount(argv("--restore", backupLine!.slice("ACCOUNT_BACKUP=".length)), OPERATOR_ENV);

    expectOnlyDsqlAsAdmin(2);
    const [restored] = await db.select().from(connectedAccounts);
    expect(restored).toMatchObject({ tenantId, accountId: ACCOUNT, label: "hub" });
    // Both writes went through withTx, which retries a DSQL commit conflict.
    expect(retryingTxs).toBe(2);
  });
});

describe("db:remove-account says what happens to an account's Slack channels", () => {
  async function tickedAccount(db: TenancyDb): Promise<void> {
    const tenantId = await seedAccount(db);
    const [account] = await db.select().from(connectedAccounts);
    const [channel] = await db
      .insert(slackDestinations)
      .values({
        tenantId,
        name: "Client A",
        coverage: "selected",
        webhookCipher: Buffer.from("cipher"),
        revision: 1,
      })
      .returning();
    await db
      .insert(slackDestinationAccounts)
      .values({ destinationId: channel!.id, connectedAccountId: account!.id });
  }

  async function removeThenRestore(db: TenancyDb, between: () => Promise<unknown>) {
    await removeAccount(argv("--account", ACCOUNT, "--apply"), OPERATOR_ENV);
    const backup = logged()[1]!.slice("ACCOUNT_BACKUP=".length);
    await between();
    log.mockClear();
    await removeAccount(argv("--restore", backup), OPERATOR_ENV);
    return logged();
  }

  it("counts them in the dry run", async () => {
    const db = await makeTestDb();
    await tickedAccount(db);
    dsqlServes(db);

    await removeAccount(argv("--account", ACCOUNT), OPERATOR_ENV);

    expect(logged()).toEqual([expect.stringContaining("schedule row(s), 1 Slack channel(s). ")]);
  });

  it("counts the ones it put back, with no more to say", async () => {
    const db = await makeTestDb();
    await tickedAccount(db);
    dsqlServes(db);

    const lines = await removeThenRestore(db, async () => {});

    expect(lines).toEqual([expect.stringContaining("schedule row(s), 1 Slack channel(s))")]);
  });

  it("says how many it left as they are, and to check before adding the account again", async () => {
    const db = await makeTestDb();
    await tickedAccount(db);
    dsqlServes(db);

    const lines = await removeThenRestore(db, () =>
      db.update(slackDestinations).set({ revision: 2 }),
    );

    expect(lines).toEqual([
      expect.stringContaining("schedule row(s), 0 Slack channel(s))"),
      "1 Slack channel(s) were changed or removed since the account was removed, so they were " +
        "left as they are. Check the channels under Settings, Notifications, and add the account " +
        "again where it still belongs.",
    ]);
  });
});

/** Cognito stands in for itself: the install bootstrap creates the admin's login through it. */
function fakeCognito(): CognitoAdmin {
  return {
    createLogin: vi.fn(async () => ({ sub: "sub-admin", created: true })),
    resendLogin: vi.fn(async () => {}),
    endSignIns: vi.fn(async () => {}),
    replacePassword: vi.fn(async () => {}),
    deleteLogin: vi.fn(async () => ({ deleted: true })),
    pendingEmails: vi.fn(async () => new Set<string>()),
  };
}

describe("db:seed and db:import use the install tenant, the one organization ensureInstall accepts", () => {
  const installTenant = [{ id: INSTALL_TENANT_ID, name: "dev" }];
  const tenantRows = (db: TenancyDb) => db.select({ id: tenants.id, name: tenants.name }).from(tenants);

  it("db:seed creates the install tenant, and a second run is a no-op", async () => {
    const db = await makeTestDb();

    await seed({ db });
    expect(await tenantRows(db)).toEqual(installTenant);
    expect(logged()).toEqual([`✓ seeded the install tenant ${INSTALL_TENANT_ID} (dev).`]);

    log.mockClear();
    await seed({ db });
    expect(await tenantRows(db)).toEqual(installTenant);
    expect(logged()).toEqual([`install tenant ${INSTALL_TENANT_ID} already present; nothing to seed`]);
  });

  it("db:seed then ensureInstall succeeds, and keeps the seeded organization's name", async () => {
    const db = await makeTestDb();
    await seed({ db });

    const result = await ensureInstall(
      { db, cognito: fakeCognito() },
      { organizationName: "Acme", adminEmail: "owner@example.com" },
    );

    expect(result).toMatchObject({ tenantCreated: false, admin: { membershipCreated: true } });
    expect(await tenantRows(db)).toEqual(installTenant);
    const [m] = await db.select().from(memberships);
    expect(m).toMatchObject({ tenantId: INSTALL_TENANT_ID, role: "admin" });
  });

  it("db:import uses the install tenant, a second run imports nothing new, and ensureInstall still succeeds", async () => {
    const db = await makeTestDb();
    const env = { OPSYBOTS_ACCOUNTS } as unknown as NodeJS.ProcessEnv;

    await importAccounts(env, { db, crypto: stubCrypto });
    expect(await tenantRows(db)).toEqual(installTenant);
    expect(await db.select({ tenantId: connectedAccounts.tenantId, accountId: connectedAccounts.accountId }).from(connectedAccounts)).toEqual([
      { tenantId: INSTALL_TENANT_ID, accountId: ACCOUNT },
    ]);
    expect(logged()).toEqual([`  imported ${ACCOUNT} (prod)`, `✓ import complete into tenant ${INSTALL_TENANT_ID}`]);

    log.mockClear();
    await importAccounts(env, { db, crypto: stubCrypto });
    expect(await db.select().from(connectedAccounts)).toHaveLength(1);
    expect(logged()).toEqual([`  skip ${ACCOUNT} (already imported)`, `✓ import complete into tenant ${INSTALL_TENANT_ID}`]);

    await expect(
      ensureInstall({ db, cognito: fakeCognito() }, { organizationName: "Acme", adminEmail: "owner@example.com" }),
    ).resolves.toMatchObject({ tenantCreated: false });
  });

  it("db:import with no OPSYBOTS_ACCOUNTS creates no tenant", async () => {
    const db = await makeTestDb();

    await importAccounts({} as NodeJS.ProcessEnv, { db, crypto: stubCrypto });

    expect(await tenantRows(db)).toEqual([]);
    expect(logged()).toEqual(["OPSYBOTS_ACCOUNTS empty/unset, nothing to import"]);
  });
});

describe("no operator script connects to DATABASE_URL on its own", () => {
  // Every script reaches the control plane through resolveDbTarget (getDb, openAdminDb or
  // runMigrations), which picks DSQL whenever DSQL_ENDPOINT is set. An entry here is a script allowed to connect on its own; keep the list empty.
  const ALLOWED: string[] = [];
  const OPERATOR_SCRIPTS = ["db-add-member.ts", "db-remove-account.ts"];
  // Reading a database URL (DATABASE_URL or APP_DATABASE_URL), or building a node-postgres pool or client by hand.
  const DIRECT_CONNECTION = /DATABASE_URL\b|\bnew\s+(?:pg\.)?(?:Pool|Client)\s*\(/;
  const stripComments = (src: string) =>
    src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"])\/\/.*$/gm, "$1");
  const scanned = () => readdirSync(SCRIPTS).filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts"));

  it("finds a direct connection only in the allowed scripts", () => {
    const offenders = scanned()
      .filter((f) => !ALLOWED.includes(f))
      .filter((f) => DIRECT_CONNECTION.test(stripComments(readFileSync(`${SCRIPTS}/${f}`, "utf8"))));
    expect(offenders).toEqual([]);
  });

  it("recognises each way a script could connect directly, and not the helpers that resolve the target", () => {
    for (const code of [
      "const url = process.env.DATABASE_URL;",
      "const url = env.APP_DATABASE_URL;",
      "const pool = new Pool({ connectionString: url });",
      "const pool = new pg.Pool({ connectionString: url });",
      "const client = new Client(url);",
    ]) {
      expect(code).toMatch(DIRECT_CONNECTION);
    }
    for (const code of ["const { db, close } = openAdminDb(env);", "const db = getDb();", "APP_DATABASE_URL_SECRET_ARN"]) {
      expect(code).not.toMatch(DIRECT_CONNECTION);
    }
  });

  it("scans the operator scripts, and every allowed exception still exists", () => {
    expect(scanned()).toEqual(expect.arrayContaining(OPERATOR_SCRIPTS));
    for (const f of ALLOWED) {
      expect(scanned(), `${f} is gone: remove it from ALLOWED`).toContain(f);
    }
  });
});

describe("each db script runs main when invoked from the command line", () => {
  const run = promisify(execFile);
  // Blank rather than absent, so dotenv (which never overrides a set variable) cannot fill them in
  // from a developer's .env. Every case fails before any connection is attempted.
  const env = {
    PATH: process.env.PATH,
    HOME: process.env.HOME,
    NODE_ENV: "test" as const,
    DSQL_ENDPOINT: "",
    DATABASE_URL: "",
    COGNITO_REGION: "",
    COGNITO_USER_POOL_ID: "",
    // db:import returns before it connects when this is empty, so it gets an account to import.
    OPSYBOTS_ACCOUNTS,
  };
  const FIRST_ERROR: Record<string, RegExp> = {
    "db-add-member": /--email is required/,
    "db-remove-account": /Neither DSQL_ENDPOINT nor DATABASE_URL is set/,
    "db-seed": /Neither DSQL_ENDPOINT nor DATABASE_URL is set/,
    "db-import": /Neither DSQL_ENDPOINT nor DATABASE_URL is set/,
  };

  // The entry guard is what separates "ran and failed" from "exited 0 having done nothing", which an
  // operator could read as success.
  it("fails with the script's own first error, with or without the .ts extension", async () => {
    const dashboard = dirname(SCRIPTS);
    const paths = Object.keys(FIRST_ERROR).flatMap((name) => [`scripts/${name}.ts`, `scripts/${name}`]);
    const results = await Promise.all(
      paths.map(async (path) => {
        const tsx = `${dashboard}/node_modules/.bin/tsx`;
        const { code, stderr } = await run(tsx, ["--conditions=react-server", path], { cwd: dashboard, env }).then(
          () => ({ code: 0, stderr: "" }),
          (e: { code: number; stderr: string }) => ({ code: e.code, stderr: e.stderr }),
        );
        const name = path.replace(/^scripts\//, "").replace(/\.ts$/, "");
        return { path, code, firstError: FIRST_ERROR[name]!.test(stderr) };
      }),
    );
    expect(results).toEqual(paths.map((path) => ({ path, code: 1, firstError: true })));
  }, 60_000);
});
