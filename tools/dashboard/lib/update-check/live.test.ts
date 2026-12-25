// SPDX-License-Identifier: Apache-2.0
import { afterEach, describe, expect, it, vi } from "vitest";
import { eq, sql } from "drizzle-orm";
import { makeTestDb } from "@/lib/tenancy/test/db";
import { jobLeases, releaseCheck } from "@/lib/tenancy/schema";
import { GENERATED_DEFAULT_ARTIFACT_VERSION, ONBOARDING_AGENTS_DATA } from "@/lib/agents.generated";
import { INSTALL_TENANT_ID } from "@/lib/install/constants";
import { SYSTEM_SCOPE } from "@/lib/auth/viewer-scope";
import { OPS_EVENTS } from "@/lib/observability/ops-event";
import type { Account } from "@/lib/multiaccount/registry";
import type { UpdateCheckClientDeps, UpdateCheckOutcome } from "./client";
import { UPDATE_CHECK_LEASE_KEY, CHECK_NOW_LEASE_KEY } from "./cadence";
import { liveUpdateCheckJobDeps, runUpdateCheckNow } from "./live";

// Every boundary the live wiring crosses is replaced, and the database is the real migrated schema
// on PGlite, so the lease marker and the release_check row are exercised for real.
const mocks = vi.hoisted(() => ({
  db: { current: null as unknown },
  runUpdateCheck: vi.fn(),
  listForTenant: vi.fn(),
  listOptionsForTenant: vi.fn(),
  describeAgentLambda: vi.fn(),
  contextForAccount: vi.fn(),
  logOpsInfo: vi.fn(),
}));

vi.mock("@/lib/tenancy/db", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/tenancy/db")>()),
  getDb: () => mocks.db.current,
}));
vi.mock("./client", () => ({ runUpdateCheck: mocks.runUpdateCheck }));
vi.mock("@/lib/tenancy/accounts-repo", () => ({
  getAccountsRepo: () => ({ listForTenant: mocks.listForTenant, listOptionsForTenant: mocks.listOptionsForTenant }),
}));
vi.mock("@/lib/aws/lambda", () => ({ describeAgentLambda: mocks.describeAgentLambda }));
vi.mock("@/lib/multiaccount/context", () => ({ contextForAccount: mocks.contextForAccount }));
vi.mock("@/lib/observability/ops-event", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/observability/ops-event")>()),
  logOpsInfo: mocks.logOpsInfo,
}));

const GOOD: UpdateCheckOutcome = { index: "ok", error: null };

function account(accountId: string): Account {
  return {
    accountId,
    label: `Account ${accountId}`,
    roleArn: `arn:aws:iam::${accountId}:role/reader`,
    externalId: "external-id",
    region: "us-east-1",
    resourcePrefix: "opsybots",
  };
}

async function freshDb() {
  const db = await makeTestDb();
  mocks.db.current = db;
  mocks.contextForAccount.mockImplementation((a: Account) => ({ ctxFor: a.accountId }));
  mocks.listForTenant.mockResolvedValue([]);
  mocks.listOptionsForTenant.mockResolvedValue([]);
  return db;
}

/** The deps `liveUpdateCheckJobDeps().run()` hands the client. */
async function capturedClientDeps(): Promise<UpdateCheckClientDeps> {
  mocks.runUpdateCheck.mockResolvedValue(GOOD);
  await liveUpdateCheckJobDeps().run();
  return mocks.runUpdateCheck.mock.calls.at(-1)![0] as UpdateCheckClientDeps;
}

afterEach(() => {
  vi.clearAllMocks();
  vi.unstubAllEnvs();
});

describe("the live update check wiring", () => {
  it("runs on the build's own version", async () => {
    await freshDb();
    expect(liveUpdateCheckJobDeps().version).toBe(GENERATED_DEFAULT_ARTIFACT_VERSION);
  });

  describe("the cadence marker", () => {
    it("is off until it is started, on after, and off again once its window passes", async () => {
      const db = await freshDb();
      const deps = liveUpdateCheckJobDeps();
      expect(await deps.leaseActive(UPDATE_CHECK_LEASE_KEY)).toBe(false);
      await deps.startLease(UPDATE_CHECK_LEASE_KEY, 60_000);
      expect(await deps.leaseActive(UPDATE_CHECK_LEASE_KEY)).toBe(true);
      await db
        .update(jobLeases)
        .set({ expiresAt: sql`now() - interval '1 second'` })
        .where(eq(jobLeases.name, UPDATE_CHECK_LEASE_KEY));
      expect(await deps.leaseActive(UPDATE_CHECK_LEASE_KEY)).toBe(false);
    });

    it("starts again from an expired marker, which is the daily case", async () => {
      const db = await freshDb();
      const deps = liveUpdateCheckJobDeps();
      await deps.startLease(UPDATE_CHECK_LEASE_KEY, 60_000);
      await db
        .update(jobLeases)
        .set({ expiresAt: sql`now() - interval '1 second'` })
        .where(eq(jobLeases.name, UPDATE_CHECK_LEASE_KEY));
      await deps.startLease(UPDATE_CHECK_LEASE_KEY, 3_600_000);
      expect(await deps.leaseActive(UPDATE_CHECK_LEASE_KEY)).toBe(true);
    });

    it("keeps the two keys apart, so a Check now never blocks the daily check", async () => {
      await freshDb();
      const deps = liveUpdateCheckJobDeps();
      await deps.startLease(CHECK_NOW_LEASE_KEY, 60_000);
      expect(await deps.leaseActive(UPDATE_CHECK_LEASE_KEY)).toBe(false);
    });
  });

  describe("the client's dependencies", () => {
    it("points the client at this function's region", async () => {
      await freshDb();
      vi.stubEnv("AWS_REGION", "eu-west-1");
      expect((await capturedClientDeps()).region).toBe("eu-west-1");
    });

    it("hands the client nothing that identifies the install: a fetch, a clock, a region and the store", async () => {
      await freshDb();
      expect(Object.keys(await capturedClientDeps()).sort()).toEqual(["fetch", "now", "region", "store"]);
    });

    it("writes the client's results to the release_check row", async () => {
      const db = await freshDb();
      const client = await capturedClientDeps();
      await client.store.writeError("index:timeout", new Date("2026-10-19T12:00:00.000Z"));
      const [row] = await db.select().from(releaseCheck);
      expect(row?.lastError).toBe("index:timeout");
    });
  });

  describe("the account versions", () => {
    it("reads every active account's agents through its own reader role, as the system", async () => {
      await freshDb();
      const accounts = [account("111111111111"), account("222222222222")];
      mocks.listForTenant.mockResolvedValue(accounts);
      mocks.describeAgentLambda.mockResolvedValue({
        exists: true,
        function_name: "opsybots-agent",
        artifact_version: "v0.43.0",
      });
      const entries = await liveUpdateCheckJobDeps().readAccounts();

      expect(mocks.listForTenant).toHaveBeenCalledExactlyOnceWith(INSTALL_TENANT_ID, SYSTEM_SCOPE);
      expect(mocks.describeAgentLambda).toHaveBeenCalledTimes(accounts.length * ONBOARDING_AGENTS_DATA.length);
      for (const a of accounts) {
        for (const agent of ONBOARDING_AGENTS_DATA) {
          expect(mocks.describeAgentLambda).toHaveBeenCalledWith(agent.id, { ctxFor: a.accountId });
        }
      }
      expect(entries.map((e) => [e.connectedAccountId, e.lowest])).toEqual([
        ["111111111111", "v0.43.0"],
        ["222222222222", "v0.43.0"],
      ]);
    });

    it("reads nothing when no account is connected", async () => {
      await freshDb();
      expect(await liveUpdateCheckJobDeps().readAccounts()).toEqual([]);
      expect(mocks.describeAgentLambda).not.toHaveBeenCalled();
    });

    it("stores the list with the version that read it, and reads that version back", async () => {
      await freshDb();
      const deps = liveUpdateCheckJobDeps();
      expect(await deps.accountsReadBy()).toBeNull();
      const entries = [
        { connectedAccountId: "111111111111", awsAccountId: "111111111111", lowest: "none", readAt: "2026-10-19T12:00:00.000Z" },
      ];
      await deps.writeAccounts(entries, "v0.43.0", new Date("2026-10-19T12:00:00.000Z"));
      expect(await deps.accountsReadBy()).toBe("v0.43.0");
    });

    it("reads back the AWS account ids of the stored list, and null before any list is stored", async () => {
      await freshDb();
      const deps = liveUpdateCheckJobDeps();
      expect(await deps.storedAccountIds()).toBeNull();
      const at = "2026-10-19T12:00:00.000Z";
      await deps.writeAccounts(
        [
          { connectedAccountId: "111111111111", awsAccountId: "111111111111", lowest: "none", readAt: at },
          { connectedAccountId: "222222222222", awsAccountId: "222222222222", lowest: "v0.43.0", readAt: at },
        ],
        "v0.43.0",
        new Date(at),
      );
      expect(await deps.storedAccountIds()).toEqual(["111111111111", "222222222222"]);
    });

    it("lists the connected accounts' ids from the no-decrypt list, as the system, never the decrypting one", async () => {
      await freshDb();
      mocks.listOptionsForTenant.mockResolvedValue([
        { accountId: "111111111111", label: "Prod" },
        { accountId: "222222222222", label: "Staging" },
      ]);
      expect(await liveUpdateCheckJobDeps().connectedAccountIds()).toEqual(["111111111111", "222222222222"]);
      expect(mocks.listOptionsForTenant).toHaveBeenCalledExactlyOnceWith(INSTALL_TENANT_ID, SYSTEM_SCOPE);
      expect(mocks.listForTenant).not.toHaveBeenCalled();
    });
  });

  it("logs markers through the ops marker writer", async () => {
    await freshDb();
    liveUpdateCheckJobDeps().log.info("some_event", { a: 1 });
    expect(mocks.logOpsInfo).toHaveBeenCalledExactlyOnceWith("some_event", { a: 1 });
  });
});

describe("runUpdateCheckNow", () => {
  it("runs the check and the account refresh once, whatever the daily marker says", async () => {
    const db = await freshDb();
    const deps = liveUpdateCheckJobDeps();
    await deps.startLease(UPDATE_CHECK_LEASE_KEY, 24 * 3_600_000);
    mocks.runUpdateCheck.mockResolvedValue(GOOD);
    mocks.listForTenant.mockResolvedValue([account("111111111111")]);
    mocks.describeAgentLambda.mockResolvedValue({ exists: false, function_name: "x" });

    expect(await runUpdateCheckNow()).toEqual(GOOD);

    expect(mocks.runUpdateCheck).toHaveBeenCalledOnce();
    const [row] = await db.select().from(releaseCheck);
    expect(row?.accountsReadBy).toBe(GENERATED_DEFAULT_ARTIFACT_VERSION);
    expect(row?.accountsJson).toEqual([expect.objectContaining({ connectedAccountId: "111111111111", lowest: "none" })]);
  });

  it("leaves both markers as they were", async () => {
    const db = await freshDb();
    mocks.runUpdateCheck.mockResolvedValue(GOOD);
    await runUpdateCheckNow();
    expect(await db.select().from(jobLeases)).toEqual([]);
  });

  it("emits the marker, the same one the daily job does", async () => {
    await freshDb();
    mocks.runUpdateCheck.mockResolvedValue(GOOD);
    await runUpdateCheckNow();
    expect(mocks.logOpsInfo).toHaveBeenCalledExactlyOnceWith(OPS_EVENTS.updateCheckOk, {
      index: "ok",
      error: null,
      accountsRead: 0,
    });
  });

  it("resolves with the outcome when the account refresh throws, and logs the error by name", async () => {
    await freshDb();
    mocks.runUpdateCheck.mockResolvedValue(GOOD);
    const failure = Object.assign(new Error("kms said: key arn:aws:kms:us-east-1:111122223333:key/abc is disabled"), {
      name: "DisabledException",
    });
    mocks.listForTenant.mockRejectedValue(failure);
    const written = vi.spyOn(process.stderr, "write").mockImplementation(() => true);

    expect(await runUpdateCheckNow()).toEqual(GOOD);

    const lines = written.mock.calls.map((c) => String(c[0]));
    expect(lines).toHaveLength(1);
    expect(JSON.parse(lines[0]!)).toEqual({
      opsEvent: "update_check_failure",
      level: "error",
      via: "check-now",
      error: "DisabledException",
    });
    // The check's own marker is still emitted, with no accounts count.
    expect(mocks.logOpsInfo).toHaveBeenCalledExactlyOnceWith(
      OPS_EVENTS.updateCheckOk,
      expect.objectContaining({ accountsRead: null }),
    );
    written.mockRestore();
  });

  it("logs nothing at error level when the refresh succeeds", async () => {
    await freshDb();
    mocks.runUpdateCheck.mockResolvedValue(GOOD);
    const written = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    await runUpdateCheckNow();
    expect(written).not.toHaveBeenCalled();
    written.mockRestore();
  });
});
