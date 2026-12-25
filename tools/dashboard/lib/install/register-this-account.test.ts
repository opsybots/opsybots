// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";
import { eq } from "drizzle-orm";
import { makeTestDb } from "@/lib/tenancy/test/db";
import type { TenancyDb } from "@/lib/tenancy/db";
import type { SecretCrypto } from "@/lib/tenancy/crypto";
import { auditEvents, connectedAccounts, tenants } from "@/lib/tenancy/schema";
import type { CfnEvent } from "./cfn";
import { INSTALL_TENANT_ID } from "./constants";
import { registerThisAccount } from "./register-this-account";
import type { ThisAccount } from "./this-account";

const DASH_ARN = "arn:aws:cloudformation:us-east-1:111122223333:stack/dash/uuid-2";
const THIS: ThisAccount = {
  stackId: "arn:aws:cloudformation:us-east-1:111122223333:stack/dash-AgentsStack-XYZ/uuid-1",
  resourcePrefix: "opsybots-111122223333",
  externalId: "ext-1",
  regions: ["us-east-1"],
  agentIds: ["cost-watchdog"],
};
const EVENT = { StackId: DASH_ARN } as CfnEvent;
const crypto: SecretCrypto = {
  encrypt: async (p) => Buffer.from(p),
  decrypt: async (c) => c.toString(),
};

let db: TenancyDb;
let log: ReturnType<typeof vi.fn>;
const deps = () => ({ db, crypto, region: "us-east-1", log: log as unknown as (m: string) => void });

beforeEach(async () => {
  db = await makeTestDb();
  await db.insert(tenants).values({ id: INSTALL_TENANT_ID, name: "Acme" });
  log = vi.fn();
});

const connected = () => db.select().from(auditEvents).where(eq(auditEvents.action, "account.connected"));

describe("registerThisAccount", () => {
  it("a create records exactly one account.connected, marked as the install's", async () => {
    await registerThisAccount(deps(), EVENT, THIS);
    const rows = await db.select().from(connectedAccounts);
    expect(rows).toMatchObject([{ accountId: "111122223333", managedByStack: DASH_ARN, label: "This account" }]);
    expect(await connected()).toMatchObject([
      {
        actorEmail: "install",
        actorUserId: null,
        targetType: "connected_account",
        targetId: "111122223333",
        targetLabel: "This account",
        detail: { via: "install" },
        outcome: "success",
      },
    ]);
  });

  it("an update records none", async () => {
    await registerThisAccount(deps(), EVENT, THIS);
    await registerThisAccount(deps(), EVENT, { ...THIS, agentIds: ["iam-auditor"] });
    expect(await connected()).toHaveLength(1);
    expect(await db.select().from(connectedAccounts)).toMatchObject([{ enabledAgents: ["iam-auditor"] }]);
  });

  it("null clears the marker with the event's account and StackId", async () => {
    await registerThisAccount(deps(), EVENT, THIS);
    await registerThisAccount(deps(), EVENT, null);
    expect(await db.select().from(connectedAccounts)).toMatchObject([{ accountId: "111122223333", managedByStack: null }]);
    expect(await connected()).toHaveLength(1);
  });

  it("null leaves a row another stack marked", async () => {
    await registerThisAccount(deps(), EVENT, THIS);
    await registerThisAccount(deps(), { StackId: DASH_ARN + "-other" } as CfnEvent, null);
    expect(await db.select().from(connectedAccounts)).toMatchObject([{ managedByStack: DASH_ARN }]);
  });

  it("logs one line per call and none names the account", async () => {
    await registerThisAccount(deps(), EVENT, THIS);
    await registerThisAccount(deps(), EVENT, THIS);
    await registerThisAccount(deps(), EVENT, null);
    expect(log).toHaveBeenCalledTimes(3);
    for (const [line] of log.mock.calls) expect(String(line)).not.toContain("111122223333");
  });
});
