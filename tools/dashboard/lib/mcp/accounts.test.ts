// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, beforeAll } from "vitest";
import { makeTestDb, stubCrypto } from "@/lib/tenancy/test/db";
import { makeAccountsRepo, type AccountsRepo, type AccountStatus } from "@/lib/tenancy/accounts-repo";
import { tenants } from "@/lib/tenancy/schema";
import type { TenantContext } from "@/lib/tenancy/current-tenant";
import type { ViewerScope } from "@/lib/auth/viewer-scope";
import { ToolError } from "./tool-error";
import { listAccounts, openAccount, type Caller } from "./accounts";

const scoped: ViewerScope = { kind: "accounts", accountIds: ["111122223333"] };
const all: ViewerScope = { kind: "all" };

let repo: AccountsRepo;
let tenantId: string;

function caller(scope: ViewerScope): Caller {
  return {
    tenant: {
      tenantId,
      name: "Acme",
      userId: "u1",
      email: "me@example.com",
      role: "editor",
      scope,
    } as TenantContext,
    clientId: "client",
    sourceIp: null,
  };
}

function input(accountId: string, label: string, status: AccountStatus, extra = {}) {
  return {
    accountId,
    label,
    roleArn: `arn:aws:iam::${accountId}:role/opsybots-dashboard-reader`,
    externalId: "secret",
    region: "us-east-1",
    resourcePrefix: "opsybots",
    status,
    ...extra,
  };
}

beforeAll(async () => {
  const db = await makeTestDb();
  repo = makeAccountsRepo({ db, crypto: stubCrypto });
  const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
  const [other] = await db.insert(tenants).values({ name: "Other" }).returning();
  tenantId = t!.id;
  await repo.create(tenantId, input("111122223333", "Prod", "active", { enabledAgents: ["security-scanner"] }));
  await repo.create(tenantId, input("222233334444", "Hidden", "active"));
  await repo.create(tenantId, input("444455556666", "Closed", "disabled"));
  await repo.create(tenantId, input("777788889999", "New", "pending"));
  await repo.create(tenantId, input("888899990000", "Going", "tearing_down"));
  await repo.create(tenantId, input("999900001111", "Leaving", "disconnecting"));
  await repo.create(other!.id, input("123456789012", "Theirs", "active"));
});

describe("listAccounts", () => {
  it("lists accounts that cannot be read too, and only those the login may see", async () => {
    const r = await listAccounts(caller(all), repo);
    // Sorted by label (Closed, Going, Hidden, Leaving, New, Prod), then ID.
    expect(r.accounts.map((a) => [a.id, a.state])).toEqual([
      ["444455556666", "disconnected"],
      ["888899990000", "disconnecting"],
      ["222233334444", "connected"],
      ["999900001111", "disconnecting"],
      ["777788889999", "not_finished"],
      ["111122223333", "connected"],
    ]);
    expect((await listAccounts(caller(scoped), repo)).accounts.map((a) => a.id)).toEqual(["111122223333"]);
  });

  it("names who is signed in and with what role", async () => {
    const r = await listAccounts(caller(scoped), repo);
    expect(r.signed_in_as).toBe("me@example.com");
    expect(r.role).toBe("editor");
  });
});

describe("openAccount", () => {
  const say = (id: string) =>
    `No account ${id} is available to this login. Call list_accounts to see the ones that are.`;

  it("gives the same answer for an account that is hidden, another tenant's, or not there", async () => {
    for (const id of ["444455556666", "222233334444", "123456789012", "000000000000"])
      await expect(openAccount(caller(scoped), id, repo)).rejects.toThrow(new ToolError(say(id)));
  });

  const cannot = (id: string, why: string) =>
    new ToolError(`OpsyBots cannot read account ${id}: ${why}`);

  it("says a disabled account is disconnected, not missing", async () => {
    await expect(openAccount(caller(all), "444455556666", repo)).rejects.toThrow(
      cannot(
        "444455556666",
        "it is disconnected. Nothing can be said about its findings until it is connected again on the Accounts page.",
      ),
    );
  });

  it("says a pending account is not finished", async () => {
    await expect(openAccount(caller(all), "777788889999", repo)).rejects.toThrow(
      cannot(
        "777788889999",
        "its connection is not finished. Nothing can be said about its findings until it is finished on the Accounts page.",
      ),
    );
  });

  it.each(["888899990000", "999900001111"])("says %s is being disconnected", async (id) => {
    await expect(openAccount(caller(all), id, repo)).rejects.toThrow(
      cannot(id, "it is being disconnected. Nothing can be said about its findings."),
    );
  });

  it("reads a status the map does not know as disconnected", async () => {
    const odd = {
      listSummariesForTenant: async () => [
        { accountId: "555566667777", label: "Odd", status: "mystery", region: "us-east-1", enabledAgents: null, managedByStack: null },
      ],
      getForTenant: async () => null,
    } as unknown as AccountsRepo;
    expect((await listAccounts(caller(all), odd)).accounts[0]!.state).toBe("disconnected");
    await expect(openAccount(caller(all), "555566667777", odd)).rejects.toThrow(
      cannot(
        "555566667777",
        "it is disconnected. Nothing can be said about its findings until it is connected again on the Accounts page.",
      ),
    );
  });

  it("opens an active account with its label, enabled agents and a reading context", async () => {
    const a = await openAccount(caller(scoped), "111122223333", repo);
    expect(a).toMatchObject({ id: "111122223333", label: "Prod", enabledAgents: ["security-scanner"] });
    expect(a.ctx.accountId).toBe("111122223333");
  });

  it("is a ToolError, an Error with that name", () => {
    expect(new ToolError("x")).toBeInstanceOf(Error);
    expect(new ToolError("x").name).toBe("ToolError");
  });
});
