// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { makeTestDb } from "./test/db";
import { makeScopesRepo } from "./scopes-repo";
import { tenants, users, memberships, connectedAccounts, membershipAccountScopes } from "./schema";

async function fixture(db: Awaited<ReturnType<typeof makeTestDb>>) {
  const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
  const [u] = await db
    .insert(users)
    .values({ cognitoSub: "sub-1", email: "a@example.com" })
    .returning();
  const [m] = await db
    .insert(memberships)
    .values({ userId: u!.id, tenantId: t!.id, role: "editor", scoped: true })
    .returning();
  const [acct] = await db
    .insert(connectedAccounts)
    .values({
      tenantId: t!.id,
      accountId: "111111111111",
      label: "prod",
      roleArn: "arn:aws:iam::111111111111:role/r",
      externalIdCipher: Buffer.from("x"),
      region: "us-east-1",
      resourcePrefix: "opsybots",
    })
    .returning();
  return { tenant: t!, membership: m!, account: acct! };
}

describe("makeScopesRepo", () => {
  it("returns the 12-digit account ids a membership is granted", async () => {
    const db = await makeTestDb();
    const { membership, account } = await fixture(db);
    await db
      .insert(membershipAccountScopes)
      .values({ membershipId: membership.id, connectedAccountId: account.id });

    const repo = makeScopesRepo({ db });
    expect(await repo.listAccountIdsForMembership(membership.id)).toEqual(["111111111111"]);
  });

  it("returns an empty list for a membership with no grants", async () => {
    const db = await makeTestDb();
    const { membership } = await fixture(db);
    const repo = makeScopesRepo({ db });
    expect(await repo.listAccountIdsForMembership(membership.id)).toEqual([]);
  });

  it("replaceForMembership swaps the whole grant set", async () => {
    const db = await makeTestDb();
    const { membership, account } = await fixture(db);
    const repo = makeScopesRepo({ db });

    await repo.replaceForMembership(membership.id, [account.id]);
    expect(await repo.listAccountIdsForMembership(membership.id)).toEqual(["111111111111"]);

    await repo.replaceForMembership(membership.id, []);
    expect(await repo.listAccountIdsForMembership(membership.id)).toEqual([]);
  });
});
