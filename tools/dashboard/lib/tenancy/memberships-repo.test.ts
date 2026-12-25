// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { makeTestDb } from "./test/db";
import { tenants, users, memberships, connectedAccounts, membershipAccountScopes } from "./schema";
import { makeMembershipsRepo } from "./memberships-repo";
import { makeScopesRepo } from "./scopes-repo";
import { withTx, type TenancyDb } from "./db";

async function setup() {
  const db = await makeTestDb();
  const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
  const repo = makeMembershipsRepo({ db });
  async function addUser(email: string, role: "admin" | "editor" | "viewer") {
    const [u] = await db.insert(users).values({ cognitoSub: `sub-${email}`, email }).returning();
    const [m] = await repo.add(u!.id, t!.id, role);
    return { userId: u!.id, membershipId: m!.id };
  }
  return { db, repo, tenantId: t!.id, addUser };
}

describe("memberships repo", () => {
  it("counts active members and admins", async () => {
    const { repo, tenantId, addUser } = await setup();
    await addUser("a@x.com", "admin");
    await addUser("b@x.com", "editor");
    expect(await repo.countActive(tenantId)).toBe(2);
    expect(await repo.countAdmins(tenantId)).toBe(1);
  });

  it("lists members with email + role", async () => {
    const { repo, tenantId, addUser } = await setup();
    await addUser("a@x.com", "admin");
    const list = await repo.listForTenant(tenantId);
    expect(list).toHaveLength(1);
    expect(list[0]).toMatchObject({ email: "a@x.com", role: "admin" });
  });

  it("updates a role and removes a membership", async () => {
    const { repo, tenantId, addUser } = await setup();
    const { membershipId } = await addUser("a@x.com", "viewer");
    await repo.writeRole(membershipId, "editor");
    expect((await repo.getById(membershipId))?.role).toBe("editor");
    await repo.remove(membershipId);
    expect(await repo.getById(membershipId)).toBeNull();
    expect(await repo.countActive(tenantId)).toBe(0);
  });
});

describe("weekly email preferences", () => {
  // The token comes straight off `add()`'s own `.returning()` row, which carries every membership
  // column including `unsubscribeToken`. There is deliberately no tenant-wide recipient query to
  // read it from.
  it("defaults weekly email on and toggles it by user or by token", async () => {
    const db = await makeTestDb();
    const repo = makeMembershipsRepo({ db });
    const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
    const [u1] = await db.insert(users).values({ cognitoSub: "s1", email: "a@x.com" }).returning();
    const [u2] = await db.insert(users).values({ cognitoSub: "s2", email: "b@x.com" }).returning();
    const [m1] = await repo.add(u1!.id, t!.id, "admin");
    await repo.add(u2!.id, t!.id, "editor");

    expect(await repo.getWeeklyEmail(u1!.id, t!.id)).toBe(true); // default-on
    expect(await repo.getWeeklyEmail(u2!.id, t!.id)).toBe(true);

    await repo.setWeeklyEmail(u2!.id, t!.id, false);
    expect(await repo.getWeeklyEmail(u2!.id, t!.id)).toBe(false);
    expect(await repo.getWeeklyEmail(u1!.id, t!.id)).toBe(true);

    const token = m1!.unsubscribeToken;
    expect(await repo.setWeeklyEmailByToken(token)).toBe(true);
    expect(await repo.getWeeklyEmail(u1!.id, t!.id)).toBe(false);
    expect(await repo.setWeeklyEmailByToken("00000000-0000-0000-0000-000000000000")).toBe(false);
  });

  // #188: the unsubscribe page must decide what to render WITHOUT mutating, so it needs a
  // read-only lookup. Returning the current preference lets the page tell "already unsubscribed"
  // apart from "still subscribed" and from "this link is not valid".
  it("reads a membership's weekly-email preference by unsubscribe token", async () => {
    const db = await makeTestDb();
    const repo = makeMembershipsRepo({ db });
    const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
    const [u] = await db.insert(users).values({ cognitoSub: "s1", email: "a@x.com" }).returning();
    const [m] = await repo.add(u!.id, t!.id, "admin");
    const token = m!.unsubscribeToken;

    expect(await repo.findByUnsubscribeToken(token)).toEqual({ weeklyEmail: true });
    await repo.setWeeklyEmailByToken(token);
    expect(await repo.findByUnsubscribeToken(token)).toEqual({ weeklyEmail: false });
    expect(await repo.findByUnsubscribeToken("00000000-0000-0000-0000-000000000000")).toBeNull();
  });

  // unsubscribe_token is a uuid COLUMN, so Postgres raises "invalid input syntax for type uuid"
  // rather than simply not matching. Both token methods are reachable straight from a URL path
  // segment, so a hand-typed or truncated link would 500 the route. A non-uuid can never match a
  // uuid column, so short-circuit to the not-found answer instead of querying.
  it("treats a malformed (non-uuid) token as not found rather than raising", async () => {
    const db = await makeTestDb();
    const repo = makeMembershipsRepo({ db });

    await expect(repo.findByUnsubscribeToken("not-a-uuid")).resolves.toBeNull();
    await expect(repo.setWeeklyEmailByToken("not-a-uuid")).resolves.toBe(false);
    await expect(repo.findByUnsubscribeToken("")).resolves.toBeNull();
  });
});

/**
 * SF-07 fixture shared by the listMembersForAccount cases below: a tenant with two connected
 * accounts (111111111111, 222222222222), an unscoped member (all@example.com, sees every
 * account) and a member scoped to ONLY the first account (one@example.com). Both start
 * weeklyEmail true. optOutAll/optOutOne are the two memberships' users, returned so a test can
 * opt either one out without re-deriving it from listForTenant.
 */
async function recipientFixture() {
  const db = await makeTestDb();
  const repo = makeMembershipsRepo({ db });
  const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();

  const [account1] = await db
    .insert(connectedAccounts)
    .values({
      tenantId: t!.id,
      accountId: "111111111111",
      label: "Prod",
      roleArn: "arn:aws:iam::111111111111:role/opsybots-dashboard-reader",
      externalIdCipher: Buffer.from("cipher-1"),
      region: "us-east-1",
      resourcePrefix: "opsybots",
    })
    .returning();
  await db.insert(connectedAccounts).values({
    tenantId: t!.id,
    accountId: "222222222222",
    label: "Sandbox",
    roleArn: "arn:aws:iam::222222222222:role/opsybots-dashboard-reader",
    externalIdCipher: Buffer.from("cipher-2"),
    region: "us-east-1",
    resourcePrefix: "opsybots",
  });

  const [uAll] = await db
    .insert(users)
    .values({ cognitoSub: "sub-all", email: "all@example.com" })
    .returning();
  await repo.add(uAll!.id, t!.id, "viewer");

  const [uOne] = await db
    .insert(users)
    .values({ cognitoSub: "sub-one", email: "one@example.com" })
    .returning();
  const [mOne] = await db
    .insert(memberships)
    .values({ userId: uOne!.id, tenantId: t!.id, role: "viewer", scoped: true })
    .returning();
  await db
    .insert(membershipAccountScopes)
    .values({ membershipId: mOne!.id, connectedAccountId: account1!.id });

  return {
    db,
    repo,
    tenantId: t!.id,
    optOutAll: { userId: uAll!.id },
    optOutOne: { userId: uOne!.id },
  };
}

describe("listMembersForAccount (SF-07)", () => {
  it("includes an unscoped member for every account", async () => {
    const { repo, tenantId } = await recipientFixture();
    const rows = await repo.listMembersForAccount(tenantId, "222222222222");
    expect(rows.map((r) => r.email)).toEqual(["all@example.com"]);
  });

  it("includes a scoped member only for their granted account", async () => {
    const { repo, tenantId } = await recipientFixture();
    const rows = await repo.listMembersForAccount(tenantId, "111111111111");
    expect(rows.map((r) => r.email).sort()).toEqual(["all@example.com", "one@example.com"]);
  });

  it("still excludes anyone who opted out of the weekly email", async () => {
    const { repo, tenantId, optOutAll } = await recipientFixture();
    await repo.setWeeklyEmail(optOutAll.userId, tenantId, false);
    const rows = await repo.listMembersForAccount(tenantId, "111111111111");
    expect(rows.map((r) => r.email)).toEqual(["one@example.com"]);
  });

  // The test above only opts out the UNSCOPED member, so it would pass with a query whose
  // weeklyEmail guards only the unscoped half of the `or`. one@example.com is scoped to
  // 111111111111 and opts out here; if their preference is ignored they leak back in beside
  // all@example.com, which is what the scope exists to prevent.
  it("still excludes a SCOPED member who opted out of the weekly email", async () => {
    const { repo, tenantId, optOutOne } = await recipientFixture();
    await repo.setWeeklyEmail(optOutOne.userId, tenantId, false);
    const rows = await repo.listMembersForAccount(tenantId, "111111111111");
    expect(rows.map((r) => r.email)).toEqual(["all@example.com"]);
  });
});

/**
 * `connected_accounts` is UNIQUE on (tenant_id, account_id), not on account_id
 * alone, so the SAME 12-digit AWS account can be connected by two different tenants, each with
 * its own row and its own uuid. Separately, `membership_account_scopes` has foreign keys to
 * `memberships` and `connected_accounts` but nothing tying a grant's account row to the
 * membership's own tenant, so a cross-tenant grant row is representable at the schema level.
 *
 * The dangerous case: a scoped member of tenant B whose only grant points at tenant A's row for a
 * shared account id. The outer `eq(memberships.tenantId, tenantId)` already excludes tenant A's
 * OWN memberships, so a test where the member belongs to tenant A would prove nothing about this;
 * the member must belong to tenant B and the grant must point at tenant A's connected_accounts row.
 */
describe("listMembersForAccount cross-tenant grant safety (SF-07)", () => {
  it("excludes a scoped member of tenant B whose grant points at tenant A's connected-account row for the same AWS account id", async () => {
    const db = await makeTestDb();
    const repo = makeMembershipsRepo({ db });

    const [tenantA] = await db.insert(tenants).values({ name: "Tenant A" }).returning();
    const [tenantB] = await db.insert(tenants).values({ name: "Tenant B" }).returning();

    // Both tenants independently connect the SAME AWS account id.
    const [rowA] = await db
      .insert(connectedAccounts)
      .values({
        tenantId: tenantA!.id,
        accountId: "333333333333",
        label: "Tenant A's connection",
        roleArn: "arn:aws:iam::333333333333:role/opsybots-dashboard-reader",
        externalIdCipher: Buffer.from("cipher-a"),
        region: "us-east-1",
        resourcePrefix: "opsybots",
      })
      .returning();
    await db.insert(connectedAccounts).values({
      tenantId: tenantB!.id,
      accountId: "333333333333",
      label: "Tenant B's connection",
      roleArn: "arn:aws:iam::333333333333:role/opsybots-dashboard-reader",
      externalIdCipher: Buffer.from("cipher-b"),
      region: "us-east-1",
      resourcePrefix: "opsybots",
    });

    const [uCross] = await db
      .insert(users)
      .values({ cognitoSub: "sub-cross", email: "cross@example.com" })
      .returning();
    const [mCross] = await db
      .insert(memberships)
      .values({ userId: uCross!.id, tenantId: tenantB!.id, role: "viewer", scoped: true })
      .returning();
    // The dangerous row: a grant on a TENANT B membership pointing at TENANT A's connected_accounts
    // row, not tenant B's own row for the same account id.
    await db
      .insert(membershipAccountScopes)
      .values({ membershipId: mCross!.id, connectedAccountId: rowA!.id });

    const rows = await repo.listMembersForAccount(tenantB!.id, "333333333333");
    expect(rows).toEqual([]);
  });
});

/**
 * SF-07 fixture for the promotion-clears-scope tests below: a tenant with one connected account
 * and one EDITOR membership already inserted with scoped=true. Starting it TRUE (rather than
 * granting the account and leaving scoped at its false default) is deliberate: "clears scoped"
 * has to be a real assertion about writeRole's own behavior, not one that would pass even if
 * writeRole never touched the column.
 */
async function scopedEditorFixture() {
  const db = await makeTestDb();
  const repo = makeMembershipsRepo({ db });
  const scopesRepo = makeScopesRepo({ db });
  const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
  const [account] = await db
    .insert(connectedAccounts)
    .values({
      tenantId: t!.id,
      accountId: "111111111111",
      label: "Prod",
      roleArn: "arn:aws:iam::111111111111:role/opsybots-dashboard-reader",
      externalIdCipher: Buffer.from("cipher-1"),
      region: "us-east-1",
      resourcePrefix: "opsybots",
    })
    .returning();
  const [u] = await db
    .insert(users)
    .values({ cognitoSub: "sub-editor", email: "editor@example.com" })
    .returning();
  const [m] = await db
    .insert(memberships)
    .values({ userId: u!.id, tenantId: t!.id, role: "editor", scoped: true })
    .returning();
  return {
    db,
    repo,
    scopesRepo,
    tenantId: t!.id,
    membershipId: m!.id,
    accountUuid: account!.id,
  };
}

/**
 * `add()`'s upsert is the OTHER path that can promote an existing
 * membership to admin (scripts/db-add-member.ts, the break-glass CLI, calls it for an EMAIL that
 * may already have a membership, hitting `onConflictDoUpdate` rather than a fresh insert). A
 * conflict branch that only wrote `{ role }` would leave a scoped editor promoted this way in D2's
 * forbidden state (admin + scoped=true) with its grants still attached, the gap `writeRole` closes
 * for the direct-edit path.
 */
describe("add() upsert clears scope on promotion to admin (SF-07)", () => {
  it("promoting an existing scoped member to admin via the upsert clears scoped and its grants", async () => {
    const db = await makeTestDb();
    const repo = makeMembershipsRepo({ db });
    const scopesRepo = makeScopesRepo({ db });
    const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
    const [account] = await db
      .insert(connectedAccounts)
      .values({
        tenantId: t!.id,
        accountId: "111111111111",
        label: "Prod",
        roleArn: "arn:aws:iam::111111111111:role/opsybots-dashboard-reader",
        externalIdCipher: Buffer.from("cipher-1"),
        region: "us-east-1",
        resourcePrefix: "opsybots",
      })
      .returning();
    const [u] = await db
      .insert(users)
      .values({ cognitoSub: "sub-x", email: "x@example.com" })
      .returning();
    const [m] = await db
      .insert(memberships)
      .values({ userId: u!.id, tenantId: t!.id, role: "editor", scoped: true })
      .returning();
    await scopesRepo.replaceForMembership(m!.id, [account!.id]);

    // Same (userId, tenantId) pair as the existing row, so this hits onConflictDoUpdate rather
    // than inserting a second membership.
    await repo.add(u!.id, t!.id, "admin");

    const row = await repo.getById(m!.id);
    expect(row!.role).toBe("admin");
    expect(row!.scoped).toBe(false);
    expect(await scopesRepo.listAccountIdsForMembership(m!.id)).toEqual([]);
  });
});

/**
 * customer edition A, Task 13F. `makeTestDb()` keeps transactions flat the way the Aurora DSQL
 * adapter does (lib/tenancy/test/db.ts), so the transaction handle `withTx` hands its callback
 * refuses a nested `transaction()` here exactly as it would in production, where bare PGlite
 * would have turned it into a SAVEPOINT and let a nested transaction through.
 */
describe("writeRole runs flat (customer edition A, Task 13F)", () => {
  it("writeRole promotes a scoped editor to admin with scoped false and no grants left", async () => {
    const { repo, scopesRepo, db, membershipId, accountUuid } = await scopedEditorFixture();
    await scopesRepo.replaceForMembership(membershipId, [accountUuid]);

    await withTx(
      async (tx) => makeMembershipsRepo({ db: tx }).writeRole(membershipId, "admin"),
      db,
    );

    const row = await repo.getById(membershipId);
    expect(row!.role).toBe("admin");
    expect(row!.scoped).toBe(false);
    expect(await scopesRepo.listAccountIdsForMembership(membershipId)).toEqual([]);
  });

  it("writeRole to viewer on a scoped editor changes the role and leaves scope and grants as they were", async () => {
    const { repo, scopesRepo, db, membershipId, accountUuid } = await scopedEditorFixture();
    await scopesRepo.replaceForMembership(membershipId, [accountUuid]);

    await withTx(
      async (tx) => makeMembershipsRepo({ db: tx }).writeRole(membershipId, "viewer"),
      db,
    );

    const row = await repo.getById(membershipId);
    expect(row!.role).toBe("viewer");
    expect(row!.scoped).toBe(true);
    expect(await scopesRepo.listAccountIdsForMembership(membershipId)).toEqual(["111111111111"]);
  });

  it("rolls the role flip back when the grant delete fails, so both writes commit or fail together", async () => {
    const { repo, scopesRepo, db, membershipId, accountUuid } = await scopedEditorFixture();
    await scopesRepo.replaceForMembership(membershipId, [accountUuid]);

    await expect(
      withTx(
        async (tx) => makeMembershipsRepo({ db: tx }).writeRole(membershipId, "admin"),
        dbFailingOnScopeDelete(db),
      ),
    ).rejects.toThrow("simulated: grant delete failed");

    const row = await repo.getById(membershipId);
    expect(row!.role).toBe("editor");
    expect(row!.scoped).toBe(true);
    expect(await scopesRepo.listAccountIdsForMembership(membershipId)).toEqual(["111111111111"]);
  });
});

/**
 * Wraps `db` (or a transaction handle) so any `.delete(membershipAccountScopes)` call throws
 * instead of running, while every other call passes straight through to the real thing. The
 * `.transaction` trap re-wraps the `tx` handle it hands the caller's callback, since drizzle
 * returns a NEW object for that, not `db` itself — without re-wrapping, a transactional delete
 * would reach the real (unintercepted) implementation and the simulated failure would never fire.
 */
function dbFailingOnScopeDelete(db: TenancyDb): TenancyDb {
  const wrap = (target: TenancyDb): TenancyDb =>
    new Proxy(target as object, {
      get(t, prop, receiver) {
        if (prop === "delete") {
          return (table: unknown) => {
            if (table === membershipAccountScopes) {
              throw new Error("simulated: grant delete failed");
            }
            return (t as unknown as { delete: (table: unknown) => unknown }).delete(table);
          };
        }
        if (prop === "transaction") {
          return (fn: (tx: TenancyDb) => Promise<unknown>, config?: unknown) =>
            (
              t as unknown as {
                transaction: (
                  fn: (tx: TenancyDb) => Promise<unknown>,
                  config?: unknown,
                ) => Promise<unknown>;
              }
            ).transaction((tx: TenancyDb) => fn(wrap(tx)), config);
        }
        return Reflect.get(t, prop, receiver);
      },
    }) as TenancyDb;
  return wrap(db);
}
