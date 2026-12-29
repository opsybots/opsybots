// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it, expect, vi } from "vitest";
import { eq } from "drizzle-orm";
import { z } from "zod";
import { makeTestDb } from "@/lib/tenancy/test/db";
import {
  tenants,
  users,
  memberships,
  connectedAccounts,
  membershipAccountScopes,
  auditEvents,
} from "@/lib/tenancy/schema";
import type { CognitoAdmin } from "@/lib/people/cognito-admin";
import { LoginCreateError } from "@/lib/people/provision-member";
import { ensureInstall, InstallConflictError } from "./bootstrap";
import { INSTALL_TENANT_ID } from "./constants";
import { DASHBOARD_ROOT } from "@/test/source-scan";

/**
 * Stands in for Cognito. `exists` says whether the admin's login is already in the pool; the first
 * createLogin after that creates it, and every later one finds it, which is Cognito answering
 * UsernameExists: nothing created, nothing emailed.
 */
function fakeCognito(opts: { sub?: string; exists?: boolean } = {}) {
  let exists = opts.exists ?? false;
  const sub = opts.sub ?? "sub-admin";
  const createLogin = vi.fn(async (_email: string) => {
    const created = !exists;
    exists = true;
    return { sub, created };
  });
  const cognito: CognitoAdmin = {
    createLogin,
    resendLogin: vi.fn(async () => {}),
    endSignIns: vi.fn(async () => {}),
    replacePassword: vi.fn(async () => {}),
    deleteLogin: vi.fn(async () => ({ deleted: true })),
    pendingEmails: vi.fn(async () => new Set<string>()),
  };
  return { cognito, createLogin };
}

const INPUT = { organizationName: "Acme", adminEmail: "owner@example.com" };

describe("ensureInstall", () => {
  it("creates the install tenant and its first admin on a fresh database", async () => {
    const db = await makeTestDb();
    const { cognito, createLogin } = fakeCognito();

    const r = await ensureInstall({ db, cognito }, { organizationName: "  Acme  ", adminEmail: " Owner@Example.com " });

    expect(createLogin).toHaveBeenCalledWith("owner@example.com");
    expect(r).toMatchObject({
      tenantCreated: true,
      admin: { loginCreated: true, membershipCreated: true, previousRole: null },
    });
    expect(await db.select({ id: tenants.id, name: tenants.name }).from(tenants)).toEqual([
      { id: INSTALL_TENANT_ID, name: "Acme" },
    ]);
    const [m] = await db.select().from(memberships);
    expect(m).toMatchObject({ id: r.admin.membershipId, tenantId: INSTALL_TENANT_ID, role: "admin", scoped: false });
    const events = await db.select().from(auditEvents);
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({
      tenantId: INSTALL_TENANT_ID,
      actorUserId: null,
      actorEmail: "install",
      actorRole: null,
      action: "member.added",
      outcome: "success",
      targetType: "membership",
      targetId: r.admin.membershipId,
      targetLabel: "owner@example.com",
      detail: { via: "install", role: "admin", loginCreated: true },
    });
  });

  it("creates nothing, sends no email and records nothing on a second run", async () => {
    const db = await makeTestDb();
    const { cognito, createLogin } = fakeCognito();

    const first = await ensureInstall({ db, cognito }, INPUT);
    const second = await ensureInstall({ db, cognito }, INPUT);

    expect(second).toEqual({
      tenantCreated: false,
      admin: {
        userId: first.admin.userId,
        membershipId: first.admin.membershipId,
        loginCreated: false,
        membershipCreated: false,
        previousRole: "admin",
      },
    });
    // loginCreated false on the second run is Cognito refusing to create, and so to email, again.
    expect(createLogin).toHaveBeenCalledTimes(2);
    expect(cognito.resendLogin).not.toHaveBeenCalled();
    expect(await db.select().from(tenants)).toHaveLength(1);
    expect(await db.select().from(memberships)).toHaveLength(1);
    expect(await db.select().from(auditEvents)).toHaveLength(1);
  });

  // The name is editable in /settings/workspace, and a stack update must not overwrite it.
  it("leaves an existing organization's name alone", async () => {
    const db = await makeTestDb();
    await db.insert(tenants).values({ id: INSTALL_TENANT_ID, name: "Renamed in settings" });
    const { cognito } = fakeCognito();

    const r = await ensureInstall({ db, cognito }, INPUT);

    expect(r.tenantCreated).toBe(false);
    expect(await db.select({ name: tenants.name }).from(tenants)).toEqual([{ name: "Renamed in settings" }]);
  });

  it("refuses when another tenant exists, before touching Cognito", async () => {
    const db = await makeTestDb();
    await db.insert(tenants).values({ name: "Someone else" });
    const { cognito, createLogin } = fakeCognito();

    await expect(ensureInstall({ db, cognito }, INPUT)).rejects.toBeInstanceOf(InstallConflictError);
    expect(createLogin).not.toHaveBeenCalled();
    expect(await db.select().from(tenants).where(eq(tenants.id, INSTALL_TENANT_ID))).toHaveLength(0);
  });

  // The break-glass: an existing member named as AdminEmail becomes an admin, with no scope left.
  it("promotes an existing viewer, clears their scope, and records the promotion", async () => {
    const db = await makeTestDb();
    await db.insert(tenants).values({ id: INSTALL_TENANT_ID, name: "Acme" });
    const [u] = await db.insert(users).values({ cognitoSub: "sub-admin", email: "owner@example.com" }).returning();
    const [m] = await db
      .insert(memberships)
      .values({ userId: u!.id, tenantId: INSTALL_TENANT_ID, role: "viewer", scoped: true })
      .returning();
    const [a] = await db
      .insert(connectedAccounts)
      .values({
        tenantId: INSTALL_TENANT_ID,
        accountId: "111111111111",
        label: "prod",
        roleArn: "arn:aws:iam::111111111111:role/r",
        externalIdCipher: Buffer.from("x"),
        region: "us-east-1",
        resourcePrefix: "opsybots",
      })
      .returning();
    await db.insert(membershipAccountScopes).values({ membershipId: m!.id, connectedAccountId: a!.id });
    const { cognito } = fakeCognito({ exists: true });

    const r = await ensureInstall({ db, cognito }, INPUT);

    expect(r.admin).toMatchObject({ membershipId: m!.id, membershipCreated: false, previousRole: "viewer", loginCreated: false });
    const [after] = await db.select().from(memberships);
    expect(after).toMatchObject({ role: "admin", scoped: false });
    expect(await db.select().from(membershipAccountScopes)).toHaveLength(0);
    const events = await db.select().from(auditEvents);
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({
      action: "member.role_changed",
      actorEmail: "install",
      actorUserId: null,
      targetId: m!.id,
      detail: { via: "install", from: "viewer", to: "admin", loginCreated: false },
    });
  });

  it("reuses the users row of an admin email that was removed and is set again", async () => {
    const db = await makeTestDb();
    await db.insert(tenants).values({ id: INSTALL_TENANT_ID, name: "Acme" });
    const [old] = await db.insert(users).values({ cognitoSub: "old-sub", email: "owner@example.com" }).returning();
    const { cognito } = fakeCognito({ sub: "new-sub" });

    const r = await ensureInstall({ db, cognito }, INPUT);

    expect(r.admin).toMatchObject({ userId: old!.id, membershipCreated: true });
    const rows = await db.select().from(users);
    expect(rows).toHaveLength(1);
    expect(rows[0]!.cognitoSub).toBe("new-sub");
    const [event] = await db.select().from(auditEvents);
    expect(event!.action).toBe("member.added");
  });

  it("validates the organization name and the admin email before doing anything", async () => {
    const db = await makeTestDb();
    const { cognito, createLogin } = fakeCognito();

    await expect(ensureInstall({ db, cognito }, { organizationName: "   ", adminEmail: "owner@example.com" })).rejects.toThrow(
      /organization name/,
    );
    await expect(
      ensureInstall({ db, cognito }, { organizationName: "x".repeat(101), adminEmail: "owner@example.com" }),
    ).rejects.toThrow(/organization name/);
    await expect(ensureInstall({ db, cognito }, { organizationName: "Acme", adminEmail: "not-an-email" })).rejects.toThrow(
      /admin email/,
    );
    expect(createLogin).not.toHaveBeenCalled();
    expect(await db.select().from(tenants)).toHaveLength(0);
  });

  // Each step is idempotent on its own, so a run that failed part way is finished by the next.
  it("finishes on the next run after a Cognito failure", async () => {
    const db = await makeTestDb();
    const { cognito, createLogin } = fakeCognito();
    createLogin.mockRejectedValueOnce(new Error("ThrottlingException"));

    await expect(ensureInstall({ db, cognito }, INPUT)).rejects.toBeInstanceOf(LoginCreateError);
    // The organization step committed before Cognito was called; nothing after it did.
    expect(await db.select().from(tenants)).toHaveLength(1);
    expect(await db.select().from(memberships)).toHaveLength(0);

    const retry = await ensureInstall({ db, cognito }, INPUT);
    expect(retry).toMatchObject({ tenantCreated: false, admin: { membershipCreated: true } });
  });
});

describe("ensureInstall's beforeAdmin", () => {
  it("runs after the tenant exists and before the admin's login", async () => {
    const db = await makeTestDb();
    const { cognito, createLogin } = fakeCognito();
    const seen: number[] = [];
    await ensureInstall(
      {
        db,
        cognito,
        beforeAdmin: async () => {
          seen.push((await db.select().from(tenants)).length);
          expect(createLogin).not.toHaveBeenCalled();
        },
      },
      INPUT,
    );
    expect(seen).toEqual([1]);
  });

  it("a throw creates no login", async () => {
    const db = await makeTestDb();
    const { cognito, createLogin } = fakeCognito();
    await expect(
      ensureInstall({ db, cognito, beforeAdmin: async () => Promise.reject(new Error("no")) }, INPUT),
    ).rejects.toThrow("no");
    expect(createLogin).not.toHaveBeenCalled();
    expect(await db.select().from(memberships)).toEqual([]);
  });
});

// The bootstrap is the stack's last step. An address that only it refuses costs a create of about eight
// minutes and a rollback, where CloudFormation's own check answers before anything is created.
describe("the template's rule for the admin's address", () => {
  const template = readFileSync(join(DASHBOARD_ROOT, "../../cloudformation/opsybots-dashboard.yaml"), "utf8");
  const pattern = JSON.parse(template.match(/^ {2}AdminEmail:\n(?: {4}.*\n)*? {4}AllowedPattern: (".*")$/m)![1]!) as string;

  // A new version of zod can change its rule. Copy the new one to the template when this fails.
  it("is the bootstrap's own rule", () => {
    expect(pattern).toBe(z.regexes.email.source);
  });

  it.each(["jo@acme.com,", "jo@acme.com;", "jo@acme.com.", "<jo@acme.com>", "jo@acme..com", "mailto:jo@acme.com"])(
    "refuses %s, as the bootstrap does",
    async (adminEmail) => {
      const { cognito, createLogin } = fakeCognito();
      const db = {} as Awaited<ReturnType<typeof makeTestDb>>;
      await expect(ensureInstall({ db, cognito }, { organizationName: "Acme", adminEmail })).rejects.toThrow(
        "is not a valid email address",
      );
      expect(createLogin).not.toHaveBeenCalled();
      expect(adminEmail).not.toMatch(new RegExp(pattern));
    },
  );

  it.each(["jo@acme.com", "Jo.Smith+aws@mail.acme.co.uk", "o'brien_1@acme-corp.io"])("takes %s", (adminEmail) => {
    expect(adminEmail).toMatch(new RegExp(pattern));
  });
});
