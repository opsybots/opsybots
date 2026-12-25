// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { makeTestDb } from "@/lib/tenancy/test/db";
import type { TenancyDb } from "@/lib/tenancy/db";
import { tenants, users, memberships } from "@/lib/tenancy/schema";
import { AUDIT_ACTIONS } from "@/lib/audit/actions";

let db: TenancyDb | null = null;
let tenantId = "";

vi.mock("@/lib/auth/rbac", () => ({ requireRole: async () => undefined }));
vi.mock("@/lib/tenancy/current-tenant", () => ({ resolveTenant: async () => ({ tenantId }) }));
vi.mock("@/lib/audit/audit-repo", async (importOriginal) => {
  const real = await importOriginal<typeof import("@/lib/audit/audit-repo")>();
  return { ...real, getAuditRepo: () => real.makeAuditRepo({ db: db! }) };
});

const { default: ActivityPage } = await import("./page");
const { makeAuditRepo } = await import("@/lib/audit/audit-repo");

/** One admin's tenant row with an IP, and a stranger's failed sign-in with another. */
async function seed(): Promise<void> {
  db = await makeTestDb();
  const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
  const [u] = await db
    .insert(users)
    .values({ cognitoSub: "sub-admin", email: "admin@acme.example" })
    .returning();
  await db.insert(memberships).values({ tenantId: t!.id, userId: u!.id, role: "admin" });
  tenantId = t!.id;
  const repo = makeAuditRepo({ db });
  await repo.record({
    tenantId,
    actorUserId: u!.id,
    actorEmail: "admin@acme.example",
    actorRole: "admin",
    action: AUDIT_ACTIONS.memberRemoved,
    outcome: "success",
    targetType: "membership",
    targetId: "m-1",
    targetLabel: "old@acme.example",
    detail: {},
    sourceIp: "203.0.113.7",
  });
  await repo.record({
    tenantId: null,
    actorUserId: null,
    actorEmail: "stranger@probe.example",
    actorRole: null,
    action: AUDIT_ACTIONS.loginFailed,
    outcome: "failed",
    detail: {},
    sourceIp: "198.51.100.4",
  });
}

async function render(sp: { outcome?: string } = {}): Promise<string> {
  return renderToStaticMarkup(await ActivityPage({ searchParams: Promise.resolve(sp) }));
}

/** More failed rows for the tenant, so that a first page of PAGE_SIZE (50) has an Older link. */
async function seedFailedRows(count: number): Promise<void> {
  const repo = makeAuditRepo({ db: db! });
  for (let i = 0; i < count; i++) {
    await repo.record({
      tenantId,
      actorUserId: null,
      actorEmail: "admin@acme.example",
      actorRole: "admin",
      action: AUDIT_ACTIONS.memberRemoved,
      outcome: "failed",
      targetType: "membership",
      targetId: `m-fail-${i}`,
      targetLabel: `gone-${i}@acme.example`,
      detail: {},
      sourceIp: "203.0.113.7",
    });
  }
}

describe("/settings/activity", () => {
  it("shows a sign-in attempt whose email matched no user", async () => {
    await seed();
    const html = await render();
    expect(html).toContain("stranger@probe.example failed to sign in");
    expect(html).toContain("admin@acme.example removed old@acme.example");
  });

  it("shows each event's source IP, and says the view includes them", async () => {
    await seed();
    const html = await render();
    expect(html).toContain("203.0.113.7");
    expect(html).toContain("198.51.100.4");
    expect(html).toContain("match no member");
  });
});

// Customer-edition C spec 4.6 C: the page's own links carry /app, built by lib/audit/activity-links.ts
// and appPath. Clear filters renders only with an active filter (which also changes the export
// href), and Older only when a full page of PAGE_SIZE rows leaves a cursor, so the two cases below
// are the only ways to render every link.
describe("/settings/activity links", () => {
  it("puts /app on the export link when no filter is active", async () => {
    await seed();
    const html = await render();
    expect(html).toContain('href="/app/api/activity/export"');
    expect(html).not.toContain("Clear filters");
    expect(html).not.toContain("Older activity");
  });

  it("puts /app on the filtered export, Clear filters and Older links", async () => {
    await seed();
    await seedFailedRows(51);
    const html = await render({ outcome: "failed" });

    expect(html).toContain('href="/app/api/activity/export?outcome=failed"');

    const clear = /<a href="([^"]*)"[^>]*>Clear filters<\/a>/.exec(html);
    expect(clear?.[1]).toBe("/app/settings/activity");

    const older = /<a href="([^"]*)"[^>]*>Older activity<\/a>/.exec(html);
    expect(older).not.toBeNull();
    expect(older![1]!.startsWith("/app/settings/activity?")).toBe(true);
    expect(older![1]).toContain("outcome=failed");
    expect(older![1]).toContain("before=");
  });
});
