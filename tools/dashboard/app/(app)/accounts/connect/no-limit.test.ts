// SPDX-License-Identifier: Apache-2.0
import { beforeEach, describe, expect, it, vi } from "vitest";
import { eq } from "drizzle-orm";
import { connectedAccounts, memberships, tenants, users } from "@/lib/tenancy/schema";
import type { TenancyDb } from "@/lib/tenancy/db";
import { makeTestDb } from "@/lib/tenancy/test/db";

/**
 * There is no limit on connected accounts. Versions before v2.0.0 refused one past the license's
 * number, so this connects a 41st through the real gate, the real repo and a real (PGlite) database.
 */

const { getSession, live } = vi.hoisted(() => ({ getSession: vi.fn(), live: { db: null as unknown } }));
vi.mock("@/lib/auth/session", () => ({ getSession }));
vi.mock("next/headers", () => ({
  cookies: async () => ({ get: () => undefined }),
  headers: async () => new Headers(),
}));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn(), revalidateTag: vi.fn() }));
vi.mock("@/lib/tenancy/db", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/tenancy/db")>()),
  getDb: () => live.db as TenancyDb,
}));
vi.mock("@/lib/tenancy/crypto", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/tenancy/crypto")>()),
  kmsCrypto: {
    encrypt: async (s: string) => Buffer.from(s, "utf8"),
    decrypt: async (b: Uint8Array) => Buffer.from(b).toString("utf8"),
  },
}));
vi.mock("@/lib/onboarding/hub-principal", () => ({
  resolveHubPrincipalArn: async () => "arn:aws:iam::999999999999:role/opsybots-dashboard",
}));

import { startExistingConnect, startOnboarding } from "./actions";

const ALREADY = 40;
let db: TenancyDb;
let tenantId: string;

beforeEach(async () => {
  db = await makeTestDb();
  live.db = db;
  const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
  tenantId = t!.id;
  const [u] = await db.insert(users).values({ cognitoSub: "sub-1", email: "sam@example.com" }).returning();
  await db.insert(memberships).values({ tenantId, userId: u!.id, role: "admin", scoped: false });
  await db.insert(connectedAccounts).values(
    Array.from({ length: ALREADY }, (_, i) => {
      const accountId = String(100_000_000_000 + i);
      return {
        tenantId,
        accountId,
        label: accountId,
        roleArn: `arn:aws:iam::${accountId}:role/opsybots-dashboard-reader`,
        externalIdCipher: Buffer.from("ext-id"),
        region: "us-east-1",
        resourcePrefix: "opsybots",
        status: "active" as const,
      };
    }),
  );
  getSession.mockResolvedValue({ sub: "sub-1", email: "sam@example.com" });
});

const connected = async () =>
  (await db.select({ id: connectedAccounts.id }).from(connectedAccounts).where(eq(connectedAccounts.tenantId, tenantId))).length;

describe("connecting an account when many are connected already", () => {
  it("connects a 41st with the wizard", async () => {
    const res = await startOnboarding({
      accountId: "111122223333",
      label: "Prod",
      launchRegion: "us-east-1",
      scanRegions: "us-east-1",
      resourcePrefix: "opsybots",
      agents: ["cost-watchdog"],
    });
    expect(res).toMatchObject({ ok: true });
    expect(await connected()).toBe(ALREADY + 1);
  });

  it("connects a 41st whose agents are already deployed", async () => {
    const res = await startExistingConnect({
      accountId: "111122223333",
      label: "Prod",
      region: "us-east-1",
      stackName: "opsybots-onboarding",
      resourcePrefix: "opsybots",
    });
    expect(res).toMatchObject({ ok: true });
    expect(await connected()).toBe(ALREADY + 1);
  });
});
