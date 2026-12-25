// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";
import { sql } from "drizzle-orm";
import { makeTestDb } from "@/lib/tenancy/test/db";
import type { TenancyDb } from "@/lib/tenancy/db";
import { connectedAccounts, tenants } from "@/lib/tenancy/schema";
import { INSTALL_TENANT_ID } from "./constants";
import { agentsStackId, bucketTaken, installAccountRow } from "./prepare-guard-deps";

const DASH = "arn:aws:cloudformation:us-east-1:111122223333:stack/dash/uuid-2";

describe("installAccountRow", () => {
  let db: TenancyDb;
  beforeEach(async () => {
    db = await makeTestDb();
    await db.insert(tenants).values({ id: INSTALL_TENANT_ID, name: "Acme" });
  });
  const insert = (over: Partial<typeof connectedAccounts.$inferInsert>) =>
    db.insert(connectedAccounts).values({
      tenantId: INSTALL_TENANT_ID,
      accountId: "111122223333",
      label: "x",
      roleArn: "arn:aws:iam::111122223333:role/r",
      externalIdCipher: Buffer.from("e"),
      region: "us-east-1",
      resourcePrefix: "opsybots",
      ...over,
    } as typeof connectedAccounts.$inferInsert);

  it("returns the status and marker of the row for the stack's own account", async () => {
    await insert({ managedByStack: DASH });
    expect(await installAccountRow(db, DASH)).toEqual({ status: "active", managedByStack: DASH });
  });

  it("returns a null marker for a row without one", async () => {
    await insert({ status: "pending" });
    expect(await installAccountRow(db, DASH)).toEqual({ status: "pending", managedByStack: null });
  });

  it("returns null when there is no row", async () => {
    expect(await installAccountRow(db, DASH)).toBeNull();
  });

  it("ignores another account's row", async () => {
    await insert({ accountId: "999988887777" });
    expect(await installAccountRow(db, DASH)).toBeNull();
  });

  it("falls back to status alone when managed_by_stack does not exist", async () => {
    await insert({});
    await db.execute(sql`ALTER TABLE connected_accounts DROP COLUMN managed_by_stack`);
    expect(await installAccountRow(db, DASH)).toEqual({ status: "active", managedByStack: null });
  });

  it("lets any other database error propagate", async () => {
    await db.execute(sql`DROP TABLE connected_accounts CASCADE`);
    await expect(installAccountRow(db, DASH)).rejects.toBeDefined();
  });
});

describe("bucketTaken", () => {
  const client = (err: unknown) => ({ send: vi.fn(async () => { if (err) throw err; return {}; }) });
  const httpErr = (code: number) => Object.assign(new Error("x"), { $metadata: { httpStatusCode: code } });

  it("is false on a 404", async () => {
    expect(await bucketTaken(client(httpErr(404)), "b")).toBe(false);
  });
  it("is true on a 403", async () => {
    expect(await bucketTaken(client(httpErr(403)), "b")).toBe(true);
  });
  it("is true on a 301", async () => {
    expect(await bucketTaken(client(httpErr(301)), "b")).toBe(true);
  });
  it("is true when the bucket answers", async () => {
    expect(await bucketTaken(client(null), "b")).toBe(true);
  });
  it("throws a network error with no status", async () => {
    await expect(bucketTaken(client(new Error("ECONNRESET")), "b")).rejects.toThrow("ECONNRESET");
  });
});

describe("agentsStackId", () => {
  const client = (result: unknown, err?: unknown) => ({
    send: vi.fn(async () => {
      if (err) throw err;
      return result;
    }),
  });
  const validation = (message: string) => Object.assign(new Error(message), { name: "ValidationError" });

  it("returns the resource's physical id", async () => {
    const c = client({ StackResourceDetail: { PhysicalResourceId: "arn:agents" } });
    expect(await agentsStackId(c, DASH)).toBe("arn:agents");
  });
  it("maps a missing resource to null", async () => {
    const c = client(null, validation(`Resource AgentsStack does not exist for stack dash`));
    expect(await agentsStackId(c, DASH)).toBeNull();
  });
  it("throws any other ValidationError", async () => {
    const c = client(null, validation("Stack with id dash does not exist"));
    await expect(agentsStackId(c, DASH)).rejects.toThrow("Stack with id dash");
  });
  it("throws any other error", async () => {
    const c = client(null, new Error("AccessDenied"));
    await expect(agentsStackId(c, DASH)).rejects.toThrow("AccessDenied");
  });
});
