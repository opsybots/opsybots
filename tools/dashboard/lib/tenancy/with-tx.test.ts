// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { makeTestDb } from "./test/db";
import { tenants } from "./schema";
import { withTx } from "./db";

describe("withTx", () => {
  it("commits when the body resolves", async () => {
    const db = await makeTestDb();
    await withTx(async (tx) => {
      await tx.insert(tenants).values({ name: "Acme" });
    }, db);
    expect(await db.select().from(tenants)).toHaveLength(1);
  });

  it("rolls the whole body back when it throws", async () => {
    const db = await makeTestDb();
    await expect(
      withTx(async (tx) => {
        await tx.insert(tenants).values({ name: "Acme" });
        throw new Error("boom");
      }, db),
    ).rejects.toThrow("boom");
    expect(await db.select().from(tenants)).toHaveLength(0);
  });

  it("returns the body's value", async () => {
    const db = await makeTestDb();
    expect(await withTx(async () => 42, db)).toBe(42);
  });
});
