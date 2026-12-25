// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { eq } from "drizzle-orm";
import { makeTestDb } from "./test/db";
import { makeUsersRepo } from "./users-repo";
import { users } from "./schema";

describe("usersRepo", () => {
  it("updates a user's name", async () => {
    const db = await makeTestDb();
    const [u] = await db
      .insert(users)
      .values({ cognitoSub: "sub-1", email: "a@x.com" })
      .returning();
    const repo = makeUsersRepo({ db });

    await repo.updateName(u!.id, "Jane");

    const [row] = await db.select().from(users).where(eq(users.id, u!.id));
    expect(row!.name).toBe("Jane");
  });

  it("reads a name back, and reads null when unset", async () => {
    const db = await makeTestDb();
    const [u] = await db
      .insert(users)
      .values({ cognitoSub: "sub-2", email: "b@x.com" })
      .returning();
    const repo = makeUsersRepo({ db });

    expect(await repo.getName(u!.id)).toBeNull();
    await repo.updateName(u!.id, "Ada");
    expect(await repo.getName(u!.id)).toBe("Ada");
  });

  it("touches only the target user", async () => {
    const db = await makeTestDb();
    const [a] = await db.insert(users).values({ cognitoSub: "s-a", email: "a@x.com" }).returning();
    const [b] = await db.insert(users).values({ cognitoSub: "s-b", email: "b@x.com", name: "B" }).returning();
    const repo = makeUsersRepo({ db });

    await repo.updateName(a!.id, "A");

    const [rowB] = await db.select().from(users).where(eq(users.id, b!.id));
    expect(rowB!.name).toBe("B");
  });
});
