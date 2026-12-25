// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { eq } from "drizzle-orm";
import { users } from "./schema";
import { getDb, type TenancyDb } from "./db";

/** Per-user reads and writes made by the user themselves. Keyed by users.id, which
 *  callers get from resolveTenant().userId. */
export function makeUsersRepo(deps: { db: TenancyDb }) {
  const { db } = deps;
  return {
    async updateName(userId: string, name: string): Promise<void> {
      await db.update(users).set({ name }).where(eq(users.id, userId));
    },

    async getName(userId: string): Promise<string | null> {
      const [r] = await db.select({ name: users.name }).from(users).where(eq(users.id, userId));
      return r?.name ?? null;
    },
  };
}

export type UsersRepo = ReturnType<typeof makeUsersRepo>;

export function getUsersRepo(): UsersRepo {
  return makeUsersRepo({ db: getDb() });
}
