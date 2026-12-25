// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { eq } from "drizzle-orm";
import { withTx, type TenancyDb } from "@/lib/tenancy/db";
import { releaseCheck } from "@/lib/tenancy/schema";
import type { StoredAccountVersion } from "./account-versions";
import type { ReleaseIndex } from "./release-index";

/**
 * The install's one release_check row (check-in and updates spec 4.4), as the readers see it.
 * A column nobody has written yet is null, which is not the same as "checked and found nothing".
 */
export interface ReleaseCheckRow {
  index: ReleaseIndex | null;
  indexCheckedAt: Date | null;
  lastError: string | null;
  accounts: StoredAccountVersion[] | null;
  /** The dashboard version ("vX.Y.Z") that wrote `accounts`, so a reader can tell an older build's list. */
  accountsReadBy: string | null;
}

/** The only id the table's check allows. */
const ROW_ID = "install";

type Columns = Omit<typeof releaseCheck.$inferInsert, "id" | "updatedAt">;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * The stored index, or null when what is stored is not the shape this build writes. This is a
 * check of the STORED shape (writeIndex stores a parsed ReleaseIndex), so it must not go back
 * through parseReleaseIndex: that reads the vendor's file format, which carries a `schema` field
 * the parsed object does not have, and would reject every stored index.
 */
function storedIndex(value: unknown): ReleaseIndex | null {
  if (!isRecord(value)) return null;
  if (typeof value.updatedAt !== "string") return null;
  if (!Array.isArray(value.lines) || !Array.isArray(value.releases)) return null;
  return value as unknown as ReleaseIndex;
}

function isStoredAccount(value: unknown): value is StoredAccountVersion {
  return (
    isRecord(value) &&
    typeof value.connectedAccountId === "string" &&
    typeof value.awsAccountId === "string" &&
    typeof value.lowest === "string" &&
    typeof value.readAt === "string"
  );
}

/** The stored account list, or null when it is absent or not a list of entries. */
function storedAccounts(value: unknown): StoredAccountVersion[] | null {
  if (!Array.isArray(value) || !value.every(isStoredAccount)) return null;
  return value;
}

/**
 * Reads and writes the release_check row. Each write is one `insert ... on conflict (id) do update`
 * of only its own columns plus updated_at, so the index read and the version read never overwrite one another's columns. `at` is the instant the writer's work happened and becomes
 * updated_at, so a test can pin it. `mergeAccount` is the one write that also reads, so it is the
 * one that runs in a transaction; the others are single statements.
 */
export function makeReleaseCheckRepo(db: TenancyDb) {
  /** The upsert on `exec`: the root db for a single-statement write, a transaction handle inside one. */
  async function upsert(exec: TenancyDb, columns: Columns, at: Date): Promise<void> {
    await exec
      .insert(releaseCheck)
      .values({ id: ROW_ID, ...columns, updatedAt: at })
      .onConflictDoUpdate({ target: releaseCheck.id, set: { ...columns, updatedAt: at } });
  }

  return {
    /** The row, or null before any writer has run. */
    async read(): Promise<ReleaseCheckRow | null> {
      const [row] = await db.select().from(releaseCheck).where(eq(releaseCheck.id, ROW_ID)).limit(1);
      if (!row) return null;
      return {
        index: storedIndex(row.indexJson),
        indexCheckedAt: row.indexCheckedAt,
        lastError: row.lastError,
        accounts: storedAccounts(row.accountsJson),
        accountsReadBy: row.accountsReadBy,
      };
    },

    /** The index just read from the regional bucket, and when. Leaves the other columns alone. */
    async writeIndex(index: ReleaseIndex, at: Date): Promise<void> {
      await upsert(db, { indexJson: index, indexCheckedAt: at }, at);
    },

    /**
     * The last failure, by name, or null to clear it: a check that went cleanly clears the
     * column, so a reader can take a stored error to mean the latest run failed. One single-statement
     * upsert of this column and updated_at, so it leaves the other columns alone either way.
     */
    async writeError(error: string | null, at: Date): Promise<void> {
      await upsert(db, { lastError: error }, at);
    },

    /**
     * The whole account list as one read produced it, and the dashboard version ("vX.Y.Z") that
     * wrote it. The jobs code compares that version with the running one, so a list an older build
     * wrote is read again rather than trusted.
     */
    async writeAccounts(entries: StoredAccountVersion[], readBy: string, at: Date): Promise<void> {
      await upsert(db, { accountsJson: entries, accountsReadBy: readBy }, at);
    },

    /**
     * Replaces the entry with the same connectedAccountId, or appends a new one, and keeps the rest.
     * Opens its own transaction; call it with the root db, never a transaction handle (the adapter
     * refuses a nested one, because DSQL has no SAVEPOINT).
     *
     * The list is read whole and written whole, as every jsonb column here is, so the read and the
     * write share one transaction. Run as two statements, a writer that landed between them (another
     * merge, or writeAccounts) would be overwritten without any error: the upsert takes its own
     * snapshot after that writer committed, so DSQL has nothing to conflict on. Inside one
     * transaction the later commit fails with 40001 and withTx runs the callback again from a fresh
     * read. The callback touches only the database, as a retried callback must.
     */
    async mergeAccount(entry: StoredAccountVersion, at: Date): Promise<void> {
      await withTx(async (tx) => {
        const [row] = await tx
          .select({ accountsJson: releaseCheck.accountsJson })
          .from(releaseCheck)
          .where(eq(releaseCheck.id, ROW_ID))
          .limit(1);
        const current = storedAccounts(row?.accountsJson) ?? [];
        const merged = current.some((e) => e.connectedAccountId === entry.connectedAccountId)
          ? current.map((e) => (e.connectedAccountId === entry.connectedAccountId ? entry : e))
          : [...current, entry];
        await upsert(tx, { accountsJson: merged }, at);
      }, db);
    },
  };
}
