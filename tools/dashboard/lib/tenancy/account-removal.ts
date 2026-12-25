// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { and, eq, inArray, sql } from "drizzle-orm";
import {
  agentSchedules,
  connectedAccounts,
  membershipAccountScopes,
  slackDestinationAccounts,
  slackDestinations,
} from "./schema";
import { withTx, type TenancyDb } from "./db";

/**
 * Remove a connected account row and put it back exactly.
 *
 * The disconnect and teardown flows go through the account's CloudFormation stack and its stored
 * state. This removes the row alone (with its scope grants, schedule rows and Slack channel ticks),
 * so removal returns a backup of everything it deletes, and restore re-inserts that backup verbatim,
 * including the row's id, so the scope grants that referenced it point at the same account again.
 * The one exception is a tick whose channel has changed since (see restoreAccount).
 *
 * The ExternalId stays the KMS ciphertext already stored. Nothing here decrypts it, so neither
 * direction needs kms:Decrypt on the control-plane key.
 */

type AccountRow = typeof connectedAccounts.$inferSelect;
type ScheduleRow = typeof agentSchedules.$inferSelect;

export interface AccountBackup {
  version: 1;
  account: Omit<AccountRow, "externalIdCipher" | "lastSweptAt" | "createdAt" | "updatedAt"> & {
    externalIdCipherBase64: string;
    lastSweptAt: string | null;
    createdAt: string;
    updatedAt: string;
  };
  grants: { id: string; membershipId: string; createdAt: string }[];
  schedules: (Omit<ScheduleRow, "createdAt" | "updatedAt"> & {
    createdAt: string;
    updatedAt: string;
  })[];
  /** `revision` is the channel's at removal. Absent from a backup made before there were channels. */
  slackTicks?: { id: string; destinationId: string; revision: number; createdAt: string }[];
}

export async function findTenantsForAccount(db: TenancyDb, accountId: string): Promise<string[]> {
  const rows = await db
    .select({ tenantId: connectedAccounts.tenantId })
    .from(connectedAccounts)
    .where(eq(connectedAccounts.accountId, accountId));
  return rows.map((r) => r.tenantId);
}

export async function readAccountBackup(
  db: TenancyDb,
  tenantId: string,
  accountId: string,
): Promise<AccountBackup | null> {
  const [row] = await db
    .select()
    .from(connectedAccounts)
    .where(and(eq(connectedAccounts.tenantId, tenantId), eq(connectedAccounts.accountId, accountId)));
  if (!row) return null;
  const grants = await db
    .select()
    .from(membershipAccountScopes)
    .where(eq(membershipAccountScopes.connectedAccountId, row.id));
  const schedules = await db
    .select()
    .from(agentSchedules)
    .where(and(eq(agentSchedules.tenantId, tenantId), eq(agentSchedules.accountId, accountId)));
  const slackTicks = await db
    .select({
      id: slackDestinationAccounts.id,
      destinationId: slackDestinationAccounts.destinationId,
      revision: slackDestinations.revision,
      createdAt: slackDestinationAccounts.createdAt,
    })
    .from(slackDestinationAccounts)
    .innerJoin(slackDestinations, eq(slackDestinations.id, slackDestinationAccounts.destinationId))
    .where(eq(slackDestinationAccounts.connectedAccountId, row.id));
  const { externalIdCipher, lastSweptAt, createdAt, updatedAt, ...rest } = row;
  return {
    version: 1,
    account: {
      ...rest,
      externalIdCipherBase64: externalIdCipher.toString("base64"),
      lastSweptAt: lastSweptAt ? lastSweptAt.toISOString() : null,
      createdAt: createdAt.toISOString(),
      updatedAt: updatedAt.toISOString(),
    },
    grants: grants.map((g) => ({
      id: g.id,
      membershipId: g.membershipId,
      createdAt: g.createdAt.toISOString(),
    })),
    schedules: schedules.map(({ createdAt: c, updatedAt: u, ...s }) => ({
      ...s,
      createdAt: c.toISOString(),
      updatedAt: u.toISOString(),
    })),
    slackTicks: slackTicks.map((t) => ({ ...t, createdAt: t.createdAt.toISOString() })),
  };
}

/** Delete the account row (grants and Slack ticks cascade) and its schedules in one transaction. */
export async function removeAccount(
  db: TenancyDb,
  tenantId: string,
  accountId: string,
): Promise<AccountBackup | null> {
  return withTx(async (tx) => {
    const backup = await readAccountBackup(tx, tenantId, accountId);
    if (!backup) return null;
    await tx
      .delete(agentSchedules)
      .where(and(eq(agentSchedules.tenantId, tenantId), eq(agentSchedules.accountId, accountId)));
    await tx.delete(connectedAccounts).where(eq(connectedAccounts.id, backup.account.id));
    return backup;
  }, db);
}

/**
 * The backed-up ticks whose channel is still the tenant's, still "selected" and not edited since.
 * Anything else could post this account's brief somewhere it was never meant to go.
 *
 * The no-op write returns each channel as it is now and puts its row in this transaction's conflict
 * check. A plain read would not: an admin's edit could commit beside the restore unnoticed.
 */
async function unchangedTicks(
  tx: TenancyDb,
  tenantId: string,
  ticks: NonNullable<AccountBackup["slackTicks"]>,
) {
  if (ticks.length === 0) return [];
  const channels = await tx
    .update(slackDestinations)
    .set({ revision: sql`${slackDestinations.revision}` })
    .where(
      and(
        eq(slackDestinations.tenantId, tenantId),
        eq(slackDestinations.coverage, "selected"),
        inArray(
          slackDestinations.id,
          ticks.map((t) => t.destinationId),
        ),
      ),
    )
    .returning({ id: slackDestinations.id, revision: slackDestinations.revision });
  const revisions = new Map(channels.map((c) => [c.id, c.revision]));
  return ticks.filter((t) => revisions.get(t.destinationId) === t.revision);
}

/** Re-insert a backup in one transaction. Throws, writing nothing, if the account is connected. */
export async function restoreAccount(
  db: TenancyDb,
  backup: AccountBackup,
): Promise<{ skippedSlackChannels: number }> {
  const { externalIdCipherBase64, lastSweptAt, createdAt, updatedAt, ...rest } = backup.account;
  const slackTicks = backup.slackTicks ?? [];
  return withTx(async (tx) => {
    await tx.insert(connectedAccounts).values({
      ...rest,
      externalIdCipher: Buffer.from(externalIdCipherBase64, "base64"),
      lastSweptAt: lastSweptAt ? new Date(lastSweptAt) : null,
      createdAt: new Date(createdAt),
      updatedAt: new Date(updatedAt),
    });
    if (backup.grants.length > 0) {
      await tx.insert(membershipAccountScopes).values(
        backup.grants.map((g) => ({
          id: g.id,
          membershipId: g.membershipId,
          connectedAccountId: rest.id,
          createdAt: new Date(g.createdAt),
        })),
      );
    }
    if (backup.schedules.length > 0) {
      await tx.insert(agentSchedules).values(
        backup.schedules.map((s) => ({
          ...s,
          createdAt: new Date(s.createdAt),
          updatedAt: new Date(s.updatedAt),
        })),
      );
    }
    const kept = await unchangedTicks(tx, rest.tenantId, slackTicks);
    if (kept.length > 0) {
      await tx.insert(slackDestinationAccounts).values(
        kept.map((t) => ({
          id: t.id,
          destinationId: t.destinationId,
          connectedAccountId: rest.id,
          createdAt: new Date(t.createdAt),
        })),
      );
    }
    return { skippedSlackChannels: slackTicks.length - kept.length };
  }, db);
}

export function encodeBackup(backup: AccountBackup): string {
  return Buffer.from(JSON.stringify(backup), "utf8").toString("base64");
}

export function decodeBackup(encoded: string): AccountBackup {
  const parsed = JSON.parse(Buffer.from(encoded, "base64").toString("utf8")) as Partial<AccountBackup>;
  if (parsed.version !== 1 || !parsed.account?.id) throw new Error("not an account backup");
  return parsed as AccountBackup;
}
