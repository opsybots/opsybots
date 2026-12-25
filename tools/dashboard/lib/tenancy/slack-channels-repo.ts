// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { and, asc, eq, sql } from "drizzle-orm";
import { connectedAccounts, slackDestinationAccounts, slackDestinations } from "./schema";
import { getDb, withTx, type TenancyDb } from "./db";
import { kmsCrypto, type SecretCrypto } from "./crypto";
import { makeReportDeliveriesRepo } from "./report-deliveries-repo";
import { makeScopesRepo } from "./scopes-repo";
import { slackLedgerChannel } from "../reports/slack-plan";

/**
 * The named Slack channels and the accounts each one gets (tables slack_destinations and
 * slack_destination_accounts). Every read and write is scoped to the tenant, and the webhook URL
 * leaves here only through forPost and forTest. Nothing is logged.
 */

export type SlackCoverage = "every" | "selected";

export interface SlackChannel {
  id: string;
  name: string;
  coverage: SlackCoverage;
  /** 12-digit, ticked, whatever their status, sorted; [] for "every". */
  accountIds: string[];
  revision: number;
  lastPostedAt: Date | null;
  testedAt: Date | null;
  failingSince: Date | null;
  lastError: string | null;
  retryAt: Date | null;
}

export interface SlackChannelFields {
  name: string;
  coverage: SlackCoverage;
  accountIds: string[];
}

export type SlackWrite =
  | { ok: true; id: string; added: string[]; removed: string[] }
  | { ok: false; reason: "stale" | "missing" | "no-accounts" };

/** How many webhook URLs are decrypted at once when looking for one already in use. */
const DECRYPTS_AT_ONCE = 8;

/** Thrown inside a write's transaction so that everything it did rolls back. */
class NoAccounts extends Error {}

const channelOf = (tenantId: string, id: string) =>
  and(eq(slackDestinations.id, id), eq(slackDestinations.tenantId, tenantId));

/** The channel as it was when `revision` was read, so an old URL's result never lands on a new one. */
const channelAt = (tenantId: string, id: string, revision: number) =>
  and(channelOf(tenantId, id), eq(slackDestinations.revision, revision));

const CLEARED_FAILURE = { failingSince: null, lastError: null, retryAt: null };

/** The tenant's ticks, as (channel, 12-digit account id), for one channel or for all of them. */
function ticks(db: TenancyDb, tenantId: string, id?: string) {
  return db
    .select({
      channelId: slackDestinationAccounts.destinationId,
      accountId: connectedAccounts.accountId,
    })
    .from(slackDestinationAccounts)
    .innerJoin(
      connectedAccounts,
      eq(connectedAccounts.id, slackDestinationAccounts.connectedAccountId),
    )
    .where(
      and(
        eq(connectedAccounts.tenantId, tenantId),
        id ? eq(slackDestinationAccounts.destinationId, id) : undefined,
      ),
    );
}

/**
 * Replace a channel's ticks. Runs on the caller's transaction and throws to roll it back. The
 * delete goes by channel id alone: the caller has already matched the channel to the tenant.
 */
async function setTicks(
  tx: TenancyDb,
  tenantId: string,
  id: string,
  f: SlackChannelFields,
): Promise<string[]> {
  await tx.delete(slackDestinationAccounts).where(eq(slackDestinationAccounts.destinationId, id));
  if (f.coverage === "every") return [];
  // Drops ids this tenant does not own.
  const uuids = await makeScopesRepo({ db: tx }).resolveAccountUuids(tenantId, f.accountIds);
  if (uuids.length === 0) throw new NoAccounts();
  await tx
    .insert(slackDestinationAccounts)
    .values(uuids.map((connectedAccountId) => ({ destinationId: id, connectedAccountId })));
  return (await ticks(tx, tenantId, id)).map((t) => t.accountId).sort();
}

export function makeSlackChannelsRepo(deps: { db: TenancyDb; crypto: SecretCrypto }) {
  const { db, crypto } = deps;

  async function write(fn: (tx: TenancyDb) => Promise<SlackWrite>): Promise<SlackWrite> {
    try {
      return await withTx(fn, db);
    } catch (e) {
      if (e instanceof NoAccounts) return { ok: false, reason: "no-accounts" };
      throw e;
    }
  }

  async function open(row: { cipher: Buffer; revision: number } | undefined) {
    if (!row) return null;
    return { url: await crypto.decrypt(row.cipher), revision: row.revision };
  }

  const secretColumns = {
    cipher: slackDestinations.webhookCipher,
    revision: slackDestinations.revision,
  };

  return {
    /** Oldest first. */
    async list(tenantId: string): Promise<SlackChannel[]> {
      const rows = await db
        .select({
          id: slackDestinations.id,
          name: slackDestinations.name,
          coverage: slackDestinations.coverage,
          revision: slackDestinations.revision,
          lastPostedAt: slackDestinations.lastPostedAt,
          testedAt: slackDestinations.testedAt,
          failingSince: slackDestinations.failingSince,
          lastError: slackDestinations.lastError,
          retryAt: slackDestinations.retryAt,
        })
        .from(slackDestinations)
        .where(eq(slackDestinations.tenantId, tenantId))
        .orderBy(asc(slackDestinations.createdAt), asc(slackDestinations.id));
      const byChannel = new Map<string, string[]>();
      for (const t of await ticks(db, tenantId)) {
        const ids = byChannel.get(t.channelId);
        if (ids) ids.push(t.accountId);
        else byChannel.set(t.channelId, [t.accountId]);
      }
      return rows.map((r) => ({ ...r, accountIds: (byChannel.get(r.id) ?? []).sort() }));
    },

    async create(tenantId: string, f: SlackChannelFields & { url: string }): Promise<SlackWrite> {
      const webhookCipher = await crypto.encrypt(f.url);
      return write(async (tx) => {
        const [row] = await tx
          .insert(slackDestinations)
          .values({ tenantId, name: f.name, coverage: f.coverage, webhookCipher, revision: 1 })
          .returning({ id: slackDestinations.id });
        const added = await setTicks(tx, tenantId, row!.id, f);
        return { ok: true, id: row!.id, added, removed: [] };
      });
    },

    /**
     * Refused as stale unless `revision` is current. Without `url` the webhook and its failure are
     * kept. Either way the retry wait ends, so what the edit added is tried on the next pass.
     */
    async update(
      tenantId: string,
      id: string,
      revision: number,
      f: SlackChannelFields & { url?: string },
    ): Promise<SlackWrite> {
      const replaced = f.url
        ? {
            webhookCipher: await crypto.encrypt(f.url),
            testedAt: null,
            ...CLEARED_FAILURE,
          }
        : {};
      return write(async (tx) => {
        // First, so two edits of the same copy cannot both win.
        const [won] = await tx
          .update(slackDestinations)
          .set({
            revision: sql`${slackDestinations.revision} + 1`,
            name: f.name,
            coverage: f.coverage,
            retryAt: null,
            ...replaced,
          })
          .where(channelAt(tenantId, id, revision))
          .returning({ id: slackDestinations.id });
        if (!won) {
          const [there] = await tx
            .select({ id: slackDestinations.id })
            .from(slackDestinations)
            .where(channelOf(tenantId, id));
          return { ok: false, reason: there ? "stale" : "missing" };
        }
        const before = (await ticks(tx, tenantId, id)).map((t) => t.accountId).sort();
        const after = await setTicks(tx, tenantId, id, f);
        return {
          ok: true,
          id,
          added: after.filter((a) => !before.includes(a)),
          removed: before.filter((a) => !after.includes(a)),
        };
      });
    },

    /** The channel that was removed, with the accounts ticked on it ([] for "every"), or null. */
    async remove(
      tenantId: string,
      id: string,
    ): Promise<Pick<SlackChannel, "name" | "coverage" | "accountIds"> | null> {
      return withTx(async (tx) => {
        // Before the delete, which takes the ticks with it.
        const accountIds = (await ticks(tx, tenantId, id)).map((t) => t.accountId).sort();
        const [gone] = await tx
          .delete(slackDestinations)
          .where(channelOf(tenantId, id))
          .returning({ name: slackDestinations.name, coverage: slackDestinations.coverage });
        if (!gone) return null;
        return { ...gone, accountIds: gone.coverage === "every" ? [] : accountIds };
      }, db);
    },

    /** The name of the oldest other channel already using this URL, or null. */
    async urlInUse(tenantId: string, url: string, exceptId?: string): Promise<string | null> {
      const rows = await db
        .select({
          id: slackDestinations.id,
          name: slackDestinations.name,
          cipher: slackDestinations.webhookCipher,
        })
        .from(slackDestinations)
        .where(eq(slackDestinations.tenantId, tenantId))
        .orderBy(asc(slackDestinations.createdAt), asc(slackDestinations.id));
      const others = rows.filter((r) => r.id !== exceptId);
      for (let i = 0; i < others.length; i += DECRYPTS_AT_ONCE) {
        const batch = others.slice(i, i + DECRYPTS_AT_ONCE);
        // One unreadable row must not block saving any other channel.
        const urls = await Promise.all(
          batch.map((r) => crypto.decrypt(r.cipher).catch(() => null)),
        );
        const user = batch[urls.indexOf(url)];
        if (user) return user.name;
      }
      return null;
    },

    /**
     * Where to post this account's brief, or null unless the channel covers the account and the
     * account is active. One query, so the database decides on the tenant, channel and account
     * together.
     */
    async forPost(
      tenantId: string,
      id: string,
      accountId: string,
    ): Promise<{ url: string; revision: number } | null> {
      const [row] = await db
        .select(secretColumns)
        .from(slackDestinations)
        .innerJoin(
          connectedAccounts,
          and(
            eq(connectedAccounts.tenantId, slackDestinations.tenantId),
            eq(connectedAccounts.accountId, accountId),
            eq(connectedAccounts.status, "active"),
          ),
        )
        .leftJoin(
          slackDestinationAccounts,
          and(
            eq(slackDestinationAccounts.destinationId, slackDestinations.id),
            eq(slackDestinationAccounts.connectedAccountId, connectedAccounts.id),
          ),
        )
        .where(
          and(
            channelOf(tenantId, id),
            sql`(${slackDestinations.coverage} = 'every' or ${slackDestinationAccounts.id} is not null)`,
          ),
        );
      return open(row);
    },

    /** Where to send a test message; covers no account. */
    async forTest(tenantId: string, id: string): Promise<{ url: string; revision: number } | null> {
      const [row] = await db
        .select(secretColumns)
        .from(slackDestinations)
        .where(channelOf(tenantId, id));
      return open(row);
    },

    /**
     * The brief did go out, so the ledger row and the channel's last post are written whatever the
     * revision. What the post says about the URL (it works, it is not failing) is written only if
     * nobody has edited the channel since.
     */
    async recordPost(p: {
      tenantId: string;
      id: string;
      revision: number;
      accountId: string;
      week: string;
      at: Date;
    }): Promise<void> {
      await withTx(async (tx) => {
        await makeReportDeliveriesRepo({ db: tx }).recordDelivery(
          p.tenantId,
          p.accountId,
          p.week,
          slackLedgerChannel(p.id),
          1,
        );
        await tx
          .update(slackDestinations)
          .set({ lastPostedAt: p.at })
          .where(channelOf(p.tenantId, p.id));
        await tx
          .update(slackDestinations)
          .set({ testedAt: p.at, ...CLEARED_FAILURE })
          .where(channelAt(p.tenantId, p.id, p.revision));
      }, db);
    },

    async recordTest(p: {
      tenantId: string;
      id: string;
      revision: number;
      at: Date;
    }): Promise<void> {
      await withTx(async (tx) => {
        await tx
          .update(slackDestinations)
          .set({ testedAt: p.at, ...CLEARED_FAILURE })
          .where(channelAt(p.tenantId, p.id, p.revision));
      }, db);
    },

    async recordFailure(p: {
      tenantId: string;
      id: string;
      revision: number;
      error: string;
      retryAt: Date | null;
      at: Date;
    }): Promise<void> {
      await withTx(async (tx) => {
        await tx
          .update(slackDestinations)
          .set({
            // The first failure of a run of them is the one that is kept.
            failingSince: sql`coalesce(${slackDestinations.failingSince}, ${sql.param(p.at, slackDestinations.failingSince)})`,
            lastError: p.error,
            retryAt: p.retryAt,
          })
          .where(channelAt(p.tenantId, p.id, p.revision));
      }, db);
    },
  };
}

export type SlackChannelsRepo = ReturnType<typeof makeSlackChannelsRepo>;

export function getSlackChannelsRepo(): SlackChannelsRepo {
  return makeSlackChannelsRepo({ db: getDb(), crypto: kmsCrypto });
}
