// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, beforeEach, vi } from "vitest";
import { eq, isNull } from "drizzle-orm";
import { makeTestDb, stubCrypto } from "./test/db";
import { makeAccountsRepo, SWEEP_DECRYPT_CONCURRENCY, type AccountsRepo } from "./accounts-repo";
import { tenants, connectedAccounts } from "./schema";
import type { TenancyDb } from "./db";
import { WRITE_BATCH } from "./dsql-limits";

async function seedTenant(db: TenancyDb, name: string): Promise<string> {
  const [t] = await db.insert(tenants).values({ name }).returning();
  return t!.id;
}

/** Two active accounts on one tenant, for the SF-07 scope-filtering tests below. */
async function twoAccountFixture(): Promise<{ repo: AccountsRepo; tenantId: string }> {
  const db = await makeTestDb();
  const repo = makeAccountsRepo({ db, crypto: stubCrypto });
  const tenantId = await seedTenant(db, "Acme");
  await repo.create(tenantId, { ...input, accountId: "111111111111" });
  await repo.create(tenantId, { ...input, accountId: "222222222222" });
  return { repo, tenantId };
}

const input = {
  accountId: "111122223333",
  label: "Prod",
  roleArn: "arn:aws:iam::111122223333:role/opsybots-dashboard-reader",
  externalId: "the-secret",
  region: "us-east-1",
  resourcePrefix: "opsybots",
};

describe("accounts repo", () => {
  let db: TenancyDb;
  let repo: AccountsRepo;
  beforeEach(async () => {
    db = await makeTestDb();
    repo = makeAccountsRepo({ db, crypto: stubCrypto });
  });

  it("create encrypts the ExternalId at rest; list/get decrypt it back", async () => {
    const tenantId = await seedTenant(db, "Acme");
    const created = await repo.create(tenantId, input);
    expect(created.externalId).toBe("the-secret");

    const list = await repo.listForTenant(tenantId, { kind: "all" });
    expect(list).toHaveLength(1);
    expect(list[0]!.externalId).toBe("the-secret"); // decrypted via crypto
    expect(list[0]!.bucket).toBeUndefined();

    const got = await repo.getForTenant(tenantId, "111122223333", { kind: "all" });
    expect(got!.roleArn).toBe(input.roleArn);
  });

  it("is tenant-scoped: tenant A never sees tenant B's accounts", async () => {
    const a = await seedTenant(db, "A");
    const b = await seedTenant(db, "B");
    await repo.create(a, input);
    expect(await repo.listForTenant(b, { kind: "all" })).toEqual([]);
    expect(await repo.getForTenant(b, "111122223333", { kind: "all" })).toBeNull();
  });

  it("listOptionsForTenant returns id+label only (no decrypt)", async () => {
    const tenantId = await seedTenant(db, "Acme");
    await repo.create(tenantId, input);
    expect(await repo.listOptionsForTenant(tenantId, { kind: "all" })).toEqual([
      { accountId: "111122223333", label: "Prod" },
    ]);
  });

  it("getForTenant returns null for a missing or disabled account", async () => {
    const tenantId = await seedTenant(db, "Acme");
    await repo.create(tenantId, input);
    expect(await repo.getForTenant(tenantId, "000000000000", { kind: "all" })).toBeNull(); // missing

    await db.insert(connectedAccounts).values({
      tenantId,
      accountId: "999999999999",
      label: "Disabled",
      roleArn: "arn:aws:iam::999999999999:role/x",
      externalIdCipher: await stubCrypto.encrypt("s"),
      region: "us-east-1",
      resourcePrefix: "opsybots",
      status: "disabled",
    });
    expect(await repo.getForTenant(tenantId, "999999999999", { kind: "all" })).toBeNull(); // disabled
  });

  it("remove deletes only within the tenant", async () => {
    const tenantId = await seedTenant(db, "Acme");
    await repo.create(tenantId, input);
    await repo.remove(tenantId, "111122223333");
    expect(await repo.listForTenant(tenantId, { kind: "all" })).toEqual([]);
  });

  it("create defaults to active; status:'pending' is excluded from active reads", async () => {
    const tenantId = await seedTenant(db, "Acme");
    await repo.create(tenantId, { ...input, status: "pending" });
    expect(await repo.listForTenant(tenantId, { kind: "all" })).toEqual([]); // pending hidden from read path
    expect(await repo.getForTenant(tenantId, input.accountId, { kind: "all" })).toBeNull();
    const pend = await repo.getPendingForTenant(tenantId, input.accountId);
    expect(pend!.externalId).toBe("the-secret"); // decrypted
  });

  it("activate flips a pending row to active", async () => {
    const tenantId = await seedTenant(db, "Acme");
    await repo.create(tenantId, { ...input, status: "pending" });
    await repo.activate(tenantId, input.accountId);
    expect(await repo.getPendingForTenant(tenantId, input.accountId)).toBeNull();
    expect((await repo.listForTenant(tenantId, { kind: "all" }))).toHaveLength(1);
  });

  it("activate only promotes pending — a disabled row stays disabled", async () => {
    const tenantId = await seedTenant(db, "Acme");
    await db.insert(connectedAccounts).values({
      tenantId,
      accountId: "888888888888",
      label: "Disabled",
      roleArn: "arn:aws:iam::888888888888:role/x",
      externalIdCipher: await stubCrypto.encrypt("s"),
      region: "us-east-1",
      resourcePrefix: "opsybots",
      status: "disabled",
    });
    await repo.activate(tenantId, "888888888888");
    expect(await repo.listForTenant(tenantId, { kind: "all" })).toEqual([]); // not promoted
  });

  it("listSummariesForTenant returns all statuses with safe fields only", async () => {
    const tenantId = await seedTenant(db, "Acme");
    await repo.create(tenantId, { ...input, status: "pending", enabledAgents: ["cost-watchdog"] });
    const sums = await repo.listSummariesForTenant(tenantId, { kind: "all" });
    expect(sums).toEqual([
      { accountId: "111122223333", label: "Prod", status: "pending", region: "us-east-1", enabledAgents: ["cost-watchdog"], managedByStack: null },
    ]);
  });

  it("disable flips active → disabled; getForTenant then returns null", async () => {
    const tenantId = await seedTenant(db, "Acme");
    await repo.create(tenantId, input);
    await repo.disable(tenantId, input.accountId);
    expect(await repo.getForTenant(tenantId, input.accountId, { kind: "all" })).toBeNull();
    const summaries = await repo.listSummariesForTenant(tenantId, { kind: "all" });
    expect(summaries[0]!.status).toBe("disabled");
  });

  it("disable only affects active rows (no-op on pending)", async () => {
    const tenantId = await seedTenant(db, "Acme");
    await repo.create(tenantId, { ...input, status: "pending" });
    await repo.disable(tenantId, input.accountId);
    expect((await repo.listSummariesForTenant(tenantId, { kind: "all" }))[0]!.status).toBe("pending");
  });

  it("hasDisabled reports a disabled row", async () => {
    const tenantId = await seedTenant(db, "Acme");
    await repo.create(tenantId, input);
    expect(await repo.hasDisabled(tenantId, input.accountId)).toBe(false);
    await repo.disable(tenantId, input.accountId);
    expect(await repo.hasDisabled(tenantId, input.accountId)).toBe(true);
  });

  it("listForSweep returns pending+active across tenants with decrypted ExternalId, excludes disabled", async () => {
    const a = await seedTenant(db, "A");
    const b = await seedTenant(db, "B");
    await repo.create(a, input); // active
    await repo.create(b, { ...input, accountId: "444455556666", status: "pending" });
    await repo.create(a, { ...input, accountId: "777788889999" });
    await repo.disable(a, "777788889999");

    const rows = await repo.listForSweep();
    const ids = rows.map((r) => r.accountId).sort();
    expect(ids).toEqual(["111122223333", "444455556666"]);
    expect(rows.every((r) => r.externalId === "the-secret")).toBe(true); // decrypted
    expect(rows.find((r) => r.accountId === "444455556666")!.status).toBe("pending");
    expect(rows.every((r) => r.label === input.label)).toBe(true);
  });

  it("listForSweep drops a row whose decrypt fails and still returns every other tenant's", async () => {
    // #183: this is the ONE cross-tenant read in the sweep, so a fail-fast Promise.all meant one
    // undecryptable ciphertext in one customer's row rejected the whole array and took down
    // weekly report delivery for EVERY tenant.
    const a = await seedTenant(db, "A");
    const b = await seedTenant(db, "B");
    await repo.create(a, input);
    // Padding so the bad row lands in the SECOND decrypt wave. Without it the chunk-local and
    // global indices coincide and the marker's index alignment is never exercised: swapping
    // chunk[j] for rows[j] would name a healthy row on the wrong tenant and no test would care.
    for (let i = 0; i < SWEEP_DECRYPT_CONCURRENCY; i++) {
      await repo.create(a, { ...input, accountId: String(200000000000 + i) });
    }
    await repo.create(b, { ...input, accountId: "444455556666" });

    const failing = makeAccountsRepo({
      db,
      crypto: {
        encrypt: stubCrypto.encrypt,
        decrypt: async (buf) => {
          const s = Buffer.from(buf).toString("utf8");
          if (s === "rotted") {
            // Shaped like a real AWS SDK error: the service error CODE lands on .name, and
            // .message carries prose that may quote request detail. The marker logs the former
            // and must never log the latter.
            const err = new Error("Key ARN arn:aws:kms:... is disabled; ciphertext 0xdeadbeef");
            err.name = "KMSInvalidStateException";
            throw err;
          }
          return s;
        },
      },
    });
    // Rot exactly one row's ciphertext, leaving the other intact.
    await db
      .update(connectedAccounts)
      .set({ externalIdCipher: Buffer.from("rotted", "utf8") })
      .where(eq(connectedAccounts.accountId, "444455556666"));

    // The marker is a raw stream write, not console.error.
    const stderrSpy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    const rows = await failing.listForSweep();

    // Every healthy row survives; only the rotted one is missing.
    expect(rows).toHaveLength(SWEEP_DECRYPT_CONCURRENCY + 1);
    expect(rows.map((r) => r.accountId)).not.toContain("444455556666");
    expect(rows.every((r) => r.externalId === "the-secret")).toBe(true);

    // Each marker line carries a trailing newline; strip it so the not.toContain assertions
    // below read a bare JSON document.
    const markers = stderrSpy.mock.calls.map((c) => String(c[0]).replace(/\n$/, ""));
    const emitted = markers.join("\n");

    // Exactly one marker. A fulfilled row that also logged would put a threshold-1 alarm into
    // permanent ALARM on a perfectly healthy fleet, which is worse than having no alarm.
    expect(markers.filter((m) => m.includes("account_decrypt_failure"))).toHaveLength(1);
    // Findable: across tenants the tenant id is what locates a bad row, and the account id must
    // be the ROTTED one rather than whichever row shares its index within the wave.
    expect(emitted).toContain(b);
    expect(emitted).toContain("444455556666");
    expect(emitted).toContain("KMSInvalidStateException"); // the SDK error code, from .name
    expect(emitted).not.toContain("rotted"); // ciphertext
    expect(emitted).not.toContain("the-secret"); // decrypted ExternalId
    expect(emitted).not.toContain("0xdeadbeef"); // .message, which can quote request detail
    stderrSpy.mockRestore();
  });

  it("listForSweep decrypts at bounded concurrency so a large fleet cannot burst KMS", async () => {
    // The other half of #183: an unbounded map fires one KMS Decrypt per connected account
    // simultaneously every ten minutes, which is where the throttle that triggered the
    // fail-fast came from. Bound is per wave, so peak in flight must never exceed it.
    const t = await seedTenant(db, "Big");
    const total = SWEEP_DECRYPT_CONCURRENCY * 2 + 3;
    for (let i = 0; i < total; i++) {
      await repo.create(t, { ...input, accountId: String(100000000000 + i) });
    }

    let inFlight = 0;
    let peak = 0;
    const counting = makeAccountsRepo({
      db,
      crypto: {
        encrypt: stubCrypto.encrypt,
        decrypt: async (buf) => {
          inFlight++;
          peak = Math.max(peak, inFlight);
          await new Promise((r) => setTimeout(r, 1));
          inFlight--;
          return Buffer.from(buf).toString("utf8");
        },
      },
    });

    const rows = await counting.listForSweep();
    expect(rows).toHaveLength(total);
    // A full wave starts synchronously before the first await, so the peak is exactly the bound.
    // This fails if the bound is exceeded (unbounded map) and if it is never reached.
    expect(peak).toBe(SWEEP_DECRYPT_CONCURRENCY);
    // And this is the one that catches serial decryption, which the assertion above CANNOT:
    // `total` is derived from the constant, so lowering the bound to 1 shrinks the corpus too
    // and `peak === bound === 1` still holds. Serial is not a bounded version of concurrent, it
    // is the scale problem this whole change exists to avoid, so pin that the bound permits
    // real concurrency. A deliberate retune of the bound is fine; a retune to 1 is not.
    expect(SWEEP_DECRYPT_CONCURRENCY).toBeGreaterThan(1);
  });

  /**
   * The sweep's work queue (#183). listForSweep is now a bounded CLAIM, and a bounded claim is
   * only safe if the ordering guarantees progress across passes.
   */
  it("listForSweep bounds the claim to `limit`, and returns everything when limit is omitted", async () => {
    const t = await seedTenant(db, "Big");
    for (let i = 0; i < 5; i++) {
      await repo.create(t, { ...input, accountId: String(100000000000 + i) });
    }
    expect(await repo.listForSweep(2)).toHaveLength(2);
    // Unbounded by default, deliberately: the two report-delivery passes call this and must not
    // inherit the probe pass's bound. Defaulting it would delay a customer's weekly email.
    expect(await repo.listForSweep()).toHaveLength(5);
  });

  it("listForSweep claims never-swept rows first, then the stalest", async () => {
    const t = await seedTenant(db, "Acme");
    for (const id of ["100000000001", "100000000002", "100000000003"]) {
      await repo.create(t, { ...input, accountId: id });
    }
    const idOf = async (accountId: string) =>
      (await db.select().from(connectedAccounts).where(eq(connectedAccounts.accountId, accountId)))[0]!.id;

    // Two swept at different times; one never swept.
    await db
      .update(connectedAccounts)
      .set({ lastSweptAt: new Date("2026-08-01T00:00:00Z") })
      .where(eq(connectedAccounts.accountId, "100000000001"));
    await db
      .update(connectedAccounts)
      .set({ lastSweptAt: new Date("2026-08-05T00:00:00Z") })
      .where(eq(connectedAccounts.accountId, "100000000002"));

    // NULL first (a freshly connected account is probed on the very next pass, not behind the
    // whole existing fleet), then oldest stamp, then newest.
    expect((await repo.listForSweep()).map((r) => r.accountId)).toEqual([
      "100000000003",
      "100000000001",
      "100000000002",
    ]);

    // And a stamp moves a row to the back, which is what makes successive bounded passes walk
    // the fleet instead of re-claiming the same head forever.
    await repo.markSwept([await idOf("100000000003")]);
    expect((await repo.listForSweep(1)).map((r) => r.accountId)).toEqual(["100000000001"]);
  });

  it("listForSweep puts pending and tearing_down ahead of active regardless of staleness", async () => {
    const t = await seedTenant(db, "Acme");
    await repo.create(t, { ...input, accountId: "100000000001" }); // active
    await repo.create(t, { ...input, accountId: "100000000002", status: "pending" });
    await repo.create(t, { ...input, accountId: "100000000003" });
    await repo.markTearingDown(t, "100000000003");

    // Make the two transient rows the FRESHEST, so only the priority band can explain the order.
    // A human is watching both (the connect wizard polls pending; teardown waits on the stack),
    // so their latency must not scale with the size of the active fleet.
    await db
      .update(connectedAccounts)
      .set({ lastSweptAt: new Date("2026-08-06T00:00:00Z") })
      .where(eq(connectedAccounts.status, "pending"));
    await db
      .update(connectedAccounts)
      .set({ lastSweptAt: new Date("2026-08-06T00:00:00Z") })
      .where(eq(connectedAccounts.status, "tearing_down"));
    await db
      .update(connectedAccounts)
      .set({ lastSweptAt: new Date("2026-01-01T00:00:00Z") })
      .where(eq(connectedAccounts.status, "active"));

    const claimed = (await repo.listForSweep(2)).map((r) => r.accountId).sort();
    expect(claimed).toEqual(["100000000002", "100000000003"]);
  });

  it("markSwept does NOT bump updated_at", async () => {
    // updated_at means "this row's configuration changed" and is surfaced as such. Stamping it
    // every ten minutes for every account would destroy that signal, which is why markSwept
    // writes raw SQL instead of going through drizzle's .update() and its $onUpdate hook.
    const t = await seedTenant(db, "Acme");
    await repo.create(t, input);
    const before = (await db.select().from(connectedAccounts))[0]!;
    await new Promise((r) => setTimeout(r, 5));
    await repo.markSwept([before.id]);
    const after = (await db.select().from(connectedAccounts))[0]!;
    expect(after.lastSweptAt).not.toBeNull();
    expect(after.updatedAt.getTime()).toBe(before.updatedAt.getTime());
  });

  it("markSwept stamps every row across batches, one UPDATE per WRITE_BATCH ids", async () => {
    // Aurora DSQL rejects a statement that modifies more than 3,000 rows. markSwept's input is
    // small on the probe pass, but the unbounded listForSweep() callers also stamp rows they drop
    // for decrypt failures, so its input grows with the fleet.
    const t = await seedTenant(db, "Acme");
    const n = WRITE_BATCH + 1;
    const inserted = await db
      .insert(connectedAccounts)
      .values(
        Array.from({ length: n }, (_, i) => ({
          tenantId: t,
          accountId: String(300000000000 + i),
          label: `acct-${i}`,
          roleArn: input.roleArn,
          externalIdCipher: Buffer.from("x"),
          region: "us-east-1",
          resourcePrefix: "opsybots",
        })),
      )
      .returning({ id: connectedAccounts.id });

    const execute = vi.spyOn(db, "execute");
    await repo.markSwept(inserted.map((r) => r.id));
    expect(execute).toHaveBeenCalledTimes(2);
    execute.mockRestore();

    const unstamped = await db
      .select({ id: connectedAccounts.id })
      .from(connectedAccounts)
      .where(isNull(connectedAccounts.lastSweptAt));
    expect(unstamped).toHaveLength(0);
  });

  it("listForSweep stamps a row it DROPPED for a decrypt failure, so it cannot wedge the queue", async () => {
    // A dropped row consumed one of the pass's `limit` slots and never reaches the caller, so
    // nothing downstream can stamp it. Left unstamped its last_swept_at stays NULL, it sorts
    // first forever, and it burns a slot of EVERY pass while never being probed.
    const t = await seedTenant(db, "Acme");
    await repo.create(t, input);
    await repo.create(t, { ...input, accountId: "444455556666" });

    const failing = makeAccountsRepo({
      db,
      crypto: {
        encrypt: stubCrypto.encrypt,
        decrypt: async (buf) => {
          const s = Buffer.from(buf).toString("utf8");
          if (s === "rotted") throw new Error("KMSInvalidStateException");
          return s;
        },
      },
    });
    await db
      .update(connectedAccounts)
      .set({ externalIdCipher: Buffer.from("rotted", "utf8") })
      .where(eq(connectedAccounts.accountId, "444455556666"));

    const consoleErrorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    // The marker is a raw stream write, not console.error.
    const stderrSpy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    expect(await failing.listForSweep()).toHaveLength(1);
    consoleErrorSpy.mockRestore();
    stderrSpy.mockRestore();

    const bad = (
      await db.select().from(connectedAccounts).where(eq(connectedAccounts.accountId, "444455556666"))
    )[0]!;
    expect(bad.lastSweptAt).not.toBeNull();
  });

  it("create persists stackName; stores null when omitted (no silent default)", async () => {
    const tenantId = await seedTenant(db, "Acme");
    await repo.create(tenantId, input); // no stackName
    const def = await repo.getForTeardown(tenantId, input.accountId);
    expect(def!.stackName).toBeNull(); // legacy/omitted rows read back null — callers must guard, not guess

    await repo.create(tenantId, { ...input, accountId: "444455556666", stackName: "custom-stack" });
    const custom = await repo.getForTeardown(tenantId, "444455556666");
    expect(custom!.stackName).toBe("custom-stack");
  });

  it("getForTeardown returns any-status row with decrypted ExternalId + stack info", async () => {
    const tenantId = await seedTenant(db, "Acme");
    await repo.create(tenantId, { ...input, status: "pending" });
    const t = await repo.getForTeardown(tenantId, input.accountId);
    expect(t).toMatchObject({
      accountId: input.accountId,
      region: "us-east-1",
      resourcePrefix: "opsybots",
      status: "pending",
      externalId: "the-secret",
    });
    expect(await repo.getForTeardown(tenantId, "000000000000")).toBeNull();
  });

  it("markTearingDown flips active -> tearing_down (hidden from active reads); reactivate restores it", async () => {
    const tenantId = await seedTenant(db, "Acme");
    await repo.create(tenantId, input);
    await repo.markTearingDown(tenantId, input.accountId);
    expect(await repo.getForTenant(tenantId, input.accountId, { kind: "all" })).toBeNull(); // not active anymore
    expect((await repo.listSummariesForTenant(tenantId, { kind: "all" }))[0]!.status).toBe("tearing_down");
    expect((await repo.getForTeardown(tenantId, input.accountId))!.status).toBe("tearing_down");

    await repo.reactivate(tenantId, input.accountId);
    expect((await repo.getForTenant(tenantId, input.accountId, { kind: "all" }))!.accountId).toBe(input.accountId);
  });

  it("markTearingDown only affects active rows (no-op on pending)", async () => {
    const tenantId = await seedTenant(db, "Acme");
    await repo.create(tenantId, { ...input, status: "pending" });
    await repo.markTearingDown(tenantId, input.accountId);
    expect((await repo.listSummariesForTenant(tenantId, { kind: "all" }))[0]!.status).toBe("pending");
  });

  it("updateEnabledAgents writes through on an active account and no-ops on a pending account", async () => {
    const tenantId = await seedTenant(db, "Acme");
    // Active account: update should persist the new agent list.
    await repo.create(tenantId, { ...input, enabledAgents: ["cost-watchdog", "iam-auditor"] });
    await repo.updateEnabledAgents(tenantId, input.accountId, ["security-scanner"]);
    const summaries = await repo.listSummariesForTenant(tenantId, { kind: "all" });
    expect(summaries[0]!.enabledAgents).toEqual(["security-scanner"]);

    // Pending account: update should be a no-op (status guard).
    const pendingAccountId = "222233334444";
    await repo.create(tenantId, {
      ...input,
      accountId: pendingAccountId,
      enabledAgents: ["cost-watchdog"],
      status: "pending",
    });
    await repo.updateEnabledAgents(tenantId, pendingAccountId, ["iam-auditor"]);
    const allSummaries = await repo.listSummariesForTenant(tenantId, { kind: "all" });
    const pendingSummary = allSummaries.find((s) => s.accountId === pendingAccountId);
    expect(pendingSummary!.enabledAgents).toEqual(["cost-watchdog"]); // unchanged
  });
});

describe("countActiveOrPending", () => {
  it("counts active + pending, excludes disabled", async () => {
    const db = await makeTestDb();
    const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
    const repo = makeAccountsRepo({ db, crypto: stubCrypto });
    await repo.create(t!.id, { accountId: "111111111111", label: "a", roleArn: "r", externalId: "x", region: "us-east-1", resourcePrefix: "opsybots", status: "active" });
    await repo.create(t!.id, { accountId: "222222222222", label: "b", roleArn: "r", externalId: "x", region: "us-east-1", resourcePrefix: "opsybots", status: "pending" });
    await repo.create(t!.id, { accountId: "333333333333", label: "c", roleArn: "r", externalId: "x", region: "us-east-1", resourcePrefix: "opsybots", status: "disabled" });
    expect(await repo.countActiveOrPending(t!.id)).toBe(2);
  });
});

describe("AccountsRepo scope filtering (SF-07)", () => {
  it("listOptionsForTenant returns both accounts for an unscoped viewer", async () => {
    const { repo, tenantId } = await twoAccountFixture();
    const opts = await repo.listOptionsForTenant(tenantId, { kind: "all" });
    expect(opts.map((o) => o.accountId).sort()).toEqual(["111111111111", "222222222222"]);
  });

  it("listOptionsForTenant returns only the granted account for a scoped viewer", async () => {
    const { repo, tenantId } = await twoAccountFixture();
    const opts = await repo.listOptionsForTenant(tenantId, {
      kind: "accounts",
      accountIds: ["111111111111"],
    });
    expect(opts.map((o) => o.accountId)).toEqual(["111111111111"]);
  });

  it("listOptionsForTenant returns nothing for an empty allowlist", async () => {
    const { repo, tenantId } = await twoAccountFixture();
    expect(await repo.listOptionsForTenant(tenantId, { kind: "accounts", accountIds: [] })).toEqual(
      [],
    );
  });

  it("getForTenant refuses an out-of-scope account", async () => {
    const { repo, tenantId } = await twoAccountFixture();
    const got = await repo.getForTenant(tenantId, "222222222222", {
      kind: "accounts",
      accountIds: ["111111111111"],
    });
    expect(got).toBeNull();
  });

  it("firstActiveForTenant never falls back to an out-of-scope account", async () => {
    const { repo, tenantId } = await twoAccountFixture();
    const got = await repo.firstActiveForTenant(tenantId, {
      kind: "accounts",
      accountIds: ["222222222222"],
    });
    expect(got?.accountId).toBe("222222222222");
  });

  it("firstActiveForTenant returns null for an empty allowlist", async () => {
    const { repo, tenantId } = await twoAccountFixture();
    expect(await repo.firstActiveForTenant(tenantId, { kind: "accounts", accountIds: [] })).toBeNull();
  });

  it("listSummariesForTenant filters to the allowlist", async () => {
    const { repo, tenantId } = await twoAccountFixture();
    const rows = await repo.listSummariesForTenant(tenantId, {
      kind: "accounts",
      accountIds: ["111111111111"],
    });
    expect(rows.map((r) => r.accountId)).toEqual(["111111111111"]);
  });
});

describe("stack-managed accounts", () => {
  const ARN = "arn:aws:cloudformation:us-east-1:111122223333:stack/dash/abc";
  const stackInput = {
    accountId: "111122223333",
    label: "This account",
    roleArn: "arn:aws:iam::111122223333:role/opsybots-dashboard-reader",
    externalId: "stack-secret",
    region: "us-east-1",
    resourcePrefix: "opsybots",
    enabledAgents: ["cost-watchdog"],
    stackName: "dash-agents",
    managedByStack: ARN,
  };
  let db: TenancyDb;
  let repo: AccountsRepo;
  let tenantId: string;
  beforeEach(async () => {
    db = await makeTestDb();
    repo = makeAccountsRepo({ db, crypto: stubCrypto });
    tenantId = await seedTenant(db, "Acme");
  });

  async function rowOf() {
    const [r] = await db.select().from(connectedAccounts).where(eq(connectedAccounts.tenantId, tenantId));
    return r!;
  }

  it("upsert creates an active row with the marker and the encrypted ExternalId", async () => {
    expect(await repo.upsertStackManaged(tenantId, stackInput)).toBe("created");
    const r = await rowOf();
    expect(r.status).toBe("active");
    expect(r.bucket).toBeNull();
    expect(r.managedByStack).toBe(ARN);
    expect(r.stackName).toBe("dash-agents");
    expect(r.enabledAgents).toEqual(["cost-watchdog"]);
    expect(await stubCrypto.decrypt(r.externalIdCipher)).toBe("stack-secret");
  });

  it("upsert clears an explicit bucket: a nested stack's bucket is always <prefix>-agent-findings", async () => {
    await repo.create(tenantId, { ...input, accountId: stackInput.accountId, bucket: "wizard-bucket" });
    expect((await rowOf()).bucket).toBe("wizard-bucket");
    expect(await repo.upsertStackManaged(tenantId, stackInput)).toBe("updated");
    expect((await rowOf()).bucket).toBeNull();
  });

  it("upsert keeps the label, created_at and last_swept_at, and replaces the rest, the bucket included", async () => {
    await repo.upsertStackManaged(tenantId, stackInput);
    const swept = new Date("2026-01-02T03:04:05Z");
    await db
      .update(connectedAccounts)
      .set({ lastSweptAt: swept, label: "Renamed", bucket: "custom-bucket" })
      .where(eq(connectedAccounts.tenantId, tenantId));
    const before = await rowOf();
    const outcome = await repo.upsertStackManaged(tenantId, {
      ...stackInput,
      label: "Ignored",
      roleArn: "arn:aws:iam::111122223333:role/other",
      externalId: "new-secret",
      region: "eu-west-1",
      resourcePrefix: "other",
      enabledAgents: ["iam-auditor"],
      stackName: "dash-agents-2",
      managedByStack: ARN + "2",
    });
    expect(outcome).toBe("updated");
    const r = await rowOf();
    expect(r.label).toBe("Renamed");
    expect(r.bucket).toBeNull();
    expect(r.lastSweptAt?.toISOString()).toBe(swept.toISOString());
    expect(r.createdAt.toISOString()).toBe(before.createdAt.toISOString());
    expect(r.roleArn).toBe("arn:aws:iam::111122223333:role/other");
    expect(await stubCrypto.decrypt(r.externalIdCipher)).toBe("new-secret");
    expect(r.region).toBe("eu-west-1");
    expect(r.resourcePrefix).toBe("other");
    expect(r.enabledAgents).toEqual(["iam-auditor"]);
    expect(r.stackName).toBe("dash-agents-2");
    expect(r.managedByStack).toBe(ARN + "2");
  });

  it("upsert reactivates a disabled row", async () => {
    await repo.upsertStackManaged(tenantId, stackInput);
    await db
      .update(connectedAccounts)
      .set({ status: "disabled" })
      .where(eq(connectedAccounts.tenantId, tenantId));
    expect(await repo.upsertStackManaged(tenantId, stackInput)).toBe("updated");
    expect((await rowOf()).status).toBe("active");
  });

  it("clearStackManaged clears only a row this stack manages", async () => {
    await repo.upsertStackManaged(tenantId, stackInput);
    expect(await repo.clearStackManaged(tenantId, "111122223333", "arn:other")).toBe(false);
    expect((await rowOf()).managedByStack).toBe(ARN);
    expect(await repo.clearStackManaged(tenantId, "111122223333", ARN)).toBe(true);
    expect((await rowOf()).managedByStack).toBeNull();
    expect(await repo.clearStackManaged(tenantId, "111122223333", ARN)).toBe(false);
  });

  it("listSummariesForTenant and getForTenant carry managedByStack", async () => {
    await repo.upsertStackManaged(tenantId, stackInput);
    await repo.create(tenantId, { ...input, accountId: "999999999999" });
    const all = { kind: "all" } as const;
    const sums = await repo.listSummariesForTenant(tenantId, all);
    expect(sums.find((s) => s.accountId === "111122223333")!.managedByStack).toBe(ARN);
    expect(sums.find((s) => s.accountId === "999999999999")!.managedByStack).toBeNull();
    expect((await repo.getForTenant(tenantId, "111122223333", all))!.managedByStack).toBe(ARN);
    expect((await repo.getForTenant(tenantId, "999999999999", all))!.managedByStack).toBeNull();
  });
});
