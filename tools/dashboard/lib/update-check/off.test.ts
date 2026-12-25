// SPDX-License-Identifier: Apache-2.0
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { makeTestDb } from "@/lib/tenancy/test/db";
import { jobLeases, releaseCheck } from "@/lib/tenancy/schema";
import { CHECKS_OFF } from "@/lib/updates/copy";
import { UPDATE_CHECK_LEASE_KEY, UPDATE_CHECK_OFF_LEASE_KEY } from "./cadence";

/**
 * CheckForUpdates set to no (the open-source v2.0.0 design, sections 4 and 12): no request leaves for
 * the release list, from the daily job or from Check now. The real job, client, wiring and database run
 * here; only the network, the connected accounts and the tables' connection are replaced, so nothing
 * between the setting and `fetch` is assumed.
 */
const h = vi.hoisted(() => ({ db: null as unknown, listForTenant: vi.fn(), listOptionsForTenant: vi.fn() }));
vi.mock("@/lib/tenancy/db", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/tenancy/db")>()),
  getDb: () => h.db,
}));
vi.mock("@/lib/tenancy/accounts-repo", () => ({
  getAccountsRepo: () => ({ listForTenant: h.listForTenant, listOptionsForTenant: h.listOptionsForTenant }),
}));

import { checkNowLive } from "./check-now-live";
import { updateCheckJob } from "./job";
import { liveUpdateCheckJobDeps } from "./live";

const fetchSpy = vi.fn(async () => new Response("unavailable", { status: 503 }));
let db: Awaited<ReturnType<typeof makeTestDb>>;

beforeEach(async () => {
  db = await makeTestDb();
  h.db = db;
  h.listForTenant.mockResolvedValue([]);
  h.listOptionsForTenant.mockResolvedValue([]);
  fetchSpy.mockClear();
  vi.stubGlobal("fetch", fetchSpy);
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

const leases = async () => (await db.select().from(jobLeases)).map((l) => l.name).sort();

describe("with update checks off", () => {
  it("the daily job sends nothing, still reads the accounts, and holds a marker of its own", async () => {
    vi.stubEnv("OPSYBOTS_CHECK_FOR_UPDATES", "no");
    expect(await updateCheckJob(liveUpdateCheckJobDeps())).toEqual({
      skipped: false,
      detail: { index: "off", error: null, accountsRead: 0 },
    });
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(await leases()).toEqual([UPDATE_CHECK_OFF_LEASE_KEY]);
    const [row] = await db.select().from(releaseCheck);
    expect(row).toMatchObject({ accountsJson: [], indexJson: null, indexCheckedAt: null, lastError: null });

    expect(await updateCheckJob(liveUpdateCheckJobDeps())).toEqual({ skipped: true });
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("Check now is refused, sends nothing and takes no marker", async () => {
    vi.stubEnv("OPSYBOTS_CHECK_FOR_UPDATES", "no");
    expect(await checkNowLive()).toEqual({ ok: false, message: CHECKS_OFF });
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(await leases()).toEqual([]);
  });

  it("turning checks back on checks on the next pass, not a day later", async () => {
    vi.stubEnv("OPSYBOTS_CHECK_FOR_UPDATES", "no");
    await updateCheckJob(liveUpdateCheckJobDeps());
    vi.stubEnv("OPSYBOTS_CHECK_FOR_UPDATES", "yes");
    await updateCheckJob(liveUpdateCheckJobDeps());
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    expect(await leases()).toEqual([UPDATE_CHECK_LEASE_KEY, UPDATE_CHECK_OFF_LEASE_KEY].sort());
  });
});

describe("with update checks on, so the tests above are not vacuous", () => {
  it.each(["yes", undefined])("the job and Check now each send one request (setting: %s)", async (value) => {
    vi.stubEnv("OPSYBOTS_CHECK_FOR_UPDATES", value);
    await updateCheckJob(liveUpdateCheckJobDeps());
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    expect((await checkNowLive()).ok).toBe(true);
    expect(fetchSpy).toHaveBeenCalledTimes(2);
  });
});
