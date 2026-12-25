// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";
import { sql } from "drizzle-orm";
import { makeTestDb } from "@/lib/tenancy/test/db";
import type { TenancyDb } from "@/lib/tenancy/db";
import { CHECK_NOW_LEASE_KEY } from "./cadence";
import type { UpdateCheckOutcome } from "./client";

const h = vi.hoisted(() => ({
  db: null as unknown,
  getDbThrows: false,
  runUpdateCheckNow: vi.fn(),
  logSystemError: vi.fn(),
}));
vi.mock("@/lib/tenancy/db", () => ({
  getDb: () => {
    if (h.getDbThrows) throw new Error("DATABASE_URL is not set");
    return h.db as TenancyDb;
  },
}));
vi.mock("./live", () => ({ runUpdateCheckNow: h.runUpdateCheckNow }));
vi.mock("@/lib/observability/ops-event", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/observability/ops-event")>()),
  logSystemError: h.logSystemError,
}));

import { OPS_EVENTS } from "@/lib/observability/ops-event";
import { CHECKED_RECENTLY, COULDNT_CHECK } from "./check-now";
import { checkNowLive } from "./check-now-live";

const OUTCOME: UpdateCheckOutcome = { index: "ok", error: null };

beforeEach(() => {
  h.getDbThrows = false;
  h.runUpdateCheckNow.mockReset();
  h.logSystemError.mockReset();
});

describe("checkNowLive", () => {
  it("claims the Check now lease for a minute in the real database, and runs the live check", async () => {
    const db = await makeTestDb();
    h.db = db;
    h.runUpdateCheckNow.mockResolvedValue(OUTCOME);
    expect(await checkNowLive()).toEqual({ ok: true, outcome: OUTCOME });
    expect(await checkNowLive()).toEqual({ ok: false, message: CHECKED_RECENTLY });
    expect(h.runUpdateCheckNow).toHaveBeenCalledTimes(1);
    const { rows } = await db.execute<{ seconds: number }>(sql`
      select extract(epoch from (expires_at - acquired_at))::int as seconds
      from job_leases where name = ${CHECK_NOW_LEASE_KEY}`);
    expect(rows).toEqual([{ seconds: 60 }]);
  });

  it("answers with the retry message, and logs the error's name, when the database is not configured", async () => {
    h.getDbThrows = true;
    const out = await checkNowLive();
    expect(out).toEqual({ ok: false, message: COULDNT_CHECK });
    expect(h.runUpdateCheckNow).not.toHaveBeenCalled();
    expect(h.logSystemError).toHaveBeenCalledExactlyOnceWith(
      OPS_EVENTS.updateCheckFailure,
      expect.any(Error),
      { via: "check-now" },
    );
  });

  it("answers with the retry message when the check itself rejects", async () => {
    h.db = await makeTestDb();
    h.runUpdateCheckNow.mockRejectedValue(new Error("connection terminated"));
    expect(await checkNowLive()).toEqual({ ok: false, message: COULDNT_CHECK });
    expect(h.logSystemError).toHaveBeenCalledTimes(1);
  });
});
