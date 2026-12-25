// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { eq, sql } from "drizzle-orm";
import { makeTestDb } from "@/lib/tenancy/test/db";
import { jobLeases } from "@/lib/tenancy/schema";
import { claimLease } from "@/lib/tenancy/job-lock";
import { briefRegenLeaseKey } from "@/lib/brief-regen-request";
import {
  briefSaveBackoffActive,
  briefSaveBackoffKey,
  clearBriefSaveBackoff,
  startBriefSaveBackoff,
} from "./brief-save-backoff";

const TENANT = "5f0c2b1e-7a41-4c3b-9d0e-1f2a3b4c5d6e";
const ACCOUNT = "111122223333";
const OTHER_ACCOUNT = "444455556666";

describe("the brief save-failure backoff (#657)", () => {
  it("is off until a save fails, on after, and off again once cleared", async () => {
    const db = await makeTestDb();
    expect(await briefSaveBackoffActive(db, TENANT, ACCOUNT)).toBe(false);
    await startBriefSaveBackoff(db, TENANT, ACCOUNT);
    expect(await briefSaveBackoffActive(db, TENANT, ACCOUNT)).toBe(true);
    await clearBriefSaveBackoff(db, TENANT, ACCOUNT);
    expect(await briefSaveBackoffActive(db, TENANT, ACCOUNT)).toBe(false);
  });

  it("ends by itself when its window passes, so the prewarm tries again", async () => {
    const db = await makeTestDb();
    await startBriefSaveBackoff(db, TENANT, ACCOUNT);
    await db
      .update(jobLeases)
      .set({ expiresAt: sql`now() - interval '1 second'` })
      .where(eq(jobLeases.name, briefSaveBackoffKey(TENANT, ACCOUNT)));
    expect(await briefSaveBackoffActive(db, TENANT, ACCOUNT)).toBe(false);
  });

  it("belongs to one account", async () => {
    const db = await makeTestDb();
    await startBriefSaveBackoff(db, TENANT, ACCOUNT);
    expect(await briefSaveBackoffActive(db, TENANT, OTHER_ACCOUNT)).toBe(false);
  });

  it("never blocks a person's Regenerate, which claims its own lease for the same account", async () => {
    // If the two shared a key, a failed save would refuse every Regenerate click for the whole
    // backoff window, which is the one path that can prove a fixed bucket works.
    const db = await makeTestDb();
    await startBriefSaveBackoff(db, TENANT, ACCOUNT);
    expect(await claimLease(db, briefRegenLeaseKey(TENANT, ACCOUNT), 60_000)).not.toBeNull();
    expect(await briefSaveBackoffActive(db, TENANT, ACCOUNT)).toBe(true);
  });
});
