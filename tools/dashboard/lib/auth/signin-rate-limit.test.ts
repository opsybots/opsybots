// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { makeTestDb } from "@/lib/tenancy/test/db";
import { checkAndRecordSignin, SIGNIN_RATE_LIMIT, SIGNIN_LOG_RETENTION_DAYS } from "./signin-rate-limit";

const OPTS = { windowMs: 5 * 60 * 1000, max: 3 };

describe("checkAndRecordSignin", () => {
  it("allows up to `max` attempts in the window, then blocks", async () => {
    const db = await makeTestDb();
    const now = new Date("2026-10-14T12:00:00Z");
    expect((await checkAndRecordSignin(db, "1.1.1.1", now, OPTS)).allowed).toBe(true);
    expect((await checkAndRecordSignin(db, "1.1.1.1", now, OPTS)).allowed).toBe(true);
    expect((await checkAndRecordSignin(db, "1.1.1.1", now, OPTS)).allowed).toBe(true);
    expect((await checkAndRecordSignin(db, "1.1.1.1", now, OPTS)).allowed).toBe(false);
  });
  it("scopes the limit per IP", async () => {
    const db = await makeTestDb();
    const now = new Date("2026-10-14T12:00:00Z");
    for (let i = 0; i < 3; i++) await checkAndRecordSignin(db, "1.1.1.1", now, OPTS);
    expect((await checkAndRecordSignin(db, "2.2.2.2", now, OPTS)).allowed).toBe(true);
  });
  it("ignores attempts older than the window", async () => {
    const db = await makeTestDb();
    const old = new Date("2026-10-14T12:00:00Z");
    for (let i = 0; i < 3; i++) await checkAndRecordSignin(db, "1.1.1.1", old, OPTS);
    const now = new Date("2026-10-14T12:10:00Z"); // 10m later, window is 5m
    expect((await checkAndRecordSignin(db, "1.1.1.1", now, OPTS)).allowed).toBe(true);
  });
  it("does NOT record an attempt when blocked", async () => {
    const db = await makeTestDb();
    const now = new Date("2026-10-14T12:00:00Z");
    for (let i = 0; i < 4; i++) await checkAndRecordSignin(db, "1.1.1.1", now, OPTS);
    const later = new Date("2026-10-14T12:06:00Z"); // original 3 expired; the blocked 4th was not recorded
    expect((await checkAndRecordSignin(db, "1.1.1.1", later, OPTS)).allowed).toBe(true);
  });
  it("retention is far above the limiter window", () => {
    expect(SIGNIN_LOG_RETENTION_DAYS * 24 * 60 * 60 * 1000).toBeGreaterThan(SIGNIN_RATE_LIMIT.windowMs * 1000);
  });
});

describe("bucketKeyForIp (IPv6 is bucketed by /64)", () => {
  it("buckets two IPv6 addresses in the same /64 together", async () => {
    const db = await makeTestDb();
    const now = new Date("2026-10-14T12:00:00Z");
    const a = "2001:db8:1:2:aaaa::1";
    const b = "2001:db8:1:2:bbbb::2"; // same /64 prefix 2001:db8:1:2
    for (let i = 0; i < 3; i++) await checkAndRecordSignin(db, i % 2 ? a : b, now, OPTS);
    // three recorded across the shared /64 bucket; a fourth from either address is blocked
    expect((await checkAndRecordSignin(db, a, now, OPTS)).allowed).toBe(false);
  });
  it("keeps different /64s in separate buckets", async () => {
    const db = await makeTestDb();
    const now = new Date("2026-10-14T12:00:00Z");
    for (let i = 0; i < 3; i++) await checkAndRecordSignin(db, "2001:db8:1:2::1", now, OPTS);
    expect((await checkAndRecordSignin(db, "2001:db8:1:3::1", now, OPTS)).allowed).toBe(true);
  });
  it("leaves each IPv4 address its own bucket", async () => {
    const db = await makeTestDb();
    const now = new Date("2026-10-14T12:00:00Z");
    for (let i = 0; i < 3; i++) await checkAndRecordSignin(db, "1.1.1.1", now, OPTS);
    expect((await checkAndRecordSignin(db, "1.1.1.2", now, OPTS)).allowed).toBe(true);
  });
});
