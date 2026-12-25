// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";
import { makeTestDb } from "@/lib/tenancy/test/db";
import { authAttempts } from "@/lib/tenancy/schema";
import type { TenancyDb } from "@/lib/tenancy/db";

const headersMock = vi.fn();
vi.mock("next/headers", () => ({ headers: (...a: unknown[]) => headersMock(...a) }));

let testDb: TenancyDb;
vi.mock("@/lib/tenancy/db", () => ({ getDb: () => testDb }));

import { enforceSigninActionLimit } from "./signin-rate-limit-action";

beforeEach(async () => {
  testDb = await makeTestDb();
  headersMock.mockReset();
});

describe("enforceSigninActionLimit", () => {
  it("records a direct attempt keyed on the real client IP", async () => {
    headersMock.mockResolvedValue(new Headers({ "x-opsybots-client-ip": "1.2.3.4" }));
    expect((await enforceSigninActionLimit()).allowed).toBe(true);
    const rows = await testDb.select().from(authAttempts);
    expect(rows.map((r) => r.ip)).toEqual(["1.2.3.4"]);
  });

  it("STILL records a FORWARDED attempt (no x-action-forwarded exemption): closes the gated-path bypass", async () => {
    headersMock.mockResolvedValue(
      new Headers({ "x-action-forwarded": "1", "x-opsybots-client-ip": "9.9.9.9" }),
    );
    expect((await enforceSigninActionLimit()).allowed).toBe(true);
    const rows = await testDb.select().from(authAttempts);
    expect(rows.length).toBe(1);
  });

  it("does not record when the client IP is unresolved", async () => {
    headersMock.mockResolvedValue(new Headers({}));
    expect((await enforceSigninActionLimit()).allowed).toBe(true);
    const rows = await testDb.select().from(authAttempts);
    expect(rows.length).toBe(0);
  });
});
