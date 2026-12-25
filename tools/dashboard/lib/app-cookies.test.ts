// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";

const { store } = vi.hoisted(() => ({
  store: { set: vi.fn(), delete: vi.fn(), get: vi.fn(() => undefined) },
}));
vi.mock("next/headers", () => ({ cookies: async () => store }));

import { deleteAppCookie, setAppCookie, type CookieStore } from "./app-cookies";
import { clearAuthCookies, setAuthCookies } from "@/lib/auth/cookies";
import { ACCESS_TOKEN_COOKIE, ID_TOKEN_COOKIE, REFRESH_TOKEN_COOKIE } from "@/lib/auth/cookie-names";

const s = store as unknown as CookieStore;
beforeEach(() => {
  store.set.mockReset();
  store.delete.mockReset();
});
afterEach(() => {
  vi.unstubAllEnvs();
});

describe("the cookie helpers (customer-edition C spec 4.6 E, decision 12)", () => {
  it("sets and deletes at Path=/app", () => {
    setAppCookie(s, "c", "v", { httpOnly: true, secure: true, sameSite: "lax" });
    expect(store.set).toHaveBeenCalledWith("c", "v", expect.objectContaining({ path: "/app" }));
    deleteAppCookie(s, "c");
    expect(store.delete).toHaveBeenCalledWith({ name: "c", path: "/app" });
  });

  // Every attribute, so the Set-Cookie is pinned exactly: Path=/app keeps the Cognito tokens from
  // every other base path mapping on a customer's domain.
  it("writes and clears all three auth cookies at Path=/app", async () => {
    vi.stubEnv("APP_BASE_URL", "https://dash.example.com/app");
    await setAuthCookies({ idToken: "i", accessToken: "a", refreshToken: "r" });
    const base = { httpOnly: true, secure: true, sameSite: "lax", path: "/app" };
    expect(store.set.mock.calls).toEqual([
      [ID_TOKEN_COOKIE, "i", base],
      [ACCESS_TOKEN_COOKIE, "a", base],
      [REFRESH_TOKEN_COOKIE, "r", { ...base, maxAge: 60 * 60 * 24 * 30 }],
    ]);
    await clearAuthCookies();
    expect(store.delete.mock.calls.map((c) => c[0])).toEqual([
      { name: ID_TOKEN_COOKIE, path: "/app" },
      { name: ACCESS_TOKEN_COOKIE, path: "/app" },
      { name: REFRESH_TOKEN_COOKIE, path: "/app" },
    ]);
  });

  // `secure` is true when APP_BASE_URL is https OR NODE_ENV is production. The https half is
  // pinned above; these pin the NODE_ENV half and the case where neither holds.
  it("marks the auth cookies secure on NODE_ENV=production alone", async () => {
    vi.stubEnv("APP_BASE_URL", "");
    vi.stubEnv("NODE_ENV", "production");
    await setAuthCookies({ idToken: "i", accessToken: "a" });
    expect((store.set.mock.calls[0]![2] as { secure: boolean }).secure).toBe(true);
  });

  it("leaves the auth cookies not secure on a local http base outside production", async () => {
    vi.stubEnv("APP_BASE_URL", "http://localhost:3030/app");
    await setAuthCookies({ idToken: "i", accessToken: "a" });
    expect((store.set.mock.calls[0]![2] as { secure: boolean }).secure).toBe(false);
  });
});
