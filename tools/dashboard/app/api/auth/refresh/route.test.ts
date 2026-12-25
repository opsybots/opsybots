// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { NextRequest } from "next/server";
import { ID_TOKEN_COOKIE, REFRESH_TOKEN_COOKIE } from "@/lib/auth/cookie-names";

const { refreshTokens, setAuthCookies, verifyIdToken } = vi.hoisted(() => ({
  refreshTokens: vi.fn(),
  setAuthCookies: vi.fn(),
  verifyIdToken: vi.fn(),
}));
vi.mock("@/lib/auth/cognito", () => ({ refreshTokens }));
vi.mock("@/lib/auth/cookies", () => ({ setAuthCookies }));
vi.mock("@/lib/auth/verify", () => ({ verifyIdToken }));

import { GET } from "./route";

const b64url = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url");
/** decodeJwt reads the payload only, so an unsigned token is enough. */
const ID_TOKEN = `${b64url({ alg: "none" })}.${b64url({ "cognito:username": "u-1" })}.sig`;
const BOTH = { [ID_TOKEN_COOKIE]: ID_TOKEN, [REFRESH_TOKEN_COOKIE]: "refresh-1" };
const NEXT = "/findings?severity=high";
/** How searchParams.set encodes NEXT. */
const NEXT_QUERY = "next=%2Ffindings%3Fseverity%3Dhigh";

function refresh(
  url: string,
  opts: { next?: string; cookies?: Record<string, string>; crossSite?: boolean } = {},
) {
  const u = new URL(url);
  if (opts.next !== undefined) u.searchParams.set("next", opts.next);
  const headers: Record<string, string> = {};
  const cookie = Object.entries(opts.cookies ?? {})
    .map(([k, v]) => `${k}=${v}`)
    .join("; ");
  if (cookie) headers.cookie = cookie;
  if (opts.crossSite) headers["sec-fetch-site"] = "cross-site";
  return GET(new NextRequest(u, { headers }));
}

beforeEach(() => {
  refreshTokens.mockReset();
  setAuthCookies.mockReset();
  verifyIdToken.mockReset();
});
afterEach(() => {
  vi.unstubAllEnvs();
});

describe("GET /api/auth/refresh", () => {
  beforeEach(() => {
    vi.stubEnv("APP_BASE_URL", "https://dash.example.com/app");
  });
  const BARE = "https://abc123.execute-api.us-east-1.amazonaws.com";
  const ENDPOINT = `${BARE}/app/api/auth/refresh`;

  it("sends a cross-site request to /app/login without refreshing", async () => {
    const res = await refresh(ENDPOINT, { next: NEXT, cookies: BOTH, crossSite: true });
    expect(res.status).toBe(307);
    expect(res.headers.get("location")).toBe(`${BARE}/app/login?${NEXT_QUERY}`);
    expect(refreshTokens).not.toHaveBeenCalled();
  });

  it("keeps /app and the request's own host on the login redirect", async () => {
    const res = await refresh(ENDPOINT, { next: NEXT });
    expect(res.headers.get("location")).toBe(`${BARE}/app/login?${NEXT_QUERY}`);
  });

  it("sends a failed refresh to /app/login", async () => {
    refreshTokens.mockRejectedValue(new Error("expired"));
    const res = await refresh(ENDPOINT, { next: NEXT, cookies: BOTH });
    expect(res.headers.get("location")).toBe(`${BARE}/app/login?${NEXT_QUERY}`);
    expect(refreshTokens).toHaveBeenCalledWith("u-1", "refresh-1");
    expect(setAuthCookies).not.toHaveBeenCalled();
  });

  // Every page would refuse the new token too, and send the browser straight back here.
  it("sends a renewed session the dashboard would refuse to /app/login, saving nothing", async () => {
    refreshTokens.mockResolvedValue({ idToken: "i", accessToken: "a" });
    verifyIdToken.mockRejectedValue(new Error("the email is not verified"));
    const res = await refresh(ENDPOINT, { next: NEXT, cookies: BOTH });
    expect(res.headers.get("location")).toBe(`${BARE}/app/login?${NEXT_QUERY}`);
    expect(verifyIdToken).toHaveBeenCalledWith("i");
    expect(setAuthCookies).not.toHaveBeenCalled();
  });

  it("keeps /app on the success redirect, query string and all", async () => {
    refreshTokens.mockResolvedValue({ idToken: "i", accessToken: "a" });
    const res = await refresh(ENDPOINT, { next: NEXT, cookies: BOTH });
    expect(res.headers.get("location")).toBe(`${BARE}/app/findings?severity=high`);
    expect(setAuthCookies).toHaveBeenCalledTimes(1);
  });

  it("sends a refresh with no next to /app, never /app/", async () => {
    refreshTokens.mockResolvedValue({ idToken: "i", accessToken: "a" });
    expect((await refresh(ENDPOINT)).headers.get("location")).toBe(`${BARE}/app/login?next=%2F`);
    const res = await refresh(ENDPOINT, { cookies: BOTH });
    expect(res.headers.get("location")).toBe(`${BARE}/app`);
  });

  it("sends a request with only one of the two tokens to /app/login", async () => {
    const res1 = await refresh(ENDPOINT, { next: NEXT, cookies: { [ID_TOKEN_COOKIE]: ID_TOKEN } });
    expect(res1.headers.get("location")).toBe(`${BARE}/app/login?${NEXT_QUERY}`);
    expect(refreshTokens).not.toHaveBeenCalled();

    refreshTokens.mockClear();
    const res2 = await refresh(ENDPOINT, { next: NEXT, cookies: { [REFRESH_TOKEN_COOKIE]: "refresh-1" } });
    expect(res2.headers.get("location")).toBe(`${BARE}/app/login?${NEXT_QUERY}`);
    expect(refreshTokens).not.toHaveBeenCalled();
  });

  // The route sanitizes `next` through safeNext (spec 4.6 B): a protocol-relative value must never
  // reach the login redirect's query or the success redirect's path.
  it("sanitizes a protocol-relative next at the route", async () => {
    const res = await refresh(ENDPOINT, { next: "//evil.example" });
    expect(res.headers.get("location")).toBe(`${BARE}/app/login?next=%2F`);
  });

  // `next` is attacker-controllable, and a dot segment would leave /app for another base path
  // mapping on the customer's domain (spec finding 31). safeNext rejects it at the route.
  it("sanitizes a dot-segment next to /app, never out of it", async () => {
    const login = await refresh(ENDPOINT, { next: "/../tool" });
    expect(login.headers.get("location")).toBe(`${BARE}/app/login?next=%2F`);

    refreshTokens.mockResolvedValue({ idToken: "i", accessToken: "a" });
    const ok = await refresh(ENDPOINT, { next: "/../tool", cookies: BOTH });
    expect(ok.headers.get("location")).toBe(`${BARE}/app`);
  });

  // The request origin and APP_BASE_URL differ here, so the expected Location can only come from
  // the request's own origin (authRedirectBase), never from the configured base.
  it("stays on a custom domain when the request came in on one", async () => {
    vi.stubEnv("APP_BASE_URL", `${BARE}/app`);
    const res = await refresh("https://dash.example.com/app/api/auth/refresh", { next: NEXT });
    expect(res.headers.get("location")).toBe(`https://dash.example.com/app/login?${NEXT_QUERY}`);
  });
});
