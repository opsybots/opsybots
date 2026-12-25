// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { NextRequest } from "next/server";
import { ACCESS_TOKEN_COOKIE, REFRESH_TOKEN_COOKIE } from "@/lib/auth/cookie-names";

const { globalSignOut, revokeRefreshToken, clearAuthCookies, agentAccess } = vi.hoisted(() => ({
  globalSignOut: vi.fn(),
  revokeRefreshToken: vi.fn(),
  clearAuthCookies: vi.fn(),
  agentAccess: vi.fn(),
}));
vi.mock("@/lib/auth/cognito", () => ({ globalSignOut, revokeRefreshToken }));
vi.mock("@/lib/mcp/config", () => ({ agentAccess }));
vi.mock("@/lib/auth/cookies", () => ({ clearAuthCookies }));

import { POST } from "./route";

function signout(url: string, cookie = `${ACCESS_TOKEN_COOKIE}=access-1; ${REFRESH_TOKEN_COOKIE}=refresh-1`) {
  return POST(new NextRequest(url, { method: "POST", headers: { cookie } }));
}

beforeEach(() => {
  globalSignOut.mockReset();
  revokeRefreshToken.mockReset();
  clearAuthCookies.mockReset();
  agentAccess.mockReset();
  agentAccess.mockReturnValue(null);
});
afterEach(() => {
  vi.unstubAllEnvs();
});

describe("POST /api/auth/signout", () => {
  beforeEach(() => {
    vi.stubEnv("APP_BASE_URL", "https://dash.example.com/app");
  });
  const BARE = "https://abc123.execute-api.us-east-1.amazonaws.com";

  it("signs out, clears the cookies and redirects to /app/login on the request's own host", async () => {
    const res = await signout(`${BARE}/app/api/auth/signout`);
    expect(res.status).toBe(307);
    expect(res.headers.get("location")).toBe(`${BARE}/app/login`);
    expect(globalSignOut).toHaveBeenCalledWith("access-1");
    expect(clearAuthCookies).toHaveBeenCalledTimes(1);
  });

  it("still clears the cookies when Cognito's sign-out fails", async () => {
    globalSignOut.mockRejectedValue(new Error("network"));
    const res = await signout(`${BARE}/app/api/auth/signout`);
    expect(res.headers.get("location")).toBe(`${BARE}/app/login`);
    expect(globalSignOut).toHaveBeenCalledWith("access-1");
    expect(clearAuthCookies).toHaveBeenCalledTimes(1);
  });

  describe("with agent access on", () => {
    beforeEach(() => agentAccess.mockReturnValue({ url: "https://x/app/mcp" }));

    it("revokes only this browser's refresh token and leaves the agents' sign-ins alone", async () => {
      const res = await signout(`${BARE}/app/api/auth/signout`);
      expect(res.headers.get("location")).toBe(`${BARE}/app/login`);
      expect(revokeRefreshToken).toHaveBeenCalledWith("refresh-1");
      expect(globalSignOut).not.toHaveBeenCalled();
      expect(clearAuthCookies).toHaveBeenCalledTimes(1);
    });

    it("calls neither when there is no refresh cookie, and still clears the cookies", async () => {
      const res = await signout(`${BARE}/app/api/auth/signout`, `${ACCESS_TOKEN_COOKIE}=access-1`);
      expect(res.headers.get("location")).toBe(`${BARE}/app/login`);
      expect(revokeRefreshToken).not.toHaveBeenCalled();
      expect(globalSignOut).not.toHaveBeenCalled();
      expect(clearAuthCookies).toHaveBeenCalledTimes(1);
    });

    it("still clears the cookies when the revoke fails", async () => {
      revokeRefreshToken.mockRejectedValue(new Error("network"));
      const res = await signout(`${BARE}/app/api/auth/signout`);
      expect(res.headers.get("location")).toBe(`${BARE}/app/login`);
      expect(clearAuthCookies).toHaveBeenCalledTimes(1);
    });
  });

  it("with agent access off, never revokes and signs out globally as before", async () => {
    await signout(`${BARE}/app/api/auth/signout`);
    expect(revokeRefreshToken).not.toHaveBeenCalled();
    expect(globalSignOut).toHaveBeenCalledWith("access-1");
  });
});
