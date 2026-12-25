// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";

const { globalSignOut, readAuthCookie, clearAuthCookies, redirect } = vi.hoisted(() => ({
  globalSignOut: vi.fn(),
  readAuthCookie: vi.fn(),
  clearAuthCookies: vi.fn(),
  redirect: vi.fn((to: string) => {
    throw new Error(`NEXT_REDIRECT:${to}`);
  }),
}));
vi.mock("@/lib/auth/cognito", () => ({ globalSignOut }));
vi.mock("@/lib/auth/cookies", () => ({ readAuthCookie, clearAuthCookies }));
vi.mock("next/navigation", () => ({ redirect }));

import { disconnectAgents } from "./actions";

const FAILED = {
  error: "Your agents were not disconnected. Sign out, sign back in, and try again.",
};

beforeEach(() => {
  vi.clearAllMocks();
  readAuthCookie.mockResolvedValue("access-1");
  globalSignOut.mockResolvedValue(undefined);
});

describe("disconnectAgents", () => {
  it("signs out everywhere with the caller's access cookie, clears the cookies, then redirects", async () => {
    await expect(disconnectAgents()).rejects.toThrow("NEXT_REDIRECT:/login");
    expect(globalSignOut).toHaveBeenCalledWith("access-1");
    expect(clearAuthCookies).toHaveBeenCalledTimes(1);
    expect(redirect).toHaveBeenCalledWith("/login");
  });

  it("returns the one fixed sentence and clears nothing when Cognito refuses", async () => {
    globalSignOut.mockRejectedValue(new Error("secret detail"));
    expect(await disconnectAgents()).toEqual(FAILED);
    expect(clearAuthCookies).not.toHaveBeenCalled();
    expect(redirect).not.toHaveBeenCalled();
  });

  it("returns the same sentence and clears nothing with no access cookie", async () => {
    readAuthCookie.mockResolvedValue(null);
    expect(await disconnectAgents()).toEqual(FAILED);
    expect(globalSignOut).not.toHaveBeenCalled();
    expect(clearAuthCookies).not.toHaveBeenCalled();
  });
});
