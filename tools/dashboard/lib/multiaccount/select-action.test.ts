// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";
import { SELECTED_ACCOUNT_COOKIE } from "./cookie";

const cookieSet = vi.fn();
const cookieDelete = vi.fn();
const revalidatePath = vi.fn();
const redirect = vi.fn();

vi.mock("next/headers", () => ({
  cookies: async () => ({ set: cookieSet, delete: cookieDelete, get: () => undefined }),
}));
vi.mock("next/cache", () => ({
  revalidatePath: (...a: unknown[]) => revalidatePath(...a),
}));
vi.mock("next/navigation", () => ({
  redirect: (...a: unknown[]) => redirect(...a),
}));

/** Stand in for next/navigation's redirect, which signals by THROWING NEXT_REDIRECT. */
function throwingRedirect(url: string): never {
  throw Object.assign(new Error("NEXT_REDIRECT"), { digest: `NEXT_REDIRECT;push;${url}` });
}

function fd(accountId: string): FormData {
  const f = new FormData();
  f.append("accountId", accountId);
  return f;
}

beforeEach(() => {
  vi.clearAllMocks();
  redirect.mockImplementation(throwingRedirect);
});

describe("openInAccount", () => {
  it("revalidates the shared app layout before redirecting, so the rail's account chip updates", async () => {
    const { openInAccount } = await import("./select-action");
    await expect(openInAccount(fd("111122223333"))).rejects.toMatchObject({
      digest: "NEXT_REDIRECT;push;/fleet",
    });
    expect(revalidatePath).toHaveBeenCalledWith("/", "layout");
    // The rail's chip names the account from layout data, so revalidating must happen before the
    // redirect fires, not after (a throw would otherwise skip it if ordered the other way).
    const revalidateOrder = revalidatePath.mock.invocationCallOrder[0];
    const redirectOrder = redirect.mock.invocationCallOrder[0];
    expect(revalidateOrder).toBeLessThan(redirectOrder as number);
  });

  it("still redirects (and revalidates) when no accountId is present", async () => {
    const { openInAccount } = await import("./select-action");
    await expect(openInAccount(new FormData())).rejects.toMatchObject({
      digest: "NEXT_REDIRECT;push;/fleet",
    });
    expect(revalidatePath).toHaveBeenCalledWith("/", "layout");
    expect(cookieSet).not.toHaveBeenCalled();
  });

  it.each([
    [{ open: "findings" }, "/findings"],
    [{ agentId: "cost-watchdog" }, "/agents/cost-watchdog"],
    // Anything else in the form is not a place, so it cannot send the reader somewhere else.
    [{ open: "https://example.com" }, "/fleet"],
    [{ agentId: "../settings" }, "/fleet"],
  ])("opens the page %o asks for", async (fields, url) => {
    const { openInAccount } = await import("./select-action");
    const form = fd("111122223333");
    for (const [k, v] of Object.entries(fields)) form.append(k, v);
    await expect(openInAccount(form)).rejects.toMatchObject({ digest: `NEXT_REDIRECT;push;${url}` });
    expect(cookieSet).toHaveBeenCalled();
  });
});

// Customer-edition C spec 4.6 E: the selected-account cookie is written through setAppCookie and
// deleteAppCookie, so its Set-Cookie is at Path=/app. `secure` follows NODE_ENV, which vitest
// leaves as "test".
describe("setSelectedAccount", () => {
  it("sets the cookie at Path=/app and deletes it at Path=/app", async () => {
    const { setSelectedAccount } = await import("./select-action");
    await setSelectedAccount("111122223333");
    expect(cookieSet).toHaveBeenCalledWith(SELECTED_ACCOUNT_COOKIE, "111122223333", {
      httpOnly: true,
      sameSite: "lax",
      secure: false,
      path: "/app",
    });

    await setSelectedAccount(null);
    expect(cookieDelete).toHaveBeenCalledWith({ name: SELECTED_ACCOUNT_COOKIE, path: "/app" });
  });
});
