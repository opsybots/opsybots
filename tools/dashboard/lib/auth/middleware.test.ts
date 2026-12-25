// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";
import { NextRequest } from "next/server";
import { ID_TOKEN_COOKIE, REFRESH_TOKEN_COOKIE } from "./cookie-names";

vi.mock("@/lib/auth/verify", () => ({ verifyIdToken: vi.fn() }));
const recordSigninAttempt = vi.fn(async (..._a: unknown[]) => ({ allowed: true }));
vi.mock("@/lib/auth/signin-rate-limit", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/auth/signin-rate-limit")>()),
  recordSigninAttempt: (...a: unknown[]) => recordSigninAttempt(...a),
}));
import { verifyIdToken } from "./verify";
import { middlewareAuth } from "./middleware";

function req(path: string, token?: string) {
  const headers: Record<string, string> = token ? { cookie: `${ID_TOKEN_COOKIE}=${token}` } : {};
  return new NextRequest(new URL(`https://app.test${path}`), { headers });
}

// a POST carrying a Server Action id, optionally authenticated
function actionPost(path: string, opts: { token?: string; forwarded?: boolean } = {}) {
  const headers: Record<string, string> = { "next-action": "0123456789abcdef0123456789abcdef01234567" };
  if (opts.token) headers.cookie = `${ID_TOKEN_COOKIE}=${opts.token}`;
  if (opts.forwarded) headers["x-action-forwarded"] = "1";
  return new NextRequest(new URL(`https://app.test${path}`), { method: "POST", headers });
}

describe("middlewareAuth (the auth gate)", () => {
  beforeEach(() => vi.mocked(verifyIdToken).mockReset());

  it("allows /login and /api/auth through without verifying a token", async () => {
    expect(await middlewareAuth(req("/login"))).toBeUndefined();
    expect(await middlewareAuth(req("/api/auth/refresh"))).toBeUndefined();
    expect(verifyIdToken).not.toHaveBeenCalled();
  });

  // No page exists at any of these, so each is an ordinary gated path: a signed-out visitor is sent to
  // sign-in, never shown a public page.
  it.each(["/signup", "/invite/accept", "/legal", "/legal/privacy"])("gates %s like any other path", async (path) => {
    const res = await middlewareAuth(req(path));
    expect(res?.status).toBe(307);
    expect(res!.headers.get("location")).toContain("/login");
    expect(verifyIdToken).not.toHaveBeenCalled();
  });

  // The same for old paths that once had a public webhook among them: never let through
  // unauthenticated.
  it.each(["/billing", "/wind-down", "/api/billing/webhook"])("gates %s like any other path", async (path) => {
    const res = await middlewareAuth(req(path));
    expect(res?.status).toBe(307);
    expect(res!.headers.get("location")).toContain("/login");
    expect(verifyIdToken).not.toHaveBeenCalled();
  });

  it("allows /api/health through without verifying a token", async () => {
    expect(await middlewareAuth(req("/api/health"))).toBeUndefined();
    expect(verifyIdToken).not.toHaveBeenCalled();
  });

  it("does NOT allow /api/internal/* through, now that nothing lives there", async () => {
    // The prefix was allowlisted for POST /api/internal/sweep, which is gone: the background jobs
    // run in their own Lambda. This asserts the prefix STAYED removed, because an allowlist
    // entry with no routes behind it silently un-authenticates whatever is added there next.
    expect(await middlewareAuth(req("/api/internal/anything"))).toBeDefined();
  });

  // /license is only a redirect to the dashboard now (next.config.ts), and it needs a sign-in like
  // every other page.
  it("does NOT allow /license through without a token", async () => {
    const res = await middlewareAuth(req("/license"));
    expect(res?.status).toBe(307);
    expect(res!.headers.get("location")).toContain("/login");
  });

  // Both halves of the unsubscribe flow act with no session: the page is opened from an email
  // client, and the POST endpoint is hit by Gmail/Outlook themselves for RFC 8058 one-click. The
  // matcher in proxy.ts does NOT exclude /api, so without the allowlist entry a one-click
  // POST is redirected to /login and the recipient's native Unsubscribe control silently fails
  // (#188). The token in the path is the credential.
  it("allows both unsubscribe surfaces through without a token", async () => {
    expect(await middlewareAuth(req("/unsubscribe/tok"))).toBeUndefined();
    expect(await middlewareAuth(req("/api/unsubscribe/tok"))).toBeUndefined();
    expect(verifyIdToken).not.toHaveBeenCalled();
  });

  // The MCP server's two paths act with no session: the server takes an access token and never a
  // cookie, and the metadata says where to sign in. Each answers for itself.
  it.each(["/mcp", "/.well-known/oauth-protected-resource"])("allows exactly %s through", async (path) => {
    expect(await middlewareAuth(req(path))).toBeUndefined();
    expect(await middlewareAuth(req(`${path}?x=1`))).toBeUndefined();
    expect(verifyIdToken).not.toHaveBeenCalled();
  });

  // Matched whole, never as a prefix, so a later route beside or below either one is gated.
  it.each([
    "/mcp/x",
    "/mcpx",
    "/MCP",
    "/%6dcp",
    "/x/mcp",
    "/.well-known",
    "/.well-known/other",
    "/.well-known/oauth-protected-resource/x",
    "/.well-known/oauth-protected-resourcex",
  ])("gates %s like any other path", async (path) => {
    const res = await middlewareAuth(req(path));
    expect(res?.status).toBe(307);
    expect(new URL(res!.headers.get("location")!).pathname).toBe("/login");
  });

  // An install publishes no security.txt, so its path is an ordinary gated path.
  it("gates /.well-known/security.txt like any other path", async () => {
    const res = await middlewareAuth(req("/.well-known/security.txt"));
    expect(res?.status).toBe(307);
    expect(verifyIdToken).not.toHaveBeenCalled();
  });

  it("redirects to /login?next=<path> when there is no token (fail closed)", async () => {
    const res = await middlewareAuth(req("/agents"));
    expect(res?.status).toBe(307);
    const loc = res!.headers.get("location")!;
    expect(loc).toContain("/login");
    expect(loc).toContain("next=%2Fagents");
  });

  it("allows a request with a valid id token", async () => {
    vi.mocked(verifyIdToken).mockResolvedValue({ sub: "u", email: "e@x.com" });
    expect(await middlewareAuth(req("/agents", "good"))).toBeUndefined();
  });

  // #505. next carried the pathname alone, so an unauthenticated deep link arrived post-login
  // stripped of its scope. The best-practice checklist's evidence links made it visible: a link
  // shared with a colleague who is not signed in landed them on the unscoped findings page.
  it("carries the query string into next, not the pathname alone", async () => {
    const res = await middlewareAuth(req("/findings?practice=cloudtrail-all-regions&showSuppressed=1"));
    const next = new URL(res!.headers.get("location")!).searchParams.get("next");
    expect(next).toBe("/findings?practice=cloudtrail-all-regions&showSuppressed=1");
  });

  it("keeps working for a path with no query string", async () => {
    const res = await middlewareAuth(req("/agents"));
    expect(new URL(res!.headers.get("location")!).searchParams.get("next")).toBe("/agents");
  });

  // Cloning nextUrl kept the blocked request's own params on the /login URL, where they meant
  // nothing; now that next carries them too, leaving them would duplicate every one.
  it("does not also leave the original query string on the redirect target", async () => {
    const res = await middlewareAuth(req("/findings?practice=x"));
    const loc = new URL(res!.headers.get("location")!);
    expect([...loc.searchParams.keys()]).toEqual(["next"]);
  });

  it("carries the query string through the refresh path too", async () => {
    const headers = { cookie: `${REFRESH_TOKEN_COOKIE}=r` };
    const res = await middlewareAuth(
      new NextRequest(new URL("https://app.test/findings?practice=x"), { headers }),
    );
    const loc = new URL(res!.headers.get("location")!);
    expect(loc.pathname).toBe("/api/auth/refresh");
    expect(loc.searchParams.get("next")).toBe("/findings?practice=x");
  });

  // Note: the invalid/expired-token path (verifyIdToken throws → fall through to
  // the SAME redirect asserted in the no-token case) is fail-closed by the gate's
  // try/catch (code-reviewed) and exercised end-to-end in T16. A throwing-mock unit
  // case is omitted because vitest's global error handler flags the caught throw.

// #474. The browser error boundaries beacon here, and the login page can crash too,
// so it has to be reachable with no session or the crash a customer can least work around is the
// one we never hear about. It is info-only and unalarmed, which is what makes that safe.
it("allows the client-error beacon through without a token", async () => {
  expect(await middlewareAuth(req("/api/client-error"))).toBeUndefined();
  expect(verifyIdToken).not.toHaveBeenCalled();
});
});

describe("middlewareAuth sign-in rate limiting (the WAF-bypass backstop)", () => {
  beforeEach(() => {
    recordSigninAttempt.mockReset();
    recordSigninAttempt.mockResolvedValue({ allowed: true });
    vi.mocked(verifyIdToken).mockReset();
  });

  it("consults the limiter on an unauthenticated action POST to a public page, and 429s when over", async () => {
    recordSigninAttempt.mockResolvedValueOnce({ allowed: false });
    const res = await middlewareAuth(actionPost("/unsubscribe/x"));
    expect(res?.status).toBe(429);
    expect(await res!.text()).toBe("Too many requests. Wait a few minutes and try again.");
    expect(res!.headers.get("retry-after")).toBe("300");
    expect(recordSigninAttempt).toHaveBeenCalledTimes(1);
  });

  it("allows an under-limit action POST through", async () => {
    expect(await middlewareAuth(actionPost("/unsubscribe/x"))).toBeUndefined();
    expect(recordSigninAttempt).toHaveBeenCalledTimes(1);
  });

  it.each(["/mcp", "/.well-known/oauth-protected-resource"])(
    "consults the limiter on an action POST to %s, which is public too",
    async (path) => {
      recordSigninAttempt.mockResolvedValueOnce({ allowed: false });
      expect((await middlewareAuth(actionPost(path)))?.status).toBe(429);
      expect(recordSigninAttempt).toHaveBeenCalledTimes(1);
    },
  );

  it("does NOT consult the limiter for a GET to a public page", async () => {
    await middlewareAuth(new NextRequest(new URL("https://app.test/unsubscribe/x")));
    expect(recordSigninAttempt).not.toHaveBeenCalled();
  });

  it("does NOT limit an action POST to a gated (app) path (the Regenerate / Run-now polls live there)", async () => {
    vi.mocked(verifyIdToken).mockResolvedValue({ sub: "u", email: "a@b.c" });
    const res = await middlewareAuth(actionPost("/reports", { token: "good" }));
    expect(res).toBeUndefined();
    expect(recordSigninAttempt).not.toHaveBeenCalled();
  });

  it("limits an action POST to a public page even WITH a valid session (no auth-based exemption)", async () => {
    // A logged-in attacker must not be able to attach their own valid id-token to dodge the
    // sign-in limiter on the bypass surface. The polls are excluded by path (gated, not public),
    // not by auth state, so there is nothing to protect by exempting authenticated callers here.
    vi.mocked(verifyIdToken).mockResolvedValue({ sub: "u", email: "a@b.c" });
    recordSigninAttempt.mockResolvedValueOnce({ allowed: false });
    const res = await middlewareAuth(actionPost("/unsubscribe/x", { token: "good" }));
    expect(res?.status).toBe(429);
    expect(recordSigninAttempt).toHaveBeenCalledTimes(1);
  });

  it("does not treat the header case-sensitively", async () => {
    const r = new NextRequest(new URL("https://app.test/unsubscribe/x"), {
      method: "POST",
      headers: { "Next-Action": "0123456789abcdef0123456789abcdef01234567" },
    });
    await middlewareAuth(r);
    expect(recordSigninAttempt).toHaveBeenCalledTimes(1);
  });
});
