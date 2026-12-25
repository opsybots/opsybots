// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";

const setWeeklyEmailByToken = vi.fn();

vi.mock("@/lib/tenancy/memberships-repo", () => ({
  getMembershipsRepo: () => ({ setWeeklyEmailByToken }),
}));

const TOKEN = "11111111-1111-4111-8111-111111111111";
const BARE = "https://abc123.execute-api.us-east-1.amazonaws.com";

function req(body?: string) {
  return new Request(`${BARE}/app/api/unsubscribe/${TOKEN}`, {
    method: "POST",
    body: body ?? "",
    headers: { "content-type": "application/x-www-form-urlencoded" },
  });
}

async function post(request: Request, token = TOKEN) {
  const { POST } = await import("./route");
  return POST(request as never, { params: Promise.resolve({ token }) });
}

beforeEach(() => {
  vi.clearAllMocks();
  setWeeklyEmailByToken.mockResolvedValue(true);
  vi.stubEnv("APP_BASE_URL", "https://dash.example.com/app");
});
afterEach(() => {
  vi.unstubAllEnvs();
});

describe("POST /api/unsubscribe/[token]", () => {
  it("performs the unsubscribe", async () => {
    await post(req());
    expect(setWeeklyEmailByToken).toHaveBeenCalledWith(TOKEN);
  });

  // The browser path: a plain form POST from the confirmation page. Post-redirect-get, so a
  // refresh does not re-submit and the resulting page re-reads the stored preference.
  it("redirects a browser form submission back to the page, keeping /app and the request's own host", async () => {
    const res = await post(req());

    expect(res.status).toBe(303);
    expect(res.headers.get("location")).toBe(`${BARE}/app/unsubscribe/${TOKEN}`);
  });

  // The redirect is built from the request's own origin, never from APP_BASE_URL (customer-edition
  // C spec 4.6 B), so a browser on the bare address or on a custom domain stays on the one it used.
  it("builds the redirect from the request's own origin, whatever APP_BASE_URL says", async () => {
    const res = await post(req());

    expect(res.headers.get("location")).not.toContain("dash.example.com");
  });

  // RFC 8058 one-click: the mail client POSTs `List-Unsubscribe=One-Click` and expects a 2xx, so
  // a redirect could read as a failure. Same endpoint, different response shape.
  it("answers an RFC 8058 one-click POST with 200 rather than a redirect", async () => {
    const res = await post(req("List-Unsubscribe=One-Click"));

    expect(res.status).toBe(200);
    expect(setWeeklyEmailByToken).toHaveBeenCalledWith(TOKEN);
  });

  // An invalid token must not 500 or leak: the repo reports false and the page it lands on says
  // the link is not valid.
  it("still redirects when the token matches nothing", async () => {
    setWeeklyEmailByToken.mockResolvedValue(false);

    const res = await post(req(), "nope");

    expect(res.status).toBe(303);
  });

  // A repo failure must not surface as a stack trace on a public, unauthenticated endpoint.
  it("does not throw when the repo fails", async () => {
    setWeeklyEmailByToken.mockRejectedValue(new Error("db down"));
    vi.spyOn(console, "error").mockImplementation(() => {});

    const res = await post(req());

    expect(res.status).toBe(303);
  });

  it("stays on a custom domain when the request came in on one", async () => {
    const request = new Request(`https://dash.example.com/app/api/unsubscribe/${TOKEN}`, {
      method: "POST",
      body: "",
      headers: { "content-type": "application/x-www-form-urlencoded" },
    });
    const res = await post(request);
    expect(res.headers.get("location")).toBe(`https://dash.example.com/app/unsubscribe/${TOKEN}`);
  });
});
