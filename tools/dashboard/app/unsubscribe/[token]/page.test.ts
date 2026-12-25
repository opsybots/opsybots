// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type { ReactElement } from "react";

const findByUnsubscribeToken = vi.fn();
const setWeeklyEmailByToken = vi.fn();

vi.mock("@/lib/tenancy/memberships-repo", () => ({
  getMembershipsRepo: () => ({ findByUnsubscribeToken, setWeeklyEmailByToken }),
}));

async function render(token: string): Promise<string> {
  const { default: UnsubscribePage } = await import("./page");
  const el = (await UnsubscribePage({ params: Promise.resolve({ token }) })) as ReactElement;
  return renderToStaticMarkup(el);
}

beforeEach(() => vi.clearAllMocks());

describe("GET /unsubscribe/[token] (customer-edition C spec 4.6 C)", () => {
  // THE regression test for #188. Corporate mail security gateways (SafeLinks/Defender, Mimecast,
  // Barracuda, Proofpoint) fetch every link in inbound mail, so a page that mutates during render
  // unsubscribed the first recipient behind one of them with no user action and no signal to
  // anyone. Rendering must be read-only, whatever the token's state.
  it("never mutates while rendering", async () => {
    findByUnsubscribeToken.mockResolvedValue({ weeklyEmail: true });
    await render("11111111-1111-4111-8111-111111111111");
    expect(setWeeklyEmailByToken).not.toHaveBeenCalled();
  });

  it("does not mutate while rendering an invalid token either", async () => {
    findByUnsubscribeToken.mockResolvedValue(null);
    await render("nope");
    expect(setWeeklyEmailByToken).not.toHaveBeenCalled();
  });

  // The confirm control must be a real form POST, not a link: a GET-triggered mutation is the bug
  // being fixed, and a plain form keeps it working with no JavaScript, which matters for a page
  // opened straight out of an email client.
  it("offers a POST form to the one-click endpoint for a subscribed recipient", async () => {
    findByUnsubscribeToken.mockResolvedValue({ weeklyEmail: true });

    const html = await render("11111111-1111-4111-8111-111111111111");

    expect(html).toContain('method="post"');
    expect(html).toContain('action="/app/api/unsubscribe/11111111-1111-4111-8111-111111111111"');
    expect(html).toMatch(/<button[^>]*type="submit"/);
  });

  // Previously the page swallowed the result and rendered "Unsubscribed" unconditionally, so a
  // mistyped or truncated link told the recipient their preference had changed when nothing had.
  it("says the link is not valid instead of claiming success", async () => {
    findByUnsubscribeToken.mockResolvedValue(null);

    const html = await render("nope");

    expect(html).toContain("not valid");
    expect(html).not.toContain("method=\"post\"");
    expect(html).not.toMatch(/You (have been|are) unsubscribed/);
  });

  // The DB is the single source of truth for the done state, so there is no query parameter to
  // forge and a refresh after unsubscribing keeps telling the truth.
  it("reports the done state for a membership already opted out", async () => {
    findByUnsubscribeToken.mockResolvedValue({ weeklyEmail: false });

    const html = await render("11111111-1111-4111-8111-111111111111");

    expect(html).toMatch(/unsubscribed/i);
    expect(html).not.toContain('method="post"');
  });

  // The recipient already knows which address received the mail, so there is no reason to render
  // an address on a page that sits outside the auth gate.
  it("does not render an email address", async () => {
    findByUnsubscribeToken.mockResolvedValue({ weeklyEmail: true });

    const html = await render("11111111-1111-4111-8111-111111111111");

    expect(html).not.toMatch(/@/);
  });
});
