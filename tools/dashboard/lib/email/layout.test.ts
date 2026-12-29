// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, afterEach } from "vitest";
import { renderEmail, emailButton, emailLogoUrl, EMAIL_BRAND } from "./layout";

afterEach(() => {
  vi.unstubAllEnvs();
});

describe("renderEmail", () => {
  const base = { preheader: "Preview line", body: "<p>Hello</p>", footer: "Footer text" };

  it("emits a full document, not a fragment (this is what the old emails lacked)", () => {
    const html = renderEmail(base);
    expect(html.startsWith("<!doctype html>")).toBe(true);
    expect(html).toContain("</html>");
  });

  it("renders the body, footer and preheader", () => {
    const html = renderEmail(base);
    expect(html).toContain("<p>Hello</p>");
    expect(html).toContain("Footer text");
    expect(html).toContain("Preview line");
  });

  it("renders the brand band with the wordmark as live text, so it survives blocked images", () => {
    const html = renderEmail(base);
    expect(html).toContain(EMAIL_BRAND.navy);
    expect(html).toContain("Opsy");
    expect(html).toContain("Bots");
  });

  it("points the logo at an absolute public URL and marks it decorative", () => {
    // A fixed APP_BASE_URL, with the whole tag pinned.
    vi.stubEnv("APP_BASE_URL", "https://dash.example.com");
    const html = renderEmail(base);
    expect(html).toContain(
      '<img src="https://dash.example.com/brand/opsybot-email.png" width="26" height="26" alt=""',
    );
  });

  it("renders the badge only when given", () => {
    expect(renderEmail({ ...base, badge: "Week of June 15" })).toContain("Week of June 15");
    expect(renderEmail(base)).not.toContain("Week of June 15");
  });

  // A fixed width with `max-width:100%` stayed 600px wide on a phone, because a percentage max-width
  // does nothing in an auto-sized table cell. Outlook ignores max-width here, so it alone gets a fixed one.
  it("fits a phone, and is 600px wide in Outlook", () => {
    const html = renderEmail(base);
    expect(html).toContain('style="max-width:600px;');
    const outlookOnly = /<!--\[if mso\]>.*?<!\[endif\]-->/g;
    expect(html.match(outlookOnly)).toHaveLength(2);
    expect(html).toContain('<!--[if mso]><table role="presentation" width="600"');
    expect(html.replace(outlookOnly, "")).not.toMatch(/(?<!max-)width[:=]"?600/);
  });

  it("uses no em dash or en dash in the chrome", () => {
    const html = renderEmail({ ...base, badge: "Week of June 15" });
    expect(html).not.toContain("—");
    expect(html).not.toContain("–");
  });
});

describe("emailButton", () => {
  it("renders an anchor with the href and label in brand colours", () => {
    const html = emailButton({ href: "https://dash.example.com/x", label: "Do the thing" });
    expect(html).toContain('href="https://dash.example.com/x"');
    expect(html).toContain("Do the thing");
    expect(html).toContain(EMAIL_BRAND.teal);
  });
});

// Customer-edition spec 4.7: a customer's recipients must fetch the logo from the customer's own
// dashboard, never from OpsyBots.
describe("emailLogoUrl", () => {
  it("is an absolute URL under a base with no path", () => {
    expect(emailLogoUrl("https://dash.example.com")).toBe(
      "https://dash.example.com/brand/opsybot-email.png",
    );
  });

  it("points a customer install's mail at its own dashboard, base path included", () => {
    expect(emailLogoUrl("https://ops.acme.example/app")).toBe(
      "https://ops.acme.example/app/brand/opsybot-email.png",
    );
  });

  it("drops a trailing slash rather than emitting a double slash", () => {
    expect(emailLogoUrl("https://ops.acme.example/app/")).toBe(
      "https://ops.acme.example/app/brand/opsybot-email.png",
    );
  });

  it("degrades to a relative path when unset, like the senders' other links, never to our domain", () => {
    expect(emailLogoUrl(undefined)).toBe("/brand/opsybot-email.png");
    expect(emailLogoUrl("")).toBe("/brand/opsybot-email.png");
  });

  it("reads APP_BASE_URL on every call", () => {
    vi.stubEnv("APP_BASE_URL", "https://one.example");
    expect(emailLogoUrl()).toBe("https://one.example/brand/opsybot-email.png");
    vi.stubEnv("APP_BASE_URL", "https://two.example/app");
    expect(emailLogoUrl()).toBe("https://two.example/app/brand/opsybot-email.png");
  });

  it("is what renderEmail puts in the brand band", () => {
    vi.stubEnv("APP_BASE_URL", "https://ops.acme.example/app");
    const html = renderEmail({ preheader: "p", body: "<p>b</p>", footer: "f" });
    expect(html).toContain('src="https://ops.acme.example/app/brand/opsybot-email.png"');
    expect(html).not.toContain("opsybots.com");
  });
});
