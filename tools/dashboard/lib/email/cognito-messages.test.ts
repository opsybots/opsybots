// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { EMAIL_BRAND, EMAIL_FONT, emailButton, renderEmail } from "./layout";

/**
 * The sign-in and verification code emails, which Amazon Cognito sends.
 *
 * Cognito takes each one as a string on the user pool, so they live in
 * cloudformation/opsybots-dashboard.yaml and cannot call renderEmail. This writes the same two emails
 * through the shared shell and compares them, so the shell and the template cannot drift apart. After a
 * change to either, copy the "Expected" text from the failure into the template: a line may break
 * wherever one tag ends and the next begins.
 */
const TEMPLATE = join(__dirname, "..", "..", "..", "..", "cloudformation", "opsybots-dashboard.yaml");
const MONO = "ui-monospace,SFMono-Regular,Menlo,Consolas,monospace";
const LOGIN = "${DashboardUrl}/login";

const heading = (text: string) =>
  `<h1 style="margin:0 0 10px;font-size:24px;line-height:1.25;font-weight:700;letter-spacing:-.3px">${text}</h1>`;
const lead = (text: string) =>
  `<p style="margin:0 0 22px;font-size:16px;line-height:1.6;color:${EMAIL_BRAND.prose}">${text}</p>`;
const note = (text: string) =>
  `<p style="margin:20px 0 0;font-size:14px;line-height:1.6;color:${EMAIL_BRAND.prose}">${text}</p>`;
const box = (rows: string) =>
  `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="border:1px solid ${EMAIL_BRAND.border};border-radius:10px;background:${EMAIL_BRAND.footerBg};margin-bottom:22px">${rows}</table>`;
const row = (label: string, value: string, font: string, last: boolean) =>
  `<tr><td style="${last ? "" : `border-bottom:1px solid ${EMAIL_BRAND.border};`}padding:14px 18px">` +
  `<div style="font:400 13px/1.4 ${EMAIL_FONT};color:${EMAIL_BRAND.muted};margin-bottom:3px">${label}</div>` +
  `<div style="font:${font};color:${EMAIL_BRAND.heading};word-break:break-all">${value}</div></td></tr>`;
// The address has a line to itself: an install with no domain of its own has a long one, which would
// otherwise push the email wider than a phone.
const footer =
  "If you weren't expecting this email, you can ignore it. Your dashboard is at<br>" +
  `<a href="${LOGIN}" style="color:${EMAIL_BRAND.tealText};word-break:break-all">` +
  "${DashboardUrl}</a>";

function signInEmail(): string {
  return renderEmail({
    preheader: "Your username and temporary password.",
    body:
      heading("Sign in to your dashboard") +
      lead("Use this temporary password once. You will choose your own right after.") +
      box(
        row("Username", "{username}", `500 16px/1.4 ${EMAIL_FONT}`, false) +
          row("Temporary password", "{####}", `600 18px/1.4 ${MONO}`, true),
      ) +
      emailButton({ href: LOGIN, label: "Sign in" }) +
      note("The password expires in 7 days. After that, ask the person who runs your dashboard to send a new one."),
    footer,
  });
}

function verificationEmail(): string {
  return renderEmail({
    preheader: "Your verification code.",
    body:
      heading("Your verification code") +
      lead("Enter this code to confirm your email address.") +
      box(row("Code", "{####}", `600 22px/1.4 ${MONO}`, true)),
    footer,
  });
}

/** The message under `marker`: a YAML folded block, whose line breaks fall between two tags. */
function templateMessage(marker: string): string {
  const lines = readFileSync(TEMPLATE, "utf8").split("\n");
  const at = lines.findIndex((l) => l.trim() === marker);
  if (at < 0) throw new Error(`no ${marker} in the template`);
  const start = lines.findIndex((l, i) => i > at && l.trim().startsWith("- >-"));
  const indent = lines[start + 1]!.search(/\S/);
  const block: string[] = [];
  for (let i = start + 1; i < lines.length && lines[i]!.search(/\S/) >= indent; i++) block.push(lines[i]!.trim());
  return block.join("");
}

beforeEach(() => {
  vi.stubEnv("APP_BASE_URL", "${DashboardUrl}");
});
afterEach(() => {
  vi.unstubAllEnvs();
});

describe("the emails Cognito sends", () => {
  it("sends the sign-in email in the shared layout", () => {
    expect(templateMessage("InviteMessageTemplate:")).toBe(signInEmail());
  });

  it("sends the verification code in the shared layout", () => {
    expect(templateMessage("VerificationMessageTemplate:")).toBe(verificationEmail());
  });

  it("keeps the password clear of any punctuation, so a copy takes the password alone", () => {
    expect(signInEmail()).toContain(">{####}<");
    expect(verificationEmail()).toContain(">{####}<");
  });
});
