// SPDX-License-Identifier: Apache-2.0
import { escapeHtml } from "./escape";
import { appUrl } from "@/lib/app-url";

/**
 * The shared chrome for every transactional email: dark brand band, white body, muted footer.
 *
 * Email HTML is not web HTML. Tables carry the layout and every style is inline, because
 * Outlook ignores most modern CSS and Gmail strips <style> blocks. The wordmark is live
 * text and the logo is decorative, so a client with images off still reads correctly.
 */

export const EMAIL_BRAND = {
  navy: "#0a1622",
  teal: "#2dd4bf",
  tealText: "#0d9488",
  page: "#f1f5f9",
  card: "#ffffff",
  border: "#e2e8f0",
  footerBg: "#f8fafc",
  heading: "#0f172a",
  prose: "#475569",
  muted: "#64748b",
  faint: "#94a3b8",
  critical: "#dc2626",
  high: "#ea580c",
} as const;

export const EMAIL_FONT =
  "-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif";

/**
 * Where the email logo is fetched from: a small (52px) raster of the brand mark, served at 26px
 * for retina. A separate asset because the in-app mark is an SVG, and email clients do not render
 * SVG reliably.
 *
 * Built from APP_BASE_URL (customer-edition spec 4.7), so a mail client fetches it from the
 * dashboard that sent the email: the install's own host and base path, so its recipients never
 * fetch anything from OpsyBots. A trailing slash is dropped so "https://x/app/" cannot produce
 * "//".
 *
 * Unset reads as "", the same way the sender reads it for every other link in the same email
 * (lib/reports/deliver.ts): the logo then degrades exactly as
 * those links do, to a relative URL, which a mail client shows as a missing decorative image (the
 * img carries alt=""). It never falls back to OpsyBots' own domain.
 *
 * Read on every call, not at module load, so a test can stub the variable.
 */
export function emailLogoUrl(appBaseUrl: string | undefined = process.env.APP_BASE_URL): string {
  return appUrl("/brand/opsybot-email.png", appBaseUrl ?? "");
}

export interface EmailShellInput {
  /** Inbox preview line. Carries user data, so the CALLER escapes it. */
  preheader: string;
  /** Static chrome text shown at the right of the band, e.g. "Weekly brief". TRUSTED HTML,
   *  same contract as `body`: the caller escapes any dynamic value before passing it here. */
  badge?: string;
  /** TRUSTED HTML. The caller escapes its own interpolations (see lib/email/escape.ts). */
  body: string;
  /** TRUSTED HTML. Same contract as `body`. */
  footer: string;
}

/** Both `href` and `label` are TRUSTED HTML (same contract as `EmailShellInput.body`): the
 *  caller escapes any dynamic value before passing it here. */
export function emailButton({ href, label }: { href: string; label: string }): string {
  return (
    `<table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr>` +
    `<td style="background:${EMAIL_BRAND.teal};border-radius:8px">` +
    `<a href="${href}" style="display:inline-block;padding:12px 24px;font:600 15px/1 ${EMAIL_FONT};color:${EMAIL_BRAND.navy};text-decoration:none">${label}</a>` +
    `</td></tr></table>`
  );
}

export function renderEmail({ preheader, badge, body, footer }: EmailShellInput): string {
  const badgeHtml = badge
    ? `<span style="float:right;font:600 12px/26px ${EMAIL_FONT};color:${EMAIL_BRAND.faint}">${badge}</span>`
    : "";

  return (
    `<!doctype html><html><head><meta charset="utf-8">` +
    `<meta name="viewport" content="width=device-width,initial-scale=1"></head>` +
    `<body style="margin:0;padding:0;background:${EMAIL_BRAND.page};-webkit-font-smoothing:antialiased">` +
    `<div style="display:none;max-height:0;overflow:hidden;opacity:0">${preheader}</div>` +
    `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:${EMAIL_BRAND.page}">` +
    `<tr><td align="center" style="padding:28px 12px">` +
    `<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="width:600px;max-width:100%;background:${EMAIL_BRAND.card};border:1px solid ${EMAIL_BRAND.border};border-radius:12px;overflow:hidden">` +
    `<tr><td style="background:${EMAIL_BRAND.navy};padding:18px 28px">` +
    // Escaped because the value is configuration, not a literal; escapeHtml leaves a plain URL
    // unchanged.
    `<img src="${escapeHtml(emailLogoUrl())}" width="26" height="26" alt="" style="border:0;vertical-align:middle">` +
    `<span style="font:700 17px/1 ${EMAIL_FONT};color:#ffffff;vertical-align:middle;margin-left:9px;letter-spacing:-.2px">Opsy<span style="color:${EMAIL_BRAND.teal}">Bots</span></span>` +
    badgeHtml +
    `</td></tr>` +
    `<tr><td style="padding:34px 28px 28px;font-family:${EMAIL_FONT};color:${EMAIL_BRAND.heading}">${body}</td></tr>` +
    `<tr><td style="background:${EMAIL_BRAND.footerBg};border-top:1px solid ${EMAIL_BRAND.border};padding:16px 28px;font:400 12px/1.6 ${EMAIL_FONT};color:${EMAIL_BRAND.muted}">${footer}</td></tr>` +
    `</table></td></tr></table></body></html>`
  );
}
