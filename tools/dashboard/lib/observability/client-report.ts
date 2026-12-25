// SPDX-License-Identifier: Apache-2.0
/**
 * Sanitise a crash report posted by the browser error boundaries (#474).
 *
 * Pure, so the rules that bound an unauthenticated write into CloudWatch are testable without a
 * server. Everything here arrives from a client and is therefore attacker-controlled text, even
 * on the happy path: `error.name` in a production build is whatever the browser or a third-party
 * script put there.
 *
 * Three rules, and each closes a different thing:
 *
 * 1. **A short allowlist of fields.** Anything not named here is dropped rather than passed
 *    through, so a caller cannot decide what our log lines contain.
 * 2. **A conservative charset.** `JSON.stringify` in `ops-event`'s `emit` already escapes a
 *    newline, so this is not the only thing standing between a hostile name and a forged log
 *    line, but a marker is meant to be greppable and a value full of control characters or quotes
 *    makes it unreadable. Rejected characters are dropped rather than escaped.
 * 3. **Hard length caps.** These land in a log group the install pays for, from an endpoint with no session.
 *
 * The MESSAGE is deliberately not accepted at all, even though the client has it. That is the
 * same rule the server side keeps (`ops-event.ts` logs the error name and never the message), and
 * a client-supplied message is the single most likely place for a customer's own data to appear.
 */

/** Long enough for a real error name or a Next digest, short enough to bound a hostile one. */
export const MAX_FIELD_LENGTH = 128;

/** Letters, digits and the punctuation that appears in error names, digests and route patterns. */
const SAFE_FIELD = /[^A-Za-z0-9 _.:/[\]$@-]+/g;

function clean(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const out = value.replace(SAFE_FIELD, "").trim().slice(0, MAX_FIELD_LENGTH);
  return out.length > 0 ? out : undefined;
}

export interface ClientErrorReport {
  [key: string]: unknown;
  error: string;
  digest?: string;
  route?: string;
  boundary?: string;
}

/**
 * The loggable form of a posted report, or null when there is nothing worth a log line.
 *
 * Null rather than a partial record when the error name does not survive sanitising: a marker
 * that says only "something happened somewhere" is noise in a log group, and the boundary always
 * has a name to send.
 */
export function sanitizeClientErrorReport(body: unknown): ClientErrorReport | null {
  if (!body || typeof body !== "object" || Array.isArray(body)) return null;
  const raw = body as Record<string, unknown>;

  const error = clean(raw.error);
  if (error === undefined) return null;

  const report: ClientErrorReport = { error };
  const digest = clean(raw.digest);
  if (digest) report.digest = digest;
  const route = clean(raw.route);
  if (route) report.route = route;
  // Which boundary caught it: "error" (a nested segment) or "global-error" (the root layout,
  // where the app shell itself failed to render). Worth distinguishing, because the second means
  // the user saw an unbranded fallback.
  const boundary = raw.boundary === "global-error" ? "global-error" : "error";
  report.boundary = boundary;
  return report;
}
