// SPDX-License-Identifier: Apache-2.0
/**
 * What the catch-all error marker is allowed to say, and what must never reach an alarm.
 *
 * Pure, no I/O, so both halves are directly testable. `instrumentation.ts` and the client-error
 * route are thin wrappers over this.
 *
 * THE PRIVACY RULE IS UNCHANGED AND IS THE POINT. `ops-event.ts` logs the error NAME and never
 * the message, so a marker cannot carry an email, a resource id, or anything else derived from
 * user input. This module widens what a marker may carry by exactly three fields, each chosen
 * because it is diagnosable AND cannot contain user data:
 *
 *   - `digest`     Next's own hash of the error. Opaque, and the only thing that survives Next's
 *                  production redaction, so it is the one value that ties a user's screenshot to
 *                  a server log line.
 *   - `route`      The matched route PATTERN (`/accounts/[accountId]`), never the concrete URL.
 *                  This distinction is the whole reason `onRequestError`'s `context.routePath` is
 *                  read instead of `request.path`: the pattern names the code, the URL names the
 *                  customer's account.
 *   - `frame`      The first stack frame from our own code, location only. See firstAppFrame.
 *
 * Anything else on the error stays out. In particular the MESSAGE stays out, which is what makes
 * parsing the stack the delicate part below.
 */

/** Longest frame string we will log. A real frame is far shorter; this bounds a hostile one. */
export const MAX_FRAME_LENGTH = 200;

/**
 * Deliberate application errors that reach the error boundary as a matter of course.
 *
 * These are the product working: a viewer opening an admin page gets `Forbidden`, and an
 * authenticated user with no membership gets `NoAccessError`. Counting them would make an alarm on
 * the catch-all fire on ordinary permission denials, which is the same mistake
 * `EXPECTED_USER_ERRORS` exists to prevent one layer down, and the fastest way to teach everyone
 * to ignore a new alarm.
 *
 * They are still LOGGED, at info, so the trace exists; they are just not counted as failures.
 */
export const EXPECTED_SERVER_ERRORS: ReadonlySet<string> = new Set([
  "Forbidden",
  "NoAccessError",
]);

/**
 * Next signals redirect and not-found by THROWING, with the intent encoded in `digest`.
 *
 * These are control flow, not errors, and the codebase leans on it heavily (see the several
 * "redirect() signals by THROWING NEXT_REDIRECT" comments around the try/catch blocks). Next
 * filters most of them out before `onRequestError`, but not provably all of them in every render
 * path, and a catch-all that pages on every `redirect()` would be worse than no catch-all at all.
 */
const CONTROL_FLOW_DIGEST_PREFIXES = ["NEXT_REDIRECT", "NEXT_NOT_FOUND", "NEXT_HTTP_ERROR_FALLBACK"];

function digestOf(err: unknown): string | undefined {
  if (err && typeof err === "object" && "digest" in err) {
    const d = (err as { digest: unknown }).digest;
    if (typeof d === "string" && d) return d;
  }
  return undefined;
}

function nameOf(err: unknown): string | undefined {
  if (err && typeof err === "object" && "name" in err) {
    const n = (err as { name: unknown }).name;
    if (typeof n === "string" && n) return n;
  }
  return undefined;
}

/** True when the throw is Next's own redirect/not-found signalling rather than a failure. */
export function isFrameworkControlFlow(err: unknown): boolean {
  const digest = digestOf(err);
  if (digest === undefined) return false;
  return CONTROL_FLOW_DIGEST_PREFIXES.some((p) => digest.startsWith(p));
}

/**
 * The first stack frame belonging to OUR code, as a bare location. Undefined when there is none.
 *
 * THE FIRST LINE OF A STACK IS `Name: message`, AND IT MUST NEVER BE READ. That single fact is
 * why this function exists rather than a `stack.split("\n")[1]` at the call site: the message is
 * exactly the thing the privacy rule keeps out of CloudWatch, and it is sitting on line 0 of the
 * most convenient field to log. A message can also be multi-line, so "skip one line" is not
 * enough either; only lines that actually look like frames are considered.
 *
 * Returns the LOCATION only, never the function name. A function name is static code today, but
 * a dynamically constructed one is not guaranteed to be, and the location alone is what makes a
 * frame diagnosable.
 *
 * Framework and runtime frames are skipped so the answer points at code we can act on.
 */
export function firstAppFrame(stack: unknown): string | undefined {
  if (typeof stack !== "string" || !stack) return undefined;
  for (const raw of stack.split("\n")) {
    const line = raw.trim();
    if (!line.startsWith("at ")) continue; // message lines, and the "Name: message" header
    if (/node_modules|[( ]node:|next[/\\]dist/.test(line)) continue; // not ours to fix
    // Location only: the parenthesised form "at fn (/path:1:2)", else the bare "at /path:1:2".
    const m = /\(([^()]+:\d+:\d+)\)\s*$/.exec(line) ?? /at\s+(\S+:\d+:\d+)\s*$/.exec(line);
    if (!m) continue;
    const loc = m[1]!;
    if (loc.length > MAX_FRAME_LENGTH) return undefined;
    return loc;
  }
  return undefined;
}

export interface UnhandledDetail {
  [key: string]: unknown;
  error: string;
  digest?: string;
  route?: string;
  routeType?: string;
  frame?: string;
}

/**
 * What to log for an unhandled server error, and whether it counts as a failure.
 *
 * `alarm: false` still logs. The distinction is only whether the marker is emitted at error level
 * (and so counted as a failure) or at info level as a trace.
 */
export function classifyUnhandled(
  err: unknown,
  ctx: { route?: string; routeType?: string } = {},
): { alarm: boolean; detail: UnhandledDetail } | null {
  if (isFrameworkControlFlow(err)) return null; // not an error at all
  const name = nameOf(err) ?? "unknown";
  const stack = err && typeof err === "object" ? (err as { stack?: unknown }).stack : undefined;
  const detail: UnhandledDetail = { error: name };
  const digest = digestOf(err);
  if (digest) detail.digest = digest;
  if (ctx.route) detail.route = ctx.route;
  if (ctx.routeType) detail.routeType = ctx.routeType;
  const frame = firstAppFrame(stack);
  if (frame) detail.frame = frame;
  return { alarm: !EXPECTED_SERVER_ERRORS.has(name), detail };
}
