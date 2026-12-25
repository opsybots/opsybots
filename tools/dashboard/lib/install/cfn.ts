// SPDX-License-Identifier: Apache-2.0
import type { ClientRequest, IncomingMessage, RequestOptions } from "node:http";
import { request as httpsRequest } from "node:https";
import { inspect } from "node:util";

/**
 * The CloudFormation custom resource protocol for the install function (customer-edition install
 * package spec 4.6). Node has no cfnresponse module, so the handler answers CloudFormation itself:
 * one PUT of a JSON document to the event's pre-signed ResponseURL.
 *
 * Three rules hold whatever the work does:
 * - Every request is answered exactly once. An unanswered resource holds the stack until the custom
 *   resource's ServiceTimeout.
 * - Each resource answers with ONE constant physical id, so CloudFormation never reads an answer as
 *   a replacement (which would send a Delete for the "old" one).
 * - A FAILED answer's Reason is the message the customer reads in the stack's events, so it says
 *   what happened and what to do, in plain words.
 */
export type RequestType = "Create" | "Update" | "Delete";

export interface CfnEvent {
  RequestType: RequestType;
  ResponseURL: string;
  StackId: string;
  RequestId: string;
  ResourceType: string;
  LogicalResourceId: string;
  PhysicalResourceId?: string;
  ResourceProperties: Record<string, unknown>;
  OldResourceProperties?: Record<string, unknown>;
}

export type CfnOutcome =
  | { status: "SUCCESS"; data?: Record<string, string>; noEcho?: boolean }
  | { status: "FAILED"; reason: string };

export const SUCCESS: CfnOutcome = { status: "SUCCESS" };
export const failed = (reason: string): CfnOutcome => ({ status: "FAILED", reason });

/**
 * A response body over 4,096 BYTES is refused, so a Reason is cut to this many bytes of UTF-8 (the
 * "..." marker included), not characters: a Reason can carry non-ASCII text, such as an organization's name.
 */
export const REASON_MAX = 1000;

/** The watchdog answers this long before the function's own timeout. */
export const WATCHDOG_MARGIN_MS = 60_000;

/** What a FAILED answer says when the error that caused it carries no message to read. */
export const EMPTY_REASON = "The install step failed without a message; see the install function's log group.";

/**
 * Answering CloudFormation: ANSWER_ATTEMPTS tries, each cut off at ANSWER_TIMEOUT_MS, with a doubling
 * pause between them. Together they must fit inside WATCHDOG_MARGIN_MS, the time the watchdog leaves
 * after it answers, or the function times out before its last attempt does (cfn.test.ts pins it).
 */
export const ANSWER_ATTEMPTS = 4;
export const ANSWER_TIMEOUT_MS = 10_000;
const answerPauseMs = (attempt: number): number => 1_000 * 2 ** attempt;
/** 1 s + 2 s + 4 s: the pauses between four attempts. */
export const ANSWER_BACKOFF_TOTAL_MS = Array.from({ length: ANSWER_ATTEMPTS - 1 }, (_, i) => answerPauseMs(i)).reduce(
  (a, b) => a + b,
  0,
);

export interface LambdaContext {
  logStreamName: string;
  getRemainingTimeInMillis(): number;
}

export const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

export function messageOf(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/**
 * The Reason for an error that failed a step: its message, or EMPTY_REASON when there is none to read
 * (an Error with an empty message, or a thrown value that is not an Error and has no message, which
 * String() would turn into "[object Object]").
 */
export function reasonOf(e: unknown): string {
  const message =
    e instanceof Error
      ? e.message
      : typeof e === "string"
        ? e
        : typeof e === "object" && e !== null && "message" in e && typeof e.message === "string"
          ? e.message
          : "";
  return message.trim() ? message : EMPTY_REASON;
}

/**
 * FAILED with the Reason for an error that failed a step. EMPTY_REASON sends the customer to the install
 * function's log group, so when the error has no message this puts the thrown value there; an error with
 * a message needs no line, because serve logs the outcome. The line is best effort: a failure to write it
 * must not stop the request from being answered.
 */
export function failedFromError(e: unknown, log: (message: string) => void): CfnOutcome {
  const reason = reasonOf(e);
  if (reason === EMPTY_REASON) {
    try {
      log(`the step threw a value with no message: ${inspect(e)}`);
    } catch {
      // Nothing more can be done about the log; the FAILED answer below still goes out.
    }
  }
  return failed(reason);
}

/**
 * The Reason cut to REASON_MAX bytes of UTF-8 including the "..." marker, one code point at a time so a
 * multi-byte character (or a surrogate pair) is never split. A Reason within the budget is returned as is.
 */
function cutToBytes(reason: string): string {
  if (Buffer.byteLength(reason) <= REASON_MAX) return reason;
  const marker = "...";
  let cut = "";
  let bytes = Buffer.byteLength(marker);
  for (const character of reason) {
    const size = Buffer.byteLength(character);
    if (bytes + size > REASON_MAX) break;
    cut += character;
    bytes += size;
  }
  return `${cut}${marker}`;
}

export function responseBody(event: CfnEvent, physicalResourceId: string, outcome: CfnOutcome, logStreamName: string): string {
  const base = {
    PhysicalResourceId: physicalResourceId,
    StackId: event.StackId,
    RequestId: event.RequestId,
    LogicalResourceId: event.LogicalResourceId,
  };
  if (outcome.status === "FAILED") {
    return JSON.stringify({ Status: "FAILED", Reason: cutToBytes(outcome.reason), ...base });
  }
  return JSON.stringify({
    Status: "SUCCESS",
    Reason: `See CloudWatch log stream ${logStreamName}`,
    ...base,
    ...(outcome.noEcho ? { NoEcho: true } : {}),
    Data: outcome.data ?? {},
  });
}

export type Put = (url: string, body: string) => Promise<number>;
type RequestFn = (url: string, options: RequestOptions, callback: (res: IncomingMessage) => void) => ClientRequest;

/** One PUT to the pre-signed URL, with the EMPTY Content-Type it was signed with; resolves the status. */
export function putResponse(request: RequestFn = httpsRequest): Put {
  return (url, body) =>
    new Promise((resolve, reject) => {
      const req = request(
        url,
        { method: "PUT", headers: { "content-type": "", "content-length": Buffer.byteLength(body) } },
        (res) => {
          res.resume();
          res.on("end", () => resolve(res.statusCode ?? 0));
          res.on("error", reject);
        },
      );
      req.setTimeout(ANSWER_TIMEOUT_MS, () => req.destroy(new Error("the CloudFormation response timed out")));
      req.on("error", reject);
      req.end(body);
    });
}

async function answer(put: Put, url: string, body: string, pause: (ms: number) => Promise<void>): Promise<void> {
  let last = "";
  for (let i = 0; i < ANSWER_ATTEMPTS; i++) {
    try {
      const status = await put(url, body);
      if (status >= 200 && status < 300) return;
      last = `HTTP ${status}`;
    } catch (e) {
      last = messageOf(e);
    }
    if (i < ANSWER_ATTEMPTS - 1) await pause(answerPauseMs(i));
  }
  throw new Error(`could not answer CloudFormation: ${last}`);
}

/** The verb the watchdog's Reason ends with, so a create is told to create again and not to update. */
const AGAIN: Record<RequestType, string> = { Create: "create", Update: "update", Delete: "delete" };

export interface ServeDeps {
  put: Put;
  log(message: string): void;
  sleep?(ms: number): Promise<void>;
}

/**
 * Runs one request's work and answers CloudFormation once: the work's outcome; FAILED with the
 * error's message if it throws; or FAILED from the watchdog when the work is still running
 * WATCHDOG_MARGIN_MS before the function times out. The watchdog cannot stop the work. Once the
 * handler returns, Lambda freezes the sandbox with the work suspended, and it resumes if that
 * sandbox serves a later invocation. So serve aborts the signal it hands the work when the watchdog
 * answers, and each step checks the signal before each of its writes (migrate, copyAssets,
 * ensureInstall), which stops a resumed attempt at its next write. runMigrations is one
 * call that cannot be aborted, so a resumed abandoned Prepare already inside it runs every
 * remaining migration and the grants; the migrator resumes from its tracking table, so a repeat is
 * safe, and every step is safe to repeat. The Delete path's bucket emptying is not checked: it only
 * ever runs while the stack itself is being deleted.
 */
export async function serve(
  event: CfnEvent,
  context: LambdaContext,
  physicalResourceId: string,
  work: (signal: AbortSignal) => Promise<CfnOutcome>,
  deps: ServeDeps,
): Promise<CfnOutcome> {
  const controller = new AbortController();
  let timer: NodeJS.Timeout | undefined;
  const watchdog = new Promise<CfnOutcome>((resolve) => {
    timer = setTimeout(() => {
      controller.abort(new Error("the install step's time limit passed"));
      resolve(
        failed(
          "The install step did not finish within its time limit. Steps it had not reached did not run; " +
            `see the install function's log group, then ${AGAIN[event.RequestType]} the stack again.`,
        ),
      );
    }, Math.max(0, context.getRemainingTimeInMillis() - WATCHDOG_MARGIN_MS));
  });
  let outcome: CfnOutcome;
  try {
    outcome = await Promise.race([
      Promise.resolve()
        .then(() => work(controller.signal))
        .catch((e: unknown) => failedFromError(e, deps.log)),
      watchdog,
    ]);
  } finally {
    clearTimeout(timer);
  }
  deps.log(
    `${event.ResourceType} ${event.RequestType}: ${outcome.status}${outcome.status === "FAILED" ? `: ${outcome.reason}` : ""}`,
  );
  await answer(deps.put, event.ResponseURL, responseBody(event, physicalResourceId, outcome, context.logStreamName), deps.sleep ?? sleep);
  return outcome;
}

/** What this stack says about itself, which an event cannot fake (caller.ts). */
export interface StackNow {
  status: string;
  parameters: Readonly<Record<string, string>>;
}

export type StackReader = (stackId: string) => Promise<StackNow | undefined>;

export const ROLLBACK_STATUS = "UPDATE_ROLLBACK_IN_PROGRESS";

/**
 * Whether CloudFormation is rolling an update back (spec 4.6). A rollback sends the PREVIOUS
 * properties as an ordinary Update, which the downgrade refusal would otherwise refuse, stranding
 * the stack in UPDATE_ROLLBACK_FAILED.
 */
export const isRollingBack = (stack: StackNow): boolean => stack.status === ROLLBACK_STATUS;

/**
 * This stack's status and parameters. The read is retried with backoff, because a throttled
 * DescribeStacks during a rollback is exactly the moment a wrong guess costs most; when it still
 * cannot be read, this throws rather than guess, and the stack's events say why.
 */
export async function readStack(
  stackId: string,
  read: StackReader,
  opts: { attempts: number; delayMs: number; sleep(ms: number): Promise<void> } = { attempts: 5, delayMs: 1_000, sleep },
): Promise<StackNow> {
  let last: unknown = new Error("no attempt was made");
  for (let i = 0; i < opts.attempts; i++) {
    try {
      const stack = await read(stackId);
      if (stack?.status) return stack;
      last = new Error("DescribeStacks returned no status");
    } catch (e) {
      last = e;
    }
    if (i < opts.attempts - 1) await opts.sleep(opts.delayMs * 2 ** i);
  }
  // The cause lets a caller with no rollback to continue (a create) report the underlying error alone.
  throw new Error(
    `Could not read this stack's status to tell an update from a rollback (${messageOf(last)}). Nothing was changed. ` +
      "If the stack is rolling back, continue the rollback once DescribeStacks answers again.",
    { cause: last },
  );
}
