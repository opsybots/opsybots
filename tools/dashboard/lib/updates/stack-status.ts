// SPDX-License-Identifier: Apache-2.0
import "server-only";
import {
  CloudFormationClient,
  DescribeStackEventsCommand,
  DescribeStacksCommand,
} from "@aws-sdk/client-cloudformation";
import { AWS_CONNECTION_TIMEOUT_MS, AWS_REQUEST_TIMEOUT_MS } from "@/lib/aws/client";
import { config } from "@/lib/config";

/**
 * Where the dashboard's own CloudFormation stack stands, for Settings > Updates (customer-edition
 * check-in and updates spec 4.7, "Progress and failures"). The page re-reads this every 15 seconds
 * while the update is in progress (and every minute while step 1 is to do), so it is one cheap read
 * (DescribeStacks) in every state but one, and reads the events (one more call) only to explain a
 * rolled-back update.
 *
 * It never throws and never claims more than it read: any failure to read the status is `unknown`,
 * which never reads as done. With a target, `updateSteps` shows step 1 as to do (its console steps
 * stay on the page, and the page keeps re-reading itself); with none, step 1 is done whatever the
 * stack is doing. The web role holds `cloudformation:DescribeStacks` and `DescribeStackEvents` on its
 * own stack only (spec 4.8).
 */
export type DashboardStackState =
  | { status: "unknown" }
  | { status: "stable" }
  | { status: "in-progress" }
  | { status: "rolled-back"; reason: string | null; nestedStackId: string | null }
  | { status: "rollback-failed" };

/** The slice of a DescribeStackEvents event this module reads. All optional, as the SDK types them. */
export interface StackEventLike {
  LogicalResourceId?: string;
  /** For a stack-type event, the stack the event is about (the nested stack's ARN for a nested stack). */
  PhysicalResourceId?: string;
  /** The stack whose event log the event is in. */
  StackId?: string;
  ResourceType?: string;
  ResourceStatus?: string;
  ResourceStatusReason?: string;
}

/** What `readDashboardStack` sends through. Tests inject a stub; `liveStackSend` is the real one. */
export type StackSend = (command: DescribeStacksCommand | DescribeStackEventsCommand) => Promise<unknown>;

/** The most of a reason the page is ever handed: AWS text is not ours to render unbounded. */
export const FAILURE_REASON_MAX = 1_000;

/** A stack, as a resource: the dashboard stack's own events and its nested stack's (`AgentsStack`) carry this type. */
const STACK_TYPE = "AWS::CloudFormation::Stack";

/**
 * The cascade AWS writes onto every resource it cut short when another one failed ("Resource update
 * cancelled", and "Resource creation cancelled" for one the update was still creating). These are
 * always newer than the failure that caused them, so they cannot be the first failure; the filter
 * is a safety net for the day an ordering assumption fails, and it keeps a cascade from ever being
 * shown to the admin as the reason.
 */
const CANCELLED = /^resource (?:update|creation) cancelled\.?$/i;

/**
 * A reason as the admin may read it: control and format characters (newlines, escape sequences, the
 * bidirectional overrides) become spaces, runs of whitespace collapse, and the result is cut to
 * FAILURE_REASON_MAX characters (code points, so a character is never cut in half). Null when
 * nothing readable is left.
 */
function cleanReason(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const text = raw.replace(/[\p{Cc}\p{Cf}]/gu, " ").replace(/\s+/g, " ").trim();
  if (text === "") return null;
  const capped = Array.from(text).slice(0, FAILURE_REASON_MAX).join("").trim();
  return capped === "" ? null : capped;
}

/**
 * The reason the latest update failed first: events arrive newest first, so this scans back to the
 * stack's own most recent UPDATE_IN_PROGRESS (an older update's failures are not this update's) and
 * returns the OLDEST `*_FAILED` reason after it that is not a cancellation cascade. The oldest is the
 * cause: everything newer is AWS cancelling the rest and rolling back. `Prepare`'s refusals ("...
 * Nothing was changed.") land here as the custom resource's UPDATE_FAILED reason.
 *
 * One page of events can end before the update's start (a long rollback writes many events). With no
 * start event in sight the whole page belongs to the latest update, so the oldest failure the page
 * shows is returned: the best answer the page can give, and the cause when it is the only failure.
 */
export function firstFailureReason(events: readonly StackEventLike[]): string | null {
  const picked = firstFailure(events);
  return picked === null ? null : picked.reason;
}

/** The stack's OWN event: its physical id is its stack id. A nested stack's event names the nested stack. */
function isOwnStackEvent(event: StackEventLike): boolean {
  return (
    event.ResourceType === STACK_TYPE && !!event.PhysicalResourceId && event.PhysicalResourceId === event.StackId
  );
}

function firstFailure(events: readonly StackEventLike[]): { event: StackEventLike; reason: string } | null {
  let first: { event: StackEventLike; reason: string } | null = null;
  for (const event of events) {
    // Only the stack's own start ends the update: the nested stack logs an UPDATE_IN_PROGRESS of its own
    // in this log, newer than the failure inside it, and stopping there would lose the cause.
    if (isOwnStackEvent(event) && event.ResourceStatus === "UPDATE_IN_PROGRESS") break;
    if (!event.ResourceStatus?.endsWith("_FAILED")) continue;
    const reason = cleanReason(event.ResourceStatusReason);
    if (reason === null || CANCELLED.test(reason)) continue;
    // Newest first, so each hit is older than the last: the final one is the first failure.
    first = { event, reason };
  }
  return first;
}

/**
 * The nested stack the first failure was in: the physical id of the event `firstFailureReason` picked,
 * when that event is a stack other than this one (the dashboard stack's `AgentsStack`). Null for a
 * failure in the stack itself, with no failure, or for a nested event that names no stack.
 */
export function failedNestedStackId(events: readonly StackEventLike[]): string | null {
  const picked = firstFailure(events);
  if (picked === null) return null;
  const { event } = picked;
  if (event.ResourceType !== STACK_TYPE || isOwnStackEvent(event)) return null;
  // CloudFormation reports "" for a stack that was never created: no id, so no link.
  return event.PhysicalResourceId || null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function text(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

/** The stack's status out of a DescribeStacks answer, or null when it does not carry one. */
function statusOf(answer: unknown): string | null {
  if (!isRecord(answer) || !Array.isArray(answer.Stacks)) return null;
  const stack: unknown = answer.Stacks[0];
  const status = isRecord(stack) ? text(stack.StackStatus) : undefined;
  return status === undefined || status === "" ? null : status;
}

/** The events out of a DescribeStackEvents answer, each reduced to the fields read; null when malformed. */
function eventsOf(answer: unknown): StackEventLike[] | null {
  if (!isRecord(answer) || !Array.isArray(answer.StackEvents)) return null;
  return answer.StackEvents.filter(isRecord).map((e) => ({
    LogicalResourceId: text(e.LogicalResourceId),
    PhysicalResourceId: text(e.PhysicalResourceId),
    StackId: text(e.StackId),
    ResourceType: text(e.ResourceType),
    ResourceStatus: text(e.ResourceStatus),
    ResourceStatusReason: text(e.ResourceStatusReason),
  }));
}

/**
 * Why the rolled-back update failed, from ONE page of the stack's events (up to 100, enough for a
 * reason that sits near the start of the failure). The status is already known here, so an events
 * read that fails or answers oddly costs the reason and nothing else: `null`, and the page says
 * "The last update didn't finish." without one.
 */
async function rolledBack(stackId: string, send: StackSend): Promise<DashboardStackState> {
  try {
    const events = eventsOf(await send(new DescribeStackEventsCommand({ StackName: stackId })));
    return {
      status: "rolled-back",
      reason: events === null ? null : firstFailureReason(events),
      nestedStackId: events === null ? null : failedNestedStackId(events),
    };
  } catch {
    return { status: "rolled-back", reason: null, nestedStackId: null };
  }
}

/**
 * The dashboard stack's state, from `DescribeStacks` on its own stack id:
 *
 * - `UPDATE_COMPLETE_CLEANUP_IN_PROGRESS` is `stable`: the new code has already taken over, and what
 *   is left is AWS deleting the old resources.
 * - any other `*_IN_PROGRESS` is `in-progress` (an update, a rollback, a create, a delete).
 * - `UPDATE_ROLLBACK_COMPLETE` is `rolled-back`, and so is `UPDATE_ROLLBACK_COMPLETE_CLEANUP_IN_PROGRESS`,
 *   the tail of the same rollback: the old code is running again and AWS is only deleting what the
 *   failed update created, so the failure is already the news. Calling the tail in progress would hide
 *   the reason for as long as that cleanup takes. Both carry the first failure's reason.
 * - `UPDATE_ROLLBACK_FAILED` is `rollback-failed`: the stack is stuck until the admin continues it.
 * - anything else is `stable`.
 * - a blank stack id, a failed read or an answer without a status is `unknown`. A blank id is refused
 *   before the call, because DescribeStacks with no name lists every stack.
 */
export async function readDashboardStack(stackId: string, send: StackSend): Promise<DashboardStackState> {
  const id = stackId.trim();
  if (id === "") return { status: "unknown" };

  let status: string | null;
  try {
    status = statusOf(await send(new DescribeStacksCommand({ StackName: id })));
  } catch {
    return { status: "unknown" };
  }
  if (status === null) return { status: "unknown" };

  if (status === "UPDATE_COMPLETE_CLEANUP_IN_PROGRESS") return { status: "stable" };
  if (status === "UPDATE_ROLLBACK_FAILED") return { status: "rollback-failed" };
  if (status === "UPDATE_ROLLBACK_COMPLETE" || status === "UPDATE_ROLLBACK_COMPLETE_CLEANUP_IN_PROGRESS") {
    return rolledBack(id, send);
  }
  if (status.endsWith("_IN_PROGRESS")) return { status: "in-progress" };
  return { status: "stable" };
}

let client: CloudFormationClient | null = null;

/**
 * The real send: one CloudFormation client for the life of the process, in the install's own region
 * (the stack is the one this function runs in), bounded like every other AWS client here by the
 * request and connection timeouts of `lib/aws/client.ts` (#183). The SDK's own retry policy sits on
 * top (default `maxAttempts` 3), as it does for those clients, so a transient timeout is retried
 * rather than surfaced. The SDK's default is NO timeout, which would let a quiet socket hold a page.
 */
export function liveStackSend(): StackSend {
  const cloudformation = (client ??= new CloudFormationClient({
    region: config.region,
    requestHandler: {
      requestTimeout: AWS_REQUEST_TIMEOUT_MS,
      connectionTimeout: AWS_CONNECTION_TIMEOUT_MS,
    },
  }));
  // `send` is overloaded per command, so each branch narrows the union to one of them.
  return (command) =>
    command instanceof DescribeStacksCommand ? cloudformation.send(command) : cloudformation.send(command);
}
