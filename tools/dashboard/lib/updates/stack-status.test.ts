// SPDX-License-Identifier: Apache-2.0
import { beforeEach, describe, expect, it, vi } from "vitest";
import { DescribeStackEventsCommand, DescribeStacksCommand } from "@aws-sdk/client-cloudformation";
import { AWS_CONNECTION_TIMEOUT_MS, AWS_REQUEST_TIMEOUT_MS } from "@/lib/aws/client";

// The client is replaced by a recorder so the test can read the config liveStackSend builds it with,
// and so no socket is ever opened. The commands stay real: readDashboardStack's tests assert on them.
const built = vi.hoisted(() => ({ configs: [] as unknown[], sent: [] as unknown[] }));
vi.mock("@aws-sdk/client-cloudformation", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@aws-sdk/client-cloudformation")>();
  class RecordingClient {
    constructor(config: unknown) {
      built.configs.push(config);
    }
    async send(command: unknown) {
      built.sent.push(command);
      return { Stacks: [{ StackStatus: "UPDATE_COMPLETE" }] };
    }
  }
  return { ...actual, CloudFormationClient: RecordingClient };
});

import { failedNestedStackId, firstFailureReason, liveStackSend, readDashboardStack } from "./stack-status";

const STACK_ID = "arn:aws:cloudformation:us-east-1:111122223333:stack/opsybots-dashboard/6f0a1c20-0000-0000-0000-000000000000";
const STACK_TYPE = "AWS::CloudFormation::Stack";

const PREPARE_REASON =
  "The template's version v0.41.0 is older than the running v0.42.0, because the database has been migrated forward. Nothing was changed.";

const NESTED_ID = "arn:aws:cloudformation:us-east-1:111122223333:stack/opsybots-dashboard-AgentsStack-ABC123/9a8b7c6d-0000-0000-0000-000000000000";

interface Event {
  LogicalResourceId?: string;
  PhysicalResourceId?: string;
  StackId?: string;
  ResourceType?: string;
  ResourceStatus?: string;
  ResourceStatusReason?: string;
}

function event(logical: string, type: string, status: string, reason?: string): Event {
  return {
    LogicalResourceId: logical,
    ResourceType: type,
    ResourceStatus: status,
    ...(reason === undefined ? {} : { ResourceStatusReason: reason }),
  };
}

/** The stack's OWN event: its physical id is its stack id. */
const stackUpdateStarted = (): Event => ({
  ...event("opsybots-dashboard", STACK_TYPE, "UPDATE_IN_PROGRESS", "User Initiated"),
  PhysicalResourceId: STACK_ID,
  StackId: STACK_ID,
});
/** An event of the nested stack resource, as the PARENT's event log records it. */
const nested = (status: string, reason?: string): Event => ({
  ...event("AgentsStack", STACK_TYPE, status, reason),
  PhysicalResourceId: NESTED_ID,
  StackId: STACK_ID,
});
const cancelled = (logical: string) =>
  event(logical, "AWS::Lambda::Function", "UPDATE_FAILED", "Resource update cancelled");
const prepareRefusal = (reason = PREPARE_REASON) => event("Prepare", "Custom::OpsybotsPrepare", "UPDATE_FAILED", reason);

/**
 * One failed update as DescribeStackEvents returns it, newest first: the rollback finishing, the
 * rollback starting, the resources that were cut off by the failure, the failure itself, the work that
 * came before it, and the user starting the update.
 */
function failedUpdate(reason = PREPARE_REASON): Event[] {
  return [
    event("opsybots-dashboard", STACK_TYPE, "UPDATE_ROLLBACK_COMPLETE"),
    event("opsybots-dashboard", STACK_TYPE, "UPDATE_ROLLBACK_COMPLETE_CLEANUP_IN_PROGRESS"),
    event("opsybots-dashboard", STACK_TYPE, "UPDATE_ROLLBACK_IN_PROGRESS", "The following resource(s) failed to update: [Prepare]."),
    cancelled("JobsFunction"),
    cancelled("WebFunction"),
    prepareRefusal(reason),
    event("Prepare", "Custom::OpsybotsPrepare", "UPDATE_IN_PROGRESS"),
    event("InstallFunction", "AWS::Lambda::Function", "UPDATE_COMPLETE"),
    stackUpdateStarted(),
  ];
}

describe("firstFailureReason", () => {
  it("returns Prepare's refusal from behind the later 'Resource update cancelled' cascade", () => {
    expect(firstFailureReason(failedUpdate())).toBe(PREPARE_REASON);
  });

  it("returns the OLDEST failure of the update, not the newest", () => {
    const events: Event[] = [
      event("WebFunction", "AWS::Lambda::Function", "UPDATE_FAILED", "A later, real failure."),
      prepareRefusal("The first thing that went wrong. Nothing was changed."),
      stackUpdateStarted(),
    ];
    expect(firstFailureReason(events)).toBe("The first thing that went wrong. Nothing was changed.");
  });

  it("ignores everything from an older update, even a failure with a real reason", () => {
    const events: Event[] = [
      ...failedUpdate("This update's refusal. Nothing was changed."),
      // The previous update, which also failed and was rolled back.
      event("opsybots-dashboard", STACK_TYPE, "UPDATE_ROLLBACK_COMPLETE"),
      prepareRefusal("An older update's refusal. Nothing was changed."),
      stackUpdateStarted(),
    ];
    expect(firstFailureReason(events)).toBe("This update's refusal. Nothing was changed.");
  });

  it("returns null for an older failure when the latest update has none", () => {
    const events: Event[] = [
      event("opsybots-dashboard", STACK_TYPE, "UPDATE_COMPLETE"),
      event("Prepare", "Custom::OpsybotsPrepare", "UPDATE_COMPLETE"),
      stackUpdateStarted(),
      prepareRefusal("An older update's refusal. Nothing was changed."),
    ];
    expect(firstFailureReason(events)).toBeNull();
  });

  it("does not treat a resource's own UPDATE_IN_PROGRESS as the start of the update", () => {
    // Prepare is the failure; the cascade above it contains resources' UPDATE_IN_PROGRESS events (a
    // rollback replays them). Only the stack's own event is the boundary.
    const events: Event[] = [
      event("WebFunction", "AWS::Lambda::Function", "UPDATE_IN_PROGRESS"),
      cancelled("JobsFunction"),
      prepareRefusal(),
      stackUpdateStarted(),
    ];
    expect(firstFailureReason(events)).toBe(PREPARE_REASON);
  });

  it("returns null when nothing failed with a reason", () => {
    expect(
      firstFailureReason([
        event("opsybots-dashboard", STACK_TYPE, "UPDATE_COMPLETE"),
        event("Prepare", "Custom::OpsybotsPrepare", "UPDATE_COMPLETE"),
        stackUpdateStarted(),
      ]),
    ).toBeNull();
    expect(firstFailureReason([])).toBeNull();
  });

  it("returns null when every failure is only a cancellation", () => {
    expect(firstFailureReason([cancelled("WebFunction"), cancelled("JobsFunction"), stackUpdateStarted()])).toBeNull();
  });

  it("does not let a cancelled creation hide the failure either", () => {
    const events: Event[] = [
      event("NewQueue", "AWS::SQS::Queue", "CREATE_FAILED", "Resource creation cancelled"),
      prepareRefusal(),
      stackUpdateStarted(),
    ];
    expect(firstFailureReason(events)).toBe(PREPARE_REASON);
  });

  it("skips a failed event that carries no reason", () => {
    const events: Event[] = [
      prepareRefusal(),
      event("WebFunction", "AWS::Lambda::Function", "UPDATE_FAILED"),
      stackUpdateStarted(),
    ];
    // The reasonless one is the oldest failure but says nothing, so the reader is shown the next one.
    expect(firstFailureReason(events)).toBe(PREPARE_REASON);
    expect(firstFailureReason([event("A", "AWS::Lambda::Function", "UPDATE_FAILED", "   "), stackUpdateStarted()])).toBeNull();
  });

  it("reads a page that never reaches the update's start as one whole update", () => {
    // More than a page of events in one update: the stack's UPDATE_IN_PROGRESS is on the next page.
    // The oldest failure the page does show is the best answer it can give.
    const events: Event[] = [
      cancelled("WebFunction"),
      event("WebFunction", "AWS::Lambda::Function", "UPDATE_FAILED", "The deepest failure on this page."),
      event("JobsFunction", "AWS::Lambda::Function", "UPDATE_COMPLETE"),
    ];
    expect(firstFailureReason(events)).toBe("The deepest failure on this page.");
  });

  it("matches only the failure statuses, not a status that merely contains the word", () => {
    const events: Event[] = [
      event("A", "AWS::Lambda::Function", "UPDATE_COMPLETE", "FAILED earlier but fine now"),
      event("B", "AWS::Lambda::Function", "UPDATE_ROLLBACK_IN_PROGRESS", "The following resource(s) failed to update: [B]."),
      event("C", "AWS::Lambda::Function", "DELETE_FAILED", "Cleanup of the old function failed."),
      stackUpdateStarted(),
    ];
    expect(firstFailureReason(events)).toBe("Cleanup of the old function failed.");
  });

  it("strips control characters from the reason", () => {
    const reason = "Line one.\nLine\ttwo.\u0000\u001b[31m red \u0007 bell\u200b\u202e done.";
    const out = firstFailureReason([prepareRefusal(reason), stackUpdateStarted()]);
    expect(out).not.toMatch(/[\u0000-\u001f\u007f-\u009f\u200b\u202e]/);
    expect(out).toBe("Line one. Line two. [31m red bell done.");
  });

  it("caps the reason at 1,000 characters", () => {
    const out = firstFailureReason([prepareRefusal("x".repeat(5_000)), stackUpdateStarted()]);
    expect(out).toHaveLength(1_000);
    expect(firstFailureReason([prepareRefusal("y".repeat(1_000)), stackUpdateStarted()])).toHaveLength(1_000);
  });

  it("never cuts a character in half when it caps", () => {
    // An astral character is two UTF-16 units; a cap by units could leave half of one at the end.
    const out = firstFailureReason([prepareRefusal("\u{1F600}".repeat(1_200)), stackUpdateStarted()]);
    expect(Array.from(out ?? "")).toHaveLength(1_000);
    expect(out).toBe("\u{1F600}".repeat(1_000));
  });
});

describe("a failure inside the nested agents stack", () => {
  const EMBEDDED = "Embedded stack arn:aws:cloudformation:us-east-1:111122223333:stack/x/y was not successfully updated. Currently in UPDATE_ROLLBACK_COMPLETE with reason: The following resource(s) failed to update: [CostWatchdogFunction].";
  /** Newest first, as the parent's log reads it. */
  const nestedFailure = (): Event[] => [
    event("opsybots-dashboard", STACK_TYPE, "UPDATE_ROLLBACK_IN_PROGRESS", "The following resource(s) failed to update: [AgentsStack]."),
    nested("UPDATE_IN_PROGRESS"),
    nested("UPDATE_FAILED", EMBEDDED),
    stackUpdateStarted(),
  ];

  it("skips the nested stack's own progress events", () => {
    expect(firstFailureReason(nestedFailure())).toBe(EMBEDDED);
    expect(failedNestedStackId(nestedFailure())).toBe(NESTED_ID);
  });

  it("a failure in the parent itself has no nested id", () => {
    expect(failedNestedStackId(failedUpdate())).toBeNull();
    expect(failedNestedStackId([])).toBeNull();
    // A nested event with no physical id cannot be linked.
    expect(failedNestedStackId([{ ...nested("UPDATE_FAILED", EMBEDDED), PhysicalResourceId: undefined }, stackUpdateStarted()])).toBeNull();
  });

  it("has no nested id when CloudFormation reports an empty physical id (the stack was never created)", async () => {
    const never = [{ ...nested("CREATE_FAILED", EMBEDDED), PhysicalResourceId: "" }, stackUpdateStarted()];
    expect(failedNestedStackId(never)).toBeNull();
    // Through the raw answer too: an empty id is kept as "" by the reader, and must not become a link.
    const send = vi.fn(async (cmd: DescribeStacksCommand | DescribeStackEventsCommand): Promise<unknown> =>
      cmd instanceof DescribeStacksCommand
        ? { Stacks: [{ StackStatus: "UPDATE_ROLLBACK_COMPLETE" }] }
        : { StackEvents: never },
    );
    expect(await readDashboardStack(STACK_ID, send)).toEqual({ status: "rolled-back", reason: EMBEDDED, nestedStackId: null });
  });

  it("reads the nested failure through readDashboardStack", async () => {
    // The raw answer, so eventsOf must copy PhysicalResourceId and StackId or the stop at the nested
    // stack's UPDATE_IN_PROGRESS (undefined === undefined) would come back.
    const send = vi.fn(async (cmd: DescribeStacksCommand | DescribeStackEventsCommand): Promise<unknown> =>
      cmd instanceof DescribeStacksCommand
        ? { Stacks: [{ StackStatus: "UPDATE_ROLLBACK_COMPLETE" }] }
        : { StackEvents: nestedFailure() },
    );
    expect(await readDashboardStack(STACK_ID, send)).toEqual({ status: "rolled-back", reason: EMBEDDED, nestedStackId: NESTED_ID });
  });
});

describe("readDashboardStack", () => {
  /** A send that answers DescribeStacks with `status` and DescribeStackEvents with `events`. */
  function sendFor(status: string | undefined, events: Event[] = failedUpdate()) {
    return vi.fn(async (cmd: DescribeStacksCommand | DescribeStackEventsCommand): Promise<unknown> => {
      if (cmd instanceof DescribeStacksCommand) return { Stacks: status === undefined ? [] : [{ StackStatus: status }] };
      return { StackEvents: events };
    });
  }

  it.each([
    "CREATE_IN_PROGRESS",
    "UPDATE_IN_PROGRESS",
    "UPDATE_ROLLBACK_IN_PROGRESS",
    "ROLLBACK_IN_PROGRESS",
    "DELETE_IN_PROGRESS",
    "REVIEW_IN_PROGRESS",
    "IMPORT_IN_PROGRESS",
    "IMPORT_ROLLBACK_IN_PROGRESS",
  ])("%s is in progress, and reads no events", async (status) => {
    const send = sendFor(status);
    expect(await readDashboardStack(STACK_ID, send)).toEqual({ status: "in-progress" });
    expect(send).toHaveBeenCalledTimes(1);
  });

  it("UPDATE_COMPLETE_CLEANUP_IN_PROGRESS is stable: the new code has already taken over", async () => {
    const send = sendFor("UPDATE_COMPLETE_CLEANUP_IN_PROGRESS");
    expect(await readDashboardStack(STACK_ID, send)).toEqual({ status: "stable" });
    expect(send).toHaveBeenCalledTimes(1);
  });

  it.each(["CREATE_COMPLETE", "UPDATE_COMPLETE", "IMPORT_COMPLETE"])("%s is stable", async (status) => {
    expect(await readDashboardStack(STACK_ID, sendFor(status))).toEqual({ status: "stable" });
  });

  it("UPDATE_ROLLBACK_COMPLETE is rolled back, with the first failure's reason", async () => {
    const send = sendFor("UPDATE_ROLLBACK_COMPLETE");
    expect(await readDashboardStack(STACK_ID, send)).toEqual({ status: "rolled-back", reason: PREPARE_REASON, nestedStackId: null });

    // Exactly one page of events, for this stack, by id.
    expect(send).toHaveBeenCalledTimes(2);
    const [stacks, events] = send.mock.calls.map(([cmd]) => cmd);
    expect(stacks).toBeInstanceOf(DescribeStacksCommand);
    expect((stacks as DescribeStacksCommand).input).toEqual({ StackName: STACK_ID });
    expect(events).toBeInstanceOf(DescribeStackEventsCommand);
    expect((events as DescribeStackEventsCommand).input).toEqual({ StackName: STACK_ID });
  });

  it("UPDATE_ROLLBACK_COMPLETE_CLEANUP_IN_PROGRESS is rolled back too: it is only the tail of the rollback", async () => {
    // The old code is already running again; what is left is AWS deleting the new resources the update
    // made. Calling it in progress would hide the failure from the reader for that whole tail.
    const send = sendFor("UPDATE_ROLLBACK_COMPLETE_CLEANUP_IN_PROGRESS");
    expect(await readDashboardStack(STACK_ID, send)).toEqual({ status: "rolled-back", reason: PREPARE_REASON, nestedStackId: null });
  });

  it("rolled back with no reason when the events hold none", async () => {
    const send = sendFor("UPDATE_ROLLBACK_COMPLETE", [stackUpdateStarted()]);
    expect(await readDashboardStack(STACK_ID, send)).toEqual({ status: "rolled-back", reason: null, nestedStackId: null });
  });

  it("rolled back with no reason when the events cannot be read: the status is still known", async () => {
    const send = vi.fn(async (cmd: DescribeStacksCommand | DescribeStackEventsCommand): Promise<unknown> => {
      if (cmd instanceof DescribeStacksCommand) return { Stacks: [{ StackStatus: "UPDATE_ROLLBACK_COMPLETE" }] };
      throw new Error("AccessDenied");
    });
    expect(await readDashboardStack(STACK_ID, send)).toEqual({ status: "rolled-back", reason: null, nestedStackId: null });
  });

  it("rolled back with no reason when the events answer is not the shape it should be", async () => {
    const send = vi.fn(async (cmd: DescribeStacksCommand | DescribeStackEventsCommand): Promise<unknown> =>
      cmd instanceof DescribeStacksCommand ? { Stacks: [{ StackStatus: "UPDATE_ROLLBACK_COMPLETE" }] } : { StackEvents: "nope" },
    );
    expect(await readDashboardStack(STACK_ID, send)).toEqual({ status: "rolled-back", reason: null, nestedStackId: null });
  });

  it("UPDATE_ROLLBACK_FAILED is rollback-failed, and reads no events", async () => {
    const send = sendFor("UPDATE_ROLLBACK_FAILED");
    expect(await readDashboardStack(STACK_ID, send)).toEqual({ status: "rollback-failed" });
    expect(send).toHaveBeenCalledTimes(1);
  });

  it("any other status is stable", async () => {
    expect(await readDashboardStack(STACK_ID, sendFor("SOME_FUTURE_STATUS"))).toEqual({ status: "stable" });
  });

  it("is unknown when the status read throws", async () => {
    const send = vi.fn(async () => {
      throw new Error("ThrottlingException");
    });
    expect(await readDashboardStack(STACK_ID, send)).toEqual({ status: "unknown" });
  });

  it("is unknown when the answer carries no status", async () => {
    expect(await readDashboardStack(STACK_ID, sendFor(undefined))).toEqual({ status: "unknown" });
    expect(await readDashboardStack(STACK_ID, async () => ({}))).toEqual({ status: "unknown" });
    expect(await readDashboardStack(STACK_ID, async () => ({ Stacks: [{ StackStatus: 7 }] }))).toEqual({ status: "unknown" });
    expect(await readDashboardStack(STACK_ID, async () => null)).toEqual({ status: "unknown" });
  });

  it("is unknown for a blank stack id, and does not ask: DescribeStacks with no name lists every stack", async () => {
    for (const id of ["", "   "]) {
      const send = sendFor("UPDATE_COMPLETE");
      expect(await readDashboardStack(id, send)).toEqual({ status: "unknown" });
      expect(send).not.toHaveBeenCalled();
    }
  });
});

describe("liveStackSend", () => {
  // The client is built once per process and the tests may run in any order, so nothing here clears
  // `built.configs`: each test reads what has been built so far, or counts around its own calls.
  beforeEach(() => {
    built.sent.length = 0;
  });

  it("builds its client with the house timeouts", () => {
    liveStackSend();
    expect(built.configs.length).toBeGreaterThan(0);
    for (const config of built.configs as { requestHandler?: { requestTimeout?: number; connectionTimeout?: number } }[]) {
      expect(config.requestHandler?.requestTimeout).toBe(AWS_REQUEST_TIMEOUT_MS);
      expect(config.requestHandler?.connectionTimeout).toBe(AWS_CONNECTION_TIMEOUT_MS);
    }
  });

  it("sends the command it is given through that client, and reuses the client", async () => {
    const send = liveStackSend();
    const clientsBuilt = built.configs.length;
    const command = new DescribeStacksCommand({ StackName: STACK_ID });
    expect(await send(command)).toEqual({ Stacks: [{ StackStatus: "UPDATE_COMPLETE" }] });
    expect(built.sent).toEqual([command]);

    liveStackSend();
    liveStackSend();
    expect(built.configs.length).toBe(clientsBuilt);
  });

  it("reads through readDashboardStack end to end", async () => {
    expect(await readDashboardStack(STACK_ID, liveStackSend())).toEqual({ status: "stable" });
  });
});
