// SPDX-License-Identifier: Apache-2.0
import { beforeEach, describe, expect, it, vi } from "vitest";
import { CloudFormationClient } from "@aws-sdk/client-cloudformation";
import type { CfnEvent, CfnOutcome, LambdaContext } from "../lib/install/cfn";
import { RESOURCE_TYPES, handler } from "./lambda-install";

// Its own file because it replaces three modules wholesale, which the dispatch tests in
// lambda-install.test.ts do not want.
const mocks = vi.hoisted(() => ({
  runPrepare: vi.fn(),
  runInstall: vi.fn(),
  serve: vi.fn(),
}));

vi.mock("../lib/install/prepare", () => ({ runPrepare: mocks.runPrepare }));
vi.mock("../lib/install/finish", () => ({ runInstall: mocks.runInstall }));
vi.mock("../lib/install/cfn", async () => ({
  ...(await vi.importActual<typeof import("../lib/install/cfn")>("../lib/install/cfn")),
  serve: mocks.serve,
}));

const CONTEXT: LambdaContext = { logStreamName: "stream", getRemainingTimeInMillis: () => 900_000 };
const SUCCESS_OUTCOME: CfnOutcome = { status: "SUCCESS" };

function event(resourceType: string): CfnEvent {
  return {
    RequestType: "Update",
    ResponseURL: "https://example.invalid/r",
    StackId: "arn:aws:cloudformation:us-east-1:111122223333:stack/opsybots-dashboard/abc",
    RequestId: "r",
    ResourceType: resourceType,
    LogicalResourceId: "X",
    ResourceProperties: { ServiceToken: "arn:x" },
  };
}

/** What DescribeStacks answers for this stack. */
function stackIs(StackStatus: string, AdminEmail = "admin@acme.example") {
  return vi
    .spyOn(CloudFormationClient.prototype, "send")
    .mockImplementation(async () => ({
      Stacks: [
        {
          StackStatus,
          Parameters: [
            { ParameterKey: "AdminEmail", ParameterValue: AdminEmail },
            { ParameterKey: "ScanThisAccount", ParameterValue: "no" },
          ],
        },
      ],
    }));
}

/** The signal serve would hand the work, owned by the test so the chain can be checked by identity. */
let signal: AbortSignal;

beforeEach(() => {
  signal = new AbortController().signal;
  stackIs("UPDATE_IN_PROGRESS");
  mocks.runPrepare.mockReset();
  mocks.runInstall.mockReset();
  mocks.serve.mockReset();
  mocks.runPrepare.mockResolvedValue(SUCCESS_OUTCOME);
  mocks.runInstall.mockResolvedValue(SUCCESS_OUTCOME);
  mocks.serve.mockImplementation(
    async (_event: CfnEvent, _context: LambdaContext, _physicalId: string, work: (s: AbortSignal) => Promise<CfnOutcome>) =>
      work(signal),
  );
});

describe("the abort signal's whole path: serve -> handler -> dispatch -> liveSteps -> the step", () => {
  it("hands the signal serve owns to runPrepare", async () => {
    const e = event(RESOURCE_TYPES.prepare);
    await handler(e, CONTEXT);
    expect(mocks.runPrepare).toHaveBeenCalledTimes(1);
    const [calledEvent, deps, calledSignal] = mocks.runPrepare.mock.calls[0]!;
    expect(calledEvent).toBe(e);
    expect(deps).toBeDefined();
    // By identity: the step must get the very signal serve handed over, not an equivalent one.
    expect(calledSignal).toBe(signal);
    expect(mocks.runInstall).not.toHaveBeenCalled();
  });

  it("hands the signal serve owns to runInstall", async () => {
    const e = event(RESOURCE_TYPES.install);
    e.ResourceProperties.AdminEmail = "admin@acme.example";
    await handler(e, CONTEXT);
    expect(mocks.runInstall).toHaveBeenCalledTimes(1);
    const [calledEvent, deps, calledSignal] = mocks.runInstall.mock.calls[0]!;
    expect(calledEvent).toBe(e);
    expect(deps).toBeDefined();
    expect(calledSignal).toBe(signal);
    expect(mocks.runPrepare).not.toHaveBeenCalled();
  });
});

// Spec 6.1 lists the constant physical id under the handler: the third argument serve is given.
describe("the physical id handler hands serve", () => {
  it("answers a Prepare event with the constant physical id opsybots-prepare", async () => {
    await handler(event(RESOURCE_TYPES.prepare), CONTEXT);
    expect(mocks.serve).toHaveBeenCalledTimes(1);
    expect(mocks.serve.mock.calls[0]![2]).toBe("opsybots-prepare");
  });

  it("answers an Install event with the constant physical id opsybots-install", async () => {
    await handler(event(RESOURCE_TYPES.install), CONTEXT);
    expect(mocks.serve).toHaveBeenCalledTimes(1);
    expect(mocks.serve.mock.calls[0]![2]).toBe("opsybots-install");
  });
});

// Anyone in the account who may invoke Lambda functions can send this one an event (lib/install/caller.ts).
describe("a request made by hand", () => {
  it("adds no admin while the stack is not being changed", async () => {
    stackIs("UPDATE_COMPLETE");
    const forged = event(RESOURCE_TYPES.install);
    forged.RequestType = "Create";
    forged.ResourceProperties = { ServiceToken: "arn:x", AdminEmail: "someone@else.example" };
    await handler(forged, CONTEXT);
    expect(await mocks.serve.mock.results[0]!.value).toMatchObject({ status: "FAILED" });
    expect(mocks.runInstall).not.toHaveBeenCalled();
  });

  it("adds no admin the stack does not name, even while the stack is updating", async () => {
    const forged = event(RESOURCE_TYPES.install);
    forged.ResourceProperties = { ServiceToken: "arn:x", AdminEmail: "someone@else.example" };
    await handler(forged, CONTEXT);
    expect(await mocks.serve.mock.results[0]!.value).toMatchObject({ status: "FAILED" });
    expect(mocks.runInstall).not.toHaveBeenCalled();
  });

  it("empties no assets while the stack is not being deleted", async () => {
    stackIs("UPDATE_COMPLETE");
    const forged = event(RESOURCE_TYPES.prepare);
    forged.RequestType = "Delete";
    await handler(forged, CONTEXT);
    expect(await mocks.serve.mock.results[0]!.value).toEqual({ status: "SUCCESS" });
    expect(mocks.runPrepare).not.toHaveBeenCalled();
  });

  it("asks CloudFormation about the stack once per request, by its own id", async () => {
    const send = stackIs("UPDATE_IN_PROGRESS");
    send.mockClear();
    mocks.runPrepare.mockImplementation(async (_e: CfnEvent, deps: { isRollingBack(): Promise<boolean> }) => {
      expect(await deps.isRollingBack()).toBe(false);
      return SUCCESS_OUTCOME;
    });
    const e = event(RESOURCE_TYPES.prepare);
    await handler(e, CONTEXT);
    expect(send).toHaveBeenCalledTimes(1);
    expect((send.mock.calls[0]![0] as { input: unknown }).input).toEqual({ StackName: e.StackId });
  });
});
