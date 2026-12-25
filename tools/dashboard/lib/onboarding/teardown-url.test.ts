// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { buildTeardownConsoleUrl, buildDeleteStackCli, teardownOutcome } from "./teardown-url";

describe("buildTeardownConsoleUrl", () => {
  it("deep-links to the stacks list filtered to the stack in the right region", () => {
    expect(buildTeardownConsoleUrl("us-west-2", "opsybots-onboarding")).toBe(
      "https://us-west-2.console.aws.amazon.com/cloudformation/home?region=us-west-2#/stacks?filteringText=opsybots-onboarding",
    );
  });
});

describe("buildDeleteStackCli", () => {
  it("builds the delete-stack command", () => {
    expect(buildDeleteStackCli("eu-west-1", "opsybots-onboarding")).toBe(
      "aws cloudformation delete-stack --stack-name opsybots-onboarding --region eu-west-1",
    );
  });
});

describe("teardownOutcome", () => {
  it("treats an unassumable role as torn down; anything else as still present", () => {
    expect(teardownOutcome("awaiting_stack")).toBe("torn_down");
    expect(teardownOutcome("scanning")).toBe("still_present");
    // The role answered, so the stack is still there; its bucket just lives in another Region.
    expect(teardownOutcome("wrong_region")).toBe("still_present");
    expect(teardownOutcome("active")).toBe("still_present");
  });
});
