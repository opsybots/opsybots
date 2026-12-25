// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { OnboardingInput } from "./input";

const valid = {
  accountId: "111122223333",
  label: "Prod",
  launchRegion: "us-east-1",
  scanRegions: "us-east-1,us-west-2",
  resourcePrefix: "opsybots",
  agents: ["cost-watchdog"],
};

describe("OnboardingInput", () => {
  it("accepts valid input and defaults orgContext", () => {
    const r = OnboardingInput.parse(valid);
    expect(r.orgContext).toBe("an organization running on AWS");
  });

  it("rejects a non-12-digit account id", () => {
    expect(OnboardingInput.safeParse({ ...valid, accountId: "123" }).success).toBe(false);
  });

  it("rejects an unsupported launch region", () => {
    expect(OnboardingInput.safeParse({ ...valid, launchRegion: "ap-south-1" }).success).toBe(
      false,
    );
  });

  it("rejects an empty agent list", () => {
    expect(OnboardingInput.safeParse({ ...valid, agents: [] }).success).toBe(false);
  });

  it("rejects a bad resource prefix", () => {
    expect(OnboardingInput.safeParse({ ...valid, resourcePrefix: "Bad_Prefix" }).success).toBe(
      false,
    );
  });
});
