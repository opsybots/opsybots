// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import {
  isStackManaged,
  STACK_MANAGED_NOTE,
  STACK_MANAGED_REFUSAL,
  STACK_MANAGED_CONNECT_REFUSAL,
} from "./stack-managed";

describe("isStackManaged", () => {
  it("is true for a stack ARN", () => {
    expect(isStackManaged({ managedByStack: "arn:aws:cloudformation:us-east-1:111122223333:stack/d/1" })).toBe(true);
  });
  it("is false for null, undefined, an absent field and an empty string", () => {
    expect(isStackManaged({ managedByStack: null })).toBe(false);
    expect(isStackManaged({ managedByStack: undefined })).toBe(false);
    expect(isStackManaged({})).toBe(false);
    expect(isStackManaged({ managedByStack: "" })).toBe(false);
  });
});

describe("the copy", () => {
  it("is pinned word for word and has no long dashes", () => {
    expect(STACK_MANAGED_NOTE).toBe(
      "This account's agents are part of your dashboard's stack. To change them or turn them off, update the dashboard stack's Scan this account settings.",
    );
    expect(STACK_MANAGED_REFUSAL).toBe(
      "This account's agents are part of your dashboard's stack, so change them by updating that stack.",
    );
    expect(STACK_MANAGED_CONNECT_REFUSAL).toBe("This account's agents are already part of your dashboard's stack.");
    for (const s of [STACK_MANAGED_NOTE, STACK_MANAGED_REFUSAL, STACK_MANAGED_CONNECT_REFUSAL]) {
      expect(s).not.toMatch(/[\u2013\u2014]/);
    }
  });
});
