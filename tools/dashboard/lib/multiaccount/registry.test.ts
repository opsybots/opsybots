// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { parseAccounts, toOption } from "./registry";

const valid = JSON.stringify([
  {
    accountId: "111122223333",
    label: "Prod",
    roleArn: "arn:aws:iam::111122223333:role/opsybots-dashboard-reader",
    externalId: "secret-123",
    region: "us-east-1",
    resourcePrefix: "opsybots",
  },
]);

describe("parseAccounts", () => {
  it("returns [] for undefined or empty", () => {
    expect(parseAccounts(undefined)).toEqual([]);
    expect(parseAccounts("")).toEqual([]);
    expect(parseAccounts("   ")).toEqual([]);
  });

  it("parses a valid account array", () => {
    const accounts = parseAccounts(valid);
    expect(accounts).toHaveLength(1);
    expect(accounts[0]?.accountId).toBe("111122223333");
    expect(accounts[0]?.resourcePrefix).toBe("opsybots");
    expect(accounts[0]?.bucket).toBeUndefined();
  });

  it("throws on malformed JSON", () => {
    expect(() => parseAccounts("{not json")).toThrow();
  });

  it("throws when a required field is missing", () => {
    const bad = JSON.stringify([{ accountId: "1", label: "x" }]);
    expect(() => parseAccounts(bad)).toThrow();
  });
});

describe("toOption", () => {
  it("strips secrets, keeping only id + label", () => {
    const [account] = parseAccounts(valid);
    expect(toOption(account!)).toEqual({ accountId: "111122223333", label: "Prod" });
  });
});
