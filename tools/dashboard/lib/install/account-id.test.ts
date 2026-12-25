// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { makeInstallAccountId } from "./account-id";

describe("installAccountId", () => {
  it("keeps a success for the life of the process", async () => {
    const call = vi.fn(async () => ({ Account: "123456789012" }));
    const accountId = makeInstallAccountId(call);
    expect(await accountId()).toBe("123456789012");
    expect(await accountId()).toBe("123456789012");
    expect(call).toHaveBeenCalledTimes(1);
  });

  it("never keeps a failure, so the next call tries again", async () => {
    const call = vi
      .fn<() => Promise<{ Account?: string }>>()
      .mockRejectedValueOnce(new Error("network"))
      .mockResolvedValueOnce({ Account: "123456789012" });
    const accountId = makeInstallAccountId(call);
    expect(await accountId()).toBeNull();
    expect(await accountId()).toBe("123456789012");
  });

  it("treats a missing or malformed account as unknown", async () => {
    for (const out of [{}, { Account: "abc" }, { Account: "12345" }]) {
      expect(await makeInstallAccountId(async () => out)()).toBeNull();
    }
  });
});
