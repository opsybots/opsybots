// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { webcrypto } from "node:crypto";
import { newServerActionsKey } from "./server-actions-key";

describe("newServerActionsKey (install package spec 4.6, C decision 11)", () => {
  it("is 32 random bytes, base64-encoded, and importable as an AES-GCM key as Next imports it", async () => {
    const key = await newServerActionsKey();
    const bytes = Buffer.from(key, "base64");
    expect(bytes).toHaveLength(32);
    expect(bytes.toString("base64")).toBe(key);
    await expect(webcrypto.subtle.importKey("raw", bytes, "AES-GCM", true, ["encrypt", "decrypt"])).resolves.toBeDefined();
  });

  it("is different every time", async () => {
    expect(await newServerActionsKey()).not.toBe(await newServerActionsKey());
  });

  it("refuses a key AES-GCM cannot use rather than hand Next one", async () => {
    await expect(newServerActionsKey(() => Buffer.alloc(31, 1))).rejects.toThrow();
  });

  it.each([16, 24])("refuses a %i-byte key, which AES-GCM accepts but Next's 256-bit key is not", async (n) => {
    await expect(newServerActionsKey(() => Buffer.alloc(n, 1))).rejects.toThrow(/a Server Actions key is 32 bytes/);
  });
});
