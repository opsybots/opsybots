// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";

const h = vi.hoisted(() => ({
  unstable_rethrow: vi.fn((e: unknown) => {
    if (e instanceof Error && e.message === "NEXT_REDIRECT") throw e;
  }),
}));
vi.mock("next/navigation", () => ({ unstable_rethrow: h.unstable_rethrow }));

import { attemptDisconnect, DISCONNECT_UNSURE } from "./disconnect";

describe("attemptDisconnect", () => {
  it("returns the action's own error", async () => {
    expect(await attemptDisconnect(async () => ({ error: "Not disconnected." }))).toBe("Not disconnected.");
  });

  it("says it could not tell when the call rejects", async () => {
    const err = new Error("network");
    expect(await attemptDisconnect(async () => Promise.reject(err))).toBe(DISCONNECT_UNSURE);
    expect(DISCONNECT_UNSURE).toBe("We could not tell whether your agents were disconnected. Try again.");
    expect(h.unstable_rethrow).toHaveBeenCalledWith(err);
  });

  it("lets a redirect through, because it also arrives as a rejection", async () => {
    await expect(
      attemptDisconnect(async () => {
        throw new Error("NEXT_REDIRECT");
      }),
    ).rejects.toThrow("NEXT_REDIRECT");
  });

  it("returns null on success", async () => {
    expect(await attemptDisconnect(async () => undefined as unknown as { error: string })).toBeNull();
  });
});
