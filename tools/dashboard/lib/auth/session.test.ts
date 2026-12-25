// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { getSessionWith } from "./session";
import { ID_TOKEN_COOKIE } from "./cookie-names";

describe("getSessionWith", () => {
  it("returns null when there is no id-token cookie", async () => {
    const verify = vi.fn();
    expect(await getSessionWith(async () => null, verify)).toBeNull();
    expect(verify).not.toHaveBeenCalled();
  });

  it("returns the verified session when the token is valid", async () => {
    const verify = vi.fn(async () => ({ sub: "u-1", email: "a@x.com" }));
    const read = vi.fn(async () => "tok");
    expect(await getSessionWith(read, verify)).toEqual({ sub: "u-1", email: "a@x.com" });
    expect(read).toHaveBeenCalledWith(ID_TOKEN_COOKIE);
    expect(verify).toHaveBeenCalledWith("tok");
  });

  it("returns null when verification throws (expired/tampered)", async () => {
    const verify = vi.fn(async () => {
      throw new Error("bad");
    });
    expect(await getSessionWith(async () => "tok", verify)).toBeNull();
  });
});
