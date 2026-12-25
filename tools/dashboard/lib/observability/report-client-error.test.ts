// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, afterEach } from "vitest";
import { reportClientError } from "./report-client-error";

afterEach(() => {
  vi.unstubAllGlobals();
});

function beaconUrl(): string {
  const sendBeacon = vi.fn((_url: string, _data?: BodyInit | null) => true);
  vi.stubGlobal("navigator", { sendBeacon });
  reportClientError({ name: "TypeError" }, "error");
  return sendBeacon.mock.calls[0]![0] as string;
}

describe("reportClientError's endpoint (customer-edition C spec 4.6 C)", () => {
  it("beacons /app/api/client-error", () => {
    expect(beaconUrl()).toBe("/app/api/client-error");
  });
});
