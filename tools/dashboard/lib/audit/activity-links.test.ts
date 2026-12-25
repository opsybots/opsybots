// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { activityExportHref, activityOlderHref } from "./activity-links";

const filters = () => new URLSearchParams({ outcome: "failed" });

describe("activity links (customer-edition C spec 4.6 C)", () => {
  it("puts /app in front", () => {
    expect(activityExportHref("")).toBe("/app/api/activity/export");
    expect(activityExportHref("outcome=failed")).toBe("/app/api/activity/export?outcome=failed");
    expect(activityOlderHref(filters(), "c1")).toBe("/app/settings/activity?outcome=failed&before=c1");
  });

  // A real cursor is an ISO instant plus an id, and its colons are percent-encoded by
  // URLSearchParams, so the exact Older href is pinned with one.
  it("encodes a real cursor", () => {
    expect(activityOlderHref(new URLSearchParams(), "2026-01-01T00:00:00.000Z_x")).toBe(
      "/app/settings/activity?before=2026-01-01T00%3A00%3A00.000Z_x",
    );
  });
});
