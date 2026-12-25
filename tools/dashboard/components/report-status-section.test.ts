// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";
import type { ReactElement } from "react";
import type { AccountContext } from "@/lib/aws/client";
import type { CurrentWeekStatus } from "@/lib/report-status";

const { briefSaveBackoffActive } = vi.hoisted(() => ({
  briefSaveBackoffActive: vi.fn(async (..._args: unknown[]) => false),
}));

vi.mock("@/lib/tenancy/current-tenant", () => ({
  resolveTenant: async () => ({ tenantId: "5f0c2b1e-7a41-4c3b-9d0e-1f2a3b4c5d6e", role: "editor" }),
}));
vi.mock("@/lib/aws/jobs-invoke", () => ({ jobsFunctionName: () => "opsybots-dashboard-jobs" }));
vi.mock("@/lib/brief-save-backoff", () => ({ briefSaveBackoffActive }));
vi.mock("@/lib/tenancy/db", () => ({ getDb: () => ({}) }));

import { ReportStatusSection } from "./report-status-section";

const CTX = { kind: "account", accountId: "111122223333" } as unknown as AccountContext;

async function statusOf(): Promise<CurrentWeekStatus> {
  const el = (await ReportStatusSection({ ctx: CTX, views: [], snapshot: null })) as ReactElement<{
    status: CurrentWeekStatus;
  }>;
  return el.props.status;
}

beforeEach(() => {
  briefSaveBackoffActive.mockReset().mockResolvedValue(false);
});

describe("ReportStatusSection and the save-failure backoff (#657)", () => {
  it("shows an absent report as unsaved while this account's save backoff is active", async () => {
    briefSaveBackoffActive.mockResolvedValue(true);
    expect((await statusOf()).kind).toBe("unsaved");
    expect(briefSaveBackoffActive).toHaveBeenCalledWith(
      expect.anything(),
      "5f0c2b1e-7a41-4c3b-9d0e-1f2a3b4c5d6e",
      "111122223333",
    );
  });

  it("shows it as missing when no save has failed", async () => {
    expect((await statusOf()).kind).toBe("missing");
  });

  it("still renders, as missing, when the backoff cannot be read", async () => {
    // A status strip must never take the Reports page down: the marker only refines the copy.
    vi.spyOn(console, "error").mockImplementation(() => {});
    briefSaveBackoffActive.mockRejectedValue(new Error("db blip"));
    expect((await statusOf()).kind).toBe("missing");
  });
});
