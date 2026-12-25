// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";

const listRunKeys = vi.fn();
const fetchRun = vi.fn();

vi.mock("@/lib/aws/s3", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/aws/s3")>()),
  listRunKeys: (...a: unknown[]) => listRunKeys(...a),
  fetchRun: (...a: unknown[]) => fetchRun(...a),
}));

const { fetchRunById } = await import("@/lib/agent-runs");
const ctx = {} as never;

describe("fetchRunById", () => {
  beforeEach(() => {
    listRunKeys.mockReset();
    fetchRun.mockReset();
  });

  it("resolves the key for that run id and fetches exactly one document", async () => {
    listRunKeys.mockResolvedValue([
      { run_id: "run-b", key: "agent_id=x/…/run_id=run-b.json" },
      { run_id: "run-a", key: "agent_id=x/…/run_id=run-a.json" },
    ]);
    fetchRun.mockResolvedValue({ run_id: "run-a" });

    const out = await fetchRunById("x", "run-a", ctx);

    expect(fetchRun).toHaveBeenCalledTimes(1);
    expect(fetchRun).toHaveBeenCalledWith("agent_id=x/…/run_id=run-a.json", ctx);
    expect(out).toEqual({ run_id: "run-a" });
  });

  it("returns null for an unknown run id without fetching anything", async () => {
    listRunKeys.mockResolvedValue([{ run_id: "run-b", key: "k" }]);
    expect(await fetchRunById("x", "does-not-exist", ctx)).toBeNull();
    expect(fetchRun).not.toHaveBeenCalled();
  });
});
