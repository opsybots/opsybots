// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import type { AccountContext } from "./client";
import { MAX_LIST_PAGES, MAX_OBJECT_BYTES } from "./read-object";
import { liveReportArchive } from "./report-archive";
import { MAX_UNKNOWN_AGENTS, fetchRunHeaders, listAgentIds, listRunKeys, readSuppressions } from "./s3";

const ctxWith = (send: () => Promise<unknown>) =>
  ({ accountId: "111122223333", bucket: "b", clients: { s3: { send } } }) as unknown as AccountContext;

// Each connected account's bucket belongs to that account, and one process reads them all.
describe("what one account's bucket can make the dashboard read", () => {
  it("refuses a file over the limit by its size, without reading it", async () => {
    const transformToString = vi.fn();
    const destroy = vi.fn();
    const ctx = ctxWith(async () => ({ ContentLength: MAX_OBJECT_BYTES + 1, Body: { transformToString, destroy } }));
    await expect(fetchRunHeaders(["k"], ctx)).rejects.toMatchObject({
      code: "ObjectTooLarge",
      message: "The file is over the 10 MB this dashboard reads.",
    });
    await expect(readSuppressions("cost-watchdog", ctx)).rejects.toMatchObject({ code: "ObjectTooLarge" });
    expect(transformToString).not.toHaveBeenCalled();
    expect(destroy).toHaveBeenCalledTimes(2);
  });

  it("reads a file at the limit", async () => {
    const body = JSON.stringify({ version: 1, suppressions: [] });
    const ctx = ctxWith(async () => ({ ContentLength: MAX_OBJECT_BYTES, Body: { transformToString: async () => body } }));
    expect(await readSuppressions("cost-watchdog", ctx)).toMatchObject({ suppressions: [] });
  });

  it("lists every agent it knows, and only some it does not", async () => {
    const made = Array.from({ length: 500 }, (_, i) => `aaa-${String(i).padStart(3, "0")}`);
    const ctx = ctxWith(async () => ({
      CommonPrefixes: [...made, "threat-scanner", "cost-watchdog"].map((id) => ({ Prefix: `agent_id=${id}/` })),
    }));
    const ids = await listAgentIds(ctx);
    expect(ids).toHaveLength(MAX_UNKNOWN_AGENTS + 2);
    expect(ids).toEqual(expect.arrayContaining(["threat-scanner", "cost-watchdog"]));
  });
});

it("stops listing a bucket that never ends", async () => {
  const send = vi.fn(async () => ({ Contents: [], CommonPrefixes: [], IsTruncated: true, NextContinuationToken: "more" }));
  const ctx = ctxWith(send);
  for (const list of [
    () => listRunKeys("cost-watchdog", 10, ctx),
    () => listAgentIds(ctx),
    () => liveReportArchive.listReports(ctx, { limit: 5 }),
  ]) {
    send.mockClear();
    await expect(list()).rejects.toMatchObject({ code: "TooManyFiles" });
    expect(send).toHaveBeenCalledTimes(MAX_LIST_PAGES);
  }
});
