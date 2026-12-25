// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { jobsFunctionName, invokeJobsAsync } from "./jobs-invoke";

describe("jobsFunctionName", () => {
  it("reads JOBS_FUNCTION_NAME and treats unset or blank as not configured", () => {
    expect(jobsFunctionName({ JOBS_FUNCTION_NAME: "opsybots-dashboard-jobs" })).toBe("opsybots-dashboard-jobs");
    expect(jobsFunctionName({})).toBeNull();
    expect(jobsFunctionName({ JOBS_FUNCTION_NAME: "  " })).toBeNull();
  });
});

describe("invokeJobsAsync", () => {
  it("fires an ASYNCHRONOUS invoke with the JSON payload, never a synchronous one", async () => {
    const send = vi.fn(async (_cmd: { input: Record<string, unknown> }) => ({}));
    await invokeJobsAsync("opsybots-dashboard-jobs", { opsybotsBrief: { a: 1 } }, { send } as never);
    const input = send.mock.calls[0]![0].input;
    expect(input.FunctionName).toBe("opsybots-dashboard-jobs");
    // A RequestResponse invoke would hold the request open for the whole generation, which the
    // 60 s API Gateway integration and web function timeouts cut (spec 4.2).
    expect(input.InvocationType).toBe("Event");
    expect(JSON.parse(new TextDecoder().decode(input.Payload as Uint8Array))).toEqual({ opsybotsBrief: { a: 1 } });
  });
});
