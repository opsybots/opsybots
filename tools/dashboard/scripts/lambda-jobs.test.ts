// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, afterEach } from "vitest";
import { runPass, parseInjection, prepareInvocation } from "./lambda-jobs";
import { JOBS_PASS_DEADLINE_MS, JOBS_WATCHDOG_MS } from "@/lib/jobs/limits";
import type { JobsPassSummary } from "@/lib/jobs/pass";

afterEach(() => vi.restoreAllMocks());

const summary = (over: Partial<JobsPassSummary> = {}): JobsPassSummary => ({
  jobs: [],
  failures: 0,
  skipped: 0,
  durationMs: 10,
  deadlineHit: false,
  ...over,
});

function captureMarkers(): () => Array<Record<string, unknown>> {
  const spy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
  return () =>
    spy.mock.calls
      .map((c) => String(c[0]).replace(/\n$/, ""))
      .filter((l) => l.startsWith("{"))
      .map((l) => JSON.parse(l) as Record<string, unknown>);
}

describe("runPass", () => {
  it("returns the summary and closes the pool on the happy path", async () => {
    const closePool = vi.fn(async () => {});
    const result = await runPass({
      runPass: async () => summary({ failures: 0 }),
      closePool,
      watchdogMs: 60_000,
    });
    expect(result.failures).toBe(0);
    expect(closePool).toHaveBeenCalledTimes(1);
  });

  it("emits jobs_pass_failure with reason 'threw' and rethrows when the pass throws", async () => {
    const read = captureMarkers();
    const closePool = vi.fn(async () => {});
    const boom = new Error("orchestrator died");
    boom.name = "OrchestratorError";

    await expect(
      runPass({ runPass: async () => { throw boom; }, closePool, watchdogMs: 60_000 }),
    ).rejects.toThrow("orchestrator died");

    const markers = read();
    expect(markers).toHaveLength(1);
    expect(markers[0]!.opsEvent).toBe("jobs_pass_failure");
    expect(markers[0]!.reason).toBe("threw");
    // The error NAME only, never the message, which can carry customer data.
    expect(markers[0]!.error).toBe("OrchestratorError");
    expect(JSON.stringify(markers[0])).not.toContain("orchestrator died");
    // The pool closes even on the throwing path, or a wedged pass leaks a connection.
    expect(closePool).toHaveBeenCalledTimes(1);
  });

  it("emits jobs_pass_failure with reason 'watchdog' when the pass outlives the bound", async () => {
    vi.useFakeTimers();
    const read = captureMarkers();
    const closePool = vi.fn(async () => {});

    const promise = runPass({
      runPass: () => new Promise<JobsPassSummary>(() => {}), // never settles
      closePool,
      watchdogMs: 1_000,
    });
    const assertion = expect(promise).rejects.toThrow(/watchdog/i);
    await vi.advanceTimersByTimeAsync(1_001);
    await assertion;

    const markers = read();
    expect(markers[0]!.opsEvent).toBe("jobs_pass_failure");
    expect(markers[0]!.reason).toBe("watchdog");
    expect(markers[0]!.afterMs).toBe(1_000);
    vi.useRealTimers();
  });

  it("does NOT emit a failure marker when individual jobs failed but the pass completed", async () => {
    // A failing job emits its own marker (sweep_failure and friends). Emitting here too would
    // double-count into a marker that means the pass as a whole died.
    const read = captureMarkers();
    const result = await runPass({
      runPass: async () => summary({ failures: 2 }),
      closePool: async () => {},
      watchdogMs: 60_000,
    });
    expect(result.failures).toBe(2);
    expect(read().filter((m) => m.opsEvent === "jobs_pass_failure")).toHaveLength(0);
  });

  it("still closes the pool when closePool itself rejects, without masking the result", async () => {
    const result = await runPass({
      runPass: async () => summary(),
      closePool: async () => { throw new Error("pool already closed"); },
      watchdogMs: 60_000,
    });
    expect(result.failures).toBe(0);
  });
});

// Fault injection, for proving the jobs alarms and markers fire. Read
// from the invocation PAYLOAD: a scheduled EventBridge event never carries it, and only a principal
// holding lambda:InvokeFunction (an operator, never a CI role) can send one.
describe("parseInjection", () => {
  const inject = (fault: unknown) => ({ opsybotsInject: fault });

  it("ignores anything that is not an object carrying opsybotsInject", () => {
    for (const ev of [undefined, null, "x", 42, [], {}, { opsybotsInject: null }, { opsybotsInject: [] }]) {
      expect(parseInjection(ev)).toBeNull();
    }
  });

  it("NEVER injects on a scheduled EventBridge event, even one that somehow carries the key", () => {
    expect(
      parseInjection({ source: "aws.events", "detail-type": "Scheduled Event", opsybotsInject: { throw: true } }),
    ).toBeNull();
  });

  it("accepts exactly one well-formed fault", () => {
    expect(parseInjection(inject({ throw: true }))).toEqual({ throw: true });
    expect(parseInjection(inject({ watchdogMs: 1_000 }))).toEqual({ watchdogMs: 1_000 });
    expect(parseInjection(inject({ deadlineMs: 0 }))).toEqual({ deadlineMs: 0 });
  });

  it("rejects malformed or out-of-range faults rather than guessing", () => {
    for (const fault of [
      { throw: "true" },
      { throw: false },
      { watchdogMs: 0 },
      { watchdogMs: -5 },
      { watchdogMs: 1.5 },
      { watchdogMs: "1000" },
      { watchdogMs: JOBS_WATCHDOG_MS + 1 },
      { deadlineMs: -1 },
      { deadlineMs: JOBS_PASS_DEADLINE_MS + 1 },
      { throw: true, deadlineMs: 0 }, // more than one fault
      { unknown: 1 },
    ]) {
      expect(parseInjection(inject(fault))).toBeNull();
    }
  });
});

describe("prepareInvocation", () => {
  const live = () => ({
    runPass: vi.fn(async (_deadlineMs?: number) => summary()),
    closePool: vi.fn(async () => {}),
  });

  it("runs the real pass with the real bounds and no audit marker when nothing is injected", async () => {
    const read = captureMarkers();
    const l = live();
    const deps = prepareInvocation(undefined, l);
    expect(deps.watchdogMs).toBe(JOBS_WATCHDOG_MS);
    await runPass(deps);
    expect(l.runPass).toHaveBeenCalledWith(undefined);
    expect(read().filter((m) => m.opsEvent === "jobs_fault_injected")).toHaveLength(0);
  });

  it("throw: fails the pass as 'threw' WITHOUT running any real job, and audits the injection", async () => {
    const read = captureMarkers();
    const l = live();
    await expect(runPass(prepareInvocation({ opsybotsInject: { throw: true } }, l))).rejects.toThrow(
      "injected fault (an operator's opsybotsInject payload)",
    );
    expect(l.runPass).not.toHaveBeenCalled();
    const markers = read();
    expect(markers.find((m) => m.opsEvent === "jobs_fault_injected")).toMatchObject({ throw: true });
    expect(markers.find((m) => m.opsEvent === "jobs_pass_failure")).toMatchObject({
      reason: "threw",
      error: "InjectedFault",
    });
    expect(l.closePool).toHaveBeenCalledTimes(1);
  });

  it("watchdogMs: fails the pass as 'watchdog' after that bound, WITHOUT running any real job", async () => {
    vi.useFakeTimers();
    const read = captureMarkers();
    const l = live();
    const promise = runPass(prepareInvocation({ opsybotsInject: { watchdogMs: 1_000 } }, l));
    const assertion = expect(promise).rejects.toThrow(/watchdog/i);
    await vi.advanceTimersByTimeAsync(1_001);
    await assertion;
    expect(l.runPass).not.toHaveBeenCalled();
    expect(read().find((m) => m.opsEvent === "jobs_pass_failure")).toMatchObject({
      reason: "watchdog",
      afterMs: 1_000,
    });
    vi.useRealTimers();
  });

  it("deadlineMs: runs the real pass with that deadline and the real watchdog", async () => {
    const l = live();
    const deps = prepareInvocation({ opsybotsInject: { deadlineMs: 0 } }, l);
    expect(deps.watchdogMs).toBe(JOBS_WATCHDOG_MS);
    await runPass(deps);
    expect(l.runPass).toHaveBeenCalledWith(0);
  });

  it("a malformed injection runs a normal pass and audits nothing", async () => {
    const read = captureMarkers();
    const l = live();
    await runPass(prepareInvocation({ opsybotsInject: { watchdogMs: "soon" } }, l));
    expect(l.runPass).toHaveBeenCalledWith(undefined);
    expect(read().filter((m) => m.opsEvent === "jobs_fault_injected")).toHaveLength(0);
  });
});

