// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import {
  regenerateAndWait,
  regenerateOutcome,
  REGENERATE_POLL_TRIES,
  REGENERATE_POLL_INTERVAL_MS,
  type RegenerateFlowDeps,
} from "./regenerate-flow";

function deps(over: Partial<RegenerateFlowDeps> = {}): RegenerateFlowDeps {
  return {
    request: vi.fn(async (_accountId: string) => ({ ok: true as const, baseline: "b0", alreadyRunning: false })),
    poll: vi.fn(async (_accountId: string, _baseline: string | null) => ({ done: false, finished: false })),
    sleep: vi.fn(async (_ms: number) => {}),
    onRunning: vi.fn(),
    ...over,
  };
}

describe("regenerateAndWait", () => {
  it("surfaces a refusal without polling", async () => {
    const d = deps({ request: vi.fn(async () => ({ ok: false as const, message: "Already up to date." })) });
    expect(await regenerateAndWait("a", d)).toEqual({ kind: "refused", message: "Already up to date." });
    expect(d.poll).not.toHaveBeenCalled();
    expect(d.onRunning).not.toHaveBeenCalled();
  });

  it("polls against the action's baseline until the snapshot lands", async () => {
    const poll = vi.fn(async (_accountId: string, _baseline: string | null) => ({ done: false, finished: false }));
    poll.mockResolvedValueOnce({ done: false, finished: false }).mockResolvedValueOnce({ done: true, finished: false });
    const d = deps({ poll });
    expect(await regenerateAndWait("a", d)).toEqual({ kind: "done" });
    expect(d.onRunning).toHaveBeenCalledOnce();
    expect(poll).toHaveBeenCalledTimes(2);
    expect(poll).toHaveBeenCalledWith("a", "b0");
    expect(d.sleep).toHaveBeenCalledWith(REGENERATE_POLL_INTERVAL_MS);
  });

  it("joins a regeneration already in flight the same way", async () => {
    const d = deps({
      request: vi.fn(async () => ({ ok: true as const, baseline: null, alreadyRunning: true })),
      poll: vi.fn(async () => ({ done: true, finished: false })),
    });
    expect(await regenerateAndWait("a", d)).toEqual({ kind: "done" });
    expect(d.poll).toHaveBeenCalledWith("a", null);
  });

  // #656: a run that wrote nothing (already current, refused, failed) ends the wait at once.
  it("ends without waiting out the budget once the run finished with no new report", async () => {
    const poll = vi.fn(async (_accountId: string, _baseline: string | null) => ({ done: false, finished: false }));
    poll.mockResolvedValueOnce({ done: false, finished: false }).mockResolvedValueOnce({ done: false, finished: true });
    const d = deps({ poll });
    expect(await regenerateAndWait("a", d)).toEqual({ kind: "no_new_report" });
    expect(poll).toHaveBeenCalledTimes(2);
  });

  it("reports done, not nothing new, when the snapshot landed as the run finished", async () => {
    const d = deps({ poll: vi.fn(async () => ({ done: true, finished: true })) });
    expect(await regenerateAndWait("a", d)).toEqual({ kind: "done" });
  });

  it("times out after the poll budget: 36 polls, 6 minutes", async () => {
    const d = deps();
    expect(await regenerateAndWait("a", d)).toEqual({ kind: "timeout" });
    expect(d.poll).toHaveBeenCalledTimes(REGENERATE_POLL_TRIES);
    expect(REGENERATE_POLL_TRIES * REGENERATE_POLL_INTERVAL_MS).toBe(6 * 60 * 1000);
  });
});

// What the button does with each result: the message under it, its state, and whether the page
// re-renders. The hook (lib/use-regenerate-report.ts) only applies this.
describe("regenerateOutcome", () => {
  it("on a run that wrote nothing, says it finished, frees the button and re-renders the strip (#656)", () => {
    expect(regenerateOutcome({ kind: "no_new_report" })).toEqual({
      message: "Finished without a new report.",
      state: "idle",
      refresh: true,
    });
  });

  it("on a new report, shows no message, marks it done and re-renders", () => {
    expect(regenerateOutcome({ kind: "done" })).toEqual({ message: null, state: "done", refresh: true });
  });

  it("on the timeout, keeps its wording and frees the button without re-rendering", () => {
    expect(regenerateOutcome({ kind: "timeout" })).toEqual({
      message: "Still generating. Check back in a few minutes.",
      state: "idle",
      refresh: false,
    });
  });

  it("on a refusal, shows the action's message and leaves the state alone", () => {
    expect(regenerateOutcome({ kind: "refused", message: "Editors only." })).toEqual({
      message: "Editors only.",
      state: null,
      refresh: false,
    });
  });

  it("uses no em dash", () => {
    for (const kind of ["no_new_report", "timeout"] as const) {
      expect(regenerateOutcome({ kind }).message).not.toContain("\u2014");
    }
  });
});
