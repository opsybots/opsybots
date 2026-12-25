// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { runJobsPass, type JobSpec, type JobsPassDeps } from "./pass";

function depsWith(jobs: JobSpec[]) {
  const logInfo = vi.fn();
  const logError = vi.fn();
  const deps: JobsPassDeps = { jobs, logInfo, logError, now: () => 0, deadlineMs: 600_000 };
  return { deps, logInfo, logError };
}

const ok = (name: string): JobSpec => ({
  name,
  failureEvent: `${name}_failure`,
  run: async () => ({ skipped: false, detail: { did: name } }),
});

describe("runJobsPass", () => {
  it("runs every job even when one throws", async () => {
    // #183: these are independent jobs that share a trigger, not steps of one transaction. The
    // original bug was an unguarded runSweep whose throw skipped the prunes and the whole report
    // chain.
    const boom: JobSpec = {
      name: "sweep",
      failureEvent: "sweep_failure",
      run: async () => {
        throw new Error("probe exploded");
      },
    };
    const { deps } = depsWith([boom, ok("example_job"), ok("audit_prune")]);

    const summary = await runJobsPass(deps);

    expect(summary.jobs.map((j) => j.name)).toEqual(["sweep", "example_job", "audit_prune"]);
    expect(summary.jobs[0]!.status).toBe("failed");
    expect(summary.jobs[1]!.status).toBe("ok");
    expect(summary.jobs[2]!.status).toBe("ok");
    expect(summary.failures).toBe(1);
  });

  it("logs the job's OWN failure event, carrying only the error NAME", async () => {
    // The message can carry tenant or account detail; the name cannot.
    const boom: JobSpec = {
      name: "sweep",
      failureEvent: "sweep_failure",
      run: async () => {
        const err = new Error("tenant acme-corp decrypt failed");
        err.name = "DecryptFailure";
        throw err;
      },
    };
    const { deps, logError } = depsWith([boom]);

    await runJobsPass(deps);

    expect(logError).toHaveBeenCalledWith("sweep_failure", { error: "DecryptFailure" });
    const logged = JSON.stringify(logError.mock.calls);
    expect(logged).not.toContain("acme-corp");
  });

  it("records a skip as a skip, not a failure, and names the job", async () => {
    // A responder reads the `job` field to learn which lock was held, so the marker must carry it.
    const busy: JobSpec = {
      name: "report_prewarm",
      failureEvent: "report_prewarm_failure",
      run: async () => ({ skipped: true }),
    };
    const { deps, logInfo } = depsWith([busy]);

    const summary = await runJobsPass(deps);

    expect(summary.jobs[0]!.status).toBe("skipped");
    expect(summary.failures).toBe(0);
    expect(logInfo).toHaveBeenCalledWith("sweep_skipped", { job: "report_prewarm" });
  });

  it("emits the completion marker once, on the resolve path, carrying counts only", async () => {
    const { deps, logInfo } = depsWith([ok("a"), ok("b")]);

    await runJobsPass(deps);

    const complete = logInfo.mock.calls.filter((c) => c[0] === "jobs_pass_complete");
    expect(complete).toHaveLength(1);
    expect(complete[0]![1]).toMatchObject({ jobs: 2, failures: 0, skipped: 0 });
  });

  it("still emits the completion marker when a job failed, with the failure counted", async () => {
    // A pass that ran and had one job fail DID complete. Suppressing the marker here would make
    // "one job broken" indistinguishable from "the pass never ran", which is the
    // ambiguity behind #336.
    const boom: JobSpec = {
      name: "sweep",
      failureEvent: "sweep_failure",
      run: async () => {
        throw new Error("nope");
      },
    };
    const { deps, logInfo } = depsWith([boom, ok("b")]);

    await runJobsPass(deps);

    const complete = logInfo.mock.calls.filter((c) => c[0] === "jobs_pass_complete");
    expect(complete).toHaveLength(1);
    expect(complete[0]![1]).toMatchObject({ jobs: 2, failures: 1 });
  });
});

describe("runJobsPass deadline", () => {
  it("stops starting new jobs once the deadline has passed", async () => {
    // A promise cannot be cancelled, so the deadline decides whether to START the next job. The
    // running one is bounded by the process watchdog in scripts/run-jobs.ts, not by this.
    let clock = 0;
    const ran: string[] = [];
    const slow = (name: string, cost: number): JobSpec => ({
      name,
      failureEvent: `${name}_failure`,
      run: async () => {
        ran.push(name);
        clock += cost;
        return { skipped: false };
      },
    });
    const logInfo = vi.fn();
    const deps: JobsPassDeps = {
      jobs: [slow("a", 60), slow("b", 60), slow("c", 60)],
      logInfo,
      logError: vi.fn(),
      now: () => clock,
      deadlineMs: 100,
    };

    const summary = await runJobsPass(deps);

    expect(ran).toEqual(["a", "b"]); // c is never started: 120 is already past 100
    expect(summary.deadlineHit).toBe(true);
    expect(summary.jobs.find((j) => j.name === "c")!.status).toBe("skipped");
  });

  it("does NOT emit sweep_skipped for a deadline skip", async () => {
    // A lock-held skip is one marker per pass; a deadline skip would be one marker per remaining
    // job. One sweep_skipped marker is a healthy lock-held skip, so emitting here would let a
    // single late pass read as a run of them and point the responder at a lock holder that does
    // not exist. The deadline is reported once, on the completion marker.
    let clock = 0;
    const slow = (name: string): JobSpec => ({
      name,
      failureEvent: `${name}_failure`,
      run: async () => {
        clock += 60;
        return { skipped: false };
      },
    });
    const logInfo = vi.fn();
    const deps: JobsPassDeps = {
      jobs: [slow("a"), slow("b"), slow("c"), slow("d")],
      logInfo,
      logError: vi.fn(),
      now: () => clock,
      deadlineMs: 100,
    };

    const summary = await runJobsPass(deps);

    expect(summary.deadlineHit).toBe(true);
    expect(logInfo.mock.calls.filter((c) => c[0] === "sweep_skipped")).toHaveLength(0);
    // The one place it IS reported, so a metric filter has something to match on.
    const complete = logInfo.mock.calls.find((c) => c[0] === "jobs_pass_complete");
    expect(complete![1]).toMatchObject({ deadlineHit: true });
  });

  it("does not flag the deadline when the pass finishes inside it", async () => {
    const logInfo = vi.fn();
    const deps: JobsPassDeps = {
      jobs: [ok("a")],
      logInfo,
      logError: vi.fn(),
      now: () => 0,
      deadlineMs: 1000,
    };

    const summary = await runJobsPass(deps);

    expect(summary.deadlineHit).toBe(false);
  });
});
