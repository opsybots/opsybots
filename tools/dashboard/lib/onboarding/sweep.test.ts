// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { runSweep, type SweepDeps } from "./sweep";
import type { SweepRow } from "@/lib/tenancy/accounts-repo";

const row = (over: Partial<SweepRow>): SweepRow => ({
  id: "row-1", tenantId: "t1", accountId: "111122223333", label: "Prod", status: "active",
  roleArn: "arn:aws:iam::111122223333:role/r", externalId: "x",
  region: "us-east-1", bucket: null, resourcePrefix: "opsybots", ...over,
});

function deps(rows: SweepRow[], probe: SweepDeps["probe"]): SweepDeps & { activate: any; disable: any; remove: any; markSwept: any } {
  return {
    list: async () => rows,
    probe,
    activate: vi.fn(async () => {}),
    disable: vi.fn(async () => {}),
    remove: vi.fn(async () => {}),
    // Required by SweepDeps rather than optional, on purpose: a silently absent markSwept
    // disables resumption with no error, no marker, and no failing test.
    markSwept: vi.fn(async () => {}),
  };
}

describe("runSweep", () => {
  it("activates a pending account once it probes active", async () => {
    const d = deps([row({ status: "pending" })], async () => "active");
    const s = await runSweep(d);
    expect(d.activate).toHaveBeenCalledWith("t1", "111122223333");
    expect(d.disable).not.toHaveBeenCalled();
    expect(s).toEqual({ claimed: 1, checked: 1, activated: 1, disabled: 0, removed: 0, reconciled: 0, deadlineHit: false });
  });

  it("disables an active account whose role is gone (awaiting_stack)", async () => {
    const d = deps([row({ status: "active" })], async () => "awaiting_stack");
    const s = await runSweep(d);
    expect(d.disable).toHaveBeenCalledWith("t1", "111122223333");
    expect(s).toEqual({ claimed: 1, checked: 1, activated: 0, disabled: 1, removed: 0, reconciled: 0, deadlineHit: false });
  });

  it("does NOT disable an active account that is merely scanning", async () => {
    const d = deps([row({ status: "active" })], async () => "scanning");
    const s = await runSweep(d);
    expect(d.disable).not.toHaveBeenCalled();
    expect(s).toEqual({ claimed: 1, checked: 1, activated: 0, disabled: 0, removed: 0, reconciled: 0, deadlineHit: false });
  });

  it("leaves a still-unverified pending account alone", async () => {
    const d = deps([row({ status: "pending" })], async () => "awaiting_stack");
    const s = await runSweep(d);
    expect(d.activate).not.toHaveBeenCalled();
    expect(s).toEqual({ claimed: 1, checked: 1, activated: 0, disabled: 0, removed: 0, reconciled: 0, deadlineHit: false });
  });

  it("removes a tearing_down account whose reader role is gone (awaiting_stack)", async () => {
    const d = deps([row({ status: "tearing_down" })], async () => "awaiting_stack");
    const s = await runSweep(d);
    expect(d.remove).toHaveBeenCalledWith("t1", "111122223333");
    expect(d.disable).not.toHaveBeenCalled();
    expect(s).toEqual({ claimed: 1, checked: 1, activated: 0, disabled: 0, removed: 1, reconciled: 0, deadlineHit: false });
  });

  it("leaves a tearing_down account alone when the stack is still present (active)", async () => {
    const d = deps([row({ status: "tearing_down" })], async () => "active");
    const s = await runSweep(d);
    expect(d.remove).not.toHaveBeenCalled();
    expect(d.disable).not.toHaveBeenCalled();
    expect(s).toEqual({ claimed: 1, checked: 1, activated: 0, disabled: 0, removed: 0, reconciled: 0, deadlineHit: false });
  });

  it("leaves a tearing_down account alone when the stack is still present (scanning)", async () => {
    const d = deps([row({ status: "tearing_down" })], async () => "scanning");
    const s = await runSweep(d);
    expect(d.remove).not.toHaveBeenCalled();
    expect(s).toEqual({ claimed: 1, checked: 1, activated: 0, disabled: 0, removed: 0, reconciled: 0, deadlineHit: false });
  });

  it("calls reconcile for a healthy active account and reflects returned count", async () => {
    const reconcile = vi.fn(async (_r: SweepRow) => 2);
    const d: SweepDeps & { activate: any; disable: any; remove: any } = {
      ...deps([row({ status: "active" })], async () => "scanning"),
      reconcile,
    };
    const s = await runSweep(d);
    expect(reconcile).toHaveBeenCalledWith(row({ status: "active" }));
    expect(d.disable).not.toHaveBeenCalled();
    expect(s).toEqual({ claimed: 1, checked: 1, activated: 0, disabled: 0, removed: 0, reconciled: 2, deadlineHit: false });
  });

  it("does NOT disable an active account on a transient (unknown) probe", async () => {
    const d = deps([row({ status: "active" })], async () => "unknown");
    const s = await runSweep(d);
    expect(d.disable).not.toHaveBeenCalled();
    expect(s).toEqual({ claimed: 1, checked: 1, activated: 0, disabled: 0, removed: 0, reconciled: 0, deadlineHit: false });
  });

  // A bucket in another Region refuses every list, so the probe can never succeed, but the role
  // works. Nothing here can fix that (the admin has to connect again where the stack is), and
  // checkConnection is what tells them.
  it("leaves a pending account alone when its findings bucket is in another Region", async () => {
    const d = deps([row({ status: "pending" })], async () => "wrong_region");
    const s = await runSweep(d);
    expect(d.activate).not.toHaveBeenCalled();
    expect(d.disable).not.toHaveBeenCalled();
    expect(d.remove).not.toHaveBeenCalled();
    expect(s).toEqual({ claimed: 1, checked: 1, activated: 0, disabled: 0, removed: 0, reconciled: 0, deadlineHit: false });
  });

  it("neither disables nor reconciles an active account whose bucket answers from another Region", async () => {
    // Reconcile retunes EventBridge rules in the row's stored Region, which is the very value the
    // probe just showed is not where the stack lives. Same treatment as a transient probe.
    const reconcile = vi.fn(async (_r: SweepRow) => 2);
    const d: SweepDeps & { activate: any; disable: any; remove: any } = {
      ...deps([row({ status: "active" })], async () => "wrong_region"),
      reconcile,
    };
    const s = await runSweep(d);
    expect(d.disable).not.toHaveBeenCalled();
    expect(reconcile).not.toHaveBeenCalled();
    expect(s).toEqual({ claimed: 1, checked: 1, activated: 0, disabled: 0, removed: 0, reconciled: 0, deadlineHit: false });
  });
});

/**
 * The bound and the resumption cursor (#183). These are the half that makes a capped pass safe:
 * without the stamp a bounded sweep re-claims the same head of the queue forever and everything
 * behind it is never probed at all, which is strictly worse than the unbounded pass it replaced.
 */
describe("runSweep bounding", () => {
  /** A clock that advances a fixed amount per probe, so the deadline is reached deterministically. */
  function clockedDeps(rows: SweepRow[], msPerProbe: number) {
    let t = 1_000;
    const probed: string[] = [];
    const swept: string[] = [];
    const d: SweepDeps = {
      list: async () => rows,
      probe: async (r) => {
        t += msPerProbe;
        probed.push(r.accountId);
        return "scanning";
      },
      activate: async () => {},
      disable: async () => {},
      remove: async () => {},
      markSwept: async (ids) => {
        swept.push(...ids);
      },
    };
    return { d, probed, swept, now: () => t };
  }

  const three = [
    row({ id: "a", accountId: "1" }),
    row({ id: "b", accountId: "2" }),
    row({ id: "c", accountId: "3" }),
  ];

  it("stops probing once the budget is spent and says so", async () => {
    const { d, probed, now } = clockedDeps(three, 500);
    const s = await runSweep(d, { now, budgetMs: 1000 });

    // Two probes spend the whole 1000ms budget, so the third is never started.
    expect(probed).toEqual(["1", "2"]);
    expect(s.checked).toBe(2);
    expect(s.claimed).toBe(3);
    expect(s.deadlineHit).toBe(true);
  });

  it("reports deadlineHit false and checked === claimed when the pass finishes inside the budget", async () => {
    const { d, probed, now } = clockedDeps(three, 10);
    const s = await runSweep(d, { now, budgetMs: 1000 });
    expect(probed).toEqual(["1", "2", "3"]);
    expect(s.checked).toBe(3);
    expect(s.claimed).toBe(3);
    expect(s.deadlineHit).toBe(false);
  });

  it("stamps only the rows it actually probed, so the next pass resumes rather than restarting", async () => {
    const { d, swept, now } = clockedDeps(three, 500);
    await runSweep(d, { now, budgetMs: 1000 });
    // The row the deadline cut off keeps its old staleness and stays at the head of the queue.
    expect(swept).toEqual(["a", "b"]);
  });

  it("stamps a row whose probe THREW, so a permanently failing account cannot wedge the queue", async () => {
    const swept: string[] = [];
    const consoleErrorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const d: SweepDeps = {
      list: async () => [row({ id: "bad", accountId: "1" }), row({ id: "ok", accountId: "2" })],
      probe: async (r) => {
        if (r.id === "bad") throw new Error("AccessDenied");
        return "scanning";
      },
      activate: async () => {},
      disable: async () => {},
      remove: async () => {},
      markSwept: async (ids) => {
        swept.push(...ids);
      },
    };
    const s = await runSweep(d);
    // Both stamped. Were the throwing row skipped, it would keep the oldest last_swept_at
    // forever, be re-claimed at the head of every pass, and starve everything behind it.
    expect(swept).toEqual(["bad", "ok"]);
    expect(s.checked).toBe(2);
    consoleErrorSpy.mockRestore();
  });

  it("keeps sweeping when the stamp itself fails, since a lost stamp only costs a repeat probe", async () => {
    const consoleErrorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    // The sweep_stamp_failure marker below is a raw stream write, not console.error.
    const stderrSpy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    const probed: string[] = [];
    const d: SweepDeps = {
      list: async () => three,
      probe: async (r) => {
        probed.push(r.accountId);
        return "scanning";
      },
      activate: async () => {},
      disable: async () => {},
      remove: async () => {},
      markSwept: async () => {
        throw Object.assign(new Error("connection reset"), { name: "DbError" });
      },
    };
    const s = await runSweep(d);
    expect(probed).toEqual(["1", "2", "3"]);
    expect(s.checked).toBe(3);
    consoleErrorSpy.mockRestore();
    stderrSpy.mockRestore();
  });

  it("emits ONE alarmed marker per pass when stamps fail, with a count and no PII", async () => {
    // The only signal that bounding has silently stopped working. A sweep that re-claims the
    // same page forever still returns 200 and still finishes far inside its budget, so neither
    // sweep_failure nor sweep_skipped fires, and below SWEEP_ROW_LIMIT accounts there is no
    // user-visible symptom either.
    // The marker is a raw stream write, not console.error.
    const stderrSpy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    const d: SweepDeps = {
      list: async () => three,
      probe: async () => "scanning",
      activate: async () => {},
      disable: async () => {},
      remove: async () => {},
      markSwept: async () => {
        throw Object.assign(new Error("FATAL: too many connections for role"), { name: "DbError" });
      },
    };
    await runSweep(d);

    // Each marker line carries a trailing newline; strip it so JSON.parse keeps reading a bare
    // document.
    const lines = stderrSpy.mock.calls.map((c) => String(c[0]).replace(/\n$/, ""));
    const markers = lines.filter((l) => l.includes("sweep_stamp_failure"));
    // ONE per pass, not one per row: a per-row marker makes the alarm threshold scale with fleet
    // size, so it could not tell one bad pass on a large fleet from a sustained failure.
    expect(markers).toHaveLength(1);

    const marker = JSON.parse(markers[0]!);
    expect(marker.failed).toBe(3);
    expect(marker.checked).toBe(3);
    expect(marker.error).toBe("DbError"); // the error NAME
    // Never the message: it can quote connection strings, roles, or query text into CloudWatch.
    expect(markers[0]).not.toContain("too many connections");
    stderrSpy.mockRestore();
  });

  it("stays silent when every stamp succeeds", async () => {
    // A marker on the happy path would put a threshold-3 alarm into permanent ALARM on a
    // perfectly healthy fleet, which is worse than having no alarm at all.
    const stderrSpy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    const { d } = clockedDeps(three, 10);
    await runSweep(d);
    const emitted = stderrSpy.mock.calls.map((c) => String(c[0])).join("\n");
    expect(emitted).not.toContain("sweep_stamp_failure");
    stderrSpy.mockRestore();
  });
});
