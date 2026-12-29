// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import {
  ACCOUNT_CHANGE_IN_PROGRESS_REFUSAL,
  OLDEST_UPDATE_SOURCE,
  OTHER_AGENTS_REFUSAL,
  bucketTakenCreateRefusal,
  bucketTakenRefusal,
  describeStackResourceRefusal,
  runPrepare,
  type PrepareDeps,
} from "./prepare";
import type { CfnEvent } from "./cfn";

const LINE = { line: "0.41", firstReleasedOn: "2026-11-15" };

function event(type: CfnEvent["RequestType"], props: Record<string, unknown>, old?: Record<string, unknown>): CfnEvent {
  return {
    RequestType: type,
    ResponseURL: "https://example.invalid/r",
    StackId: "arn:aws:cloudformation:us-east-1:111122223333:stack/opsybots-dashboard/abc",
    RequestId: "r",
    ResourceType: "Custom::OpsybotsPrepare",
    LogicalResourceId: "Prepare",
    PhysicalResourceId: "opsybots-prepare",
    ResourceProperties: { ServiceToken: "arn:x", AssetsBucket: "assets-bucket", ...props },
    ...(old ? { OldResourceProperties: { ServiceToken: "arn:x", AssetsBucket: "assets-bucket", ...old } } : {}),
  };
}

function deps(over: Partial<PrepareDeps> = {}) {
  const calls: string[] = [];
  const d: PrepareDeps = {
    releaseLine: LINE,
    isRollingBack: vi.fn(async () => false),
    migrate: vi.fn(async () => {
      calls.push("migrate");
    }),
    copyAssets: vi.fn(async () => {
      calls.push("copyAssets");
      return { written: 3, skipped: 0 };
    }),
    emptyAssets: vi.fn(async () => {
      calls.push("emptyAssets");
      return 3;
    }),
    agentsStackId: vi.fn(async () => null),
    installAccountRow: vi.fn(async () => null),
    bucketTaken: vi.fn(async () => false),
    log: () => {},
    ...over,
  };
  return { d, calls };
}

describe("Prepare on Create", () => {
  it("migrates, then copies the assets", async () => {
    const { d, calls } = deps();
    expect(await runPrepare(event("Create", { Version: "v0.41.0" }), d)).toEqual({ status: "SUCCESS" });
    expect(calls).toEqual(["migrate", "copyAssets"]);
    expect(d.copyAssets).toHaveBeenCalledWith("assets-bucket");
  });

  it("refuses a package whose code is another line than its template, before anything", async () => {
    const { d, calls } = deps();
    const r = await runPrepare(event("Create", { Version: "v0.42.0" }), d);
    expect(r.status).toBe("FAILED");
    expect(r.status === "FAILED" && r.reason).toBe(
      "This package is broken: its template is for v0.42.0, on line 0.42, but the code it loaded is line 0.41. Nothing was changed. Use the template published with the version you want.",
    );
    expect(calls).toEqual([]);
  });

  it("refuses a Version that is not a product version", async () => {
    const { d } = deps();
    expect((await runPrepare(event("Create", { Version: "latest" }), d)).status).toBe("FAILED");
  });

  it("fails with the migrator's message when a migration fails, and copies nothing", async () => {
    const { d, calls } = deps({ migrate: vi.fn(async () => Promise.reject(new Error("migration 0042 failed at statement 3: boom"))) });
    await expect(runPrepare(event("Create", { Version: "v0.41.0" }), d)).rejects.toThrow("migration 0042");
    expect(calls).toEqual([]);
  });
});

describe("Prepare on Update", () => {
  it("passes a rollback through and does nothing, even when the old version is newer (Review Focus 1)", async () => {
    const { d, calls } = deps({ isRollingBack: vi.fn(async () => true) });
    const r = await runPrepare(event("Update", { Version: "v0.40.2" }, { Version: "v0.41.0" }), d);
    expect(r).toEqual({ status: "SUCCESS" });
    expect(calls).toEqual([]);
  });

  it("refuses a downgrade in the spec's words, before anything changes", async () => {
    const { d, calls } = deps();
    const r = await runPrepare(event("Update", { Version: "v0.41.0" }, { Version: "v0.41.1" }), d);
    expect(r).toEqual({
      status: "FAILED",
      reason:
        "This dashboard runs v0.41.1. v0.41.0 is older: OpsyBots does not support moving a dashboard to an older version, because its database has been migrated forward. Nothing was changed.",
    });
    expect(calls).toEqual([]);
  });

  // v0.41.0 drops tables and columns that v0.39.0 still reads, and v0.39.0's functions keep serving
  // until Prepare answers, so only this release's Prepare can refuse the jump to it.
  it("refuses an update from before the oldest supported release, before migrating or changing anything", async () => {
    const { d, calls } = deps();
    const r = await runPrepare(event("Update", { Version: "v0.41.0" }, { Version: "v0.39.0" }), d);
    expect(r).toEqual({
      status: "FAILED",
      reason:
        "This dashboard runs v0.39.0. v0.41.0 drops database tables and columns that v0.39.0 still reads, so it needs v0.40.0 or later first. Update to v0.40.0, then to v0.41.0. Nothing was changed.",
    });
    expect(OLDEST_UPDATE_SOURCE).toBe("v0.40.0");
    expect(d.migrate).not.toHaveBeenCalled();
    expect(calls).toEqual([]);
  });

  it("allows an update from the oldest supported release, across the line change, and from its patches", async () => {
    for (const old of ["v0.40.0", "v0.40.3"]) {
      const { d, calls } = deps();
      const r = await runPrepare(event("Update", { Version: "v0.41.0" }, { Version: old }), d);
      expect(r, old).toEqual({ status: "SUCCESS" });
      expect(calls).toEqual(["migrate", "copyAssets"]);
    }
  });

  it("allows a pre-release of the oldest supported release: only its three numbers are compared", async () => {
    const { d, calls } = deps();
    const r = await runPrepare(event("Update", { Version: "v0.41.0" }, { Version: "v0.40.0-main.abc1234" }), d);
    expect(r).toEqual({ status: "SUCCESS" });
    expect(calls).toContain("migrate");
  });

  it("still refuses a pre-release of an older release", async () => {
    const { d } = deps();
    const r = await runPrepare(event("Update", { Version: "v0.41.0" }, { Version: "v0.39.9-main.abc1234" }), d);
    expect(r.status).toBe("FAILED");
    expect(d.migrate).not.toHaveBeenCalled();
  });

  it("passes a rollback through even when the old version is before the oldest supported release", async () => {
    const { d, calls } = deps({ isRollingBack: vi.fn(async () => true) });
    const r = await runPrepare(event("Update", { Version: "v0.41.0" }, { Version: "v0.39.0" }), d);
    expect(r).toEqual({ status: "SUCCESS" });
    expect(calls).toEqual([]);
  });

  it("orders versions by number: v0.41.10 is newer than v0.41.9 (Review Focus 4)", async () => {
    const { d } = deps();
    expect((await runPrepare(event("Update", { Version: "v0.41.10" }, { Version: "v0.41.9" }), d)).status).toBe("SUCCESS");
  });

  // v1.8.0 was the last release that took a license. Its properties still name one, and nothing reads it.
  it("updates from a release that had a LicenseKey, whatever the key says", async () => {
    for (const LicenseKey of ["", "an-old-license-key"]) {
      const { d, calls } = deps({ releaseLine: { line: "2.0", firstReleasedOn: "2027-01-15" } });
      const r = await runPrepare(event("Update", { Version: "v2.0.0" }, { Version: "v1.8.0", LicenseKey }), d);
      expect(r).toEqual({ status: "SUCCESS" });
      expect(calls).toEqual(["migrate", "copyAssets"]);
    }
  });

  it("passes a rollback to a release that had a LicenseKey through, and does nothing", async () => {
    const { d, calls } = deps({ isRollingBack: vi.fn(async () => true) });
    const r = await runPrepare(event("Update", { Version: "v1.8.0", LicenseKey: "L" }, { Version: "v2.0.0" }), d);
    expect(r).toEqual({ status: "SUCCESS" });
    expect(calls).toEqual([]);
  });

  it("logs an old Version it cannot read and skips the downgrade and oldest-version checks (it does not refuse)", async () => {
    const log = vi.fn();
    const { d, calls } = deps({ log });
    const r = await runPrepare(event("Update", { Version: "v0.41.2" }, { Version: "latest" }), d);
    expect(r).toEqual({ status: "SUCCESS" });
    expect(calls).toEqual(["migrate", "copyAssets"]);
    expect(log).toHaveBeenCalledWith(
      'the previous version "latest" is not a product version, so the downgrade and oldest-version checks are skipped; the package\'s own line is still checked',
    );
  });

  it("still refuses a package on another line when the old Version cannot be read", async () => {
    const log = vi.fn();
    const { d, calls } = deps({ log });
    const r = await runPrepare(event("Update", { Version: "v0.42.0" }, { Version: "latest" }), d);
    expect(r).toEqual({
      status: "FAILED",
      reason:
        "This package is broken: its template is for v0.42.0, on line 0.42, but the code it loaded is line 0.41. Nothing was changed. Use the template published with the version you want.",
    });
    expect(calls).toEqual([]);
    expect(log).toHaveBeenCalledWith(expect.stringContaining("the package's own line is still checked"));
  });

  it("logs nothing about the old Version when it is empty or readable", async () => {
    for (const old of ["", "v0.41.1"]) {
      const log = vi.fn();
      const { d } = deps({ log });
      await runPrepare(event("Update", { Version: "v0.41.2" }, { Version: old }), d);
      expect(log.mock.calls.map(([m]) => String(m)).some((m) => /not a product version/.test(m))).toBe(false);
    }
  });
});

describe("Prepare once the watchdog has abandoned it (cfn.ts's serve aborts the signal)", () => {
  const ABANDONED = new Error("abandoned by the watchdog");

  it("does not migrate on a create when the signal is already aborted", async () => {
    const controller = new AbortController();
    controller.abort(ABANDONED);
    const { d, calls } = deps();
    await expect(runPrepare(event("Create", { Version: "v0.41.0" }), d, controller.signal)).rejects.toThrow("abandoned by the watchdog");
    expect(calls).toEqual([]);
  });

  it("does not migrate on a same-line update when the signal is already aborted", async () => {
    const controller = new AbortController();
    controller.abort(ABANDONED);
    const { d, calls } = deps();
    await expect(
      runPrepare(event("Update", { Version: "v0.41.2" }, { Version: "v0.41.1" }), d, controller.signal),
    ).rejects.toThrow("abandoned by the watchdog");
    expect(calls).toEqual([]);
  });

  it("does not copy the assets once the signal is aborted during the migration", async () => {
    const controller = new AbortController();
    const { d, calls } = deps();
    d.migrate = vi.fn(async () => {
      calls.push("migrate");
      controller.abort(ABANDONED);
    });
    await expect(runPrepare(event("Create", { Version: "v0.41.0" }), d, controller.signal)).rejects.toThrow("abandoned by the watchdog");
    expect(calls).toEqual(["migrate"]);
  });
});

describe("Prepare on Delete", () => {
  it("empties the assets bucket and never touches the database", async () => {
    const { d, calls } = deps();
    expect(await runPrepare(event("Delete", { Version: "v0.41.0" }), d)).toEqual({ status: "SUCCESS" });
    expect(calls).toEqual(["emptyAssets"]);
  });

  it("answers SUCCESS even when emptying fails, so the stack's own delete reports it", async () => {
    const { d } = deps({ emptyAssets: vi.fn(async () => Promise.reject(new Error("AccessDenied"))) });
    expect(await runPrepare(event("Delete", { Version: "v0.41.0" }), d)).toEqual({ status: "SUCCESS" });
  });
});

describe("Prepare refuses a second set of agents in the dashboard's account", () => {
  const THIS = { ThisAccount: { ResourcePrefix: "opsybots-111122223333" } };
  const STACK = "arn:aws:cloudformation:us-east-1:111122223333:stack/opsybots-dashboard/abc";
  const bucket = "opsybots-111122223333-agent-findings";

  it("with no ThisAccount nothing new is read", async () => {
    for (const type of ["Create", "Update"] as const) {
      const { d } = deps();
      await runPrepare(event(type, { Version: "v0.41.0" }, type === "Update" ? { Version: "v0.41.0" } : undefined), d);
      expect(d.agentsStackId).not.toHaveBeenCalled();
      expect(d.installAccountRow).not.toHaveBeenCalled();
      expect(d.bucketTaken).not.toHaveBeenCalled();
    }
  });

  it("refuses yes when the install account is already connected with other agents", async () => {
    const { d, calls } = deps({ installAccountRow: vi.fn(async () => ({ status: "active", managedByStack: null })) });
    const r = await runPrepare(event("Update", { Version: "v0.41.0", ...THIS }, { Version: "v0.41.0" }), d);
    expect(r).toEqual({ status: "FAILED", reason: OTHER_AGENTS_REFUSAL });
    expect(OTHER_AGENTS_REFUSAL).toBe(
      "This AWS account is already connected to this dashboard with agents of its own. Update again with Scan this account set to no. Those agents keep running and stay connected. Nothing was changed.",
    );
    expect(calls).not.toContain("migrate");
  });

  it("lets through a row this stack already manages", async () => {
    const { d } = deps({ installAccountRow: vi.fn(async () => ({ status: "active", managedByStack: STACK })) });
    const r = await runPrepare(event("Update", { Version: "v0.41.0", ...THIS }, { Version: "v0.41.0" }), d);
    expect(r).toEqual({ status: "SUCCESS" });
    expect(d.bucketTaken).toHaveBeenCalledWith(bucket);
  });

  it("lets through a pending row", async () => {
    const { d } = deps({ installAccountRow: vi.fn(async () => ({ status: "pending", managedByStack: null })) });
    const r = await runPrepare(event("Update", { Version: "v0.41.0", ...THIS }, { Version: "v0.41.0" }), d);
    expect(r).toEqual({ status: "SUCCESS" });
  });

  it("lets a disabled row through to the bucket check: its agents are disconnected or its stack is gone", async () => {
    for (const managedByStack of [null, "arn:aws:cloudformation:us-east-1:111122223333:stack/other-dashboard/def"]) {
      const { d } = deps({ installAccountRow: vi.fn(async () => ({ status: "disabled", managedByStack })) });
      const r = await runPrepare(event("Update", { Version: "v0.41.0", ...THIS }, { Version: "v0.41.0" }), d);
      expect(r).toEqual({ status: "SUCCESS" });
      expect(d.bucketTaken).toHaveBeenCalledWith(bucket);
    }
  });

  it("a disabled row whose bucket name is still taken gets the bucket refusal, not the other-agents one", async () => {
    const { d } = deps({
      installAccountRow: vi.fn(async () => ({ status: "disabled", managedByStack: null })),
      bucketTaken: vi.fn(async () => true),
    });
    const r = await runPrepare(event("Update", { Version: "v0.41.0", ...THIS }, { Version: "v0.41.0" }), d);
    expect(r).toEqual({ status: "FAILED", reason: bucketTakenRefusal(bucket) });
  });

  it("refuses a row whose teardown or disconnect is in progress, with its own message, before anything changes", async () => {
    for (const status of ["tearing_down", "disconnecting"]) {
      for (const managedByStack of [null, STACK]) {
        const { d, calls } = deps({ installAccountRow: vi.fn(async () => ({ status, managedByStack })) });
        const r = await runPrepare(event("Update", { Version: "v0.41.0", ...THIS }, { Version: "v0.41.0" }), d);
        expect(r).toEqual({ status: "FAILED", reason: ACCOUNT_CHANGE_IN_PROGRESS_REFUSAL });
        expect(d.bucketTaken).not.toHaveBeenCalled();
        expect(calls).toEqual([]);
      }
    }
    expect(ACCOUNT_CHANGE_IN_PROGRESS_REFUSAL).toBe(
      "A teardown or disconnect of this AWS account is in progress in this dashboard. Finish it or cancel it on the " +
        "Accounts page, then update again. Nothing was changed.",
    );
  });

  it("refuses an active row marked by a different dashboard stack", async () => {
    const other = "arn:aws:cloudformation:us-east-1:111122223333:stack/other-dashboard/def";
    const { d, calls } = deps({ installAccountRow: vi.fn(async () => ({ status: "active", managedByStack: other })) });
    const r = await runPrepare(event("Update", { Version: "v0.41.0", ...THIS }, { Version: "v0.41.0" }), d);
    expect(r).toEqual({ status: "FAILED", reason: OTHER_AGENTS_REFUSAL });
    expect(calls).not.toContain("migrate");
  });

  it("refuses nothing while the agents stack exists", async () => {
    const { d } = deps({
      agentsStackId: vi.fn(async () => "arn:aws:cloudformation:us-east-1:111122223333:stack/x-AgentsStack/u"),
      installAccountRow: vi.fn(async () => ({ status: "active", managedByStack: null })),
      bucketTaken: vi.fn(async () => true),
    });
    const r = await runPrepare(event("Update", { Version: "v0.41.0", ...THIS }, { Version: "v0.41.0" }), d);
    expect(r).toEqual({ status: "SUCCESS" });
    expect(d.installAccountRow).not.toHaveBeenCalled();
    expect(d.bucketTaken).not.toHaveBeenCalled();
  });

  it("on a create reads no row and checks the bucket", async () => {
    const { d } = deps();
    expect(await runPrepare(event("Create", { Version: "v0.41.0", ...THIS }), d)).toEqual({ status: "SUCCESS" });
    expect(d.installAccountRow).not.toHaveBeenCalled();
    expect(d.bucketTaken).toHaveBeenCalledWith(bucket);
  });

  it("on a create reads AgentsStack too, so a boundary without the grant fails the create, and ignores the answer", async () => {
    // Whatever the read answers, a create has no agents of its own yet: the bucket is still checked.
    const { d } = deps({
      agentsStackId: vi.fn(async () => "arn:aws:cloudformation:us-east-1:111122223333:stack/x-AgentsStack/u"),
      bucketTaken: vi.fn(async () => true),
    });
    const r = await runPrepare(event("Create", { Version: "v0.41.0", ...THIS }), d);
    expect(d.agentsStackId).toHaveBeenCalledOnce();
    expect(r).toEqual({ status: "FAILED", reason: bucketTakenCreateRefusal(bucket) });
  });

  it("maps an AccessDenied from the AgentsStack read to a refusal naming the grant and the boundary, on a create", async () => {
    const denied = Object.assign(new Error("User: arn:aws:sts::111122223333:assumed-role/x/y is not authorized to perform: cloudformation:DescribeStackResource"), {
      name: "AccessDenied",
      $metadata: { httpStatusCode: 403 },
    });
    const { d, calls } = deps({ agentsStackId: vi.fn(async () => Promise.reject(denied)) });
    const r = await runPrepare(event("Create", { Version: "v0.41.0", ...THIS }), d);
    expect(r).toEqual({ status: "FAILED", reason: describeStackResourceRefusal("Create", denied) });
    const reason = describeStackResourceRefusal("Create", denied);
    expect(reason).toContain("cloudformation:DescribeStackResource");
    expect(reason).toContain("Permissions boundary ARN");
    expect(reason).toContain("Nothing was installed.");
    expect(reason).toContain("create the stack again");
    expect(reason).toContain(denied.message);
    expect(d.bucketTaken).not.toHaveBeenCalled();
    expect(calls).toEqual([]);
  });

  it("maps an AccessDenied from the AgentsStack read to the update copy of the refusal, on an update", async () => {
    for (const name of ["AccessDenied", "AccessDeniedException"]) {
      const denied = Object.assign(new Error("not authorized"), { name });
      const { d, calls } = deps({ agentsStackId: vi.fn(async () => Promise.reject(denied)) });
      const r = await runPrepare(event("Update", { Version: "v0.41.0", ...THIS }, { Version: "v0.41.0" }), d);
      expect(r).toEqual({ status: "FAILED", reason: describeStackResourceRefusal("Update", denied) });
      const reason = describeStackResourceRefusal("Update", denied);
      expect(reason).toContain("cloudformation:DescribeStackResource");
      expect(reason).toContain("Permissions boundary ARN");
      expect(reason).toContain("Nothing was changed.");
      expect(reason).toContain("update the stack again");
      expect(d.installAccountRow).not.toHaveBeenCalled();
      expect(calls).toEqual([]);
    }
  });

  it("lets any other error from the AgentsStack read propagate", async () => {
    const throttled = Object.assign(new Error("Rate exceeded"), { name: "Throttling" });
    for (const type of ["Create", "Update"] as const) {
      const { d } = deps({ agentsStackId: vi.fn(async () => Promise.reject(throttled)) });
      await expect(
        runPrepare(event(type, { Version: "v0.41.0", ...THIS }, type === "Update" ? { Version: "v0.41.0" } : undefined), d),
      ).rejects.toBe(throttled);
    }
  });

  it("a taken bucket is refused on a create with the create copy, before anything changes", async () => {
    const { d, calls } = deps({ bucketTaken: vi.fn(async () => true) });
    const r = await runPrepare(event("Create", { Version: "v0.41.0", ...THIS }), d);
    expect(r).toEqual({ status: "FAILED", reason: bucketTakenCreateRefusal(bucket) });
    expect(bucketTakenCreateRefusal(bucket)).toBe(
      "The findings bucket name opsybots-111122223333-agent-findings is already taken, by agents left from an earlier install or by another AWS account. Create the stack again with Scan this account set to no, or with Agents' resource prefix set to another prefix. Nothing was installed.",
    );
    expect(calls).toEqual([]);
  });

  it("a taken bucket is refused on an update with the update copy", async () => {
    const { d, calls } = deps({ bucketTaken: vi.fn(async () => true) });
    const r = await runPrepare(event("Update", { Version: "v0.41.0", ...THIS }, { Version: "v0.41.0" }), d);
    expect(r).toEqual({ status: "FAILED", reason: bucketTakenRefusal(bucket) });
    expect(bucketTakenRefusal(bucket)).toBe(
      "The findings bucket name opsybots-111122223333-agent-findings is already taken, by agents left from an earlier install or by another AWS account. Update again with Scan this account set to no, or set Agents' resource prefix to another prefix. Nothing was changed.",
    );
    expect(calls).toEqual([]);
  });

  it("the guard runs after the version checks", async () => {
    const { d } = deps({ bucketTaken: vi.fn(async () => true) });
    const r = await runPrepare(event("Update", { Version: "v0.41.0", ...THIS }, { Version: "v0.41.1" }), d);
    expect(r.status === "FAILED" && r.reason).toContain("is older");
    expect(d.bucketTaken).not.toHaveBeenCalled();
  });

  it("a rollback with ThisAccount and an unmarked row still answers SUCCESS", async () => {
    const { d } = deps({
      isRollingBack: vi.fn(async () => true),
      installAccountRow: vi.fn(async () => ({ status: "active", managedByStack: null })),
      bucketTaken: vi.fn(async () => true),
    });
    const r = await runPrepare(event("Update", { Version: "v0.41.0", ...THIS }, { Version: "v0.41.0" }), d);
    expect(r).toEqual({ status: "SUCCESS" });
    expect(d.agentsStackId).not.toHaveBeenCalled();
    expect(d.installAccountRow).not.toHaveBeenCalled();
    expect(d.bucketTaken).not.toHaveBeenCalled();
  });

  it("fails a ThisAccount without a usable ResourcePrefix, before migrating", async () => {
    for (const bad of [{}, { ResourcePrefix: "" }, { ResourcePrefix: 5 }, "x"]) {
      const { d, calls } = deps();
      const r = await runPrepare(event("Create", { Version: "v0.41.0", ThisAccount: bad }), d);
      expect(r).toEqual({ status: "FAILED", reason: "The ThisAccount property is malformed. Nothing was changed." });
      expect(calls).toEqual([]);
    }
  });
});
