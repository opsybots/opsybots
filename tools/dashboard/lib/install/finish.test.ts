// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { runInstall, type InstallStepDeps } from "./finish";
import type { CfnEvent } from "./cfn";
import type { EnsureInstallResult } from "./bootstrap";
import { ONBOARDING_AGENTS } from "@/lib/onboarding/agents";

const PROPS = {
  Version: "v0.38.0",
  OrganizationName: "Acme",
  AdminEmail: "Admin@Acme.com",
  SmokeUrl: "https://abc.execute-api.us-east-1.amazonaws.com/app/api/health",
};

function event(type: CfnEvent["RequestType"], props: Record<string, string> = PROPS): CfnEvent {
  return {
    RequestType: type,
    ResponseURL: "https://example.invalid/r",
    StackId: "arn:aws:cloudformation:us-east-1:111122223333:stack/opsybots-dashboard/abc",
    RequestId: "r",
    ResourceType: "Custom::OpsybotsInstall",
    LogicalResourceId: "Install",
    ResourceProperties: { ServiceToken: "arn:x", ...props },
    ...(type === "Update" ? { OldResourceProperties: { ServiceToken: "arn:x", ...PROPS, Version: "v0.37.0" } } : {}),
  };
}

const RESULT: EnsureInstallResult = {
  tenantCreated: true,
  admin: { userId: "u", membershipId: "m", loginCreated: true, membershipCreated: true, previousRole: null },
};

function deps(over: Partial<InstallStepDeps> = {}) {
  const calls: string[] = [];
  const d: InstallStepDeps = {
    isRollingBack: vi.fn(async () => false),
    waitForHealthy: vi.fn(async () => {
      calls.push("smoke");
      return { ok: true as const };
    }),
    ensureInstall: vi.fn(async () => {
      calls.push("ensureInstall");
      return RESULT;
    }),
    thisAccount: vi.fn(async () => {
      calls.push("thisAccount");
    }),
    log: () => {},
    ...over,
  };
  return { d, calls };
}

describe("Install (install package spec 4.6)", () => {
  it("checks health through SmokeUrl, then runs ensureInstall last", async () => {
    const { d, calls } = deps();
    expect(await runInstall(event("Create"), d)).toEqual({ status: "SUCCESS" });
    expect(calls).toEqual(["smoke", "ensureInstall"]);
    expect(d.waitForHealthy).toHaveBeenCalledWith(PROPS.SmokeUrl);
    expect(d.ensureInstall).toHaveBeenCalledWith(
      { organizationName: "Acme", adminEmail: "Admin@Acme.com" },
      expect.any(Function),
    );
  });

  it("fails without emailing anyone when the health check gives up", async () => {
    const { d, calls } = deps({ waitForHealthy: vi.fn(async () => ({ ok: false as const, last: "HTTP 502" })) });
    const r = await runInstall(event("Update"), d);
    expect(r).toEqual({
      status: "FAILED",
      reason:
        "v0.38.0 did not pass its health check at https://abc.execute-api.us-east-1.amazonaws.com/app/api/health within five minutes (the last answer was HTTP 502). The stack rolls back.",
    });
    expect(calls).toEqual([]);
  });

  it("fails with ensureInstall's message", async () => {
    const { d } = deps({ ensureInstall: vi.fn(async () => Promise.reject(new Error("The admin email \"x\" is not a valid email address."))) });
    expect(await runInstall(event("Create"), d)).toEqual({ status: "FAILED", reason: 'The admin email "x" is not a valid email address.' });
  });

  it("fails with a Reason the customer can act on when ensureInstall's error has no message", async () => {
    const { d } = deps({ ensureInstall: vi.fn(async () => Promise.reject(new Error(""))) });
    expect(await runInstall(event("Create"), d)).toEqual({
      status: "FAILED",
      reason: "The install step failed without a message; see the install function's log group.",
    });
  });

  it("logs the thrown value when ensureInstall's error has no message, and only then", async () => {
    const log = vi.fn();
    const { d } = deps({ log, ensureInstall: vi.fn(async () => Promise.reject({ code: 42 })) });
    expect(await runInstall(event("Create"), d)).toEqual({
      status: "FAILED",
      reason: "The install step failed without a message; see the install function's log group.",
    });
    expect(log).toHaveBeenCalledTimes(1);
    expect(String(log.mock.calls[0]![0])).toContain("code: 42");

    const quiet = vi.fn();
    const named = deps({ log: quiet, ensureInstall: vi.fn(async () => Promise.reject(new Error("boom"))) });
    expect(await runInstall(event("Create"), named.d)).toEqual({ status: "FAILED", reason: "boom" });
    expect(quiet).not.toHaveBeenCalled();
  });

  it("passes a rollback through", async () => {
    const { d, calls } = deps({ isRollingBack: vi.fn(async () => true) });
    expect(await runInstall(event("Update"), d)).toEqual({ status: "SUCCESS" });
    expect(calls).toEqual([]);
  });

  it("does nothing on Delete", async () => {
    const { d, calls } = deps();
    expect(await runInstall(event("Delete"), d)).toEqual({ status: "SUCCESS" });
    expect(calls).toEqual([]);
    expect(d.isRollingBack).not.toHaveBeenCalled();
  });

  it("stops before ensureInstall once the watchdog has abandoned it", async () => {
    const controller = new AbortController();
    const { d } = deps({
      waitForHealthy: vi.fn(async () => {
        controller.abort(new Error("abandoned by the watchdog"));
        return { ok: true as const };
      }),
    });
    await expect(runInstall(event("Create"), d, controller.signal)).rejects.toThrow("abandoned by the watchdog");
    expect(d.ensureInstall).not.toHaveBeenCalled();
  });

  describe("ThisAccount", () => {
    const THIS = {
      StackId: "arn:aws:cloudformation:us-east-1:111122223333:stack/agents/u1",
      ResourcePrefix: "opsybots-111122223333",
      ExternalId: "ext",
      Regions: "us-east-1",
      Agents: Object.fromEntries(ONBOARDING_AGENTS.map((a) => [a.cfnParam, "yes"])),
    };
    const withThis = (type: CfnEvent["RequestType"]): CfnEvent => {
      const e = event(type);
      e.ResourceProperties = { ...e.ResourceProperties, ThisAccount: THIS };
      return e;
    };

    it("runs the smoke check before ensureInstall, and hands it a beforeAdmin that registers the account", async () => {
      const { d, calls } = deps();
      const e = withThis("Create");
      expect(await runInstall(e, d)).toEqual({ status: "SUCCESS" });
      expect(calls).toEqual(["smoke", "ensureInstall"]);
      const before = vi.mocked(d.ensureInstall).mock.calls[0]![1]!;
      await before();
      expect(d.thisAccount).toHaveBeenCalledWith(e, expect.objectContaining({ stackId: THIS.StackId, resourcePrefix: THIS.ResourcePrefix }));
    });

    it("an absent ThisAccount clears with the event's StackId", async () => {
      const { d } = deps();
      const e = event("Update");
      await runInstall(e, d);
      await vi.mocked(d.ensureInstall).mock.calls[0]![1]!();
      expect(d.thisAccount).toHaveBeenCalledWith(e, null);
      expect(vi.mocked(d.thisAccount).mock.calls[0]![0].StackId).toBe(e.StackId);
    });

    it("an invalid ThisAccount fails the resource and creates no login", async () => {
      const { d, calls } = deps();
      const e = event("Create");
      e.ResourceProperties = { ...e.ResourceProperties, ThisAccount: { ResourcePrefix: "x" } };
      const r = await runInstall(e, d);
      expect(r).toMatchObject({ status: "FAILED" });
      expect((r as { reason: string }).reason).toContain("ThisAccount");
      expect(calls).toEqual([]);
      expect(d.waitForHealthy).not.toHaveBeenCalled();
    });

    it("a rollback to properties with ThisAccount registers again, best effort", async () => {
      const { d } = deps({
        isRollingBack: vi.fn(async () => true),
        thisAccount: vi.fn(async () => Promise.reject(new Error("db down"))),
      });
      expect(await runInstall(withThis("Update"), d)).toEqual({ status: "SUCCESS" });
      expect(d.thisAccount).toHaveBeenCalledTimes(1);
      expect(d.ensureInstall).not.toHaveBeenCalled();
      expect(d.waitForHealthy).not.toHaveBeenCalled();
    });

    it("a rollback to properties without ThisAccount touches nothing", async () => {
      const { d } = deps({ isRollingBack: vi.fn(async () => true) });
      expect(await runInstall(event("Update"), d)).toEqual({ status: "SUCCESS" });
      expect(d.thisAccount).not.toHaveBeenCalled();
    });
  });
});
