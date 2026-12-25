// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { webcrypto } from "node:crypto";
import { PHYSICAL_IDS, RESOURCE_TYPES, dispatch, serverActionsKeyStep, type Steps } from "./lambda-install";
import type { CfnEvent } from "../lib/install/cfn";

function event(resourceType: string, requestType: CfnEvent["RequestType"] = "Create"): CfnEvent {
  return {
    RequestType: requestType,
    ResponseURL: "https://example.invalid/r",
    StackId: "arn:aws:cloudformation:us-east-1:111122223333:stack/opsybots-dashboard/abc",
    RequestId: "r",
    ResourceType: resourceType,
    LogicalResourceId: "X",
    ResourceProperties: { ServiceToken: "arn:x" },
  };
}

function steps(): Steps {
  return {
    serverActionsKey: vi.fn(async () => ({ status: "SUCCESS" as const })),
    prepare: vi.fn(async () => ({ status: "SUCCESS" as const })),
    install: vi.fn(async () => ({ status: "SUCCESS" as const })),
  };
}

describe("lambda-install (install package spec 4.6)", () => {
  it("sends each resource type to its own step", async () => {
    const s = steps();
    await dispatch(event(RESOURCE_TYPES.serverActionsKey), s);
    await dispatch(event(RESOURCE_TYPES.prepare), s);
    await dispatch(event(RESOURCE_TYPES.install), s);
    expect(s.serverActionsKey).toHaveBeenCalledTimes(1);
    expect(s.prepare).toHaveBeenCalledTimes(1);
    expect(s.install).toHaveBeenCalledTimes(1);
  });

  it("passes serve's abort signal to the step it runs", async () => {
    const s = steps();
    const signal = new AbortController().signal;
    const prepare = event(RESOURCE_TYPES.prepare);
    const install = event(RESOURCE_TYPES.install);
    await dispatch(prepare, s, signal);
    await dispatch(install, s, signal);
    // By identity: the step must get the very signal serve handed over, not an equivalent one.
    const [prepareEvent, prepareSignal] = vi.mocked(s.prepare).mock.calls[0]!;
    const [installEvent, installSignal] = vi.mocked(s.install).mock.calls[0]!;
    expect(prepareEvent).toBe(prepare);
    expect(prepareSignal).toBe(signal);
    expect(installEvent).toBe(install);
    expect(installSignal).toBe(signal);
  });

  it("refuses a resource type it does not serve, but lets one be deleted", async () => {
    const s = steps();
    expect(await dispatch(event("Custom::Something"), s)).toEqual({
      status: "FAILED",
      reason: "The install function does not serve Custom::Something.",
    });
    expect(await dispatch(event("Custom::Something", "Delete"), s)).toEqual({ status: "SUCCESS" });
  });

  it("names one constant physical id per resource", () => {
    expect(PHYSICAL_IDS).toEqual({
      "Custom::OpsybotsServerActionsKey": "opsybots-server-actions-key",
      "Custom::OpsybotsPrepare": "opsybots-prepare",
      "Custom::OpsybotsInstall": "opsybots-install",
    });
  });

  it("returns the Server Actions key as NoEcho data, importable as AES-GCM", async () => {
    const out = await serverActionsKeyStep(event(RESOURCE_TYPES.serverActionsKey));
    expect(out).toMatchObject({ status: "SUCCESS", noEcho: true });
    const key = out.status === "SUCCESS" ? out.data?.Key : undefined;
    expect(key).toBeDefined();
    await expect(webcrypto.subtle.importKey("raw", Buffer.from(key!, "base64"), "AES-GCM", true, ["encrypt"])).resolves.toBeDefined();
  });

  it("makes no key on Delete", async () => {
    expect(await serverActionsKeyStep(event(RESOURCE_TYPES.serverActionsKey, "Delete"))).toEqual({ status: "SUCCESS" });
  });
});
