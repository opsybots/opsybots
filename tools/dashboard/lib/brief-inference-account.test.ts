// SPDX-License-Identifier: Apache-2.0
// Where the weekly brief's model call RUNS: whose AWS account the inference runs in, which
// matters most for data protection. Every scanning agent already calls Bedrock in the customer's
// account; this is the brief catching up.
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";

const sendMock = vi.fn();
const hubSendMock = vi.fn();
/** Which region each own-Bedrock client build asked for, so the fallback's geography is assertable. */
const hubRegions: (string | undefined)[] = [];

vi.mock("@/lib/aws/bedrock", async (importOriginal) => {
  const real = await importOriginal<typeof import("@/lib/aws/bedrock")>();
  return {
    ...real,
    hubBedrockClient: (region?: string) => {
      hubRegions.push(region);
      return { send: hubSendMock };
    },
    invokeClaudeJson: async (opts: { client?: { send: (c: unknown) => unknown } }) => {
      // Stands in for the SDK round trip: whichever client was handed in is the one that runs,
      // which is exactly the fact under test.
      const client = opts.client ?? { send: hubSendMock };
      return (await client.send({})) as string;
    },
  };
});

import { narrativeDepsFor } from "./brief-narrative";
import type { AccountContext } from "./aws/client";

function ctxWith(accountId: string | null, region = "us-east-1"): AccountContext {
  return {
    accountId,
    label: "Acme",
    region,
    resourcePrefix: "x",
    bucket: "b",
    clients: { bedrock: { send: sendMock } } as unknown as AccountContext["clients"],
  };
}

class AccessDenied extends Error {
  constructor() {
    super("not authorized to perform bedrock:InvokeModel");
    this.name = "AccessDeniedException";
  }
}

beforeEach(() => {
  sendMock.mockReset();
  hubSendMock.mockReset();
  hubRegions.length = 0;
});

describe("narrativeDepsFor", () => {
  it("runs the model call on the CONNECTED ACCOUNT's Bedrock client", async () => {
    sendMock.mockResolvedValue("customer");
    const out = await narrativeDepsFor(ctxWith("111122223333")).invoke("sys", "user");
    expect(out.text).toBe("customer");
    expect(out.modelId).toBe("us.anthropic.claude-sonnet-4-6");
    expect(sendMock).toHaveBeenCalledOnce();
    expect(hubSendMock).not.toHaveBeenCalled();
  });

  it("falls back to the dashboard's own Bedrock when the customer's stack predates the grant", async () => {
    // An account that has not upgraded answers AccessDenied. The brief must still ship: the
    // upgrade is customer-executed and may lag for weeks.
    sendMock.mockRejectedValue(new AccessDenied());
    hubSendMock.mockResolvedValue("hub");
    // The marker is a raw stream write, not console.error.
    const errSpy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    const out = await narrativeDepsFor(ctxWith("111122223333")).invoke("sys", "user");
    expect(out.text).toBe("hub");
    expect(hubSendMock).toHaveBeenCalledOnce();
    // The fallback is otherwise invisible, so this marker is the only way to count how many
    // accounts are still outside the in-account-inference property.
    expect(errSpy).toHaveBeenCalledWith(
      expect.stringContaining('"opsEvent":"brief_inference_fell_back_to_hub"'),
    );
    errSpy.mockRestore();
  });

  it("keeps the account's GEOGRAPHY on the fallback, changing only whose credentials pay", async () => {
    // The fallback exists because the customer's credentials were refused. That is a spend
    // problem, not a residency one, so retrying in the default Bedrock region (us-east-1) would
    // move an EU customer's findings to the United States for as long as their access stayed
    // broken. Same model id, same region, different identity.
    sendMock.mockRejectedValue(new AccessDenied());
    hubSendMock.mockResolvedValue("hub");
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    // The fallback also fires the brief_inference_fell_back_to_hub marker, a raw stream write,
    // not console.error.
    const stderrSpy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    const out = await narrativeDepsFor(ctxWith("111122223333", "eu-west-1")).invoke("sys", "user");
    expect(out.text).toBe("hub");
    expect(hubRegions).toEqual(["eu-west-1"]);
    // And the recorded id is what actually ran, which is now the eu profile rather than
    // the dashboard's default one.
    expect(out.modelId).toBe("eu.anthropic.claude-sonnet-4-6");
    errSpy.mockRestore();
    stderrSpy.mockRestore();
  });

  it("degrades rather than crossing a geography when the dashboard's own Bedrock is refused too", async () => {
    // Third rail: if the dashboard's own credentials are refused in the customer's geography there is no
    // in-geography path left, and the answer is a brief with no narrative, NOT a brief composed
    // somewhere else. The caller's .catch turns this into composed.degraded, which the backoff
    // and the briefDegradedStuck alert already handle.
    sendMock.mockRejectedValue(new AccessDenied());
    hubSendMock.mockRejectedValue(new AccessDenied());
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    // The fallback attempt also fires the brief_inference_fell_back_to_hub marker before the
    // own-Bedrock retry itself fails; that marker is a raw stream write, not console.error.
    const stderrSpy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    await expect(
      narrativeDepsFor(ctxWith("111122223333", "eu-west-1")).invoke("sys", "user"),
    ).rejects.toThrow();
    expect(hubRegions).toEqual(["eu-west-1"]); // never retried anywhere else
    errSpy.mockRestore();
    stderrSpy.mockRestore();
  });

  it("uses the default Bedrock region when there is no connected account", async () => {
    // No customer, so no customer geography to respect; the default Bedrock region is correct
    // here. This path hands invokeClaudeJson no client at all and lets it default, so the
    // assertable signal is the model id rather than the client: us-east-1 resolves to the `us.`
    // profile.
    hubSendMock.mockResolvedValue("hub");
    const out = await narrativeDepsFor(ctxWith(null)).invoke("sys", "user");
    expect(out.text).toBe("hub");
    expect(out.modelId).toBe("us.anthropic.claude-sonnet-4-6");
  });

  it("carries the account's geography on the fallback marker", async () => {
    // For attribution, not for a residency alarm: the retry stays in the account's geography, so
    // this says which geography the dashboard's own role ran the brief in while their access is broken.
    sendMock.mockRejectedValue(new AccessDenied());
    hubSendMock.mockResolvedValue("hub");
    // The marker is a raw stream write, not console.error.
    const errSpy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    await narrativeDepsFor(ctxWith("111122223333", "eu-west-1")).invoke("sys", "user");
    expect(errSpy).toHaveBeenCalledWith(expect.stringContaining('"geo":"eu"'));
    errSpy.mockRestore();
  });

  it("does NOT fall back on a non-AccessDenied failure", async () => {
    // A throttle or a model error must surface and degrade the brief as before. Silently
    // retrying every failure on the dashboard's own Bedrock would move the whole fleet's spend back
    // onto the dashboard's own account one transient error at a time, which is the opposite of the
    // point.
    sendMock.mockRejectedValue(Object.assign(new Error("slow down"), { name: "ThrottlingException" }));
    await expect(narrativeDepsFor(ctxWith("111122223333")).invoke("sys", "user")).rejects.toThrow(
      "slow down",
    );
    expect(hubSendMock).not.toHaveBeenCalled();
  });

  it("uses the dashboard's own Bedrock for a context with no connected account", async () => {
    // Tenants that have not connected an account have no customer credentials to borrow, so they
    // compose on the dashboard's own Bedrock as before.
    hubSendMock.mockResolvedValue("hub");
    const out = await narrativeDepsFor(ctxWith(null)).invoke("sys", "user");
    expect(out.text).toBe("hub");
    expect(out.modelId).toBe("us.anthropic.claude-sonnet-4-6");
    expect(sendMock).not.toHaveBeenCalled();
  });
});

describe("the dashboard's own Bedrock region (install package spec 4.13, decision 17)", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("composes a brief with no connected account in the install's own region", async () => {
    vi.stubEnv("AWS_REGION", "eu-central-1");
    hubSendMock.mockResolvedValue("hub");
    const out = await narrativeDepsFor(ctxWith(null)).invoke("sys", "user");
    expect(out.modelId).toBe("eu.anthropic.claude-sonnet-4-6");
    expect(hubRegions).toEqual(["eu-central-1"]);
  });
  it("keeps the connected account's own region on the fallback", async () => {
    vi.stubEnv("AWS_REGION", "us-east-1");
    sendMock.mockRejectedValue(new AccessDenied());
    hubSendMock.mockResolvedValue("hub");
    const errSpy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    await narrativeDepsFor(ctxWith("111122223333", "eu-west-1")).invoke("sys", "user");
    errSpy.mockRestore();
    expect(hubRegions).toEqual(["eu-west-1"]);
  });
});
