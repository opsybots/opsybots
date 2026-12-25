// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { Readable } from "node:stream";
import { S3Client, ListObjectsV2Command } from "@aws-sdk/client-s3";
import { probeConnection, probeBedrockAccess, type ProbeDeps, type ProbeInput } from "./verify";

const input: ProbeInput = {
  roleArn: "arn:aws:iam::111122223333:role/opsybots-dashboard-reader",
  externalId: "secret",
  region: "us-east-1",
  bucket: "opsybots-agent-findings",
};
const creds = { accessKeyId: "a", secretAccessKey: "b", sessionToken: "c" };

describe("probeConnection", () => {
  it("awaiting_stack on a definite AccessDenied (role not up / trust mismatch)", async () => {
    const deps: ProbeDeps = {
      assumeRole: async () => { throw Object.assign(new Error("denied"), { name: "AccessDenied" }); },
      listFindings: async () => true,
    };
    expect(await probeConnection(input, deps)).toEqual({ state: "awaiting_stack" });
  });

  it("unknown on a transient STS error (not a trust failure)", async () => {
    const deps: ProbeDeps = {
      assumeRole: async () => { throw Object.assign(new Error("slow down"), { name: "ThrottlingException" }); },
      listFindings: async () => true,
    };
    expect(await probeConnection(input, deps)).toEqual({ state: "unknown" });
  });

  it("scanning when role works but no findings yet", async () => {
    const deps: ProbeDeps = { assumeRole: async () => creds, listFindings: async () => false };
    expect(await probeConnection(input, deps)).toEqual({ state: "scanning" });
  });

  it("active when role works and findings exist", async () => {
    const deps: ProbeDeps = { assumeRole: async () => creds, listFindings: async () => true };
    expect(await probeConnection(input, deps)).toEqual({ state: "active" });
  });

  it("scanning when role works but the findings list throws (bucket not ready)", async () => {
    const deps: ProbeDeps = {
      assumeRole: async () => creds,
      listFindings: async () => { throw new Error("NoSuchBucket"); },
    };
    expect(await probeConnection(input, deps)).toEqual({ state: "scanning" });
  });

  // A findings bucket in another Region is not "not ready yet". S3 answers every list with a
  // redirect naming the Region the bucket lives in, and the probe's client does not follow it
  // (followRegionRedirects is off), so it would read as "scanning" forever. These run the REAL
  // S3 client against a stubbed HTTP response, so they pin the error shape the SDK actually
  // throws rather than one written to match the code.
  it("wrong_region, carrying the Region S3 named, when the bucket lives elsewhere", async () => {
    const err = await s3ErrorFor(301, { "x-amz-bucket-region": "eu-west-1" }, "PermanentRedirect");
    const deps: ProbeDeps = { assumeRole: async () => creds, listFindings: async () => { throw err; } };
    expect(await probeConnection(input, deps)).toEqual({ state: "wrong_region", bucketRegion: "eu-west-1" });
  });

  it("wrong_region on the SDK's other redirect shape, a 400 IllegalLocationConstraintException", async () => {
    const err = await s3ErrorFor(
      400,
      { "x-amz-bucket-region": "ap-southeast-2" },
      "IllegalLocationConstraintException",
    );
    const deps: ProbeDeps = { assumeRole: async () => creds, listFindings: async () => { throw err; } };
    expect(await probeConnection(input, deps)).toEqual({
      state: "wrong_region",
      bucketRegion: "ap-southeast-2",
    });
  });

  it("scanning when a redirect carries no Region header", async () => {
    const err = await s3ErrorFor(301, {}, "PermanentRedirect");
    const deps: ProbeDeps = { assumeRole: async () => creds, listFindings: async () => { throw err; } };
    expect(await probeConnection(input, deps)).toEqual({ state: "scanning" });
  });

  it("scanning when the redirect names the connection's own Region", async () => {
    // Telling an admin "the bucket is in us-east-1, but this connection is set up for us-east-1"
    // would send them to remove a connection with nothing wrong with its Region.
    const err = await s3ErrorFor(301, { "x-amz-bucket-region": "us-east-1" }, "PermanentRedirect");
    const deps: ProbeDeps = { assumeRole: async () => creds, listFindings: async () => { throw err; } };
    expect(await probeConnection(input, deps)).toEqual({ state: "scanning" });
  });

  it("scanning when the Region header is not shaped like a Region", async () => {
    // It is interpolated into copy an admin acts on, so only a Region-shaped value is believed.
    const err = await s3ErrorFor(301, { "x-amz-bucket-region": "<b>eu-west-1</b>" }, "PermanentRedirect");
    const deps: ProbeDeps = { assumeRole: async () => creds, listFindings: async () => { throw err; } };
    expect(await probeConnection(input, deps)).toEqual({ state: "scanning" });
  });

  it("scanning when a 403 carries the Region header (denied, not redirected)", async () => {
    // S3 sends x-amz-bucket-region on more than redirects. Only the statuses the SDK itself treats
    // as a redirect mean the bucket is somewhere else.
    const err = await s3ErrorFor(403, { "x-amz-bucket-region": "eu-west-1" }, "AccessDenied");
    const deps: ProbeDeps = { assumeRole: async () => creds, listFindings: async () => { throw err; } };
    expect(await probeConnection(input, deps)).toEqual({ state: "scanning" });
  });
});

/**
 * The error the real S3 client throws for one ListObjectsV2 answered with `status`, `headers`
 * and an S3 error document whose Code is `code`. No network: the request handler is a stub.
 * Configured as liveProbeDeps configures its client, minus the timeouts, so region redirects
 * are not followed.
 */
async function s3ErrorFor(status: number, headers: Record<string, string>, code: string): Promise<unknown> {
  const body =
    `<?xml version="1.0" encoding="UTF-8"?>\n<Error><Code>${code}</Code>` +
    `<Message>stubbed</Message><RequestId>R</RequestId><HostId>H</HostId></Error>`;
  const s3 = new S3Client({
    region: input.region,
    credentials: { accessKeyId: "a", secretAccessKey: "b" },
    maxAttempts: 1,
    requestHandler: {
      handle: async () => ({
        response: {
          statusCode: status,
          headers: { "content-type": "application/xml", ...headers },
          body: Readable.from([Buffer.from(body)]),
        },
      }),
    },
  });
  try {
    await s3.send(new ListObjectsV2Command({ Bucket: input.bucket, Prefix: "agent_id=", MaxKeys: 1 }));
  } catch (err) {
    return err;
  }
  throw new Error("the stubbed S3 call did not throw");
}


describe("probeBedrockAccess", () => {
  const euInput: ProbeInput = { ...input, region: "eu-west-1" };

  it("reports ok when the call succeeds", async () => {
    const cause = await probeBedrockAccess(euInput, {
      assumeRole: async () => creds,
      invoke: async () => undefined,
    });
    expect(cause).toBe("ok");
  });

  it("reports an ungranted model", async () => {
    const cause = await probeBedrockAccess(euInput, {
      assumeRole: async () => creds,
      invoke: async () => {
        throw Object.assign(new Error("You don't have access to the model with the specified model ID."), {
          name: "AccessDeniedException",
        });
      },
    });
    expect(cause).toBe("model_access_not_granted");
  });

  it("reports ok when the role itself cannot be assumed", async () => {
    // That is probeConnection's job to report, not this one's. Sending a disconnected account to
    // Anthropic's use-case form would send the customer to fix the wrong thing entirely.
    const cause = await probeBedrockAccess(euInput, {
      assumeRole: async () => {
        throw Object.assign(new Error("denied"), { name: "AccessDenied" });
      },
      invoke: async () => undefined,
    });
    expect(cause).toBe("ok");
  });
});
