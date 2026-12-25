// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";

const s3Ctor = vi.fn();
const lambdaCtor = vi.fn();
const eventbridgeCtor = vi.fn();
const stsCtor = vi.fn();

vi.mock("@aws-sdk/client-s3", () => ({ S3Client: vi.fn(function (c) { return s3Ctor(c); }) }));
vi.mock("@aws-sdk/client-lambda", () => ({ LambdaClient: vi.fn(function (c) { return lambdaCtor(c); }) }));
vi.mock("@aws-sdk/client-eventbridge", () => ({
  EventBridgeClient: vi.fn(function (c) { return eventbridgeCtor(c); }),
}));
vi.mock("@aws-sdk/client-sts", () => ({ STSClient: vi.fn(function (c) { return stsCtor(c); }) }));

beforeEach(() => {
  s3Ctor.mockReset();
  lambdaCtor.mockReset();
  eventbridgeCtor.mockReset();
  stsCtor.mockReset();
});

/**
 * The SDK's node handler defaults to NO request timeout (#183), so a socket that opens and then
 * goes quiet hangs until the OS gives up.
 *
 * This is asserted at the CONSTRUCTOR rather than by observing a timeout, because a test that
 * actually waits 8 seconds is not a test anyone runs. What matters is that every client
 * clientsFor builds carries the setting: the background sweep's wall-clock deadline is only a
 * bound if the calls it measures can be interrupted, and one wedged read would otherwise hang the
 * pass until the watchdog kills it, holding the sweep's job lease so later passes stand down until
 * it expires.
 */
describe("clientsFor timeouts", () => {
  it("gives every client a request and connection timeout", async () => {
    const { clientsFor, AWS_REQUEST_TIMEOUT_MS, AWS_CONNECTION_TIMEOUT_MS } = await import("./client");
    clientsFor({ region: "us-east-1" });

    for (const ctor of [s3Ctor, lambdaCtor, eventbridgeCtor, stsCtor]) {
      expect(ctor).toHaveBeenCalledOnce();
      expect(ctor.mock.calls[0]![0].requestHandler).toEqual({
        requestTimeout: AWS_REQUEST_TIMEOUT_MS,
        connectionTimeout: AWS_CONNECTION_TIMEOUT_MS,
      });
    }
  });

  it("keeps the timeouts when credentials are supplied (the cross-account path)", async () => {
    // The assumed-role clients are the ones the sweep actually drives, so a timeout applied only
    // to the ambient branch would miss every call this exists to bound.
    const { clientsFor, AWS_REQUEST_TIMEOUT_MS } = await import("./client");
    const credentials = { accessKeyId: "a", secretAccessKey: "b", sessionToken: "c" };
    clientsFor({ region: "eu-west-1", credentials });

    const cfg = s3Ctor.mock.calls[0]![0];
    expect(cfg.credentials).toBe(credentials);
    expect(cfg.region).toBe("eu-west-1");
    expect(cfg.requestHandler.requestTimeout).toBe(AWS_REQUEST_TIMEOUT_MS);
  });

  it("uses timeouts that can actually fire, and that stay under 30s, half the 60s request limits", async () => {
    // 0 or undefined means "no timeout" to the SDK, which is the default this exists to
    // override, so a mutation to either reads as a plausible config value while restoring the
    // exact behavior. Both bounds also have to stay well under the 60s the web function and the API
    // Gateway integration allow (this holds them under 30s), or a single wedged call outlives the
    // request it is meant to be bounded by.
    const { AWS_REQUEST_TIMEOUT_MS, AWS_CONNECTION_TIMEOUT_MS } = await import("./client");
    expect(AWS_REQUEST_TIMEOUT_MS).toBeGreaterThan(0);
    expect(AWS_CONNECTION_TIMEOUT_MS).toBeGreaterThan(0);
    expect(AWS_REQUEST_TIMEOUT_MS).toBeLessThan(30_000);
    expect(AWS_CONNECTION_TIMEOUT_MS).toBeLessThanOrEqual(AWS_REQUEST_TIMEOUT_MS);
  });
});
