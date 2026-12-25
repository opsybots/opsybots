// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import type { RemoteJWKSetOptions } from "jose";

// Its own file, not a block in verify.remote.test.ts: this one mocks jose for every case, and
// mixing a hoisted vi.mock with that file's per-test vi.resetModules() is the documented
// order-dependence trap: a vi.doMock registration outlives its test and overrides the hoisted mock.
//
// Spread the real module rather than replacing it wholesale: a missing export throws from INSIDE
// the code under test at the point of use, not at mock setup.
const createRemoteJWKSet = vi.fn((..._args: unknown[]) => vi.fn());
const jwtVerify = vi.fn(async (..._args: unknown[]) => ({
  payload: { sub: "u-1", email: "a@x.com", token_use: "id", email_verified: true },
}));

vi.mock("jose", async (importOriginal) => ({
  ...(await importOriginal<typeof import("jose")>()),
  createRemoteJWKSet: (...args: unknown[]) => createRemoteJWKSet(...args),
  jwtVerify: (...args: unknown[]) => jwtVerify(...args),
}));

async function optionsPassedToJose() {
  vi.stubEnv("COGNITO_REGION", "us-east-1");
  vi.stubEnv("COGNITO_USER_POOL_ID", "us-east-1_TESTPOOL");
  vi.stubEnv("COGNITO_CLIENT_ID", "client123");
  const mod = await import("./verify");
  await mod.verifyIdToken("a-token");
  const call = createRemoteJWKSet.mock.calls[0];
  expect(call).toBeDefined();
  return { options: (call![1] ?? {}) as RemoteJWKSetOptions, bounds: mod.JWKS_FETCH_BOUNDS };
}

describe("the pool JWKS fetch is bounded by OUR values, not jose's defaults", () => {
  beforeEach(() => {
    vi.resetModules();
    createRemoteJWKSet.mockClear();
    jwtVerify.mockClear();
  });
  afterEach(() => vi.unstubAllEnvs());

  it("bounds the fetch in time, so a stalled endpoint cannot stall the gate indefinitely", async () => {
    // Not currently a hang (both callers catch, so a breach bounces toward /login), but that
    // holds only while this is finite. Disabled or raised a long way, nothing in the app bounds
    // it and only the API Gateway integration timeout and the web function's timeout remain. That is
    // the #336 shape.
    const { options } = await optionsPassedToJose();
    expect(options.timeoutDuration).toBeGreaterThan(0);
    expect(Number.isFinite(options.timeoutDuration)).toBe(true);
  });

  it("sets an explicit cache lifetime rather than inheriting one", async () => {
    // This decides whether the gate costs one JWKS fetch per instance per window or one per
    // request, so a future jose lowering its default would multiply the traffic silently.
    const { options } = await optionsPassedToJose();
    expect(options.cacheMaxAge).toBeGreaterThan(0);
    expect(Number.isFinite(options.cacheMaxAge)).toBe(true);
  });

  it("passes the exported constants, so the documented values are the shipped ones", async () => {
    // Read from the module rather than restated here, matching the ttl-cache call sites: a test
    // that repeats the numbers stops being able to disagree with them.
    const { options, bounds } = await optionsPassedToJose();
    expect(options).toEqual(bounds);
  });
});
