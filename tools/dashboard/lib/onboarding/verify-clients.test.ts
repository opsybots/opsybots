// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";

/**
 * Its OWN file, not appended to verify.test.ts, on purpose.
 *
 * Asserting how many SDK clients get constructed needs the SDK modules mocked, and the only
 * order-independent way to do that is a hoisted `vi.mock`. Adding these cases to verify.test.ts
 * would have meant `vi.resetModules()` + `vi.doMock` alongside that file's plain imports, which
 * is the pattern that leaks doubles into every later test in a file and makes correctness depend
 * on declaration order.
 */
const stsCtor = vi.fn();
const s3Ctor = vi.fn();

vi.mock("@aws-sdk/client-sts", () => ({
  STSClient: vi.fn(function (c) {
    stsCtor(c);
    return {
      send: async () => ({
        Credentials: { AccessKeyId: "a", SecretAccessKey: "b", SessionToken: "c" },
      }),
    };
  }),
  AssumeRoleCommand: vi.fn(function (i) { return i; }),
}));
vi.mock("@aws-sdk/client-s3", () => ({
  S3Client: vi.fn(function (c) {
    s3Ctor(c);
    return { send: async () => ({ KeyCount: 1 }) };
  }),
  ListObjectsV2Command: vi.fn(function (i) { return i; }),
}));

import { liveProbeDeps } from "./verify";

const input = {
  roleArn: "arn:aws:iam::111122223333:role/opsybots-dashboard-reader",
  externalId: "secret",
  region: "us-east-1",
  bucket: "opsybots-agent-findings",
};

/**
 * The sweep calls assumeRole once per connected account, serially (#183). A client per call meant
 * a fresh HTTPS connection to STS per account, so every row paid a TLS handshake (roughly two
 * extra round trips) before its first useful byte, on the one loop bounded by
 * PROBE_PHASE_CEILING_MS.
 *
 * ONE test, not two, and no mockClear between them. The STS memo is module-scoped, so "how many
 * clients did N probes build" is only answerable by the test that performs every probe. Split
 * across two tests it would depend on which ran first, which `--sequence.shuffle` exists to
 * break, and the losing order would report one construction because the memo was already warm.
 */
describe("liveProbeDeps client reuse", () => {
  it("builds ONE STS client across many probes, a per-row S3 client, and times both out", async () => {
    const { PROBE_REQUEST_TIMEOUT_MS, PROBE_CONNECTION_TIMEOUT_MS } = await import("./verify");

    for (let i = 0; i < 3; i++) {
      const c = await liveProbeDeps.assumeRole(input);
      await liveProbeDeps.listFindings(c, input);
    }

    // The STS client is credential-free and region-fixed, so there is nothing per-row to keep.
    expect(stsCtor).toHaveBeenCalledTimes(1);
    // The S3 client genuinely IS per-row: it is built from that row's temporary credentials.
    // Memoizing it would read one customer's bucket under another customer's credentials.
    expect(s3Ctor).toHaveBeenCalledTimes(3);

    // The probe builds its clients directly rather than through clientsFor, so it is its own
    // chance to miss the timeouts, and it is the one loop the sweep's deadline is measuring.
    const expected = {
      requestTimeout: PROBE_REQUEST_TIMEOUT_MS,
      connectionTimeout: PROBE_CONNECTION_TIMEOUT_MS,
    };
    expect(stsCtor.mock.calls[0]![0].requestHandler).toEqual(expected);
    expect(s3Ctor.mock.calls[0]![0].requestHandler).toEqual(expected);

    // Retries OFF. The SDK's default of 3 attempts with exponential backoff would multiply the
    // worst-case probe by more than three and make the sweep's origin-timeout arithmetic
    // (sweep-ceiling.test.ts) unpredictable. Nothing is lost: a transient failure already has a
    // better retry, the next pass ten minutes later with fresh credentials.
    expect(stsCtor.mock.calls[0]![0].maxAttempts).toBe(1);
    expect(s3Ctor.mock.calls[0]![0].maxAttempts).toBe(1);
  });
});
