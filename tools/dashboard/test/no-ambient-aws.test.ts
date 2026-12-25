// SPDX-License-Identifier: Apache-2.0
import { GetCallerIdentityCommand, STSClient } from "@aws-sdk/client-sts";
import { describe, expect, it } from "vitest";

/**
 * vitest.config.ts pins fake AWS credentials and an endpoint that refuses, so a test that forgets to
 * mock a client fails on this machine instead of calling AWS with the developer's ambient
 * credentials. This proves the pin end to end: the default credential chain resolves the fake keys,
 * and a real SDK call goes to the pinned endpoint and is refused there.
 */
describe("the suite cannot reach AWS", () => {
  it("pins every variable that would let a client find real credentials or a real endpoint", () => {
    expect(process.env.AWS_ACCESS_KEY_ID).toBe("vitest-no-aws");
    expect(process.env.AWS_SECRET_ACCESS_KEY).toBe("vitest-no-aws");
    expect(process.env.AWS_SESSION_TOKEN).toBe("");
    expect(process.env.AWS_PROFILE).toBe("");
    expect(process.env.AWS_CONFIG_FILE).toBe("/dev/null");
    expect(process.env.AWS_SHARED_CREDENTIALS_FILE).toBe("/dev/null");
    expect(process.env.AWS_EC2_METADATA_DISABLED).toBe("true");
    expect(process.env.AWS_ENDPOINT_URL).toBe("http://127.0.0.1:9");
  });

  it("resolves the fake credentials through the default chain", async () => {
    const client = new STSClient({ region: "us-east-1" });
    const credentials = await client.config.credentials();
    expect(credentials.accessKeyId).toBe("vitest-no-aws");
    expect(credentials.sessionToken).toBeUndefined();
  });

  it("sends a real call to the pinned endpoint, which refuses it", async () => {
    const client = new STSClient({ region: "us-east-1", maxAttempts: 1 });
    await expect(client.send(new GetCallerIdentityCommand({}))).rejects.toMatchObject({
      code: "ECONNREFUSED",
    });
  });
});
