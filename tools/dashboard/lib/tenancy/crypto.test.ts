// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { AwsAccessError } from "@/lib/aws/errors";

const send = vi.fn();
vi.mock("@aws-sdk/client-kms", () => ({
  KMSClient: vi.fn(function () { return { send }; }),
  EncryptCommand: vi.fn(function (input) { return { kind: "Encrypt", input }; }),
  DecryptCommand: vi.fn(function (input) { return { kind: "Decrypt", input }; }),
}));

beforeEach(() => {
  send.mockReset();
  process.env.CONTROL_PLANE_KMS_KEY_ARN = "arn:aws:kms:us-east-1:111122223333:key/abc";
});

describe("kmsCrypto", () => {
  it("encrypt → KMS Encrypt with the CMK + plaintext, returns the ciphertext Buffer", async () => {
    const { kmsCrypto } = await import("./crypto");
    send.mockResolvedValueOnce({ CiphertextBlob: new Uint8Array([1, 2, 3]) });
    const out = await kmsCrypto.encrypt("super-secret");
    const cmd = send.mock.calls[0]![0];
    expect(cmd.kind).toBe("Encrypt");
    expect(cmd.input.KeyId).toBe("arn:aws:kms:us-east-1:111122223333:key/abc");
    expect(Buffer.from(cmd.input.Plaintext).toString("utf8")).toBe("super-secret");
    expect(Buffer.isBuffer(out)).toBe(true);
    expect([...out]).toEqual([1, 2, 3]);
  });

  it("decrypt → KMS Decrypt, returns the plaintext string", async () => {
    const { kmsCrypto } = await import("./crypto");
    send.mockResolvedValueOnce({ Plaintext: new TextEncoder().encode("super-secret") });
    const out = await kmsCrypto.decrypt(Buffer.from([9, 9]));
    expect(send.mock.calls[0]![0].kind).toBe("Decrypt");
    expect(out).toBe("super-secret");
  });

  /**
   * A missing env var is a deployment error, not an access failure. It used to be read inside the
   * try, so it was caught and re-thrown as an AwsAccessError and rendered to the customer as a
   * problem reaching AWS. Both entry points read the ARN before the call they wrap.
   */
  it("throws a plain deployment error, not an AwsAccessError, if CONTROL_PLANE_KMS_KEY_ARN is unset", async () => {
    delete process.env.CONTROL_PLANE_KMS_KEY_ARN;
    const { kmsCrypto } = await import("./crypto");

    await expect(kmsCrypto.encrypt("x")).rejects.toThrow(/CONTROL_PLANE_KMS_KEY_ARN/);
    await expect(kmsCrypto.encrypt("x")).rejects.not.toBeInstanceOf(AwsAccessError);

    const cipher = Buffer.from(`no-arn-${Date.now()}`);
    await expect(kmsCrypto.decrypt(cipher)).rejects.toThrow(/CONTROL_PLANE_KMS_KEY_ARN/);
    await expect(kmsCrypto.decrypt(Buffer.from(`${cipher}-b`))).rejects.not.toBeInstanceOf(
      AwsAccessError,
    );
    // The SDK is never reached, so nothing was sent under a missing key.
    expect(send).not.toHaveBeenCalled();
  });

  it("throws (not silently empty) when KMS omits the payload field", async () => {
    const { kmsCrypto } = await import("./crypto");
    send.mockResolvedValueOnce({}); // no CiphertextBlob
    await expect(kmsCrypto.encrypt("x")).rejects.toThrow(/no CiphertextBlob/);
    send.mockResolvedValueOnce({}); // no Plaintext
    await expect(kmsCrypto.decrypt(Buffer.from([1]))).rejects.toThrow(/no Plaintext/);
  });
});

describe("kmsCrypto.decrypt caching", () => {
  beforeEach(async () => {
    const { __resetDecryptCache } = await import("./crypto");
    __resetDecryptCache();
  });

  it("calls KMS once for repeated decrypts of the same ciphertext", async () => {
    send.mockResolvedValue({ Plaintext: Buffer.from("secret-a", "utf8") });
    const { kmsCrypto } = await import("./crypto");
    const c = Buffer.from("cipher-a");
    expect(await kmsCrypto.decrypt(c)).toBe("secret-a");
    expect(await kmsCrypto.decrypt(c)).toBe("secret-a");
    expect(send).toHaveBeenCalledTimes(1);
  });

  it("does not confuse two different ciphertexts", async () => {
    send.mockImplementation(async (cmd: { input: { CiphertextBlob: Buffer } }) =>
      cmd.input.CiphertextBlob.toString() === "cipher-a"
        ? { Plaintext: Buffer.from("secret-a", "utf8") }
        : { Plaintext: Buffer.from("secret-b", "utf8") },
    );
    const { kmsCrypto } = await import("./crypto");
    expect(await kmsCrypto.decrypt(Buffer.from("cipher-a"))).toBe("secret-a");
    expect(await kmsCrypto.decrypt(Buffer.from("cipher-b"))).toBe("secret-b");
    expect(send).toHaveBeenCalledTimes(2);
  });

  it("fails open: a KMS error is not cached, so the next call retries", async () => {
    send.mockRejectedValueOnce(new Error("ThrottlingException"));
    send.mockResolvedValueOnce({ Plaintext: Buffer.from("secret-a", "utf8") });
    const { kmsCrypto } = await import("./crypto");
    const c = Buffer.from("cipher-a");
    await expect(kmsCrypto.decrypt(c)).rejects.toThrow("ThrottlingException");
    expect(await kmsCrypto.decrypt(c)).toBe("secret-a");
  });
});

/**
 * The two bounds on the memo holding decrypted ExternalIds (#245). ttl-cache.test.ts proves the
 * generic rules; these prove THIS call site is actually subject to them, which is the half a
 * well-tested helper cannot cover on its own. Both bounds are read from the module rather than
 * restated, so lowering either constant cannot leave a test asserting the old one.
 */
describe("kmsCrypto.decrypt cache bounds", () => {
  beforeEach(async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-08-06T00:00:00Z"));
    const { __resetDecryptCache } = await import("./crypto");
    __resetDecryptCache();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("re-reads from KMS once the TTL has elapsed, so a rotated secret cannot be served forever", async () => {
    send.mockResolvedValue({ Plaintext: Buffer.from("secret-a", "utf8") });
    const { kmsCrypto, DECRYPT_TTL_MS } = await import("./crypto");
    const c = Buffer.from("cipher-a");

    expect(await kmsCrypto.decrypt(c)).toBe("secret-a");
    vi.advanceTimersByTime(DECRYPT_TTL_MS + 1);
    expect(await kmsCrypto.decrypt(c)).toBe("secret-a");

    expect(send).toHaveBeenCalledTimes(2);
  });

  it("still serves from the memo just inside the TTL", async () => {
    send.mockResolvedValue({ Plaintext: Buffer.from("secret-a", "utf8") });
    const { kmsCrypto, DECRYPT_TTL_MS } = await import("./crypto");
    const c = Buffer.from("cipher-a");

    await kmsCrypto.decrypt(c);
    vi.advanceTimersByTime(DECRYPT_TTL_MS - 1);
    await kmsCrypto.decrypt(c);

    expect(send).toHaveBeenCalledTimes(1);
  });

  it("bounds the memo at DECRYPT_MAX: the oldest ciphertext is evicted, the newest is kept", async () => {
    send.mockImplementation(async (cmd: { input: { CiphertextBlob: Buffer } }) => ({
      Plaintext: Buffer.from(`plain-${cmd.input.CiphertextBlob.toString()}`, "utf8"),
    }));
    const { kmsCrypto, DECRYPT_MAX } = await import("./crypto");
    const first = Buffer.from("cipher-0");

    for (let i = 0; i < DECRYPT_MAX; i++) await kmsCrypto.decrypt(Buffer.from(`cipher-${i}`));
    expect(send).toHaveBeenCalledTimes(DECRYPT_MAX);
    // Every one of them is still memoized at exactly the ceiling.
    await kmsCrypto.decrypt(first);
    expect(send).toHaveBeenCalledTimes(DECRYPT_MAX);

    // One more distinct ciphertext pushes the oldest out...
    const newest = Buffer.from(`cipher-${DECRYPT_MAX}`);
    await kmsCrypto.decrypt(newest);
    await kmsCrypto.decrypt(first);
    expect(send).toHaveBeenCalledTimes(DECRYPT_MAX + 2);

    // ...and the entry that displaced it is served from the memo, so this is a bound and not
    // the cache having simply stopped working.
    const settled = send.mock.calls.length;
    await kmsCrypto.decrypt(newest);
    expect(send).toHaveBeenCalledTimes(settled);
  });
});

/**
 * A disabled key or a lost grant makes the SDK throw a raw error. That is an expected,
 * recoverable condition and must reach the caller typed as one (spec section 8, bug 2), not as a
 * bare `AccessDeniedException` Error.
 *
 * It carries `origin: "platform"`, because this key is OURS: the dashboard template grants the
 * dashboard's own role kms:Encrypt/kms:Decrypt on it. When it fails the customer's
 * account is perfectly healthy, so the surfaces that render this error must not tell them to go
 * audit their own IAM.
 *
 * Reuses this file's existing `send` mock rather than a second `vi.mock("@aws-sdk/client-kms",
 * ...)`: a module can only have one mock factory registered per file, and this file already has
 * one wired to a shared `send` fn other describes above depend on.
 */
describe("kmsCrypto KMS access denial", () => {
  function accessDenied(action: "kms:Decrypt" | "kms:Encrypt"): Error {
    return Object.assign(
      new Error(`User: arn:aws:iam::111122223333:user/dev is not authorized to perform: ${action}`),
      { name: "AccessDeniedException" },
    );
  }

  describe("kmsCrypto.decrypt", () => {
    it("surfaces a KMS denial as AwsAccessError rather than a raw SDK error", async () => {
      send.mockRejectedValueOnce(accessDenied("kms:Decrypt"));
      const { kmsCrypto } = await import("./crypto");
      // A fresh buffer each time, so the decrypt TTL cache cannot serve a hit and skip the call.
      await expect(kmsCrypto.decrypt(Buffer.from(`cipher-${Date.now()}`))).rejects.toBeInstanceOf(
        AwsAccessError,
      );
    });

    it("names the resource that could not be reached", async () => {
      send.mockRejectedValueOnce(accessDenied("kms:Decrypt"));
      const { kmsCrypto } = await import("./crypto");
      await expect(
        kmsCrypto.decrypt(Buffer.from(`cipher-b-${Date.now()}`)),
      ).rejects.toMatchObject({
        resource: "the control plane encryption key",
        code: "AccessDeniedException",
      });
    });

    it("attributes the failure to the platform, not to the customer's account", async () => {
      send.mockRejectedValueOnce(accessDenied("kms:Decrypt"));
      const { kmsCrypto } = await import("./crypto");
      await expect(
        kmsCrypto.decrypt(Buffer.from(`cipher-c-${Date.now()}`)),
      ).rejects.toMatchObject({ origin: "platform" });
    });
  });

  describe("kmsCrypto.encrypt", () => {
    it("surfaces a KMS denial as AwsAccessError too", async () => {
      send.mockRejectedValueOnce(accessDenied("kms:Encrypt"));
      const { kmsCrypto } = await import("./crypto");
      await expect(kmsCrypto.encrypt("secret")).rejects.toBeInstanceOf(AwsAccessError);
    });

    it("attributes the failure to the platform here too", async () => {
      send.mockRejectedValueOnce(accessDenied("kms:Encrypt"));
      const { kmsCrypto } = await import("./crypto");
      await expect(kmsCrypto.encrypt("secret")).rejects.toMatchObject({ origin: "platform" });
    });
  });
});
