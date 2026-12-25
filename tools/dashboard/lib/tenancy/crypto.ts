// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { createHash } from "node:crypto";
import { KMSClient, EncryptCommand, DecryptCommand } from "@aws-sdk/client-kms";
import { createTtlCache } from "@/lib/cache/ttl-cache";
import { config } from "@/lib/config";
import { asAwsAccessError } from "@/lib/aws/errors";

/** Named for a human reading an error page, not for a log line. */
const KMS_RESOURCE = "the control plane encryption key";

/**
 * This key is the dashboard's own, not a connected account's: the install's stack creates it and
 * grants the dashboard's own role kms:Encrypt/kms:Decrypt on it. If it is disabled, or the role
 * loses the grant, the connected AWS account is perfectly healthy, so the error must not be
 * rendered as an access problem the customer can fix by checking the connected account's roles and
 * trust policies.
 */
const KMS_ORIGIN = "platform" as const;

/** Reversible encryption for a single small secret (the ExternalId). */
export interface SecretCrypto {
  encrypt(plaintext: string): Promise<Buffer>;
  decrypt(cipher: Buffer): Promise<string>;
}

let _client: KMSClient | null = null;
const client = () => (_client ??= new KMSClient({ region: config.region }));

function keyArn(): string {
  const arn = process.env.CONTROL_PLANE_KMS_KEY_ARN;
  if (!arn) throw new Error("CONTROL_PLANE_KMS_KEY_ARN is not set (tenancy crypto)");
  return arn;
}

/**
 * Decrypt memo keyed on the CIPHERTEXT, not on tenant or account id. A given ciphertext
 * decrypts to exactly one plaintext, so the key is correct by construction and cannot serve
 * one tenant's ExternalId for another's row. The key is a hash so the raw ciphertext is not
 * retained as a map key.
 *
 * Motivated by two paths: every authed page render decrypts the selected account's
 * ExternalId, and listForSweep decrypts every row on each of the sweep's four passes.
 *
 * Exported so a test derives the bounds from here rather than keeping its own copy: a test that
 * hard-codes ten minutes still passes if this is changed to one.
 */
export const DECRYPT_TTL_MS = 10 * 60 * 1000;
export const DECRYPT_MAX = 500;
const decryptCache = createTtlCache<string>({ ttlMs: DECRYPT_TTL_MS, max: DECRYPT_MAX });

/** Test seam. Not used by product code. */
export function __resetDecryptCache(): void {
  decryptCache.clear();
}

function cacheKey(cipher: Buffer): string {
  return createHash("sha256").update(cipher).digest("base64");
}

/** Direct KMS Encrypt/Decrypt — the ExternalId is tiny, so no envelope/data-key. */
export const kmsCrypto: SecretCrypto = {
  async encrypt(plaintext) {
    // Read OUTSIDE the try: a missing CONTROL_PLANE_KMS_KEY_ARN is a deployment error, and inside
    // it was caught and re-thrown as an AwsAccessError, which renders to the customer as a
    // problem reaching AWS. Throttles and InvalidCiphertextException stay unconditionally wrapped,
    // matching the convention in lib/aws/s3.ts.
    const KeyId = keyArn();
    let out;
    try {
      out = await client().send(
        new EncryptCommand({ KeyId, Plaintext: Buffer.from(plaintext, "utf8") }),
      );
    } catch (err) {
      throw asAwsAccessError(KMS_RESOURCE, err, KMS_ORIGIN);
    }
    if (!out.CiphertextBlob) throw new Error("KMS Encrypt returned no CiphertextBlob");
    return Buffer.from(out.CiphertextBlob);
  },
  async decrypt(cipher) {
    const key = cacheKey(cipher);
    const hit = decryptCache.get(key);
    if (hit !== undefined) return hit;

    // Outside the try, and after the memo read, for the reason given in encrypt above.
    const KeyId = keyArn();
    let out;
    try {
      out = await client().send(new DecryptCommand({ KeyId, CiphertextBlob: cipher }));
    } catch (err) {
      throw asAwsAccessError(KMS_RESOURCE, err, KMS_ORIGIN);
    }
    if (!out.Plaintext) throw new Error("KMS Decrypt returned no Plaintext");
    const value = Buffer.from(out.Plaintext).toString("utf8");

    // Reached only on success, which is what keeps a throttle or a transient failure from
    // becoming a sticky failure for the length of the TTL.
    decryptCache.set(key, value);
    return value;
  },
};
