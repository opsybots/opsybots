// SPDX-License-Identifier: Apache-2.0
import { randomBytes, webcrypto } from "node:crypto";

/**
 * The install's own Server Actions encryption key (customer-edition install package spec 4.6, C
 * decision 11): 32 bytes from the system's secure random source, base64-encoded, the form Next reads
 * from NEXT_SERVER_ACTIONS_ENCRYPTION_KEY. It is imported as a raw AES-GCM key first, as Next does,
 * so a key Next would reject fails the stack create here, not every Server Action afterwards.
 *
 * The stack keeps it as the ServerActionsKey custom resource's NoEcho data. CloudFormation invokes
 * that resource again only when its properties change, and a template test forbids any change, so
 * the key is stable across updates. A new key costs every open tab one reload, nothing more.
 */
export async function newServerActionsKey(random: (n: number) => Buffer = randomBytes): Promise<string> {
  const bytes = random(32);
  await webcrypto.subtle.importKey("raw", bytes as Uint8Array<ArrayBuffer>, "AES-GCM", true, ["encrypt", "decrypt"]);
  if (bytes.length !== 32) throw new Error(`a Server Actions key is 32 bytes, not ${bytes.length}`);
  return bytes.toString("base64");
}
