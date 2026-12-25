// SPDX-License-Identifier: Apache-2.0
import { randomBytes } from "node:crypto";

/** A per-account confused-deputy guard. 16 random bytes → 32 hex chars. */
export function generateExternalId(): string {
  return randomBytes(16).toString("hex");
}
