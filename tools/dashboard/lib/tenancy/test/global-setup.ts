// SPDX-License-Identifier: Apache-2.0
/** Vitest globalSetup: build the pre-migrated PGlite seed once, before any worker starts (#416).
 *
 *  Deliberately does NOT pass the path to the workers. They derive the same path from the same
 *  migration fingerprint, so there is no value to provide and nothing to keep in step. */
import { ensureSeed } from "./pglite-seed";

export async function setup(): Promise<void> {
  await ensureSeed();
}
