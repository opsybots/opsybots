// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { readAuthCookie } from "./cookies";
import { ID_TOKEN_COOKIE } from "./cookie-names";
import { verifyIdToken, type VerifiedSession } from "./verify";

type Reader = (name: string) => Promise<string | null>;
type Verifier = (token: string) => Promise<VerifiedSession>;

/** Testable core: read the id-token cookie and verify it; null on absent/invalid. */
export async function getSessionWith(read: Reader, verify: Verifier): Promise<VerifiedSession | null> {
  const token = await read(ID_TOKEN_COOKIE);
  if (!token) return null;
  try {
    return await verify(token);
  } catch {
    return null;
  }
}

/** The current authenticated session, or null. */
export async function getSession(): Promise<VerifiedSession | null> {
  return getSessionWith(readAuthCookie, verifyIdToken);
}
