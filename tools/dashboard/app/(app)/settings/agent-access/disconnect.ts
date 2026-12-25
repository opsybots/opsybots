// SPDX-License-Identifier: Apache-2.0
import { unstable_rethrow } from "next/navigation";

export const DISCONNECT_UNSURE = "We could not tell whether your agents were disconnected. Try again.";

/**
 * Runs the disconnect and returns the sentence to show, or null. The action's own error is returned
 * as it is. A rejection (a dropped connection, a server error) says we could not tell; a redirect also
 * arrives as a rejection, and on success that is what the action does, so it is passed on first.
 */
export async function attemptDisconnect(action: () => Promise<{ error: string } | undefined>): Promise<string | null> {
  try {
    const result = await action();
    return result?.error ?? null;
  } catch (error) {
    unstable_rethrow(error);
    return DISCONNECT_UNSURE;
  }
}
