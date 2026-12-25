// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { headers } from "next/headers";
import { clientIpFromHeaders } from "@/lib/auth/client-ip";

/** The caller's IP, or null when it cannot be determined: the "unknown" sentinel from
 *  clientIpFromHeaders is normalised to NULL for storage. */
export async function currentSourceIp(): Promise<string | null> {
  const { ip } = clientIpFromHeaders(await headers());
  return ip === "unknown" ? null : ip;
}
