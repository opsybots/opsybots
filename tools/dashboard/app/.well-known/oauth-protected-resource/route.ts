// SPDX-License-Identifier: Apache-2.0
import { handleMetadata } from "@/lib/mcp/http";

export const dynamic = "force-dynamic";

/**
 * Tells an AI agent where to sign in. PUBLIC, and meant to be: lib/auth/middleware.ts lets this path
 * past the sign-in gate, and it holds addresses only. Every method is exported, because Next
 * answers one that is not by itself, also with the feature off.
 */
const handler = (request: Request): Response => handleMetadata(request);

export {
  handler as GET,
  handler as HEAD,
  handler as POST,
  handler as PUT,
  handler as PATCH,
  handler as DELETE,
  handler as OPTIONS,
};
