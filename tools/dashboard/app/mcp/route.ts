// SPDX-License-Identifier: Apache-2.0
import { handleMcp } from "@/lib/mcp/http";

export const dynamic = "force-dynamic";

/**
 * The MCP server for a person's own AI agent. PUBLIC: lib/auth/middleware.ts lets this path past the
 * sign-in gate, so handleMcp checks the token itself. Every method is exported, because Next
 * answers one that is not by itself, also with the feature off.
 */
const handler = (request: Request): Promise<Response> => handleMcp(request);

export {
  handler as GET,
  handler as HEAD,
  handler as POST,
  handler as PUT,
  handler as PATCH,
  handler as DELETE,
  handler as OPTIONS,
};
