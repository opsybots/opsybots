// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { agentAccess, opsAgentValues } from "./config";

const MCP = "https://abc123.execute-api.us-east-1.amazonaws.com/app/mcp";
const ON = {
  OPSYBOTS_MCP_URL: MCP,
  OPSYBOTS_MCP_SIGN_IN_URL: "https://opsybots-x.auth.us-east-1.amazoncognito.com",
  OPSYBOTS_MCP_APPS_CLIENT_ID: "apps1",
  OPSYBOTS_MCP_OPS_AGENT_CLIENT_ID: "ops1",
  COGNITO_REGION: "us-east-1",
  COGNITO_USER_POOL_ID: "us-east-1_P",
};

describe("agentAccess", () => {
  it("derives the rest from the stack's values", () => {
    expect(agentAccess(ON)).toEqual({
      url: MCP,
      scope: `${MCP}/findings.read`,
      issuer: "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_P",
      metadataUrl:
        "https://abc123.execute-api.us-east-1.amazonaws.com/app/.well-known/oauth-protected-resource",
      signInUrl: ON.OPSYBOTS_MCP_SIGN_IN_URL,
      appsClientId: "apps1",
      opsAgentClientId: "ops1",
    });
  });

  it.each(Object.keys(ON))("is off without %s, or with it blank", (key) => {
    expect(agentAccess({ ...ON, [key]: undefined })).toBeNull();
    expect(agentAccess({ ...ON, [key]: "  " })).toBeNull();
  });

  it("gives Ops Agent an address that carries the audience and asks for a login", () => {
    expect(opsAgentValues(agentAccess(ON)!)).toEqual({
      authorizationUrl: `${ON.OPSYBOTS_MCP_SIGN_IN_URL}/oauth2/authorize?resource=${encodeURIComponent(MCP)}&prompt=login`,
      exchangeUrl: `${ON.OPSYBOTS_MCP_SIGN_IN_URL}/oauth2/token`,
      clientId: "ops1",
      scope: `${MCP}/findings.read`,
    });
  });
});
