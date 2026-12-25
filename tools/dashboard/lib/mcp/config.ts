// SPDX-License-Identifier: Apache-2.0
import { cognitoIssuer } from "@/lib/auth/verify";

export interface AgentAccess {
  url: string;
  scope: string;
  issuer: string;
  metadataUrl: string;
  signInUrl: string;
  appsClientId: string;
  opsAgentClientId: string;
}

const clean = (v: string | undefined): string => (v ?? "").trim();

/**
 * The agent-access settings, or null when the feature is off. The stack sets four variables only
 * when the feature is on, so any one missing or blank means off. The rest is derived here.
 */
export function agentAccess(
  env: Record<string, string | undefined> = process.env,
): AgentAccess | null {
  const url = clean(env.OPSYBOTS_MCP_URL);
  const signInUrl = clean(env.OPSYBOTS_MCP_SIGN_IN_URL);
  const appsClientId = clean(env.OPSYBOTS_MCP_APPS_CLIENT_ID);
  const opsAgentClientId = clean(env.OPSYBOTS_MCP_OPS_AGENT_CLIENT_ID);
  const region = clean(env.COGNITO_REGION);
  const poolId = clean(env.COGNITO_USER_POOL_ID);
  if (!url || !signInUrl || !appsClientId || !opsAgentClientId || !region || !poolId) return null;
  return {
    url,
    scope: `${url}/findings.read`,
    issuer: cognitoIssuer(region, poolId),
    metadataUrl: url.replace(/\/mcp$/, "/.well-known/oauth-protected-resource"),
    signInUrl,
    appsClientId,
    opsAgentClientId,
  };
}

/** What a person pastes into Ops Agent's connection form. */
export function opsAgentValues(a: AgentAccess): {
  authorizationUrl: string;
  exchangeUrl: string;
  clientId: string;
  scope: string;
} {
  return {
    authorizationUrl: `${a.signInUrl}/oauth2/authorize?resource=${encodeURIComponent(a.url)}&prompt=login`,
    exchangeUrl: `${a.signInUrl}/oauth2/token`,
    clientId: a.opsAgentClientId,
    scope: a.scope,
  };
}
