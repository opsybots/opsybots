// SPDX-License-Identifier: Apache-2.0
import { readClientSecret } from "@/lib/auth/cognito";
import { CAPABILITIES, hasRole } from "@/lib/auth/rbac";
import { agentAccess, opsAgentValues, type AgentAccess } from "@/lib/mcp/config";
import { logOpsInfo, OPS_EVENTS } from "@/lib/observability/ops-event";
import { dashboardStackConsoleUrl, ownStack } from "@/lib/updates/dashboard-stack";
import { AgentAccessView, type OpsAgentValues } from "./agent-access-view";

export const dynamic = "force-dynamic";

/**
 * /settings/agent-access: every member's way to connect their own AI agent. An admin also sees the
 * values AWS Ops Agent asks for, and how to turn the feature on when it is off. What a viewer must
 * not see is left out here, not hidden in the view.
 */
export default async function AgentAccessPage() {
  const isAdmin = await hasRole(CAPABILITIES.administer);
  const access = agentAccess();
  if (access === null) {
    const { region, stackId } = ownStack();
    const stackUrl = isAdmin && region !== null ? dashboardStackConsoleUrl(region, stackId) : null;
    return <AgentAccessView on={false} isAdmin={isAdmin} stackUrl={stackUrl} />;
  }
  return (
    <AgentAccessView
      on
      url={access.url}
      appsClientId={access.appsClientId}
      ops={isAdmin ? await opsAgentForm(access) : null}
    />
  );
}

/**
 * What an admin copies into Ops Agent's form. Called for an admin only, because it reads the client's
 * secret. A failed read costs that one box, and logs the error's name and nothing else.
 */
async function opsAgentForm(access: AgentAccess): Promise<OpsAgentValues> {
  const values = opsAgentValues(access);
  try {
    return { ...values, clientSecret: await readClientSecret(values.clientId) };
  } catch (e) {
    logOpsInfo(OPS_EVENTS.opsAgentSecretUnreadable, { errorName: e instanceof Error ? e.name : "unknown" });
    return { ...values, clientSecret: null };
  }
}
