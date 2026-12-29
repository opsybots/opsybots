// SPDX-License-Identifier: Apache-2.0
import { FOOTPRINT_TITLE } from "@/lib/footprint/title";
import Link from "next/link";
import { notFound } from "next/navigation";
import { resolveTenant } from "@/lib/tenancy/current-tenant";
import { getAccountsRepo } from "@/lib/tenancy/accounts-repo";
import { getAccountHealth } from "@/lib/fleet/account-health";
import { deployedRegions } from "@/lib/agent-runs";
import { gatherFootprintInputs } from "@/lib/footprint/observe";
import { buildFootprintView } from "@/lib/footprint/view";
import { pricesFor } from "@/lib/footprint/prices";
import { resolveHubPrincipalArn } from "@/lib/onboarding/hub-principal";
import { ResourceGroups, ExceptionNotice, CostSection } from "./sections";

export default async function FootprintPage({
  params,
}: {
  params: Promise<{ accountId: string }>;
}) {
  const { accountId } = await params;
  const { tenantId, role, scope } = await resolveTenant();
  // Admin only. notFound rather than a permission page: a non-admin has no reason to learn that
  // this route exists for their workspace.
  if (role !== "admin") notFound();

  const repo = getAccountsRepo();
  // notFound, NOT Forbidden: a 403 confirms this account exists inside the tenant, which is
  // exactly the fact scope exists to hide. Applies to every route taking an accountId.
  const account = await repo.getForTenant(tenantId, accountId, scope);
  if (!account) notFound();

  const health = await getAccountHealth(account);
  const agentIds = health.deployedConfig.agentIds;
  const [inputs, hubPrincipalArn] = await Promise.all([
    gatherFootprintInputs(account, agentIds),
    // Never fail the page over this: a null renders the placeholder verbatim.
    resolveHubPrincipalArn().catch(() => null),
  ]);

  const view = buildFootprintView({
    resourcePrefix: account.resourcePrefix,
    accountId: account.accountId,
    homeRegion: account.region,
    scanRegions: deployedRegions(health.deployedConfig.regions ?? undefined),
    enabledAgents: agentIds.length > 0 ? agentIds : null,
    stackName: account.stackName ?? null,
    hubPrincipalArn,
    observed: inputs.observed,
    cost: inputs.cost,
    prices: pricesFor(account.region),
  });

  return (
    <div className="space-y-6">
      <div className="space-y-2">
        <Link
          href={`/accounts/${accountId}`}
          className="inline-flex items-center gap-1 text-xs font-medium text-fg-muted hover:text-fg"
        >
          ← {account.label}
        </Link>
        <h2 className="text-lg font-semibold text-fg">{FOOTPRINT_TITLE}</h2>
        <div className="space-y-1">
          {view.notes.map((n) => (
            <p key={n} className="text-sm text-fg-muted">{n}</p>
          ))}
        </div>
      </div>

      <ExceptionNotice view={view} />
      {/* "What does this cost me to run" is a headline question for an account owner, and it used
          to be the last thing on the page with nothing indicating it existed. */}
      <CostSection cost={view.cost} />
      <ResourceGroups view={view} />
    </div>
  );
}
