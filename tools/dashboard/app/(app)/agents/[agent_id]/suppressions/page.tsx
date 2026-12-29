// SPDX-License-Identifier: Apache-2.0
import { notFound } from "next/navigation";
import { Card, CardBody, CardHeader, CardTitle } from "@/components/ui/card";
import { ErrorBanner } from "@/components/error-banner";
import { Breadcrumb } from "@/components/breadcrumb";
import { SuppressionsManager } from "@/components/suppressions/suppressions-manager";
import { readSuppressions, AwsAccessError } from "@/lib/aws/s3";
import { resolveRequestContext } from "@/lib/tenancy/request-context";
import { hasRole, CAPABILITIES } from "@/lib/auth/rbac";
import { getCallerIdentity } from "@/lib/aws/sts";
import { defaultAddedBy } from "@/lib/suppressions";
import { agentDef } from "@/lib/pillars";
import type { SuppressionFile } from "@/lib/schema/suppressions";

export const dynamic = "force-dynamic";
export const revalidate = 0;

interface PageProps {
  params: Promise<{ agent_id: string }>;
}

export default async function SuppressionsPage({ params }: PageProps) {
  const { agent_id } = await params;

  // This page is entirely write UI, so a viewer has no business here. The rail and the
  // agent card no longer link them in, but the URL is still typeable: 404 rather than
  // render controls every action would refuse. The actions enforce this independently.
  if (!(await hasRole(CAPABILITIES.suppress))) notFound();

  const displayName = agentDef(agent_id).displayName;
  const ctx = await resolveRequestContext();
  const crumbs = [
    { label: "Dashboard", href: "/" },
    { label: displayName, href: `/agents/${agent_id}` },
    { label: "Suppressions" },
  ];

  let initial: SuppressionFile;
  try {
    initial = await readSuppressions(agent_id, ctx);
  } catch (err) {
    if (err instanceof AwsAccessError) {
      return (
        <div className="space-y-4">
          <Breadcrumb items={crumbs} />
          <ErrorBanner resource={err.resource} code={err.code} message={err.message} origin={err.origin} />
        </div>
      );
    }
    throw err;
  }

  const id = await getCallerIdentity(ctx);

  return (
    <div className="space-y-4">
      <Breadcrumb items={crumbs} />
      <Card>
        <CardHeader>
          <CardTitle>Suppressions</CardTitle>
          <span className="font-mono text-xs text-fg-faint">
            _config/{agent_id}/suppressions.json
          </span>
        </CardHeader>
        <CardBody>
          {/* Keyed by account: the switcher refreshes this page in place, which would otherwise keep
              showing the previous account's rows. */}
          <SuppressionsManager
            key={ctx.accountId}
            agent_id={agent_id}
            accountId={ctx.accountId}
            initial={initial}
            defaultAddedBy={defaultAddedBy(id)}
          />
        </CardBody>
      </Card>
    </div>
  );
}
