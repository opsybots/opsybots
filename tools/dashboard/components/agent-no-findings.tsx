// SPDX-License-Identifier: Apache-2.0
import { Card, CardBody } from "@/components/ui/card";
import { hasUnverifiedCheck } from "@/lib/check-coverage";
import { appPath } from "@/lib/front-door";
import type { CheckResult } from "@/lib/schema/findings";

/**
 * The agent page's body when no finding is open. "All clear" is a claim about the whole scan, so
 * it is withheld while any check could not run (it crashed, or an AWS read it needs was refused,
 * #903): the line says so and points at the run history instead.
 */
export function AgentNoFindings({
  agentId,
  regionRuns,
  asOf,
}: {
  agentId: string;
  regionRuns: readonly { checks?: CheckResult[] | null }[];
  asOf: string;
}) {
  const unverified = hasUnverifiedCheck(regionRuns);
  return (
    <Card>
      <CardBody className="text-center text-sm text-fg-muted">
        {unverified ? (
          <>
            No open findings, but some checks could not run. See{" "}
            <a
              href={appPath(`/agents/${agentId}/runs`)}
              className="font-medium text-accent-text underline"
            >
              run history
            </a>{" "}
            for which.
          </>
        ) : (
          <>No open findings. All clear as of {asOf}.</>
        )}
      </CardBody>
    </Card>
  );
}
