// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { getAccountsRepo, SWEEP_ROW_LIMIT } from "@/lib/tenancy/accounts-repo";
import { probeConnection, liveProbeDeps } from "./verify";
import type { SweepDeps } from "./sweep";
import { reconcileAccountSchedules } from "@/lib/fleet/reconcile-account";

/** Real I/O for runSweep: cross-tenant list + live STS/S3 probe + repo writes. */
export const liveSweepDeps: SweepDeps = {
  list: () => getAccountsRepo().listForSweep(SWEEP_ROW_LIMIT),
  probe: (r) =>
    probeConnection(
      {
        roleArn: r.roleArn,
        externalId: r.externalId,
        region: r.region,
        bucket: r.bucket ?? `${r.resourcePrefix}-agent-findings`,
      },
      liveProbeDeps,
    ).then((p) => p.state),
  activate: (t, a) => getAccountsRepo().activate(t, a),
  disable: (t, a) => getAccountsRepo().disable(t, a),
  remove: (t, a) => getAccountsRepo().remove(t, a),
  markSwept: (ids) => getAccountsRepo().markSwept(ids),
  reconcile: (r) =>
    reconcileAccountSchedules(r.tenantId, {
      accountId: r.accountId,
      label: r.accountId,
      roleArn: r.roleArn,
      externalId: r.externalId,
      region: r.region,
      resourcePrefix: r.resourcePrefix,
      bucket: r.bucket ?? undefined,
    }),
};
