// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { getCallerIdentity } from "@/lib/aws/sts";

const ASSUMED_ROLE = /^arn:aws:sts::(\d{12}):assumed-role\/([^/]+)\/.+$/;
const IAM_PRINCIPAL = /^arn:aws:iam::\d{12}:(role|user)\/.+$/;

/** Normalize a caller ARN into a value usable as a trust-policy Principal. */
export function normalizeHubPrincipalArn(callerArn: string | undefined): string | null {
  if (!callerArn) return null;
  const m = ASSUMED_ROLE.exec(callerArn);
  if (m) return `arn:aws:iam::${m[1]}:role/${m[2]}`;
  if (IAM_PRINCIPAL.test(callerArn)) return callerArn;
  return null;
}

/**
 * The identity the customer's dashboard-reader role must trust (the dashboard's own principal
 * baked into the Launch URL's DashboardPrincipalArn). Env-first (durable role ARN),
 * else normalized from the dashboard's own caller identity. null if unresolvable.
 */
export async function resolveHubPrincipalArn(): Promise<string | null> {
  const env = process.env.OPSYBOTS_HUB_PRINCIPAL_ARN?.trim();
  if (env) return env;
  const id = await getCallerIdentity();
  return normalizeHubPrincipalArn(id.arn);
}
