// SPDX-License-Identifier: Apache-2.0
import { DescribeStackResourceCommand } from "@aws-sdk/client-cloudformation";
import { HeadBucketCommand } from "@aws-sdk/client-s3";
import { and, eq } from "drizzle-orm";
import type { TenancyDb } from "@/lib/tenancy/db";
import { connectedAccounts } from "@/lib/tenancy/schema";
import { INSTALL_TENANT_ID } from "./constants";
import { accountOfStackArn } from "./this-account";

/**
 * The live reads behind Prepare's second-set-of-agents guard (prepare.ts), each taking its client or
 * database as an argument so a test can stand in for it.
 */

interface Sender {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  send(command: any): Promise<unknown>;
}

/** The SQLSTATE of a database error: drizzle wraps the driver's error, which carries the code. */
function sqlState(e: unknown): string | undefined {
  for (let cur: unknown = e, i = 0; cur && typeof cur === "object" && i < 5; i++) {
    const code = (cur as { code?: unknown }).code;
    if (typeof code === "string") return code;
    cur = (cur as { cause?: unknown }).cause;
  }
  return undefined;
}

/**
 * The install tenant's row for the dashboard stack's own account, read before migrating, so it may
 * meet the previous release's schema: on SQLSTATE 42703 (managed_by_stack does not exist yet, an
 * update from before v1.0.0) it reads status alone. Any other error propagates.
 */
export async function installAccountRow(
  db: TenancyDb,
  stackId: string,
): Promise<{ status: string; managedByStack: string | null } | null> {
  const where = and(
    eq(connectedAccounts.tenantId, INSTALL_TENANT_ID),
    eq(connectedAccounts.accountId, accountOfStackArn(stackId)),
  );
  try {
    const [row] = await db
      .select({ status: connectedAccounts.status, managedByStack: connectedAccounts.managedByStack })
      .from(connectedAccounts)
      .where(where)
      .limit(1);
    return row ?? null;
  } catch (e) {
    if (sqlState(e) !== "42703") throw e;
  }
  const [row] = await db.select({ status: connectedAccounts.status }).from(connectedAccounts).where(where).limit(1);
  return row ? { status: row.status, managedByStack: null } : null;
}

/** S3 HeadBucket: a 404 means the name is free; any other answer means it is taken; no answer throws. */
export async function bucketTaken(s3: Sender, name: string): Promise<boolean> {
  try {
    await s3.send(new HeadBucketCommand({ Bucket: name }));
    return true;
  } catch (e) {
    const status = (e as { $metadata?: { httpStatusCode?: number } } | null)?.$metadata?.httpStatusCode;
    if (status === 404) return false;
    if (typeof status === "number") return true;
    throw e;
  }
}

/** The nested agents stack's ARN, or null while the dashboard stack has no AgentsStack resource. */
export async function agentsStackId(cloudformation: Sender, dashboardStackId: string): Promise<string | null> {
  try {
    const out = (await cloudformation.send(
      new DescribeStackResourceCommand({ StackName: dashboardStackId, LogicalResourceId: "AgentsStack" }),
    )) as { StackResourceDetail?: { PhysicalResourceId?: string } };
    return out.StackResourceDetail?.PhysicalResourceId ?? null;
  } catch (e) {
    const err = e as { name?: string; message?: string } | null;
    if (err?.name === "ValidationError" && /^Resource AgentsStack does not exist for stack/.test(err.message ?? "")) {
      return null;
    }
    throw e;
  }
}
