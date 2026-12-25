// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { ne } from "drizzle-orm";
import { z } from "zod";
import { withTx, type TenancyDb } from "@/lib/tenancy/db";
import { tenants } from "@/lib/tenancy/schema";
import { WorkspaceName } from "@/lib/tenancy/workspace-name";
import { makeAuditRepo, type AuditEntry } from "@/lib/audit/audit-repo";
import { AUDIT_ACTIONS } from "@/lib/audit/actions";
import { provisionMember, type ProvisionResult } from "@/lib/people/provision-member";
import type { CognitoAdmin } from "@/lib/people/cognito-admin";
import { INSTALL_TENANT_ID } from "./constants";

export interface EnsureInstallInput {
  organizationName: string;
  adminEmail: string;
}

export interface EnsureInstallResult {
  tenantCreated: boolean;
  admin: ProvisionResult;
}

/**
 * A tenant other than INSTALL_TENANT_ID exists, so this database is not a customer install's (a
 * local database seeded before db:seed used the install tenant, say), and the bootstrap will not
 * add a second organization to it. An install has exactly one.
 */
export class InstallConflictError extends Error {
  constructor(foreignTenantId: string) {
    super(
      `This database already holds another organization (tenant ${foreignTenantId}). An install has exactly one, so the bootstrap refuses to add a second.`,
    );
    this.name = "InstallConflictError";
  }
}

/** The same address rule Add member applies (AddMemberInput in app/(app)/members/actions.ts). */
const AdminEmail = z.string().trim().toLowerCase().email();

/** Who the activity log says did it. No person ran the bootstrap: the stack did. */
export const INSTALL_ACTOR = "install";

/**
 * The install bootstrap (spec 4.4): the customer edition's one organization and its first admin,
 * from the stack's OrganizationName and AdminEmail parameters. Sub-project E's install step runs it
 * after the migrations on every stack create AND update; `pnpm run install:bootstrap` runs it
 * locally.
 *
 * Every step is idempotent, so a run that changes nothing is the normal case:
 *   1. The organization: the tenant with the fixed INSTALL_TENANT_ID, inserted ON CONFLICT DO
 *      NOTHING in its own transaction, after refusing a database that holds any other tenant. An
 *      existing row keeps its name: the name is editable in /settings/workspace, and a stack
 *      update must not overwrite it.
 *   2. `beforeAdmin`, when given: the stack registers its own account there. It runs BEFORE the
 *      admin's login because Cognito emails the admin when it creates the login, and the stack's
 *      last act is that email (install package decision 7): a failure must come before anyone is
 *      emailed, never after.
 *   3. The admin's login, users row and membership, through provisionMember (the path Add member
 *      takes), with the Cognito call outside any transaction.
 *   4. An audit row, only when something changed: member.added when the membership is new,
 *      member.role_changed when an existing member was promoted, each with detail.via = "install"
 *      and no actor user. That is plan deviation 1: the catalog's drift test requires every event
 *      to be recorded by a covered server action, which the bootstrap is not, so it records the
 *      events Add member and changeMemberRole already own. A run that only restored a deleted
 *      login records nothing, which also keeps two racing runs to one row.
 *
 * It is also the break-glass: if the only admin leaves, updating the stack with a new AdminEmail
 * makes that person an admin with no help from us. The previous admin stays an admin until someone
 * demotes them.
 *
 * IAM: the caller's identity needs cognito-idp:AdminCreateUser and cognito-idp:AdminGetUser on the
 * pool (see lib/people/cognito-admin.ts). Safe to run concurrently: two racing runs conflict at
 * commit on the tenant insert or the membership upsert, and withTx's retry resolves the loser by
 * re-reading the winner's row and writing nothing new.
 */
export async function ensureInstall(
  deps: {
    db: TenancyDb;
    cognito: CognitoAdmin;
    /** Runs after the tenant exists and before the admin's login. */
    beforeAdmin?: () => Promise<void>;
  },
  input: EnsureInstallInput,
): Promise<EnsureInstallResult> {
  const name = WorkspaceName.safeParse(input.organizationName);
  if (!name.success) throw new Error("The organization name must be 1 to 100 characters.");
  const email = AdminEmail.safeParse(input.adminEmail);
  if (!email.success) {
    throw new Error(`The admin email "${input.adminEmail}" is not a valid email address.`);
  }

  // Its own transaction, and before Cognito: a refused database gets no login created for it, and
  // withTx's retry is what resolves two racing runs. DSQL fails the losing insert at commit with
  // 40001, and the retry then sees the winner's row and does nothing.
  const tenantCreated = await withTx(async (tx) => {
    const [foreign] = await tx
      .select({ id: tenants.id })
      .from(tenants)
      .where(ne(tenants.id, INSTALL_TENANT_ID))
      .limit(1);
    if (foreign) throw new InstallConflictError(foreign.id);
    const inserted = await tx
      .insert(tenants)
      .values({ id: INSTALL_TENANT_ID, name: name.data })
      .onConflictDoNothing({ target: tenants.id })
      .returning({ id: tenants.id });
    return inserted.length > 0;
  }, deps.db);

  // The stack's own account, registered before the login: a failure must come before the
  // admin's email, which is the stack's last act.
  await deps.beforeAdmin?.();

  const admin = await provisionMember(
    {
      db: deps.db,
      cognito: deps.cognito,
      onWritten: async (tx, result) => {
        const entry = installAuditEntry(email.data, result);
        if (entry) await makeAuditRepo({ db: tx }).record(entry);
      },
    },
    { tenantId: INSTALL_TENANT_ID, email: email.data, role: "admin" },
  );

  return { tenantCreated, admin };
}

/** The row a bootstrap run records, or null when it changed no membership. */
function installAuditEntry(email: string, result: ProvisionResult): AuditEntry | null {
  const base = {
    tenantId: INSTALL_TENANT_ID,
    actorUserId: null,
    actorEmail: INSTALL_ACTOR,
    actorRole: null,
    outcome: "success" as const,
    targetType: "membership" as const,
    targetId: result.membershipId,
    targetLabel: email,
    sourceIp: null,
  };
  if (result.membershipCreated) {
    return {
      ...base,
      action: AUDIT_ACTIONS.memberAdded,
      detail: { via: "install", role: "admin", loginCreated: result.loginCreated },
    };
  }
  if (result.previousRole !== "admin") {
    return {
      ...base,
      action: AUDIT_ACTIONS.memberRoleChanged,
      detail: { via: "install", from: result.previousRole, to: "admin", loginCreated: result.loginCreated },
    };
  }
  return null;
}
