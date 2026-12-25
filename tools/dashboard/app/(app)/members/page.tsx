// SPDX-License-Identifier: Apache-2.0
import { redirect } from "next/navigation";
import { resolveTenant } from "@/lib/tenancy/current-tenant";
import { getMembershipsRepo } from "@/lib/tenancy/memberships-repo";
import { getScopesRepo } from "@/lib/tenancy/scopes-repo";
import { getAccountsRepo } from "@/lib/tenancy/accounts-repo";
import { isInstallAdmin } from "@/lib/install/install-admin";
import { getCognitoAdmin } from "@/lib/people/cognito-admin";
import { agentAccess } from "@/lib/mcp/config";
import { logOpsInfo, OPS_EVENTS } from "@/lib/observability/ops-event";
import { CustomerMembersClient } from "./customer-members-client";

export const dynamic = "force-dynamic";

export default async function MembersPage() {
  const { tenantId, userId, role } = await resolveTenant();
  if (role !== "admin") redirect("/"); // admin-only (defence-in-depth; nav also hides it)
  return customerMembersPage(tenantId, userId);
}

/**
 * The /members page (spec 4.5). Add member creates a teammate's login and membership, a member
 * whose Cognito login is FORCE_CHANGE_PASSWORD shows as "Waiting for sign-in" with Resend, anyone
 * else but yourself gets Reset password, and the install admin is labelled and cannot be removed or
 * demoted.
 *
 * Every flag is decided here, on the server, and handed down as a boolean: the client component
 * cannot read OPSYBOTS_INSTALL_ADMIN_EMAIL.
 */
async function customerMembersPage(tenantId: string, userId: string) {
  const members = await getMembershipsRepo().listForTenant(tenantId);
  // { kind: "all" } deliberately, NOT this admin's own ViewerScope (admins are never scoped
  // anyway, per D2): an admin granting someone else access must be offered every connected account.
  const scopesRepo = getScopesRepo();
  const accountOptions = await getAccountsRepo().listOptionsForTenant(tenantId, { kind: "all" });
  const scopedAccountIds = await Promise.all(
    members.map((m) => (m.scoped ? scopesRepo.listAccountIdsForMembership(m.membershipId) : [])),
  );
  const waitingForSignIn = await waitingForSignInEmails();

  return (
    <div className="space-y-6">
      <header className="flex flex-col gap-3 border-b border-line pb-5 sm:flex-row sm:items-center sm:justify-between">
        <div className="space-y-1">
          <h2 className="text-base font-semibold text-fg">Team members</h2>
          <p className="max-w-prose text-sm text-fg-muted">
            Add teammates and manage their roles. Amazon Cognito emails each new teammate a temporary
            password; if it does not arrive, ask them to check their spam folder.
          </p>
        </div>
      </header>
      <CustomerMembersClient
        members={members.map((m, i) => ({
          membershipId: m.membershipId,
          email: m.email,
          name: m.name,
          role: m.role,
          scoped: m.scoped,
          accountIds: scopedAccountIds[i]!,
          waitingForSignIn: waitingForSignIn.has(m.email.toLowerCase()),
          installAdmin: isInstallAdmin(m.email),
          self: m.userId === userId,
        }))}
        accountOptions={accountOptions}
        agentAccess={agentAccess() !== null}
      />
    </div>
  );
}

/**
 * Emails whose login is waiting for a first sign-in with a temporary password, from one ListUsers
 * walk per render (the pools are small, spec 4.5). A failure yields the empty set: nobody shows as
 * "Waiting for sign-in", and they are offered Reset password in place of Resend, which works for
 * them too. The page, and every control that does not depend on Cognito's answer, still renders.
 */
async function waitingForSignInEmails(): Promise<Set<string>> {
  try {
    return await getCognitoAdmin().pendingEmails();
  } catch (e) {
    logOpsInfo(OPS_EVENTS.membersLoginStatusUnavailable, {
      errorName: e instanceof Error ? e.name : "unknown",
    });
    return new Set();
  }
}
