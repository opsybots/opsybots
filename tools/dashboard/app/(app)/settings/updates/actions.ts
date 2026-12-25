// SPDX-License-Identifier: Apache-2.0
"use server";

import { revalidatePath } from "next/cache";
import { unstable_rethrow } from "next/navigation";
import { recheckUpgrade } from "@/app/(app)/accounts/actions";
import { GENERATED_DEFAULT_ARTIFACT_VERSION, ONBOARDING_AGENTS_DATA } from "@/lib/agents.generated";
import { Forbidden } from "@/lib/auth/errors";
import { requireRole } from "@/lib/auth/rbac";
import { describeAgentLambda } from "@/lib/aws/lambda";
import { checkNowLive } from "@/lib/update-check/check-now-live";
import { requireTenantAccess } from "@/lib/entitlement/guard";
import { contextForAccount } from "@/lib/multiaccount/context";
import { logSystemError, OPS_EVENTS } from "@/lib/observability/ops-event";
import { getAccountsRepo } from "@/lib/tenancy/accounts-repo";
import { resolveTenant } from "@/lib/tenancy/current-tenant";
import { getDb } from "@/lib/tenancy/db";
import { readAccountVersions } from "@/lib/updates/account-versions";
import { MANAGED_ACCOUNT_RECHECK, RECHECK_FAILED } from "@/lib/updates/copy";
import { loadUpdatePlan } from "@/lib/updates/load";
import { makeReleaseCheckRepo } from "@/lib/updates/release-check-repo";
import { updateSteps, type StepState } from "@/lib/updates/steps";

const PAGE = "/settings/updates";
const ADMINS_ONLY = "Admins only.";
/** The account page's own words for an account that is not active (recheckUpgrade answers the same). */
const ACCOUNT_NOT_ACTIVE = "Account is not active.";

/**
 * The (app) gates, in the order every (app) action runs them: the membership gate first (a Server Action
 * runs before any layout, so the layout's gate cannot stop a direct call), then admin. Both actions here
 * are on plain requireRole, not auditedGate: they change nothing a person decided (Check now runs the
 * daily check once; Check again re-reads an account), and an account's Check again is a poll.
 * Returns false for a non-admin; anything else the gates throw (a redirect, no membership) propagates.
 */
async function adminGate(): Promise<boolean> {
  await requireTenantAccess();
  try {
    await requireRole("admin");
    return true;
  } catch (e) {
    if (e instanceof Forbidden) return false;
    throw e;
  }
}

export type CheckNowActionResult = { ok: true } | { ok: false; message: string };

/**
 * Check now on Settings, Updates (customer-edition check-in and updates spec 4.3, "Check now"): the
 * daily update check and the account refresh, once, at most once a minute (`checkNowLive`'s limit, whose
 * refusal is handed back word for word).
 */
export async function checkNowAction(): Promise<CheckNowActionResult> {
  if (!(await adminGate())) return { ok: false, message: ADMINS_ONLY };
  const result = await checkNowLive();
  if (!result.ok) return { ok: false, message: result.message };
  revalidatePath(PAGE);
  return { ok: true };
}

/** The states an account step can be in (an account's step is never in progress or failed). */
export type AccountStepState = Extract<StepState, "done" | "todo" | "waiting" | "unknown">;

export type RecheckAccountActionResult =
  | { ok: true; state: AccountStepState; reconciled: number }
  | { ok: false; message: string };

/**
 * One account's Check again (spec 4.7, "Progress and failures"): the account page's own recheck
 * (`recheckUpgrade`, which also restores customized schedules the stack update reset), then one read
 * of that account's agent versions, stored in its release_check entry (`mergeAccount`, which opens its
 * own transaction and so takes the root db). `state` is the account's step as the page will show it
 * after the read: `updateSteps` over the page's own plan and the entry just stored, so an account that
 * could not be read is `unknown` (never "not updated yet") and one waiting for step 1 is `waiting`.
 */
export async function recheckAccountAction(accountId: string): Promise<RecheckAccountActionResult> {
  if (!(await adminGate())) return { ok: false, message: ADMINS_ONLY };

  try {
    const { tenantId, scope } = await resolveTenant();
    const account = await getAccountsRepo().getForTenant(tenantId, accountId, scope);
    // getForTenant reads active rows only: a removed or no longer active account will not become one by
    // retrying, so say what the account page's own recheck says, not "try again".
    if (!account) return { ok: false, message: ACCOUNT_NOT_ACTIVE };
    // The dashboard's own account is part of step 1 and the page never offers it a Check again, so only
    // a crafted call gets here: refuse it before anything is rechecked, read or stored.
    if (account.managedByStack) return { ok: false, message: MANAGED_ACCOUNT_RECHECK };

    const recheck = await recheckUpgrade(accountId);
    if (!recheck.ok) return recheck;
    const now = new Date();
    const [entry] = await readAccountVersions(
      [account],
      ONBOARDING_AGENTS_DATA.map((agent) => agent.id),
      (a, agentId) => describeAgentLambda(agentId, contextForAccount(a)),
      now,
    );
    await makeReleaseCheckRepo(getDb()).mergeAccount(entry!, now);

    const { plan } = await loadUpdatePlan();
    const step = updateSteps({
      running: GENERATED_DEFAULT_ARTIFACT_VERSION,
      plan,
      stack: { status: "unknown" },
      accounts: [{ id: account.accountId, accountId: account.accountId, label: account.label, region: account.region, stackName: null, managedByStack: null }],
      versions: [entry!],
    }).steps[1]!;
    revalidatePath(PAGE);
    return { ok: true, state: step.state as AccountStepState, reconciled: recheck.reconciled };
  } catch (err) {
    // Next's own control flow (a redirect, a not-found) is not a failed check: let it through.
    unstable_rethrow(err);
    // A failed account refresh, logged as Check now and the daily job log theirs: error NAME only.
    logSystemError(OPS_EVENTS.updateCheckFailure, err, { via: "check-again" });
    return { ok: false, message: RECHECK_FAILED };
  }
}
