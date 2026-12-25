// SPDX-License-Identifier: Apache-2.0
import { notFound, unstable_rethrow } from "next/navigation";
import { startUpgrade, type UpgradeStart } from "@/app/(app)/accounts/actions";
import { ChangeSettingSteps } from "@/components/updates/change-setting-steps";
import { CheckNowButton } from "@/components/updates/check-now-button";
import { UpdateChecklist } from "@/components/updates/update-checklist";
import { CAPABILITIES, hasRole } from "@/lib/auth/rbac";
import {
  ACCOUNT_STEPS_UNAVAILABLE,
  CHECKS_OFF,
  CHECKS_OFF_DETAIL,
  EXPLAINER,
  LAST_CHECK_FAILED,
  NOT_CHECKED_YET,
  PAGE_DESCRIPTION,
  PAGE_TITLE,
  RELEASES_LINK,
  TURN_ON_CHECKS,
  lastChecked,
  mirrorNote,
  noticeFinish,
  pageStatus,
} from "@/lib/updates/copy";
import { loadUpdateView, type UpdateView } from "@/lib/updates/load";
import type { AccountStep } from "@/lib/updates/steps";

export const dynamic = "force-dynamic";

/** The one sentence on where things stand (spec 4.7, "The page" step 1). */
function statusSentence(view: UpdateView): string {
  if (view.check === "off") return CHECKS_OFF;
  if (view.check === "not-checked") return NOT_CHECKED_YET;
  return pageStatus({
    running: view.running,
    target: view.plan?.target?.version ?? null,
    accountsLeft: view.steps.accountsLeft,
  });
}

/**
 * In place of Check now while checks are off: what this page can't say, where releases are listed, how
 * to turn checks on, and any accounts still behind the dashboard's own version, which it can say.
 */
function ChecksOff({ view }: { view: UpdateView }) {
  const { accountsLeft } = view.steps;
  return (
    <div className="space-y-2">
      <p className="max-w-prose text-sm text-fg-muted">
        {CHECKS_OFF_DETAIL}{" "}
        <a href={RELEASES_LINK.href} target="_blank" rel="noreferrer" className="text-accent-text underline">
          {RELEASES_LINK.label}
        </a>
      </p>
      <details>
        <summary className="cursor-pointer text-xs font-medium text-fg-muted">{TURN_ON_CHECKS}</summary>
        <div className="pt-2">
          <ChangeSettingSteps stackUrl={view.dashboard.consoleUrl} parameter="CheckForUpdates" value="yes" />
        </div>
      </details>
      {accountsLeft > 0 ? <p className="text-sm font-medium text-fg">{noticeFinish(accountsLeft).text}</p> : null}
    </div>
  );
}

/**
 * The account page's upgrade links (`startUpgrade`) for each account step that is to do, keyed by its
 * AWS account id, so the steps exist in one place. A step that is waiting, done or could not be read
 * shows no console steps and asks for nothing. A failure to make one account's links costs that
 * account its steps, not the page.
 */
async function accountLinksFor(view: UpdateView): Promise<Record<string, UpgradeStart>> {
  const open = view.steps.steps.filter((s): s is AccountStep => s.kind === "account" && s.state === "todo");
  const entries = await Promise.all(
    open.map(async ({ awsAccountId }): Promise<[string, UpgradeStart]> => {
      try {
        return [awsAccountId, await startUpgrade(awsAccountId)];
      } catch (err) {
        unstable_rethrow(err);
        return [awsAccountId, { ok: false, message: ACCOUNT_STEPS_UNAVAILABLE }];
      }
    }),
  );
  return Object.fromEntries(entries);
}

/**
 * /settings/updates (customer-edition check-in and updates spec 4.7, "The page: Settings > Updates"):
 * where things stand with Check now, the explainer, and the checklist of stacks to update (the
 * dashboard first, then each connected account). Admins only: anyone else gets a 404, because every step it offers is an admin's.
 */
export default async function UpdatesPage() {
  if (!(await hasRole(CAPABILITIES.administer))) notFound();
  const now = new Date();
  const view = await loadUpdateView();
  const accountLinks = await accountLinksFor(view);
  const target = view.plan?.target?.version ?? null;

  return (
    <div className="space-y-6">
      <header className="space-y-1 border-b border-line pb-5">
        <h2 className="text-base font-semibold text-fg">{PAGE_TITLE}</h2>
        <p className="max-w-prose text-sm text-fg-muted">{PAGE_DESCRIPTION}</p>
      </header>

      <section className="space-y-2">
        <p className="text-sm font-medium text-fg">{statusSentence(view)}</p>
        {view.check === "off" ? (
          <ChecksOff view={view} />
        ) : (
          <div className="flex flex-wrap items-center gap-3 text-xs text-fg-muted">
            {view.checkedAt ? <span>{lastChecked(view.checkedAt, now)}</span> : null}
            <CheckNowButton />
          </div>
        )}
        {view.lastError ? (
          <p className="text-xs text-fg-muted">
            {LAST_CHECK_FAILED} <code className="text-[0.6875rem]">({view.lastError})</code>
          </p>
        ) : null}
      </section>

      {/* It promises steps, and with checks off only an account left to update has any. */}
      {view.check !== "off" || view.steps.accountsLeft > 0 ? (
        <p className="max-w-prose text-sm text-fg-muted">{EXPLAINER}</p>
      ) : null}

      {target !== null && view.dashboard.ownBucket ? (
        <p className="max-w-prose rounded-lg border border-line bg-surface-2/40 p-3 text-sm text-fg">{mirrorNote(target)}</p>
      ) : null}

      <UpdateChecklist view={view} accountLinks={accountLinks} />
    </div>
  );
}
