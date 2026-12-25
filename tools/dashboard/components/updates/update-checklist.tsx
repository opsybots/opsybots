// SPDX-License-Identifier: Apache-2.0
import { Suspense, type ReactNode } from "react";
import Link from "next/link";
import type { UpgradeStart } from "@/app/(app)/accounts/actions";
import { ApplyInAws } from "@/components/manage/apply-in-aws";
import { Badge } from "@/components/ui/badge";
import {
  ACCOUNT_PAGE_LINK,
  ACCOUNT_STEPS_UNAVAILABLE,
  AGENTS_STACK_EVENTS_LINK,
  DASHBOARD_NEEDS_CHECKS,
  DASHBOARD_REGION_UNKNOWN,
  DASHBOARD_STEP_TITLE,
  DASHBOARD_WITH_AGENTS_STEP_TITLE,
  FAILED_DASHBOARD,
  IN_PROGRESS_DASHBOARD,
  ROLLBACK_FAILED_DASHBOARD,
  ROLLBACK_FAILED_LINK,
  STEP_NOT_CHECKED,
  STEP_STATE_LABEL,
  UNKNOWN_ACCOUNT,
  accountStepTitle,
  consoleSteps,
  failureDetail,
  readableFailureReason,
  stepNumber,
} from "@/lib/updates/copy";
import { stackEventsUrl } from "@/lib/updates/dashboard-stack";
import type { LiveDashboard, UpdateView } from "@/lib/updates/load";
import type { DashboardStackState } from "@/lib/updates/stack-status";
import type { AccountStep, DashboardStep, StepState } from "@/lib/updates/steps";
import { AutoRefresh } from "./auto-refresh";
import { RecheckAccountButton } from "./recheck-account-button";
import { RefreshOnReturn } from "./refresh-on-return";

/**
 * THE UPDATE CHECKLIST (customer-edition check-in and updates spec 4.7, "The page" step 3, "Each open
 * step" and "Progress and failures"): one numbered step per stack, the dashboard first, then one per
 * active connected account. An open step shows its console steps (`consoleSteps`, through
 * `ApplyInAws`), an account's also its Check again button; a done or waiting step shows only its label.
 *
 * Step 1's state depends on the dashboard stack's own status, which can take a while to read, so it
 * renders inside its own Suspense boundary: until the read answers it shows the step as it stands
 * unread (to do, with its steps), and the rest of the page never waits on it. Whenever step 1 has a
 * target the page re-reads itself when the admin comes back to its tab, and on a timer: every minute
 * while the step is to do (which is also how a stack read that failed mid-update reads), every 15
 * seconds while it is in progress. Once step 1 is done nothing re-reads the page; account steps never do.
 */

/** How often the page re-reads itself while the dashboard's update runs (spec 4.7). */
export const AUTO_REFRESH_MS = 15_000;

/**
 * How often the page re-reads itself while step 1 is to do, so an update started from the console's own
 * tab moves the step on by itself, and the dashboard's wait line ("it checks for you") holds.
 */
export const TODO_REFRESH_MS = 60_000;

const TONE: Record<StepState, "success" | "warning" | "muted" | "info" | "danger"> = {
  done: "success",
  todo: "warning",
  waiting: "muted",
  "in-progress": "info",
  failed: "danger",
  unknown: "muted",
};

interface StepFrameProps {
  number: number;
  title: string;
  state: StepState;
  /** Shown in place of the state's own label. */
  label?: string;
  children?: ReactNode;
}

function StepFrame({ number, title, state, label = STEP_STATE_LABEL[state], children }: StepFrameProps) {
  return (
    <div className="space-y-3 rounded-xl border border-line bg-surface p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-baseline gap-2 text-sm">
          <span className="text-fg-muted">{stepNumber(number)}</span>
          <span className="font-medium text-fg">{title}</span>
        </div>
        <Badge tone={TONE[state]}>{label}</Badge>
      </div>
      {children}
    </div>
  );
}

/** The dashboard's console steps, or the sentence that stands in for them when the region is unknown. */
function DashboardInstructions({ view, target }: { view: UpdateView; target: string }) {
  const { consoleUrl, prefilled, templateUrl, cli } = view.dashboard;
  if (consoleUrl === null || templateUrl === null || cli === null || view.awsAccountId === null) {
    return <p className="text-sm text-fg-muted">{DASHBOARD_REGION_UNKNOWN}</p>;
  }
  const steps = consoleSteps("dashboard", { awsAccountId: view.awsAccountId, version: target, templateUrl, prefilled });
  return <ApplyInAws mode="update" openStackUrl={consoleUrl} steps={steps} cli={cli} />;
}

/**
 * Step 1. `stack` is the stack's own state when it was read, and null while it has not been (or will
 * not be). With no plan (the install's account or the index could not be read) the step's own state
 * is not known either, whatever it reads with no target, so it is shown as "couldn't check", or as "not
 * checked" when that is because checks are turned off. With a
 * target it mounts the page's re-read on return, with the one-minute timer while the step is to do.
 */
function DashboardStepItem({ view, step, stack }: { view: UpdateView; step: DashboardStep; stack: DashboardStackState | null }) {
  const state: StepState = view.check === "ok" ? step.state : "unknown";
  const target = step.target;
  let body: ReactNode = null;
  if (view.check === "off") {
    body = <p className="text-sm text-fg-muted">{DASHBOARD_NEEDS_CHECKS}</p>;
  } else if (state === "in-progress") {
    body = <p className="text-sm text-fg-muted">{IN_PROGRESS_DASHBOARD}</p>;
  } else if (state === "failed" && stack?.status === "rollback-failed") {
    body = (
      <div className="space-y-1 text-sm">
        <p className="text-fg">{ROLLBACK_FAILED_DASHBOARD}</p>
        <a href={ROLLBACK_FAILED_LINK.href} target="_blank" rel="noreferrer" className="text-accent-text underline">
          {ROLLBACK_FAILED_LINK.label}
        </a>
      </div>
    );
  } else if (state === "failed" && target !== null) {
    const reason = readableFailureReason(step.failure);
    body = (
      <div className="space-y-3">
        <div className="space-y-1 text-sm">
          <p className="text-fg">{FAILED_DASHBOARD}</p>
          {reason !== null ? <p className="text-fg-muted">{failureDetail(reason)}</p> : null}
          {step.nestedStackId !== null && view.dashboard.region !== null ? (
            <a href={stackEventsUrl(view.dashboard.region, step.nestedStackId)} target="_blank" rel="noreferrer" className="text-accent-text underline">
              {AGENTS_STACK_EVENTS_LINK}
            </a>
          ) : null}
        </div>
        <DashboardInstructions view={view} target={target} />
      </div>
    );
  } else if (state === "todo" && target !== null) {
    body = <DashboardInstructions view={view} target={target} />;
  }
  return (
    <>
      <StepFrame
        number={1}
        title={step.includesAgents ? DASHBOARD_WITH_AGENTS_STEP_TITLE : DASHBOARD_STEP_TITLE}
        state={state}
        label={view.check === "off" ? STEP_NOT_CHECKED : undefined}
      >
        {body}
      </StepFrame>
      {target !== null ? <RefreshOnReturn everyMs={state === "todo" ? TODO_REFRESH_MS : null} /> : null}
    </>
  );
}

/** Step 1 once the stack has been read, with the page's 15-second re-reading while its update runs. */
export async function LiveDashboardStep({ view, live }: { view: UpdateView; live: Promise<LiveDashboard> }) {
  const { step, stack } = await live;
  return (
    <>
      <DashboardStepItem view={view} step={step} stack={stack} />
      {step.state === "in-progress" ? <AutoRefresh everyMs={AUTO_REFRESH_MS} /> : null}
    </>
  );
}

function AccountPageLink({ awsAccountId }: { awsAccountId: string }) {
  return (
    <Link href={`/accounts/${awsAccountId}`} className="text-sm text-accent-text underline">
      {ACCOUNT_PAGE_LINK}
    </Link>
  );
}

/** An account's console steps, from the account page's own upgrade links, or why they cannot be shown. */
function AccountInstructions({ step, links }: { step: AccountStep; links: UpgradeStart | undefined }) {
  if (links === undefined || !links.ok) {
    return (
      <div className="space-y-1">
        <p className="text-sm text-fg-muted">{links?.message ?? ACCOUNT_STEPS_UNAVAILABLE}</p>
        <AccountPageLink awsAccountId={step.awsAccountId} />
      </div>
    );
  }
  const steps = consoleSteps("account", {
    awsAccountId: step.awsAccountId,
    version: links.latest,
    templateUrl: links.templateUrl,
    prefilled: false,
    stackName: links.stackName,
  });
  return <ApplyInAws mode="update" openStackUrl={links.consoleUrl} steps={steps} cli={links.cli} />;
}

function AccountStepItem({ number, step, links }: { number: number; step: AccountStep; links: UpgradeStart | undefined }) {
  return (
    <StepFrame number={number} title={accountStepTitle(step.label, step.awsAccountId)} state={step.state}>
      {step.state === "todo" ? <AccountInstructions step={step} links={links} /> : null}
      {step.state === "unknown" ? (
        <div className="space-y-1">
          <p className="text-sm text-fg-muted">{UNKNOWN_ACCOUNT}</p>
          <AccountPageLink awsAccountId={step.awsAccountId} />
        </div>
      ) : null}
      {step.state === "todo" || step.state === "unknown" ? <RecheckAccountButton accountId={step.awsAccountId} /> : null}
    </StepFrame>
  );
}

/**
 * The checklist. `accountLinks` holds the account page's upgrade links (`startUpgrade`) for each account
 * step that is to do, keyed by its AWS account id.
 */
export function UpdateChecklist({ view, accountLinks }: { view: UpdateView; accountLinks: Record<string, UpgradeStart> }) {
  const [dashboard, ...accounts] = view.steps.steps;
  const unread = <DashboardStepItem view={view} step={dashboard} stack={null} />;
  return (
    <ol className="space-y-3">
      <li>
        {view.liveDashboard ? (
          <Suspense fallback={unread}>
            <LiveDashboardStep view={view} live={view.liveDashboard} />
          </Suspense>
        ) : (
          unread
        )}
      </li>
      {accounts.map((step, i) => (
        <li key={step.awsAccountId}>
          <AccountStepItem number={i + 2} step={step} links={accountLinks[step.awsAccountId]} />
        </li>
      ))}
    </ol>
  );
}
