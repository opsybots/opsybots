// SPDX-License-Identifier: Apache-2.0
import Link from "next/link";
import type { DeployedConfig } from "@/lib/fleet/reconfigure";
import { STACK_MANAGED_NOTE } from "@/lib/onboarding/stack-managed";
import { ACCOUNT_UPDATE_LINK, OPEN_IN_AWS, UPDATES_PAGE_PATH, accountPartOfUpdate } from "@/lib/updates/copy";
import { ReconfigurePanel } from "./reconfigure";
import { DisconnectPanel } from "./disconnect";
import { TeardownPanel } from "./teardown";
import { RenameForm } from "./rename-form";

/** The per-account management surface: a calm "Manage" group (the update line, Settings and the name)
 *  and a separated red "Danger zone" (Disconnect + Teardown). Admin-only; render conditions mirror
 *  the prior page. Rename is unconditional: it is a control-plane label, so unlike the panels beside
 *  it, it stays available when the account is unreachable (when a relabel is most likely).
 *
 *  An account with an agent KNOWN to be behind the dashboard's version is one step of the update,
 *  whose steps live on Settings, Updates (check-in and updates spec 4.7), so this says so in one line,
 *  naming no version, and links there rather than carrying a second copy of the steps. */
export function ManageArea({
  accountId,
  label,
  isAdmin,
  status,
  knownBehind,
  deployedConfig,
  initialLinks,
  stackManaged,
  slackChannelsLeft,
  slackChannelsTicked,
}: {
  accountId: string;
  label: string;
  isAdmin: boolean;
  status: string;
  /** An agent here is KNOWN to be behind the dashboard's version (anyKnownBehind): an unreadable version is not. */
  knownBehind: boolean;
  deployedConfig: DeployedConfig | null;
  initialLinks: { consoleUrl: string; cli: string } | null;
  /** Set when the dashboard's own stack runs this account's agents: the note replaces the reconfigure,
   *  disconnect and teardown panels. `consoleUrl` is the dashboard stack's page, or null when this
   *  install's region is unknown (the note still shows, the link does not). */
  stackManaged: { consoleUrl: string | null } | null;
  /** Slack channels a teardown would leave with no accounts, for the teardown panel. */
  slackChannelsLeft: string[];
  /** Slack channels that tick this account, for the same panel. */
  slackChannelsTicked: string[];
}) {
  if (!isAdmin) return null;

  const showDisconnect = status === "active" || status === "disconnecting";

  return (
    <div className="space-y-6">
      <section className="space-y-2">
        <h2 className="text-sm font-medium text-fg-muted">Manage</h2>
        <div className="space-y-2">
          {knownBehind ? (
            <p className="rounded-lg border border-line bg-surface p-4 text-sm text-fg">
              {accountPartOfUpdate()}{" "}
              <Link
                href={UPDATES_PAGE_PATH}
                className="font-medium text-accent-text underline underline-offset-2"
              >
                {ACCOUNT_UPDATE_LINK}
              </Link>
            </p>
          ) : null}
          {stackManaged ? (
            <p className="rounded-lg border border-line bg-surface p-4 text-sm text-fg">
              {STACK_MANAGED_NOTE}
              {stackManaged.consoleUrl !== null ? (
                <>
                  {" "}
                  <a
                    href={stackManaged.consoleUrl}
                    target="_blank"
                    rel="noreferrer"
                    className="font-medium text-accent-text underline underline-offset-2"
                  >
                    {OPEN_IN_AWS}
                  </a>
                </>
              ) : null}
            </p>
          ) : null}
          {!stackManaged && deployedConfig ? <ReconfigurePanel accountId={accountId} current={deployedConfig} /> : null}
          <RenameForm accountId={accountId} initial={label} />
        </div>
      </section>

      {stackManaged ? null : (
      <section className="space-y-2">
        <h2 className="text-sm font-medium text-red-700 dark:text-red-400">Danger zone</h2>
        <div className="space-y-2">
          {showDisconnect ? (
            <DisconnectPanel accountId={accountId} disconnecting={status === "disconnecting"} />
          ) : null}
          <TeardownPanel
            accountId={accountId}
            tearingDown={status === "tearing_down"}
            initialLinks={initialLinks}
            slackChannelsLeft={slackChannelsLeft}
            slackChannelsTicked={slackChannelsTicked}
          />
        </div>
      </section>
      )}
    </div>
  );
}
