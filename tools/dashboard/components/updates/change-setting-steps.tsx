// SPDX-License-Identifier: Apache-2.0
import {
  CAPABILITIES,
  DASHBOARD_MINUTES,
  MAKE_A_DIRECT_UPDATE,
  NEXT,
  SUBMIT,
  UPDATE_STACK,
  USE_EXISTING_TEMPLATE,
} from "@/lib/updates/copy";
import { DASHBOARD_SETTING_LABELS } from "@/lib/updates/dashboard-stack";

/**
 * How to change one setting of this install's own stack in the CloudFormation console, click by click.
 * Settings, Agent access and Settings, Updates both show it, so the steps exist once. `stackUrl` is the
 * console page of the stack, or null when it cannot be worked out. The setting is shown by the name the
 * console's form gives it.
 */
export function ChangeSettingSteps({
  stackUrl,
  parameter,
  value,
}: {
  stackUrl: string | null;
  parameter: keyof typeof DASHBOARD_SETTING_LABELS;
  value: string;
}) {
  return (
    <ol className="max-w-prose list-decimal space-y-1.5 pl-5 text-sm text-fg-muted">
      <li>
        {stackUrl ? (
          <>
            Open{" "}
            <a href={stackUrl} target="_blank" rel="noreferrer" className="text-accent-text underline">
              this stack in the AWS console
            </a>
            .
          </>
        ) : (
          "Open the CloudFormation console and find the stack this dashboard runs in."
        )}
      </li>
      <li>
        Choose {UPDATE_STACK}, then {MAKE_A_DIRECT_UPDATE}.
      </li>
      <li>
        Choose {USE_EXISTING_TEMPLATE}, then {NEXT}.
      </li>
      <li>
        Set <code className="text-xs text-fg">{DASHBOARD_SETTING_LABELS[parameter]}</code> to <code className="text-xs text-fg">{value}</code>.
        Leave every other setting as it is, then choose {NEXT}.
      </li>
      <li>
        Under {CAPABILITIES}, tick both boxes, then choose {NEXT}.
      </li>
      <li>
        Choose {SUBMIT}. It takes about {DASHBOARD_MINUTES} minutes.
      </li>
    </ol>
  );
}
