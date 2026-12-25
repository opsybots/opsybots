// SPDX-License-Identifier: Apache-2.0
import { CopyField } from "@/components/copy-field";
import { BUTTON_FOCUS } from "@/components/ui/button";
import { OPEN_IN_AWS, PREFER_COMMAND_LINE, type ConsoleStep } from "@/lib/updates/copy";

/** The single, unified "here is how to apply this in AWS" block. Reused by Upgrade / Settings /
 *  Disconnect / Teardown so the console ritual is shown once, consistently. Console-first with a
 *  collapsed CLI fallback (a customer without CLI access always has a followable console path).
 *
 *  With `steps` it is Settings, Updates' numbered variant (customer-edition check-in and updates spec
 *  4.7, "Each open step"): the steps replace the short update instructions, one numbered line each with
 *  its value to copy, and the button and the fallback take the words those steps use (`OPEN_IN_AWS`,
 *  `PREFER_COMMAND_LINE`). */
export function ApplyInAws({
  mode,
  openStackUrl,
  changes,
  templateUrl,
  steps,
  cli,
  footnote,
}: {
  mode: "update" | "delete";
  openStackUrl: string;
  changes?: { param: string; value: string }[];
  templateUrl?: string;
  /** The numbered steps to show in place of the short instructions (`consoleSteps`' output). */
  steps?: ConsoleStep[];
  cli: string;
  footnote?: React.ReactNode;
}) {
  return (
    <div className="space-y-3 rounded-lg border border-line bg-surface-2/40 p-3">
      <div className="text-[0.6875rem] font-semibold uppercase tracking-wide text-fg-muted">Apply in AWS</div>

      <a
        href={openStackUrl}
        target="_blank"
        rel="noreferrer"
        className={`inline-flex items-center justify-center rounded-md bg-slate-900 px-2.5 py-1 text-xs font-medium text-white transition-colors hover:bg-slate-800 dark:bg-slate-100 dark:text-slate-900 dark:hover:bg-white ${BUTTON_FOCUS}`}
      >
        {steps ? OPEN_IN_AWS : "Open stack in CloudFormation"} ↗
      </a>

      {steps ? (
        <ol className="list-decimal space-y-2 pl-5 text-xs text-fg marker:text-fg-muted">
          {steps.map((step, i) => (
            <li key={i} className="space-y-1 pl-1">
              <span>{step.text}</span>
              {step.copy !== undefined ? <CopyField value={step.copy} /> : null}
            </li>
          ))}
        </ol>
      ) : mode === "update" ? (
        <div className="space-y-2 text-xs text-fg-muted">
          {templateUrl ? (
            <div>
              <span className="text-fg">Choose Replace existing template, then paste this S3 URL:</span>
              <div className="mt-1">
                <CopyField value={templateUrl} />
              </div>
            </div>
          ) : null}
          {changes && changes.length > 0 ? (
            <div>
              <span className="text-fg">In the Update wizard, set:</span>
              <div className="mt-1 flex flex-wrap gap-1.5">
                {changes.map((c) => (
                  <code
                    key={c.param}
                    className="rounded-sm border border-line bg-surface px-1.5 py-0.5 text-[0.6875rem] text-fg"
                  >
                    {c.param} = {c.value || "(empty)"}
                  </code>
                ))}
              </div>
            </div>
          ) : null}
          <p>
            Acknowledge the IAM-capabilities checkbox, then <strong className="text-fg">Update stack</strong>.
          </p>
        </div>
      ) : (
        <p className="text-xs text-fg-muted">
          Choose <strong className="text-fg">Delete</strong> and confirm. This removes the agents, schedules, and IAM roles.
        </p>
      )}

      <details>
        <summary className="cursor-pointer text-xs font-medium text-fg-muted">
          {steps ? PREFER_COMMAND_LINE : "Prefer the CLI?"}
        </summary>
        <div className="mt-2">
          <CopyField value={cli} />
        </div>
      </details>

      {footnote ? <div className="text-xs text-fg-muted">{footnote}</div> : null}
    </div>
  );
}
