// SPDX-License-Identifier: Apache-2.0
/**
 * The connect wizard's "Connect agents already deployed" path (customer-edition cutover spec 4.2.1).
 * Hook-free on purpose: the wizard owns every piece of state, and these render the same way in a
 * static test as in the browser.
 */
import Link from "next/link";
import { ONBOARDING_STACK_NAME } from "@/lib/onboarding/launch-url";
import type { ExistingStackInstructions } from "@/lib/onboarding/existing-stack";

export type ConnectMode = "deploy" | "existing";

const MODES: { mode: ConnectMode; label: string; hint: string }[] = [
  {
    mode: "deploy",
    label: "Deploy agents to an account",
    hint: "Launch a new agents stack in an account that has none.",
  },
  {
    mode: "existing",
    label: "Connect agents already deployed",
    hint: "Point an agents stack that already runs in an account at this dashboard. Its findings and history stay.",
  },
];

/** `disabled` is set while a submit is in flight: the submit has already read its mode, so a toggle
 *  then would land the launch step on the other mode's view with nothing to show. */
export function ConnectModeChooser({
  mode,
  onChange,
  disabled = false,
}: {
  mode: ConnectMode;
  onChange: (m: ConnectMode) => void;
  disabled?: boolean;
}) {
  return (
    <div role="group" aria-label="How to connect" className="grid gap-2 sm:grid-cols-2">
      {MODES.map((m) => (
        <button
          key={m.mode}
          type="button"
          aria-pressed={mode === m.mode}
          disabled={disabled}
          onClick={() => onChange(m.mode)}
          className={`rounded-sm border px-3 py-2 text-left text-sm disabled:opacity-50 ${mode === m.mode ? "border-black" : "border-line text-fg-muted"}`}
        >
          <span className="block font-medium">{m.label}</span>
          <span className="block text-xs">{m.hint}</span>
        </button>
      ))}
    </div>
  );
}

export const EXISTING_PREFIX_HINT =
  "The prefix the stack was created with: its ResourcePrefix value, on the stack's Parameters tab in the CloudFormation console.";

export function ExistingStackFields({ regions }: { regions: readonly string[] }) {
  return (
    <>
      <label className="block text-sm">
        AWS account ID
        <input name="accountId" required pattern="[0-9]{12}" placeholder="123456789012" className="mt-1 w-full rounded-sm border px-2 py-1" />
      </label>

      <label className="block text-sm">
        Label
        <input name="label" required maxLength={100} placeholder="Production" className="mt-1 w-full rounded-sm border px-2 py-1" />
      </label>

      <label className="block text-sm">
        Region of the stack
        <select name="region" className="mt-1 w-full rounded-sm border px-2 py-1">
          {regions.map((r) => (
            <option key={r} value={r}>{r}</option>
          ))}
        </select>
      </label>

      <label className="block text-sm">
        Stack name
        <span className="block text-xs text-fg-muted">The agents stack&apos;s name in that Region, as the CloudFormation console lists it.</span>
        {/* The hyphen MUST be escaped (\-): browsers compile `pattern` with the regex `v` flag. */}
        <input
          name="stackName"
          required
          defaultValue={ONBOARDING_STACK_NAME}
          pattern={"[A-Za-z][A-Za-z0-9\\-]{0,127}"}
          className="mt-1 w-full rounded-sm border px-2 py-1"
        />
      </label>

      <label className="block text-sm">
        Resource prefix
        <span className="block text-xs text-fg-muted">{EXISTING_PREFIX_HINT}</span>
        <input name="resourcePrefix" required pattern={"[a-z][a-z0-9\\-]{1,30}"} className="mt-1 w-full rounded-sm border px-2 py-1" />
      </label>
    </>
  );
}

export function ExistingStackSteps({ accountId, instructions }: { accountId: string; instructions: ExistingStackInstructions }) {
  return (
    <>
      <h1 className="text-lg font-semibold">Point the stack in {accountId} at this dashboard</h1>
      <ol className="list-decimal space-y-2 pl-5 text-sm">
        <li>Sign into the AWS console for account <code>{accountId}</code> in this browser.</li>
        <li>
          Open{" "}
          <a href={instructions.consoleUrl} target="_blank" rel="noopener noreferrer" className="underline">
            {instructions.stackName} in {instructions.region} ↗
          </a>
          , choose <strong>Update</strong>, then <strong>Use existing template</strong>.
        </li>
        <li>
          On the stack&apos;s parameters page, ResourcePrefix should read <code>{instructions.resourcePrefix}</code>.
          If it does not, stop: remove this connection on{" "}
          <Link href="/accounts" className="underline">AWS Connections</Link>{" "}
          and connect again with that prefix.
        </li>
        <li>
          Set these two parameters and leave every other one as it is:
          <dl className="mt-1 space-y-1">
            {instructions.changes.map((c) => (
              <div key={c.param}>
                <dt className="font-medium">{c.param}</dt>
                <dd><code className="break-all">{c.value}</code></dd>
              </div>
            ))}
          </dl>
        </li>
        <li>
          Submit the update. Nothing else in the stack changes: its findings, suppressions and schedules stay.
          The stack stops trusting the dashboard it pointed at before, so that dashboard loses access to this account.
        </li>
      </ol>
      <p className="text-sm">
        Or, signed in to account <code>{accountId}</code> with the AWS CLI in bash or zsh (AWS CloudShell works):
      </p>
      <pre className="overflow-x-auto rounded-sm border p-2 text-xs"><code>{instructions.cli}</code></pre>
    </>
  );
}
