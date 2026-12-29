// SPDX-License-Identifier: Apache-2.0
"use client";

import { useState, useEffect, useCallback } from "react";
import Link from "next/link";
import { startOnboarding, startExistingConnect } from "./actions";
import { checkConnection, checkBedrockAccess, slackChannelsFor, type ConnectionState } from "../actions";
import { BedrockAccessNotice } from "@/components/bedrock-access-notice";
import type { BedrockAccessCause } from "@/lib/aws/bedrock-access";
import { joinNames } from "@/lib/join-names";
import type { OnboardingAgent } from "@/lib/onboarding/agents";
import type { ExistingStackInstructions } from "@/lib/onboarding/existing-stack";
import { ConnectModeChooser, ExistingStackFields, ExistingStackSteps, type ConnectMode } from "./existing-stack";

type Step = "details" | "launch" | "done";

/**
 * The launch step's status line. An error that carries a message shows that message: polling
 * stops on an error, so this line is all the admin has to go on, and an error such as a findings
 * bucket in another Region says exactly what to do.
 */
export function launchStatus(conn: ConnectionState, message?: string | null, mode: ConnectMode = "deploy"): string {
  const existing = mode === "existing";
  return conn === "scanning"
    ? "Connected — first scan running…"
    : conn === "active"
      ? "Connected!"
      : conn === "error"
        ? message ||
          (existing
            ? "Couldn't verify yet. Finish the stack update, or recheck from AWS Connections."
            : "Couldn't verify yet. Keep the stack creating, or recheck from AWS Connections.")
        : existing
          ? "Waiting for the stack update to finish…"
          : "Waiting for the stack to finish…";
}

type SlackChannels = { posting: string[]; notWorking: string[] } | null;

/** Where the new account's weekly brief will post, or null when the wizard cannot tell. */
export function slackLine(channels: SlackChannels): string | null {
  if (channels === null) return null;
  const { posting, notWorking } = channels;
  const will = posting.length ? `Its weekly brief will post to Slack: ${posting.join(", ")}.` : null;
  if (notWorking.length === 0) return will ?? "Its weekly brief won't post to Slack yet.";
  const but =
    notWorking.length === 1
      ? "but that Slack channel isn't working."
      : "but those Slack channels aren't working.";
  const set = `set to post to ${joinNames(notWorking)}, ${but}`;
  return will ? `${will} It's also ${set}` : `Its weekly brief is ${set}`;
}

export function SlackLine({ channels }: { channels: SlackChannels }) {
  const line = slackLine(channels);
  return line ? (
    <p className="break-words text-sm text-fg-muted">
      {line}{" "}
      <Link href="/settings/notifications" className="underline">Manage delivery</Link>
    </p>
  ) : null;
}

/** Polling stops after this many tries, about 15 minutes at one every 5 seconds. */
const POLL_CAP = 180;

/**
 * What the launch step shows once polling stops. For an existing stack a check still waiting at the
 * cap is turned into the error line: a wrong prefix leaves no reader role to assume, so the probe
 * would report "awaiting_stack" forever and the line would read "Waiting" with nothing to act on.
 * The deploy path keeps what the last poll said.
 */
export function connAtPollCap(conn: ConnectionState, mode: ConnectMode): ConnectionState {
  return mode === "existing" ? "error" : conn;
}

export function ConnectWizard({
  agents,
  regions,
  initialMode = "deploy",
}: {
  agents: OnboardingAgent[];
  regions: readonly string[];
  initialMode?: ConnectMode;
}) {
  const [step, setStep] = useState<Step>("details");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [launchUrl, setLaunchUrl] = useState("");
  const [accountId, setAccountId] = useState("");
  const [conn, setConn] = useState<ConnectionState>("awaiting_stack");
  const [connMessage, setConnMessage] = useState<string | null>(null);
  const [bedrock, setBedrock] = useState<{ cause: BedrockAccessCause; region: string } | null>(null);
  const [rechecking, setRechecking] = useState(false);
  const [slackChannels, setSlackChannels] = useState<SlackChannels>(null);
  const [mode, setMode] = useState<ConnectMode>(initialMode);
  const [instructions, setInstructions] = useState<ExistingStackInstructions | null>(null);

  async function onSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    const fd = new FormData(e.currentTarget);
    const field = (name: string) => String(fd.get(name) ?? "").trim();
    if (mode === "existing") {
      const res = await startExistingConnect({
        accountId: field("accountId"),
        label: field("label"),
        region: field("region"),
        stackName: field("stackName"),
        resourcePrefix: field("resourcePrefix"),
      });
      setBusy(false);
      if (!res.ok) {
        setError(res.message);
        return;
      }
      setAccountId(res.accountId);
      setInstructions(res.instructions);
      // The launch step's status line reads the mode and its body reads the instructions; setting
      // both here keeps the two from disagreeing.
      setMode("existing");
      setStep("launch");
      return;
    }
    const selected = agents.filter((a) => fd.get(`agent_${a.id}`) === "on").map((a) => a.id);
    const launchRegion = field("launchRegion");
    const res = await startOnboarding({
      accountId: field("accountId"),
      label: field("label"),
      launchRegion,
      scanRegions: field("scanRegions") || launchRegion,
      resourcePrefix: field("resourcePrefix"),
      agents: selected,
      orgContext: field("orgContext") || undefined,
    });
    setBusy(false);
    if (!res.ok) {
      setError(res.message);
      return;
    }
    setAccountId(res.accountId);
    setLaunchUrl(res.launchUrl);
    setStep("launch");
  }

  const poll = useCallback(async () => {
    const r = await checkConnection(accountId);
    setConn(r.state);
    setConnMessage(r.message ?? null);
    return r.state;
  }, [accountId]);

  useEffect(() => {
    if (step !== "launch") return;
    let tries = 0;
    const id = setInterval(async () => {
      tries += 1;
      const state = await poll();
      if (state === "active") {
        clearInterval(id);
        setStep("done");
        // Next runs one browser's server actions one at a time, so this quick read goes ahead of the
        // Bedrock probe. A rejected call only leaves the Slack line out.
        void slackChannelsFor(accountId).then(setSlackChannels).catch(() => {});
        // Once, where a human is already waiting. Never in the sweep: see probeBedrockAccess.
        void checkBedrockAccess(accountId).then((r) => setBedrock({ cause: r.cause, region: r.region }));
      } else if (state === "error" || tries >= POLL_CAP) {
        clearInterval(id); // ~15 min cap
        const final = connAtPollCap(state, mode);
        if (final !== state) {
          setConn(final);
          setConnMessage(null);
        }
      }
    }, 5000);
    return () => clearInterval(id);
  }, [step, poll, accountId, mode]);

  if (step === "done") {
    return (
      <div className="max-w-lg space-y-4">
        <h2 className="text-lg font-semibold">Account connected 🎉</h2>
        <p className="text-sm text-fg-muted">
          Findings are flowing. The first scan ran at onboarding; scheduled scans continue automatically.
        </p>
        <SlackLine channels={slackChannels} />
        {bedrock ? (
          // A warning, not a failure: the account IS connected and its agents will run. What it
          // loses is model review, so the wizard completes and says what to fix.
          <BedrockAccessNotice cause={bedrock.cause} region={bedrock.region}>
            <button
              type="button"
              disabled={rechecking}
              onClick={async () => {
                setRechecking(true);
                const r = await checkBedrockAccess(accountId);
                setBedrock({ cause: r.cause, region: r.region });
                setRechecking(false);
              }}
              className="rounded-sm border px-2 py-1 text-xs disabled:opacity-50"
            >
              {rechecking ? "Rechecking…" : "Recheck"}
            </button>
          </BedrockAccessNotice>
        ) : null}
        <div className="flex gap-3">
          <Link href="/findings" className="rounded-sm bg-black px-3 py-2 text-sm text-white">View findings</Link>
          <Link href="/accounts" className="rounded-sm border px-3 py-2 text-sm">AWS Connections</Link>
        </div>
      </div>
    );
  }

  if (step === "launch") {
    const status = launchStatus(conn, connMessage, mode);
    return (
      <div className="max-w-lg space-y-4">
        {instructions ? (
          <ExistingStackSteps accountId={accountId} instructions={instructions} />
        ) : (
          <>
            <h2 className="text-lg font-semibold">Launch the stack in {accountId}</h2>
            <ol className="list-decimal space-y-2 pl-5 text-sm">
              <li>Sign into the AWS console for account <code>{accountId}</code> in this browser.</li>
              <li>Open the pre-filled stack, review it, and click <strong>Create stack</strong>.</li>
            </ol>
            <a
              href={launchUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-block rounded-sm bg-black px-3 py-2 text-sm text-white"
            >
              Launch Stack ↗
            </a>
          </>
        )}
        <p className="text-sm text-fg-muted" role="status">{status}</p>
        <p className="text-xs text-fg-muted">
          You can close this page — resume any time from{" "}
          <Link href="/accounts" className="underline">AWS Connections</Link>.
        </p>
      </div>
    );
  }

  return (
    <form onSubmit={onSubmit} className="max-w-lg space-y-4">
      <h2 className="text-lg font-semibold">Connect an AWS account</h2>

      <ConnectModeChooser
        mode={mode}
        disabled={busy}
        onChange={(m) => {
          setMode(m);
          setError(null);
        }}
      />

      {mode === "existing" ? (
        <ExistingStackFields regions={regions} />
      ) : (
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
            Launch region
            <select name="launchRegion" className="mt-1 w-full rounded-sm border px-2 py-1">
              {regions.map((r) => (
                <option key={r} value={r}>{r}</option>
              ))}
            </select>
          </label>

          <label className="block text-sm">
            Scan regions (comma-separated; defaults to the launch region)
            <input name="scanRegions" placeholder="us-east-1,us-west-2" className="mt-1 w-full rounded-sm border px-2 py-1" />
          </label>

          <label className="block text-sm">
            Resource prefix
            <span className="block text-xs text-fg-muted">
              Leave it empty to use opsybots- and the account ID, which keeps each account&apos;s findings bucket name unique.
            </span>
            {/* The hyphen MUST be escaped (\-): browsers compile the `pattern` attribute with the
                regex `v` flag, where a bare `-` in a character class is a syntax error. */}
            <input
              name="resourcePrefix"
              defaultValue=""
              placeholder="opsybots-<account ID>"
              pattern={"[a-z][a-z0-9\\-]{1,30}"}
              className="mt-1 w-full rounded-sm border px-2 py-1"
            />
          </label>

          <fieldset className="space-y-1">
            <legend className="text-sm font-medium">Agents to deploy</legend>
            {agents.map((a) => (
              <label key={a.id} className="flex items-center gap-2 text-sm">
                <input type="checkbox" name={`agent_${a.id}`} defaultChecked /> {a.label}
              </label>
            ))}
          </fieldset>

          <label className="block text-sm">
            About your organization (optional)
            <input name="orgContext" placeholder="a HIPAA-regulated healthcare org" className="mt-1 w-full rounded-sm border px-2 py-1" />
          </label>
        </>
      )}

      {error ? <p className="text-sm text-red-600">{error}</p> : null}

      <button type="submit" disabled={busy} className="rounded-sm bg-black px-3 py-2 text-sm text-white disabled:opacity-50">
        {busy ? "…" : mode === "existing" ? "Generate the update" : "Generate & launch"}
      </button>
    </form>
  );
}
