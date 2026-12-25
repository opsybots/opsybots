// SPDX-License-Identifier: Apache-2.0
import Link from "next/link";
import { Card, CardBody } from "@/components/ui/card";
import type { GettingStartedView, Step } from "@/lib/getting-started";

/** The first-run funnel card. Rendered only when buildGettingStarted returns a view;
 *  it removes itself once the install is connected and scanning. */
export function GettingStarted({ view }: { view: GettingStartedView }) {
  return (
    <Card>
      <CardBody className="space-y-4">
        <div className="space-y-1">
          <p className="text-sm font-semibold text-fg">Getting started</p>
          <p className="text-sm text-fg-muted">{headline(view)}</p>
        </div>

        <ol className="space-y-2">
          {view.steps.map((s, i) => (
            <StepRow key={s.key} step={s} n={i + 1} />
          ))}
        </ol>
      </CardBody>
    </Card>
  );
}

function headline(view: GettingStartedView): string {
  switch (view.stage) {
    case "connect": {
      // The connect step only carries an href for an admin (buildGettingStarted nulls
      // it for everyone else, since /accounts/connect refuses non-admins). Reuse that
      // signal instead of threading role separately into the view.
      const connectable = view.steps.find((s) => s.key === "connect")?.href != null;
      if (!connectable) {
        return "An admin needs to connect an AWS account before the agents can scan it.";
      }
      return "Connect an AWS account and the agents will start scanning it.";
    }
    case "first-scan":
      return "Your account is connected. The first scan is on its way.";
  }
}

function StepRow({ step, n }: { step: Step; n: number }) {
  const done = step.state === "done";
  const current = step.state === "current";
  return (
    <li className="flex items-center gap-2.5 text-sm">
      <span
        aria-hidden
        className={
          done
            ? "inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-accent/15 text-xs font-medium text-accent-text"
            : current
              ? "inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-accent text-xs font-medium text-accent-fg"
              : "inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full border border-line text-xs font-medium text-fg-muted"
        }
      >
        {done ? "✓" : n}
      </span>
      {current && step.href ? (
        <Link href={step.href} className="font-medium text-accent-text underline">
          {step.label}
        </Link>
      ) : (
        <span className={current ? "font-medium text-fg" : "text-fg-muted"}>{step.label}</span>
      )}
      <span className="sr-only">{` (${step.state})`}</span>
    </li>
  );
}
