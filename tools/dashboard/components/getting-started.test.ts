// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { GettingStarted } from "./getting-started";
import { buildGettingStarted, type GettingStartedInput, type GettingStartedView } from "@/lib/getting-started";

// F1: a fresh install (there is nothing to subscribe to, spec 4.2) was told "You are subscribed." at the connect stage. These views come from the real
// buildGettingStarted, not hand-written objects, so a change to its stage/step logic cannot
// silently desync this test from the code it exercises.
function connectView(over: Partial<GettingStartedInput> = {}): GettingStartedView {
  const view = buildGettingStarted({
    role: "admin",
    accountCount: 0,
    hasRuns: false,
    ...over,
  });
  if (view === null) throw new Error("expected a connect-stage view");
  return view;
}

// GettingStarted uses no hooks, so it can be called as a plain function, the same pattern
// components/findings/finding-detail-body.test.ts uses for the hook-free FindingDetailBody.
function render(view: GettingStartedView): string {
  return renderToStaticMarkup(GettingStarted({ view }));
}

describe("GettingStarted headline at the connect stage (#F1)", () => {
  it("tells an admin to connect an AWS account, without saying they are subscribed", () => {
    const html = render(connectView());
    expect(html).toContain("Connect an AWS account and the agents will start scanning it.");
    expect(html).not.toContain("subscribed");
  });

  it("tells a non-admin that an admin needs to connect an AWS account", () => {
    const html = render(connectView({ role: "viewer" }));
    expect(html).toContain("An admin needs to connect an AWS account before the agents can scan it.");
  });

  it("renders no Subscribe step", () => {
    const html = render(connectView());
    expect(html).not.toContain("Subscribe");
  });
});
