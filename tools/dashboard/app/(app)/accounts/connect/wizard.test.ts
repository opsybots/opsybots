// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { readFileSync } from "node:fs";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

// The server actions and their import graph are not what this test is about.
vi.mock("./actions", () => ({ startOnboarding: vi.fn(), startExistingConnect: vi.fn() }));
vi.mock("../actions", () => ({ checkConnection: vi.fn(), checkBedrockAccess: vi.fn(), slackChannelsFor: vi.fn() }));

import { ONBOARDING_AGENTS } from "@/lib/onboarding/agents";
import { ConnectWizard, launchStatus, connAtPollCap, slackLine, SlackLine } from "./wizard";

// ConnectWizard uses hooks, so it renders through createElement, not as a plain call. The first
// render is the details step, which is the only step with the prefix field.
function html(initialMode?: "deploy" | "existing"): string {
  return renderToStaticMarkup(
    createElement(ConnectWizard, {
      agents: [{ id: "cost-watchdog", label: "Cost Watchdog", cfnParam: "DeployCostWatchdog" }],
      regions: ["us-east-1"],
      initialMode,
    }),
  );
}

/** The resource prefix <input>, as React rendered it. */
function prefixInput(out: string): string {
  const tag = out.match(/<input[^>]*name="resourcePrefix"[^>]*>/);
  if (!tag) throw new Error("the wizard rendered no resourcePrefix input");
  return tag[0];
}

const HINT = "Leave it empty to use opsybots- and the account ID";

// Spec 6.1: the default is what keeps every customer connection's findings bucket name unique, and
// the server-side fill (actions.test.ts) only runs if the field arrives empty. If the customer
// default drifted back to "opsybots", every customer connect would submit the colliding name and
// nothing else would fail.
describe("the connect wizard's resource prefix field (install package spec 4.13, finding 1)", () => {
  it("is empty, with the account-ID placeholder and the hint", () => {
    const out = html();
    const input = prefixInput(out);
    expect(input).toContain('value=""');
    expect(input).toContain('placeholder="opsybots-&lt;account ID&gt;"');
    expect(input).not.toContain('value="opsybots"');
    expect(out).toContain(HINT);
  });
});

// A new account starts with the whole product, as the dashboard's own account does. Anyone who wants
// less unticks an agent here, or pauses it later.
describe("the agents ticked for a new account", () => {
  it("are all of them, and the agents template turns the same ones on by default", () => {
    const template = readFileSync(new URL("../../../../../../cloudformation/opsybots-onboarding.yaml", import.meta.url), "utf8");
    const onByDefault = ONBOARDING_AGENTS.filter((a) =>
      new RegExp(`^  ${a.cfnParam}:\\n(?:    .*\\n)*?    Default: "yes"$`, "m").test(template),
    ).map((a) => a.id);
    expect(onByDefault).toEqual(ONBOARDING_AGENTS.map((a) => a.id));

    const out = renderToStaticMarkup(createElement(ConnectWizard, { agents: ONBOARDING_AGENTS, regions: ["us-east-1"] }));
    const boxes = [...out.matchAll(/<input[^>]*name="agent_([a-z-]+)"[^>]*>/g)];
    expect(boxes.map((b) => b[1])).toEqual(ONBOARDING_AGENTS.map((a) => a.id));
    expect(boxes.filter((b) => b[0].includes("checked")).map((b) => b[1])).toEqual(onByDefault);
  });
});

// The launch step's status line. The step is only reached through effects, which a static render
// never runs, so the line is a pure function and is tested as one.
describe("the launch step's status line", () => {
  it("shows the connection check's own message for an error that carries one", () => {
    // The wrong-Region error is the reason this exists: polling stops on an error, so a generic
    // line would leave the admin with no idea what to do.
    const message =
      "The findings bucket for this connection is in eu-west-1, but the connection was set up for us-east-1.";
    expect(launchStatus("error", message)).toBe(message);
  });

  it("keeps every existing line byte for byte", () => {
    expect(launchStatus("error")).toBe(
      "Couldn't verify yet. Keep the stack creating, or recheck from AWS Connections.",
    );
    expect(launchStatus("scanning")).toBe("Connected \u2014 first scan running\u2026");
    expect(launchStatus("active")).toBe("Connected!");
    expect(launchStatus("awaiting_stack")).toBe("Waiting for the stack to finish\u2026");
  });
});

describe("the wizard opened on an existing stack", () => {
  it("shows the existing-stack form, not the deploy form", () => {
    const out = html("existing");
    expect(out).toMatch(/<input[^>]*name="stackName"/);
    expect(out).not.toContain('name="agent_');
    expect(out).toContain("Generate the update");
    expect(out).not.toContain("Generate &amp; launch");
  });

  it("opens on the deploy form by default, with the chooser above it", () => {
    const out = html();
    expect(out).toContain("Connect agents already deployed");
    expect(out).toContain('name="agent_cost-watchdog"');
    expect(out).toContain("Generate &amp; launch");
  });
});

// An update that has not landed, or a wrong prefix, leaves the check waiting.
describe("the status line for an existing stack", () => {
  it("speaks of the update, not of creating a stack", () => {
    expect(launchStatus("awaiting_stack", null, "existing")).toBe("Waiting for the stack update to finish\u2026");
    expect(launchStatus("error", null, "existing")).toBe(
      "Couldn't verify yet. Finish the stack update, or recheck from AWS Connections.",
    );
  });

  it("still shows the check's own message first", () => {
    expect(launchStatus("error", "Admins only.", "existing")).toBe("Admins only.");
  });
});

// Polling stops after about 15 minutes. A wrong prefix keeps an existing stack's check waiting for a
// reader role that does not exist, so without this the line would say "Waiting" forever. The deploy
// path keeps today's behavior at the cap.
describe("what the launch step shows once polling gives up", () => {
  it("turns a check that is still waiting into the error line, for an existing stack", () => {
    expect(connAtPollCap("awaiting_stack", "existing")).toBe("error");
    expect(connAtPollCap("scanning", "existing")).toBe("error");
    expect(connAtPollCap("error", "existing")).toBe("error");
    expect(launchStatus(connAtPollCap("awaiting_stack", "existing"), null, "existing")).toBe(
      "Couldn't verify yet. Finish the stack update, or recheck from AWS Connections.",
    );
  });

  it("leaves the deploy path as it was", () => {
    expect(connAtPollCap("awaiting_stack", "deploy")).toBe("awaiting_stack");
    expect(connAtPollCap("scanning", "deploy")).toBe("scanning");
    expect(connAtPollCap("error", "deploy")).toBe("error");
  });
});

const slack = (posting: string[], notWorking: string[] = []) => ({ posting, notWorking });

describe("where the new account's weekly brief will post in Slack", () => {
  it("names the channels", () => {
    expect(slackLine(slack(["MSP internal", "Acme"]))).toBe(
      "Its weekly brief will post to Slack: MSP internal, Acme.",
    );
  });

  // "will post" would contradict "isn't working".
  it("does not say it will post to a channel that isn't working", () => {
    expect(slackLine(slack([], ["MSP internal"]))).toBe(
      "Its weekly brief is set to post to MSP internal, but that Slack channel isn't working.",
    );
    expect(slackLine(slack([], ["A", "B", "C"]))).toBe(
      "Its weekly brief is set to post to A, B and C, but those Slack channels aren't working.",
    );
  });

  it("says both when only some are working", () => {
    expect(slackLine(slack(["Acme"], ["MSP internal"]))).toBe(
      "Its weekly brief will post to Slack: Acme. It's also set to post to MSP internal, but that Slack channel isn't working.",
    );
    expect(slackLine(slack(["Acme"], ["A", "B"]))).toBe(
      "Its weekly brief will post to Slack: Acme. It's also set to post to A and B, but those Slack channels aren't working.",
    );
  });

  it("says when there is none yet", () => {
    expect(slackLine(slack([]))).toBe("Its weekly brief won't post to Slack yet.");
  });

  it("says nothing when it cannot tell", () => {
    expect(slackLine(null)).toBeNull();
  });

  it("shows the line with a link to manage delivery, wrapping long names", () => {
    const out = renderToStaticMarkup(createElement(SlackLine, { channels: slack(["Acme"]) }));
    expect(out).toContain("Its weekly brief will post to Slack: Acme.");
    expect(out).toMatch(/<a [^>]*href="\/settings\/notifications"[^>]*>Manage delivery<\/a>/);
    expect(out).toMatch(/<p [^>]*class="[^"]*\bbreak-words\b/);
  });

  it("renders nothing when it cannot tell", () => {
    expect(renderToStaticMarkup(createElement(SlackLine, { channels: null }))).toBe("");
  });

  // The calls run from an effect, which a static render never reaches. Next runs server actions
  // one at a time, so the order is what keeps the line from waiting on the Bedrock probe.
  it("asks for the Slack channels once, ahead of the Bedrock check, and drops a rejected call", () => {
    const source = readFileSync(new URL("./wizard.tsx", import.meta.url), "utf8");
    expect(source.match(/slackChannelsFor\(accountId\)/g)).toHaveLength(1);
    expect(source).toMatch(/slackChannelsFor\(accountId\)\.then\(setSlackChannels\)\.catch\(/);
    expect(source.indexOf("slackChannelsFor(accountId)")).toBeLessThan(
      source.indexOf("checkBedrockAccess(accountId)"),
    );
    expect(source).toContain("<SlackLine channels={slackChannels} />");
  });
});
