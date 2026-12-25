// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { ConnectModeChooser, ExistingStackFields, ExistingStackSteps, EXISTING_PREFIX_HINT } from "./existing-stack";

/** React escapes what it renders; the assertions read the text a person sees. */
const text = (html: string) =>
  html
    .replace(/&quot;/g, '"')
    .replace(/&#x27;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");

const INSTRUCTIONS = {
  region: "us-east-1",
  stackName: "acme-onboarding",
  resourcePrefix: "acme-scan",
  consoleUrl:
    "https://us-east-1.console.aws.amazon.com/cloudformation/home?region=us-east-1#/stacks?filteringText=acme-onboarding",
  changes: [
    { param: "DashboardPrincipalArn" as const, value: "arn:aws:iam::111122223333:role/opsybots-dashboard" },
    { param: "ExternalId" as const, value: "0123456789abcdef0123456789abcdef" },
  ],
  cli: "aws cloudformation update-stack --stack-name acme-onboarding --region us-east-1 --query 'a && b'",
};

describe("the connect mode chooser", () => {
  it("offers both ways and marks the chosen one", () => {
    const html = renderToStaticMarkup(createElement(ConnectModeChooser, { mode: "existing", onChange: () => {} }));
    expect(html).toContain("Deploy agents to an account");
    expect(html).toContain("Connect agents already deployed");
    expect(html).toMatch(/aria-pressed="true"[^>]*>(?:(?!<\/button>).)*Connect agents already deployed/);
    expect(html).toMatch(/aria-pressed="false"[^>]*>(?:(?!<\/button>).)*Deploy agents to an account/);
  });

  // A submit in flight has already read its mode, so toggling then would land the launch step on
  // the other mode's view with nothing to show.
  it("disables both buttons while a submit is in flight, and only then", () => {
    const buttons = (html: string) => html.match(/<button\b[^>]*>/g) ?? [];
    // The attribute, not the `disabled:` utility class the button also carries.
    const isDisabled = /\sdisabled(?:=|\s|>)/;
    const busy = buttons(
      renderToStaticMarkup(createElement(ConnectModeChooser, { mode: "deploy", onChange: () => {}, disabled: true })),
    );
    expect(busy).toHaveLength(2);
    for (const b of busy) expect(b).toMatch(isDisabled);

    const idle = buttons(
      renderToStaticMarkup(createElement(ConnectModeChooser, { mode: "deploy", onChange: () => {}, disabled: false })),
    );
    expect(idle).toHaveLength(2);
    for (const b of idle) expect(b).not.toMatch(isDisabled);
    // Left off, it is not disabled either.
    for (const b of buttons(renderToStaticMarkup(createElement(ConnectModeChooser, { mode: "deploy", onChange: () => {} })))) {
      expect(b).not.toMatch(isDisabled);
    }
  });
});

describe("the existing-stack fields", () => {
  const html = renderToStaticMarkup(createElement(ExistingStackFields, { regions: ["us-east-1", "eu-west-1"] }));

  it("asks for the stack name, defaulting to the wizard's own", () => {
    expect(html).toMatch(/<input[^>]*name="stackName"[^>]*value="opsybots-onboarding"/);
  });

  // A wrong prefix never verifies, so the form says where the real one is.
  it("requires the prefix and says where to find it", () => {
    // React 19 writes `name` after the other attributes, so the match must not depend on order.
    expect(html).toMatch(/<input(?=[^>]*name="resourcePrefix")[^>]*\brequired/);
    expect(text(html)).toContain(EXISTING_PREFIX_HINT);
    expect(EXISTING_PREFIX_HINT).toContain("Parameters tab");
  });

  it("asks nothing about agents, scan regions or org context: those live in the stack", () => {
    expect(html).not.toContain('name="agent_');
    expect(html).not.toContain('name="scanRegions"');
    expect(html).not.toContain('name="orgContext"');
  });

  it("lists the home regions", () => {
    expect(html).toContain('<option value="eu-west-1">eu-west-1</option>');
  });
});

describe("the update steps", () => {
  const html = text(
    renderToStaticMarkup(createElement(ExistingStackSteps, { accountId: "111122223333", instructions: INSTRUCTIONS })),
  );

  it("links the stack in its Region and names the console's choices", () => {
    expect(html).toContain(`href="${INSTRUCTIONS.consoleUrl}"`);
    expect(html).toContain("acme-onboarding in us-east-1");
    expect(html).toContain("Use existing template");
  });

  // A wrong prefix leaves no reader role to assume, so the check would wait forever. The steps put
  // the prefix in front of the admin at the one moment the stack shows its own.
  it("names the prefix the parameters page must show, and what to do if it does not", () => {
    expect(html).toContain("<code>acme-scan</code>");
    expect(html).toContain("On the stack's parameters page, ResourcePrefix should read");
    expect(html).toContain("If it does not, stop: remove this connection on");
    expect(html).toContain("AWS Connections");
    expect(html).toContain("and connect again with that prefix.");
  });

  it("shows both values to set, and says everything else stays", () => {
    for (const c of INSTRUCTIONS.changes) {
      expect(html).toContain(c.param);
      expect(html).toContain(c.value);
    }
    expect(html).toContain("leave every other one as it is");
  });

  it("says the old dashboard loses access once the update is submitted", () => {
    expect(html).toContain(
      "The stack stops trusting the dashboard it pointed at before, so that dashboard loses access to this account.",
    );
  });

  it("shows the CLI alternative whole, for a shell that splits the parameter list", () => {
    expect(html).toContain(INSTRUCTIONS.cli);
    // The command leans on $(...) word splitting, so it names the shells it was checked in.
    expect(html).toContain("with the AWS CLI in bash or zsh (AWS CloudShell works):");
  });
});
