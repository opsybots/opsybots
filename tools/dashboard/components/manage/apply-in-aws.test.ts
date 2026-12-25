// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { OPEN_IN_AWS, PREFER_COMMAND_LINE } from "@/lib/updates/copy";
import { ApplyInAws } from "./apply-in-aws";
import { Button } from "@/components/ui/button";

/**
 * ApplyInAws's numbered-steps variant (customer-edition check-in and updates spec 4.7, "Each open
 * step"): Settings, Updates hands it the steps from `consoleSteps`, and it renders them as one numbered
 * list, each with its value to copy, under the button the steps call Open in AWS. Without `steps` it is
 * the block the account page's flows have always shown.
 */

const STEPS = [
  { text: "Sign in to the AWS console for account 1234-5678-9012.", copy: "123456789012" },
  { text: "Choose Open in AWS on this page." },
  { text: "Choose Amazon S3 URL, then paste this address into the box below it.", copy: "https://example.com/t.yaml" },
];

const render = (props: Parameters<typeof ApplyInAws>[0]) => renderToStaticMarkup(createElement(ApplyInAws, props));

describe("ApplyInAws with steps", () => {
  const html = render({ mode: "update", openStackUrl: "https://console.example/stack", steps: STEPS, cli: "aws cloudformation update-stack --stack-name x" });

  it("numbers every step in order, in one list", () => {
    expect(html.match(/<ol/g)).toHaveLength(1);
    expect(html.match(/<li/g)).toHaveLength(3);
    const first = html.indexOf(STEPS[0]!.text);
    const second = html.indexOf(STEPS[1]!.text);
    const third = html.indexOf(STEPS[2]!.text);
    expect(first).toBeGreaterThan(-1);
    expect(first).toBeLessThan(second);
    expect(second).toBeLessThan(third);
  });

  it("offers each step's value to copy, and none for a step without one", () => {
    expect(html).toContain(">123456789012</code>");
    expect(html).toContain(">https://example.com/t.yaml</code>");
    // Two copy fields for the steps, one for the command.
    expect(html.match(/>Copy</g)).toHaveLength(3);
  });

  it("labels its button Open in AWS, the words the steps use, and links the stack in a new tab", () => {
    expect(html).toContain(`href="https://console.example/stack"`);
    expect(html).toContain(`target="_blank"`);
    expect(html).toContain(`>${OPEN_IN_AWS}`);
    expect(html).not.toContain("Open stack in CloudFormation");
  });

  it("replaces the short update instructions with the steps", () => {
    expect(html).not.toContain("Choose Replace existing template, then paste this S3 URL:");
    expect(html).not.toContain("Acknowledge the IAM-capabilities checkbox");
  });

  it("keeps the command collapsed under its own label", () => {
    expect(html).toContain(`<summary`);
    expect(html).toContain(PREFER_COMMAND_LINE);
    expect(html).toContain(">aws cloudformation update-stack --stack-name x</code>");
  });
});

describe("ApplyInAws without steps", () => {
  it("is unchanged for the account page's flows", () => {
    const html = render({
      mode: "update",
      openStackUrl: "https://console.example/stack",
      templateUrl: "https://example.com/t.yaml",
      changes: [{ param: "ArtifactVersion", value: "v0.43.0" }],
      cli: "aws cloudformation update-stack",
    });
    expect(html).toContain("Open stack in CloudFormation");
    expect(html).toContain("Choose Replace existing template, then paste this S3 URL:");
    expect(html).toContain("ArtifactVersion = v0.43.0");
    expect(html).toContain("Prefer the CLI?");
    expect(html).not.toContain("<ol");
  });
});

it("gives the link drawn as a button the Button's own focus ring", () => {
  const focus = (html: string) => /class="([^"]*)"/.exec(html)![1]!.split(" ").filter((c) => /(^|:)focus(-visible)?:/.test(c)).sort();
  const link = /<a [^>]*>/.exec(render({ mode: "update", openStackUrl: "https://console.example/stack", cli: "x" }))![0];
  const button = renderToStaticMarkup(createElement(Button, {}, "Go"));
  expect(focus(link)).toEqual(focus(button));
});
