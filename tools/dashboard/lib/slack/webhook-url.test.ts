// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { parseSlackWebhookUrl } from "./webhook-url";

const ONE = "https://hooks.slack.com/services/example/one";

describe("parseSlackWebhookUrl", () => {
  it("accepts an incoming webhook URL and returns it trimmed", () => {
    expect(parseSlackWebhookUrl(` ${ONE}\n`)).toBe(ONE);
  });

  it("returns one spelling for a host typed in upper case", () => {
    expect(parseSlackWebhookUrl("HTTPS://Hooks.Slack.COM/services/example/one")).toBe(ONE);
  });

  it("accepts the default port and returns the URL without it", () => {
    expect(parseSlackWebhookUrl("https://hooks.slack.com:443/services/example/one")).toBe(ONE);
  });

  it.each([
    ["http", "http://hooks.slack.com/services/x"],
    ["a longer host", "https://hooks.slack.com.evil.com/services/x"],
    ["Slack's name in the path", "https://evil.com/hooks.slack.com/services/x"],
    ["a user name", "https://someone@hooks.slack.com/services/x"],
    ["a password alone", "https://:secret@hooks.slack.com/services/x"],
    ["a port", "https://hooks.slack.com:8443/services/x"],
    ["nothing after /services/", "https://hooks.slack.com/services/"],
    ["only slashes after /services/", "https://hooks.slack.com/services//"],
    ["a workflow path", "https://hooks.slack.com/workflows/x"],
    ["a trigger path", "https://hooks.slack.com/triggers/x"],
    ["a path that climbs out of /services/", "https://hooks.slack.com/services/../workflows/x"],
    ["a query", "https://hooks.slack.com/services/x?a=1"],
    ["an empty query", "https://hooks.slack.com/services/x?"],
    ["a fragment", "https://hooks.slack.com/services/x#a"],
    ["an empty fragment", "https://hooks.slack.com/services/x#"],
    ["plain text", "not a url"],
    ["nothing", "   "],
  ])("refuses %s", (_name, raw) => {
    expect(parseSlackWebhookUrl(raw)).toBeNull();
  });
});
