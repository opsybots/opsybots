// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { isSlackWord, slackErrorSentence } from "./errors";

const GONE = "Slack says this webhook no longer exists. Make a new one in Slack, then replace the URL.";
const ARCHIVED =
  "That Slack channel is archived or gone. Bring it back, or make a webhook for another channel, then replace the URL.";
const BLOCKED = "A setting in that Slack workspace blocks this webhook. Ask the workspace's admin.";
const NO_TEAM = "That Slack workspace is no longer active.";
const REFUSED_MESSAGE = "Slack refused the last message. We'll try again.";
const NO_ANSWER = "Slack didn't answer. We'll try again.";
const OTHER = "Slack refused the last post. We'll try again.";

const WORDS: [string, string][] = [
  ["no_service", GONE],
  ["no_service_id", GONE],
  ["no_active_hooks", GONE],
  ["invalid_token", GONE],
  ["channel_not_found", ARCHIVED],
  ["channel_is_archived", ARCHIVED],
  ["action_prohibited", BLOCKED],
  ["posting_to_general_channel_denied", BLOCKED],
  ["no_team", NO_TEAM],
  ["team_disabled", NO_TEAM],
  ["invalid_payload", REFUSED_MESSAGE],
];

const OURS: [string, string][] = [
  ["http_404", GONE],
  ["http_410", ARCHIVED],
  ["http_403", BLOCKED],
  ["http_400", REFUSED_MESSAGE],
  ["timeout", NO_ANSWER],
  ["network", NO_ANSWER],
  ["http_500", NO_ANSWER],
  ["http_503", NO_ANSWER],
];

describe("slackErrorSentence", () => {
  it.each([...WORDS, ...OURS])("says what %s means", (code, sentence) => {
    expect(slackErrorSentence(code)).toBe(sentence);
  });

  it.each(["http_418", "http_302", "something_new", "constructor", "__proto__", ""])(
    "has a plain sentence for %j",
    (code) => {
      expect(slackErrorSentence(code)).toBe(OTHER);
    },
  );
});

describe("isSlackWord", () => {
  it.each(WORDS)("knows Slack's word %s", (word) => {
    expect(isSlackWord(word)).toBe(true);
  });

  it.each([...OURS.map(([c]) => c), "something_new", "constructor", "toString"])(
    "does not take %s as a word from Slack",
    (word) => {
      expect(isSlackWord(word)).toBe(false);
    },
  );
});
