// SPDX-License-Identifier: Apache-2.0
/**
 * What a failed Slack post is known by, and the sentence an admin reads for it. A code is one of
 * Slack's words below, or `http_<status>`, `timeout` or `network`; Slack's answer itself is never
 * kept. No imports, so both a client component and the jobs function can use it.
 */

const GONE = "Slack says this webhook no longer exists. Make a new one in Slack, then replace the URL.";
const ARCHIVED =
  "That Slack channel is archived or gone. Bring it back, or make a webhook for another channel, then replace the URL.";
const BLOCKED = "A setting in that Slack workspace blocks this webhook. Ask the workspace's admin.";
const NO_TEAM = "That Slack workspace is no longer active.";
const REFUSED_MESSAGE = "Slack refused the last message. We'll try again.";
const NO_ANSWER = "Slack didn't answer. We'll try again.";
const OTHER = "Slack refused the last post. We'll try again.";

/** The only words of Slack's that are ever taken from an answer. */
const SLACK_WORDS = new Map([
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
]);

/** Our own codes, for when Slack gave none of those words. */
const OWN_CODES = new Map([
  ["http_404", GONE],
  ["http_410", ARCHIVED],
  ["http_403", BLOCKED],
  ["http_400", REFUSED_MESSAGE],
  ["timeout", NO_ANSWER],
  ["network", NO_ANSWER],
]);

export function isSlackWord(word: string): boolean {
  return SLACK_WORDS.has(word);
}

export function slackErrorSentence(code: string): string {
  return (
    SLACK_WORDS.get(code) ?? OWN_CODES.get(code) ?? (/^http_5\d\d$/.test(code) ? NO_ANSWER : OTHER)
  );
}
