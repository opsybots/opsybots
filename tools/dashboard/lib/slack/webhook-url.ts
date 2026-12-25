// SPDX-License-Identifier: Apache-2.0

const PREFIX = "/services/";

/**
 * A Slack incoming webhook URL in its one canonical spelling, or null for anything else. The URL is
 * a secret, so a refusal says nothing about what was given.
 *
 * Only `https://hooks.slack.com/services/...`: Slack's workflow and trigger webhooks are a
 * different thing. A query or a fragment is refused, and the parsed `href` is returned, so the
 * scheme, host and port have one spelling. The path is not normalised.
 */
export function parseSlackWebhookUrl(raw: string): string | null {
  let url: URL;
  try {
    url = new URL(raw.trim());
  } catch {
    return null;
  }
  const accepted =
    url.protocol === "https:" &&
    url.hostname === "hooks.slack.com" &&
    url.port === "" &&
    url.username === "" &&
    url.password === "" &&
    url.pathname.startsWith(PREFIX) &&
    /[^/]/.test(url.pathname.slice(PREFIX.length)) &&
    // On href, because `search` and `hash` are empty for a bare trailing "?" or "#".
    !/[?#]/.test(url.href);
  return accepted ? url.href : null;
}
