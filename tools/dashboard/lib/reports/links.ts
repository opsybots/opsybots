// SPDX-License-Identifier: Apache-2.0
/** What a web address becomes in a delivered brief. */
export const LINK_REMOVED = "[link removed]";

/** Shown as nothing, and enough to stop an app reading "evil.example" as an address. */
const ZERO_WIDTH_SPACE = "\u200b";

/** An address with a scheme, one that starts with www, and a host followed by a path. Every repeat has a
 *  limit, so a long run of near misses takes no longer to read than any other text. */
const LINK = /\b(?:[a-z][a-z0-9+.-]{0,30}:\/\/|www\.|mailto:)\S+|\b(?:[a-z0-9-]{1,63}\.){1,10}[a-z]{2,63}\/\S*/gi;

/** A dot inside a name, with a letter after it: the end of a bare host or email address, or of "Node.js". */
const DOT_IN_NAME = /(?<=[\p{L}\p{N}-])\.(?=\p{L})/gu;

/**
 * Takes web addresses out of text that came from a scanned account, before it is emailed or posted.
 *
 * A brief's sentences are written by a model that reads the account's findings, and the finished report is
 * kept in that account's bucket, so somebody else can have a say in both. Escaping stops markup, but mail
 * and chat apps turn a bare address into a link by themselves. The brief's own text never needs one: the
 * link to the report and the unsubscribe link are added by the code that sends it.
 *
 * A bare name with a dot in it may be a site or a product, so it is kept, looks the same, and is only
 * stopped from becoming a link.
 */
export function removeLinks(text: string): string {
  return text.replace(LINK, LINK_REMOVED).replace(DOT_IN_NAME, `.${ZERO_WIDTH_SPACE}`);
}
