// SPDX-License-Identifier: Apache-2.0
import { sanitizeForSubject } from "@/lib/email/subject";

/**
 * How a brief names an AWS account: its label with the ID after it, or the ID alone when the label
 * adds nothing. The label is set by a workspace admin, so a line break in it becomes a space here,
 * and callers still escape the result.
 *
 * With `maxLength` a long label loses its end, by whole characters. The ID always stays whole, so
 * `maxLength` must leave room for it.
 */
export function accountDisplayName(label: string, accountId: string, maxLength?: number): string {
  const name = sanitizeForSubject(label).trim();
  if (!name || name === accountId) return accountId;

  const id = ` (${accountId})`;
  if (maxLength === undefined || name.length + id.length <= maxLength) return `${name}${id}`;

  const room = maxLength - id.length - 1; // 1 for the ellipsis
  let short = "";
  // Iterating a string gives code points, so an emoji is kept or dropped whole.
  for (const char of name) {
    if (short.length + char.length > room) break;
    short += char;
  }
  return `${short}…${id}`;
}
