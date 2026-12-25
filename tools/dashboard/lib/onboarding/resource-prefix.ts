// SPDX-License-Identifier: Apache-2.0
/**
 * The prefix a new connection's resources are named with (customer-edition install package spec
 * 4.13, finding 1). Every agents stack names its findings bucket `<prefix>-agent-findings`, and S3
 * bucket names are global, so one shared default fails the second account anyone connects, and any
 * second customer. Each connection defaults to `opsybots-<account id>`.
 *
 * The template's own default stays `opsybots` for a hand launch: changing a stack's bucket name is a
 * replacement that strands every finding in the old bucket.
 */
export function defaultResourcePrefix(accountId: string): string {
  return `opsybots-${accountId}`;
}

/** Whether the wizard's raw input names a prefix of its own, rather than leaving it to the default. */
export function prefixGiven(raw: unknown): boolean {
  if (typeof raw !== "object" || raw === null) return false;
  const prefix = (raw as Record<string, unknown>).resourcePrefix;
  return typeof prefix === "string" && prefix.trim() !== "";
}

/** The wizard's raw input with an EMPTY prefix replaced by the default; anything else as it was. */
export function withDefaultPrefix(raw: unknown): unknown {
  if (typeof raw !== "object" || raw === null || prefixGiven(raw)) return raw;
  const input = raw as Record<string, unknown>;
  if (typeof input.accountId !== "string") return raw;
  return { ...input, resourcePrefix: defaultResourcePrefix(input.accountId.trim()) };
}
