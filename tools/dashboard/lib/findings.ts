// SPDX-License-Identifier: Apache-2.0
import { splitNames } from "@/lib/name-segments";
import type { Finding, Severity } from "@/lib/schema/findings";

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

export interface SeverityGroup<T = Finding> {
  severity: Severity;
  findings: T[];
  count: number;
}

/** Group findings into severity bands (critical→info), dropping empty bands. */
export function groupBySeverity<T extends { severity: Severity }>(findings: T[]): SeverityGroup<T>[] {
  return SEVERITY_ORDER.map((severity) => {
    const group = findings.filter((f) => f.severity === severity);
    return { severity, findings: group, count: group.length };
  }).filter((g) => g.count > 0);
}

/** The last parts of a resource type that are not words, or would read as wrong. */
const NOUNS: Record<string, string> = {
  db: "database",
  eip: "Elastic IP",
  loadbalancer: "load balancer",
  restapi: "REST API",
  webacl: "web ACL",
  userpool: "user pool",
  domainname: "domain name",
  groupname: "group",
  savingsplan: "savings plan",
  vpc: "VPC",
  "mfa-device": "MFA device",
  "nat-gateway": "NAT gateway",
  "vpn-connection": "VPN connection",
  // Compute Optimizer's types end in a service's name.
  ec2: "EC2 instance",
  asg: "Auto Scaling group",
  ebs: "EBS volume",
  lambda: "Lambda function",
  ecs: "ECS service",
  rds: "RDS database",
  // Access Analyzer's types end in CloudFormation's name for them.
  filesystem: "file system",
  layerversion: "layer",
};

/** A resource type in words, e.g. "aws:rds:db" is "database". For display only. */
export function resourceNoun(type: string): string {
  const last = (type.split(":").pop() ?? type).toLowerCase();
  return NOUNS[last] ?? last.replace(/[-_]/g, " ");
}

/** Pluralize a short resource-type noun: consonant then "y" becomes "ies", else append "s". */
function pluralizeType(noun: string): string {
  return /[^aeiou]y$/.test(noun) ? `${noun.slice(0, -1)}ies` : `${noun}s`;
}

/**
 * How many resources a finding covers: what the scanner FOUND, which can exceed the ids it
 * carries. Scanners cap their id list, so counting ids understates a large finding and
 * contradicts the finding's own title (#226).
 */
export function affectedTotal(resource: { ids: string[]; total_count?: number | null }): number {
  return resource.total_count ?? resource.ids.length;
}

/** Short, deterministic label for the affected resource(s), e.g. "bucket" or "12 buckets". */
export function affectedLabel(resource: {
  type: string;
  ids: string[];
  total_count?: number | null;
}): string {
  const short = resourceNoun(resource.type);
  const total = affectedTotal(resource);
  return total > 1 ? `${total} ${pluralizeType(short)}` : short;
}

/**
 * The open finding's resource heading, e.g. "29 functions" or "21 of 23 buckets still open". One
 * has no number, because a scan also stores a total of 1 for something that is missing.
 */
export function resourcesHeading(type: string, total: number, suppressed: number): string {
  const short = resourceNoun(type);
  if (total <= 1) return short.charAt(0).toUpperCase() + short.slice(1);
  const noun = pluralizeType(short);
  return suppressed > 0 ? `${total - suppressed} of ${total} ${noun} still open` : `${total} ${noun}`;
}

/**
 * The names not suppressed, those the recommendation mentions first, in the order it mentions
 * them: the few shown before "Show all" are then the ones it says to start with.
 */
export function openResources(ids: string[], suppressed: string[], recommendation: string): string[] {
  const off = new Set(suppressed);
  const rank = new Map<string, number>();
  for (const part of splitNames(recommendation, ids)) {
    if (part.isName && !rank.has(part.text)) rank.set(part.text, rank.size);
  }
  const rankOf = (id: string) => rank.get(id) ?? rank.size;
  return ids.filter((id) => !off.has(id)).sort((a, b) => rankOf(a) - rankOf(b));
}

/** How many resource names a collapsed finding row states before it starts counting. */
export const AFFECTED_INLINE_MAX = 3;

export interface AffectedNames {
  /** The ids to name inline. */
  shown: string[];
  /** How many ids were left over. */
  overflow: number;
}

/**
 * Split a finding's resource ids into the ones to name inline and a count of the rest.
 * Returns data, not display copy: joining and punctuation belong to the caller.
 */
export function affectedNames(
  resource: { ids: string[]; total_count?: number | null },
  inlineMax: number = AFFECTED_INLINE_MAX,
): AffectedNames {
  const shown = resource.ids.slice(0, inlineMax);
  return { shown, overflow: affectedTotal(resource) - shown.length };
}

/** The shape the suppression helpers actually read. Any finding-like object satisfies it. */
interface HasMetadata {
  metadata?: Record<string, unknown> | null;
}

function meta(f: HasMetadata): Record<string, unknown> | null | undefined {
  return f.metadata as Record<string, unknown> | null | undefined;
}

export function isSuppressed(f: HasMetadata): boolean {
  return meta(f)?.suppressed === true;
}

export function isPartiallySuppressed(f: HasMetadata): boolean {
  return meta(f)?.partially_suppressed === true;
}

export function isSuppressionPending(f: HasMetadata): boolean {
  return meta(f)?.suppression_pending === true;
}

/**
 * The severity this finding would carry if nothing had been suppressed.
 *
 * An `ack` suppression coerces the STORED severity down to "info" and records what it was under
 * `metadata.suppression.original_severity` (see `suppressions.py`'s `apply`); the display-time
 * overlay rewrites only the amount and the `suppressed` / `partially_suppressed` /
 * `suppression_pending` flags and spreads the rest of `metadata` through, so that record is still
 * here to read. A `drop` suppression removes the finding outright and a `partial` one leaves
 * severity alone, so neither writes the key.
 *
 * Reading the stored severity alone would therefore treat every ack-suppressed finding as info and
 * break the accepted-back-to-gap transition on a DELETED suppression, which is the one case where
 * the stored severity is a lie the overlay cannot correct.
 *
 * A value that is not one of the five severities cannot occur from the agent, and if it somehow
 * did it reads as actionable, which can only produce a gap. Nothing here can invent a green tick.
 *
 * THE KEY THIS READS IS PINNED AGENT-SIDE, and it has to be: nothing in this repo's TypeScript can
 * see a Python refactor rename it, and the resulting failure is a silent false green rather than an
 * error. `shared/opsybots_agents/tests/test_suppressions_load.py` asserts the exact key names the
 * ack branch writes, and says why. Change either side and change both.
 */
export function effectiveSeverityOf(f: HasMetadata & { severity: Severity }): string {
  const suppression = meta(f)?.suppression as Record<string, unknown> | null | undefined;
  const original = suppression?.original_severity;
  return typeof original === "string" ? original : f.severity;
}

/**
 * A finding that asks for nothing: an inventory, or a setting OpsyBots chose for its own resources.
 *
 * An accepted one is stored as info too but is not one of these, whatever it was graded: "Show
 * suppressed" is the control for it. Nor is one whose acceptance was just removed, which stays
 * stored as info until the next scan, so this reads the severity from before the acceptance.
 */
export function isInformational(f: HasMetadata & { severity: Severity }): boolean {
  return !isSuppressed(f) && effectiveSeverityOf(f) === "info";
}

export const acceptedOf = (f: HasMetadata): "no" | "partly" | "yes" =>
  isSuppressed(f) ? "yes" : isPartiallySuppressed(f) ? "partly" : "no";

export interface SuppressionDetails {
  mode?: string;
  reason?: string;
  added_by?: string;
  added_at?: string;
  expires_at?: string;
  original_severity?: string;
  original_impact_usd_monthly?: number;
  removed_resource_ids?: string[];
}

/**
 * The metadata key for what each listed resource saves, in dollars a month and always positive. A
 * finding has it only when its resources save different amounts, and runs from before it have none.
 */
export const SAVINGS_BY_ID_KEY = "savings_by_id";

export function suppressionDetails(f: HasMetadata): SuppressionDetails | undefined {
  return meta(f)?.suppression as SuppressionDetails | undefined;
}

/**
 * How many resources the scanner found but had no room to list. The ids the last run took off as
 * accepted were listed, so they do not count. 0 when no total was recorded: unknown is not "more".
 *
 * Needs the finding's complete id list. A SlimFinding carries three of them, so on one this would
 * count every other listed resource as unlisted.
 */
export function unlistedCount(
  f: { resource: { ids: string[]; total_count?: number | null } } & HasMetadata,
): number {
  const listed = f.resource.ids.length + (suppressionDetails(f)?.removed_resource_ids?.length ?? 0);
  return Math.max(0, (f.resource.total_count ?? 0) - listed);
}
