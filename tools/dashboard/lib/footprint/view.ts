// SPDX-License-Identifier: Apache-2.0
/**
 * Assembles the footprint page model. Pure: no I/O, no clock.
 *
 * One behaviour is deliberate and easy to undo by accident: a null enabledAgents keeps every
 * agent's rows rather than hiding them, because understating a footprint is the wrong failure
 * direction here.
 */
import { agentDef } from "@/lib/pillars";
import { TEMPLATE_RESOURCES, TEMPLATE_ROLES, type GeneratedStatement } from "./template.generated";
import { ACCESS_COPY, type AccessClaim } from "./access-copy";
import { declaredRows, reconcile, type FootprintRow, type Observed, type DeclaredRow } from "./reconcile";
import { resolveExpression, type ResolveVars } from "./resolve";
import { buildCostModel, type CostInputs, type CostModel } from "./cost";
import type { Prices } from "./prices";
import { purposeFor, groupFor, GROUP_HEADINGS, type FootprintGroupId } from "./resource-copy";

export interface RoleView {
  logicalId: string;
  displayName: string;
  agentId: string | null;
  claim: string;
  limit: string;
  trustPrincipals: string[];
  trustConditions: string[];
  managedPolicyArns: string[];
  statements: GeneratedStatement[];
  policyJson: string;
}

export interface FootprintCounts {
  verified: number;
  notVerifiable: number;
  missing: number;
  unexpected: number;
}

export interface FootprintResourceRow {
  logicalId: string;
  type: string;
  displayName: string;
  /**
   * `displayName` is a real AWS resource name, rather than the CloudFormation logical id we fell
   * back to. The *InvokeConfig and *Permission rows have no name in the template, so they
   * display an id like "CostWatchdogPermission", and rendering that at the same weight as
   * "acme-cost-watchdog" sends a customer looking for a string their console does not hold.
   */
  nameResolved: boolean;
  /** One sentence saying what this resource is for. Never a verdict. */
  purpose: string;
}

export interface FootprintSubgroup {
  agentId: string;
  /** The agent's display name, which is what the customer has seen everywhere else. */
  title: string;
  rows: FootprintResourceRow[];
}

export interface FootprintGroup {
  id: FootprintGroupId;
  title: string;
  /** One line under the title, explaining the group rather than any single row. */
  blurb: string;
  rows: FootprintResourceRow[];
  /** Only the agents group uses these; every other group leaves it empty. */
  subgroups: FootprintSubgroup[];
}

/**
 * The page's whole verification surface, and only when there is something to say.
 *
 * `reconcile` still runs and still reaches a verdict per row. What changed is that a healthy
 * account no longer pays for that in 63 rows of "Cannot confirm": the doubt is gone from the page
 * and only a genuine discrepancy is surfaced, which gives it MORE prominence than it had.
 */
export interface FootprintException {
  headline: string;
  /** One line per genuinely wrong row, in the order they appear on the page. */
  items: string[];
}

const GROUP_ORDER: FootprintGroupId[] = ["storage", "agents", "access", "cleanup"];

/** Short type label, e.g. "Events::Rule". Used in the exception notice, never on a row. */
function shortType(type: string): string {
  return type.replace("AWS::", "");
}

function toResourceRow(r: FootprintRow): FootprintResourceRow {
  return {
    logicalId: r.logicalId,
    type: r.type,
    displayName: r.displayName,
    nameResolved: r.nameResolved,
    purpose: purposeFor(
      r.logicalId,
      r.type,
      r.agentId === null ? null : agentDef(r.agentId).displayName,
    ),
  };
}

function buildGroups(standing: FootprintRow[]): FootprintGroup[] {
  const flat = new Map<FootprintGroupId, FootprintResourceRow[]>();
  const byAgent = new Map<string, FootprintResourceRow[]>();

  for (const r of standing) {
    const group = groupFor(r.logicalId, r.type, r.agentId);
    if (group === "agents" && r.agentId !== null) {
      const bucket = byAgent.get(r.agentId);
      if (bucket) bucket.push(toResourceRow(r));
      else byAgent.set(r.agentId, [toResourceRow(r)]);
      continue;
    }
    const bucket = flat.get(group);
    if (bucket) bucket.push(toResourceRow(r));
    else flat.set(group, [toResourceRow(r)]);
  }

  const subgroups: FootprintSubgroup[] = [...byAgent.entries()]
    .map(([agentId, rows]) => ({ agentId, title: agentDef(agentId).displayName, rows }))
    .sort((a, b) => a.title.localeCompare(b.title));

  return GROUP_ORDER.map((id) => ({
    id,
    ...GROUP_HEADINGS[id],
    rows: flat.get(id) ?? [],
    subgroups: id === "agents" ? subgroups : [],
  })).filter((g) => g.rows.length > 0 || g.subgroups.length > 0);
}

function buildException(standing: FootprintRow[]): FootprintException | null {
  const missing = standing.filter((r) => r.state === "missing");
  const unexpected = standing.filter((r) => r.state === "unexpected");
  if (missing.length === 0 && unexpected.length === 0) return null;

  const items = [
    ...missing.map(
      (r) => `${r.displayName} (${shortType(r.type)}) is declared by your stack but is not in your account.`,
    ),
    // Deliberately says "the OpsyBots template", not "your stack". The unexpected branch is
    // ungated, so it fires on an account whose connection record names no stack (one connected
    // before the record kept the stack name). The template is a thing we DO hold and can compare
    // against; a stack there is one the missing gate has just declined to believe in.
    ...unexpected.map(
      (r) =>
        `${r.displayName} is under your OpsyBots prefix, but it is not one of the resources the OpsyBots template declares.`,
    ),
  ];

  const headline =
    missing.length > 0 && unexpected.length > 0
      ? "Your account does not match what your stack declares."
      : missing.length > 0
        ? "We could not find everything your stack declares."
        : "We found something the OpsyBots template does not declare.";

  return { headline, items };
}

export interface FootprintView {
  homeRegion: string;
  scanRegions: string[];
  standing: FootprintRow[];
  /** Presentation view over `standing`, grouped by what each resource is FOR. */
  groups: FootprintGroup[];
  /** The page's only verdict, and only when there is one worth making. */
  exception: FootprintException | null;
  stackActions: DeclaredRow[];
  roles: RoleView[];
  cost: CostModel;
  counts: FootprintCounts;
  notes: string[];
}

export interface FootprintViewInput {
  resourcePrefix: string;
  accountId: string;
  homeRegion: string;
  scanRegions: string[];
  enabledAgents: string[] | null;
  /** The dashboard principal the customer's roles trust, so the trust policy renders as a real ARN
   *  instead of `${DashboardPrincipalArn}`. Null when it cannot be resolved. */
  hubPrincipalArn: string | null;
  /**
   * The CloudFormation stack name from the connection record, or null. Only a non-null value
   * permits a "not found" verdict; see NO_STACK_REASON in reconcile.ts.
   */
  stackName: string | null;
  observed: Observed;
  cost: CostInputs;
  prices: Prices;
}

/**
 * Trust-policy text. Two substitutions the generic resolver deliberately does not know:
 *
 * `${DashboardPrincipalArn}` becomes the real dashboard principal, because "can be assumed by
 * ${DashboardPrincipalArn}" tells a security reviewer nothing.
 *
 * `${ExternalId}` becomes a DESCRIPTION, never the value. The ExternalId is half of what
 * authorizes assuming this role; printing it on a web page is a needless exposure, and the
 * reviewer only needs to know that a condition exists and what it keys on.
 */
function trustText(values: string[], vars: ResolveVars, hubPrincipalArn: string | null): string[] {
  return values.map((v) => {
    let out = v;
    if (hubPrincipalArn) out = out.split("${DashboardPrincipalArn}").join(hubPrincipalArn);
    out = out.split("${ExternalId}").join("your account's ExternalId");
    const resolved = resolveExpression(out, vars);
    return resolved.kind === "resolved" ? resolved.value : resolved.expression;
  });
}

function resolveAll(values: string[], vars: ResolveVars): string[] {
  return values.map((v) => {
    const out = resolveExpression(v, vars);
    return out.kind === "resolved" ? out.value : out.expression;
  });
}

export function buildFootprintView(input: FootprintViewInput): FootprintView {
  const vars: ResolveVars = {
    resourcePrefix: input.resourcePrefix,
    region: input.homeRegion,
    accountId: input.accountId,
  };

  const declared = declaredRows(TEMPLATE_RESOURCES, input.enabledAgents, vars);

  // Every name the template CAN declare, ignoring which agents the control plane believes are
  // deployed. Without this, an agent the customer deployed but our connection record does not
  // list would be reported "not declared by the stack", which is false and alarming on exactly
  // the page that exists to be trustworthy.
  const allDeclaredNames = declaredRows(TEMPLATE_RESOURCES, null, vars).map((r) => r.displayName);

  const standing = reconcile(declared, input.observed, allDeclaredNames, {
    stackConfirmed: input.stackName !== null,
  });

  const stackActions: DeclaredRow[] = TEMPLATE_RESOURCES.filter((r) => r.kind === "stack-action").map(
    (r) => ({
      logicalId: r.logicalId,
      type: r.type,
      displayName: r.logicalId,
      nameResolved: false,
      agentId: r.agentId,
    }),
  );

  const roles: RoleView[] = TEMPLATE_ROLES.filter(
    (r) => !r.agentId || !input.enabledAgents || input.enabledAgents.includes(r.agentId),
  ).map((r) => {
    // noUncheckedIndexedAccess makes this lookup optional. The fallback is unreachable while
    // access-copy.test.ts passes (it asserts ACCESS_COPY covers TEMPLATE_ROLES exactly, in
    // both directions), and exists only so a missing entry degrades the page instead of
    // throwing on it.
    const copy: AccessClaim = (Object.hasOwn(ACCESS_COPY, r.logicalId)
      ? ACCESS_COPY[r.logicalId]
      : undefined) ?? {
      claim: "This role's access has not been described yet. Read its policy below for exactly what it grants.",
      limit: "Treat the policy document as the authority until this description is written.",
    };
    const name = r.roleNameExpression
      ? resolveExpression(r.roleNameExpression, vars)
      : null;
    return {
      logicalId: r.logicalId,
      displayName:
        name === null ? r.logicalId : name.kind === "resolved" ? name.value : name.expression,
      agentId: r.agentId,
      claim: copy.claim,
      limit: copy.limit,
      trustPrincipals: trustText(r.trust.principals, vars, input.hubPrincipalArn),
      trustConditions: trustText(r.trust.conditions, vars, input.hubPrincipalArn),
      managedPolicyArns: resolveAll(r.managedPolicyArns, vars),
      statements: r.statements.map((s) => ({
        ...s,
        resources: resolveAll(s.resources, vars),
      })),
      policyJson: r.policyJson,
    };
  });

  const counts: FootprintCounts = {
    verified: standing.filter((r) => r.state === "verified").length,
    notVerifiable: standing.filter((r) => r.state === "not-verifiable").length,
    missing: standing.filter((r) => r.state === "missing").length,
    unexpected: standing.filter((r) => r.state === "unexpected").length,
  };

  const notes: string[] = [];
  // One of the two framing facts the spec makes load-bearing. It must not be the sentence that
  // reads as broken, so the region clause is dropped entirely when we do not know the regions:
  // `deployedConfig.regions` is null on a disconnected account and on one where no agents were
  // discovered, and the old unconditional wording rendered "read from 0 regions ()" there.
  notes.push(
    input.scanRegions.length > 0
      ? `OpsyBots holds resources in ${input.homeRegion} only. The agents read from ${
          input.scanRegions.length
        } region${input.scanRegions.length === 1 ? "" : "s"} (${input.scanRegions.join(", ")}) and write their findings back to that one region.`
      : `OpsyBots holds resources in ${input.homeRegion} only, and the agents write their findings back to that one region. We could not read which regions they scan.`,
  );
  // The spec's other framing fact. It was stated once per role, inside each role's collapsed
  // details, where a reader has to open eleven disclosures to learn the single most reassuring
  // thing about the whole deployment. It belongs where the page starts.
  notes.push(
    "The agents hold no write permission on anything they scan. Every write OpsyBots makes lands in the findings bucket in your own account.",
  );

  return {
    homeRegion: input.homeRegion,
    scanRegions: input.scanRegions,
    standing,
    groups: buildGroups(standing),
    exception: buildException(standing),
    stackActions,
    roles,
    cost: buildCostModel(input.cost, input.prices),
    counts,
    notes,
  };
}
