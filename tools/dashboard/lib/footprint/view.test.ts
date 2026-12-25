// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { buildFootprintView, type FootprintViewInput } from "./view";
import { US_EAST_1_PRICES } from "./prices";

const BASE: FootprintViewInput = {
  resourcePrefix: "acme",
  accountId: "123456789012",
  homeRegion: "eu-west-1",
  scanRegions: ["eu-west-1", "eu-central-1"],
  enabledAgents: ["cost-watchdog"],
  stackName: "opsybots-onboarding",
  hubPrincipalArn: "arn:aws:iam::999988887777:role/opsybots-dashboard",
  observed: {
    functionNames: ["acme-cost-watchdog"], functionsListed: true,
    referencedRoleNames: ["acme-cost-watchdog"],
    ruleNames: [], rulesListed: true,
    bucketReadable: true, readerRoleAssumed: true,
    managerAssumable: true, anyReadSucceeded: true,
    agentScheduleStates: {},
  },
  cost: { runs: [], memoryMbByAgent: {}, storageBytes: 0, windowDays: 30 },
  prices: US_EAST_1_PRICES,
};

describe("buildFootprintView", () => {
  it("renders the template's declared resources and roles", () => {
    const v = buildFootprintView(BASE);
    expect(v.standing.length).toBeGreaterThan(0);
    expect(v.roles.length).toBeGreaterThan(0);
  });

  it("claims nothing missing when the connection record names no stack", () => {
    const view = buildFootprintView({ ...BASE, stackName: null });
    expect(view.counts.missing).toBe(0);
    // Proves the GATE did the work, not that nothing was gateable: without this, widening the
    // fixture until every row matches leaves the test green through a real regression.
    expect(view.standing.some((r) => /does not name a CloudFormation stack/.test(r.reason))).toBe(true);
  });

  it("states that the stack occupies one region while the agents read from many", () => {
    const v = buildFootprintView(BASE);
    expect(v.notes.join(" ")).toContain("eu-west-1");
    expect(v.notes.join(" ")).toMatch(/2 regions|eu-central-1/);
  });

  it("does not claim the agents read from 0 regions when the region set is unknown", () => {
    // scanRegions is empty whenever deployedConfig.regions is null, which is exactly the
    // disconnected and no-agents-discovered states. The unconditional sentence rendered "read
    // from 0 regions ()" there, on one of the two facts the spec makes load-bearing.
    const v = buildFootprintView({ ...BASE, scanRegions: [] });
    const notes = v.notes.join(" ");
    expect(notes).not.toMatch(/0 regions/);
    expect(notes).not.toMatch(/\(\)/);
    expect(notes).toContain("eu-west-1");
    expect(notes).toMatch(/could not read which regions/i);
  });

  it("states in the header that the agents can write nothing they scan", () => {
    // The spec's second framing fact. It was only ever stated inside each role's collapsed
    // details, so a reader had to open eleven disclosures to find the most reassuring sentence
    // on the page.
    expect(buildFootprintView(BASE).notes.join(" ")).toMatch(/no write permission on anything they scan/i);
  });

  it("only includes resources for deployed agents", () => {
    const v = buildFootprintView(BASE);
    const agents = new Set(v.standing.map((r) => r.agentId).filter(Boolean));
    expect([...agents]).toEqual(["cost-watchdog"]);
  });

  it("pairs every role with its hand-written claim", () => {
    const v = buildFootprintView(BASE);
    for (const r of v.roles) {
      expect(r.claim.length, r.logicalId).toBeGreaterThan(20);
      expect(r.statements.length + r.managedPolicyArns.length, r.logicalId).toBeGreaterThan(0);
    }
  });

  it("resolves role resource scopes for display and keeps the unresolvable ones verbatim", () => {
    const v = buildFootprintView(BASE);
    const reader = v.roles.find((r) => r.logicalId === "ConnectAccountRole")!;
    const all = reader.statements.flatMap((s) => s.resources);
    expect(all.some((r) => r.includes("acme-agent-findings"))).toBe(true);
    expect(all.some((r) => r.includes("${FindingsKey.Arn}"))).toBe(true);
  });

  it("renders the trust policy with a real principal and never the ExternalId value", () => {
    const v = buildFootprintView(BASE);
    const reader = v.roles.find((r) => r.logicalId === "ConnectAccountRole")!;
    expect(reader.trustPrincipals).toEqual(["arn:aws:iam::999988887777:role/opsybots-dashboard"]);
    // The ExternalId is half of what authorizes assuming this role. Describe the condition,
    // never print the secret.
    expect(reader.trustConditions.join(" ")).toContain("sts:ExternalId");
    expect(reader.trustConditions.join(" ")).not.toContain("${ExternalId}");
    expect(reader.trustConditions.join(" ")).toContain("your account's ExternalId");
  });

  it("leaves the principal placeholder verbatim when the dashboard principal ARN cannot be resolved", () => {
    const v = buildFootprintView({ ...BASE, hubPrincipalArn: null });
    const reader = v.roles.find((r) => r.logicalId === "ConnectAccountRole")!;
    expect(reader.trustPrincipals).toEqual(["${DashboardPrincipalArn}"]);
  });

  it("shows a service role's principal with no condition", () => {
    const v = buildFootprintView(BASE);
    const agent = v.roles.find((r) => r.logicalId === "CostWatchdogRole")!;
    expect(agent.trustPrincipals).toEqual(["lambda.amazonaws.com"]);
    expect(agent.trustConditions).toEqual([]);
  });

  it("counts stack actions separately from standing resources", () => {
    const v = buildFootprintView(BASE);
    expect(v.stackActions.length).toBeGreaterThan(0);
    expect(v.standing.some((r) => v.stackActions.some((a) => a.logicalId === r.logicalId))).toBe(false);
  });

  it("counts every standing row exactly once, so no row is lost between the states", () => {
    // The page no longer states this total anywhere: the reframe replaced 63 verdicts with a
    // purpose per row. The counts survive as the model's own arithmetic, and a row that fell into
    // no bucket at all would be a state this sum could not see.
    const v = buildFootprintView(BASE);
    expect(v.counts.notVerifiable).toBeGreaterThan(0);
    expect(
      v.counts.verified + v.counts.notVerifiable + v.counts.missing + v.counts.unexpected,
    ).toBe(v.standing.length);
  });
});

describe("purpose groups", () => {
  it("orders the groups so cost and storage come before the long agent list", () => {
    const view = buildFootprintView({ ...BASE, stackName: "opsybots-onboarding" });
    expect(view.groups.map((g) => g.id)).toEqual(["storage", "agents", "access", "cleanup"]);
  });

  it("gives every row a purpose and no state", () => {
    const view = buildFootprintView({ ...BASE, stackName: "opsybots-onboarding" });
    const rows = view.groups.flatMap((g) => [...g.rows, ...g.subgroups.flatMap((s) => s.rows)]);
    expect(rows.length).toBeGreaterThan(0);
    for (const r of rows) {
      expect(r.purpose.length).toBeGreaterThan(20);
      expect(r.purpose).not.toContain("{agent}");
      expect(r).not.toHaveProperty("state");
    }
  });

  it("names each agent subgroup by its display name, not its id", () => {
    const view = buildFootprintView({
      ...BASE, stackName: "opsybots-onboarding", enabledAgents: ["security-scanner"],
    });
    const agents = view.groups.find((g) => g.id === "agents")!;
    expect(agents.subgroups.map((s) => s.title)).toEqual(["Guardrail Auditor"]);
  });

  it("drops a group that has no rows rather than rendering an empty disclosure", () => {
    // No agent enabled and no function observed leaves the agents group with nothing to show.
    const view = buildFootprintView({
      ...BASE,
      enabledAgents: [],
      observed: { ...BASE.observed, functionNames: [] },
    });
    expect(view.groups.map((g) => g.id)).not.toContain("agents");
    expect(view.groups.every((g) => g.rows.length > 0 || g.subgroups.length > 0)).toBe(true);
  });
});

describe("the exception notice", () => {
  it("is null on a healthy account, so nothing is shown", () => {
    // Locally widened, not via BASE: BASE stays a partial-observation fixture on purpose (see
    // "claims nothing missing when the connection record names no stack" above), so this is the
    // only test that needs every declared row to resolve observed, and it builds that itself.
    const view = buildFootprintView({
      ...BASE,
      stackName: "opsybots-onboarding",
      observed: {
        ...BASE.observed,
        functionNames: [
          ...BASE.observed.functionNames,
          "acme-empty-findings-bucket",
          "acme-first-run-kickoff",
        ],
        ruleNames: ["acme-cost-watchdog-weekly"],
      },
    });
    expect(view.exception).toBeNull();
  });

  it("names what is missing when something genuinely is", () => {
    const view = buildFootprintView({
      ...BASE,
      stackName: "opsybots-onboarding",
      enabledAgents: ["cost-watchdog"],
      observed: { ...BASE.observed, functionsListed: true, functionNames: [] },
    });
    expect(view.exception).not.toBeNull();
    expect(view.exception!.items.join(" ")).toMatch(/cost-watchdog/);
  });

  it("no longer counts doubt at the reader, because the page shows no verdicts", () => {
    const view = buildFootprintView({ ...BASE, stackName: "opsybots-onboarding" });
    expect(view.notes.join(" ")).not.toMatch(/cannot be confirmed with the permissions/);
  });
});

describe("a listing we could not read", () => {
  it("is said per row by reconcile, not as a note at the top of the page", () => {
    const v = buildFootprintView({
      ...BASE,
      observed: { ...BASE.observed, functionsListed: false, rulesListed: false },
    });
    expect(v.notes.join(" ")).not.toMatch(/could not list/i);
  });
});

describe("the access group", () => {
  const access = () => buildFootprintView(BASE).groups.find((g) => g.id === "access")!;

  it("states the template's claims for the two roles", () => {
    const copy = access().rows.map((r) => r.purpose).join(" ");
    expect(copy).toContain("the only things it writes back");
    expect(copy).toContain("reach nothing else");
  });

  it("promises the policy disclosures it renders", () => {
    expect(access().blurb).toMatch(/open one to read/i);
  });

  it("names the log group its agents write to in the agents blurb", () => {
    expect(buildFootprintView(BASE).groups.find((g) => g.id === "agents")!.blurb)
      .toMatch(/log group/i);
  });
});

describe("rows whose name we could not resolve", () => {
  it("carries nameResolved onto the rendered row, so the page can mark it as not a real name", () => {
    // Nine *InvokeConfig and nine *Permission rows have no name in the template, so they display
    // their CloudFormation logical id. Rendered at the same weight as "acme-cost-watchdog", a
    // customer searches their console for "CostWatchdogPermission" and finds nothing.
    const v = buildFootprintView(BASE);
    const rows = v.groups.flatMap((g) => [...g.rows, ...g.subgroups.flatMap((s) => s.rows)]);
    const unresolved = rows.filter((r) => !r.nameResolved);
    expect(unresolved.length).toBeGreaterThan(0);
    expect(unresolved.some((r) => r.displayName === "CostWatchdogPermission")).toBe(true);
    expect(rows.some((r) => r.nameResolved && r.displayName === "acme-cost-watchdog")).toBe(true);
  });
});

describe("the exception notice's wording", () => {
  it("does not assert a stack when reporting something unexpected", () => {
    // The unexpected branch is deliberately ungated, so it fires on an account whose connection
    // record names no stack. Saying "your stack does not declare it" there claims a stack the
    // missing gate has just declined to believe in, on the same render.
    const v = buildFootprintView({
      ...BASE,
      stackName: null,
      observed: {
        ...BASE.observed,
        functionNames: ["acme-cost-watchdog", "acme-mystery"],
      },
    });
    expect(v.counts.unexpected).toBe(1);
    const text = `${v.exception!.headline} ${v.exception!.items.join(" ")}`;
    expect(text).toContain("acme-mystery");
    expect(text).not.toMatch(/your stack/i);
  });

  it("still names the stack when one is confirmed and something is missing", () => {
    const v = buildFootprintView({
      ...BASE,
      stackName: "opsybots-onboarding",
      observed: { ...BASE.observed, functionNames: [] },
    });
    expect(v.exception!.headline).toMatch(/your stack/i);
  });
});
