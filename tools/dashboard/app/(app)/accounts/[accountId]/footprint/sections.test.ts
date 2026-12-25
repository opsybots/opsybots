// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type { CostModel } from "@/lib/footprint/cost";
import type { FootprintRow } from "@/lib/footprint/reconcile";
import type { FootprintException, RoleView } from "@/lib/footprint/view";
import { CostSection, ResourceGroups, ExceptionNotice, STACK_ACTIONS_BLURB } from "./sections";

function costModel(usds: number[]): CostModel {
  return {
    windowDays: 30,
    components: usds.map((usd, i) => ({
      id: (["bedrock", "lambda", "s3-storage"] as const)[i]!,
      label: `Component ${i}`,
      usd,
      basis: "derived",
      detail: "",
    })),
    totalUsd: usds.reduce((a, b) => a + b, 0),
    omitted: ["KMS request charges"],
    priceBasisRegion: "us-east-1",
    pricesAsOf: "2026-08-01",
  };
}

function dollars(markup: string): string[] {
  return [...markup.matchAll(/\$(\d+\.\d\d)/g)].map((m) => m[1]!);
}

describe("CostSection", () => {
  it("shows a total that is the sum of the amounts it displays", () => {
    // Each row renders at toFixed(2) while the model's own totalUsd is the unrounded sum, so
    // three components of $0.004 rendered as three "$0.00" rows above a "$0.01" total: a table
    // whose own numbers do not add up, on the page that exists to be believed.
    const markup = renderToStaticMarkup(CostSection({ cost: costModel([0.004, 0.004, 0.004]) }));
    const shown = dollars(markup);
    const total = Number(shown.at(-1));
    const rows = shown.slice(0, -1).map(Number);
    expect(rows).toEqual([0, 0, 0]);
    expect(total).toBe(rows.reduce((a, b) => a + b, 0));
  });

  it("still adds up when the components are large and uneven", () => {
    // The contrast case: the fix must not be "always render zero", it must be "render the sum of
    // what is on screen".
    const markup = renderToStaticMarkup(CostSection({ cost: costModel([1.005, 2.5, 0.126]) }));
    const shown = dollars(markup).map(Number);
    const total = shown.at(-1)!;
    expect(total).toBeCloseTo(shown.slice(0, -1).reduce((a, b) => a + b, 0), 10);
  });
});

function row(over: Partial<FootprintRow>): FootprintRow {
  return {
    logicalId: "acme-cost-watchdog",
    type: "AWS::Lambda::Function",
    displayName: "acme-cost-watchdog",
    nameResolved: true,
    agentId: null,
    state: "verified",
    reason: "Observed in the account.",
    ...over,
  };
}

function view(rows: FootprintRow[], exception: FootprintException | null = null) {
  return {
    homeRegion: "eu-west-1",
    scanRegions: [],
    standing: rows,
    groups: [
      {
        id: "agents" as const,
        title: "The agents",
        blurb: "One function per agent.",
        rows: rows.map((r) => ({
          logicalId: r.logicalId, type: r.type, displayName: r.displayName,
          nameResolved: r.nameResolved,
          purpose: "Cost Watchdog itself. It wakes on its schedule and reads your account.",
        })),
        subgroups: [],
      },
    ],
    exception,
    stackActions: [],
    roles: [],
    cost: costModel([0]),
    counts: { verified: rows.length, notVerifiable: 0, missing: 0, unexpected: 0 },
    notes: [],
  };
}

describe("ResourceGroups", () => {
  it("tones nothing as a risk, because it renders no verdicts at all", () => {
    // A resource the customer's own stack deployed is not a finding about that account, and
    // colouring it like one would render every resource the stack deploys in red.
    const markup = renderToStaticMarkup(ResourceGroups({ view: view([row({})]) }));
    expect(markup).not.toContain("text-status-risk");
  });

  it("renders an unresolved logical id muted and monospaced, not as a real resource name", () => {
    // The template gives *InvokeConfig and *Permission rows no name, so they display their
    // CloudFormation logical id. At the same weight as a real name, a customer searches their
    // console for "CostWatchdogPermission" and finds nothing.
    const base = view([row({})]);
    const marked = {
      ...base,
      groups: base.groups.map((g) => ({
        ...g,
        rows: [
          { logicalId: "CostWatchdogPermission", type: "AWS::Lambda::Permission",
            displayName: "CostWatchdogPermission", nameResolved: false,
            purpose: "What lets that schedule invoke Cost Watchdog, and nothing else." },
          { logicalId: "acme-cost-watchdog", type: "AWS::Lambda::Function",
            displayName: "acme-cost-watchdog", nameResolved: true,
            purpose: "Cost Watchdog itself. It wakes on its schedule." },
        ],
      })),
    };
    const markup = renderToStaticMarkup(ResourceGroups({ view: marked }));
    const unresolved = markup.slice(0, markup.indexOf("CostWatchdogPermission"));
    const resolved = markup.slice(0, markup.indexOf("acme-cost-watchdog"));
    expect(unresolved.slice(unresolved.lastIndexOf("<p"))).toContain("font-mono");
    expect(resolved.slice(resolved.lastIndexOf("<p"))).not.toContain("font-mono");
  });

  it("says what a resource is for rather than whether we could see it", () => {
    const markup = renderToStaticMarkup(ResourceGroups({ view: view([row({})]) }));
    expect(markup).toContain("wakes on its schedule");
    expect(markup).not.toContain("Cannot confirm");
    expect(markup).not.toContain("Present");
  });
});

function roleView(over: Partial<RoleView> = {}): RoleView {
  return {
    logicalId: "ConnectAccountRole",
    displayName: "acme-dashboard-reader",
    agentId: null,
    claim: "Reads your findings and connects the dashboard.",
    limit: "Cannot write to anything in your account.",
    trustPrincipals: ["arn:aws:iam::111111111111:role/opsybots-hub"],
    trustConditions: [],
    managedPolicyArns: [],
    statements: [
      { sid: "ReadFindings", effect: "Allow", actions: ["s3:GetObject"], resources: ["*"] },
    ],
    policyJson: "[]",
    ...over,
  };
}

/** `view()` above never builds an "access" group; this is its sibling for that branch. */
function accessView(roles: RoleView[]) {
  const base = view([row({})]);
  // The rows are the two roles the group names, independently of `roles`, which is the TEMPLATE's
  // role list the disclosures are built from. The two are not the same list.
  const roleRows = ["ConnectAccountRole", "ManagerRole"].map((logicalId) => ({
    logicalId, type: "AWS::IAM::Role", displayName: `acme-${logicalId}`,
    purpose: "We assumed it and read your account with it.", nameResolved: true,
  }));
  return {
    ...base,
    groups: [
      ...base.groups,
      {
        id: "access" as const,
        title: "What OpsyBots can reach",
        blurb: "The roles this dashboard uses to reach your account.",
        rows: roleRows,
        subgroups: [],
      },
    ],
    roles,
  };
}

describe("ResourceGroups access disclosures", () => {
  it("renders the role's policy detail when the access group carries roles", () => {
    const markup = renderToStaticMarkup(ResourceGroups({ view: accessView([roleView()]) }));
    expect(markup).toContain("Reads your findings and connects the dashboard.");
    expect(markup).toContain("The policy exactly as the template declares it");
  });
});

describe("ExceptionNotice", () => {
  it("renders nothing on a healthy account", () => {
    expect(renderToStaticMarkup(ExceptionNotice({ view: view([row({})]) }))).toBe("");
  });

  it("tones a genuine discrepancy as a risk", () => {
    const markup = renderToStaticMarkup(
      ExceptionNotice({
        view: view([row({})], {
          headline: "We could not find everything your stack declares.",
          items: ["acme-cost-watchdog (Lambda::Function) is declared by your stack but is not in your account."],
        }),
      }),
    );
    expect(markup).toContain("text-status-risk");
    expect(markup).toContain("acme-cost-watchdog");
  });
});

describe("stack actions blurb", () => {
  it("counts the one-time actions without claiming they are resources", () => {
    expect(STACK_ACTIONS_BLURB(10)).toMatch(/10 one-time actions/);
    expect(STACK_ACTIONS_BLURB(1)).toMatch(/1 one-time action\b/);
  });
});
