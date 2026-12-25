// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import {
  declaredRows, reconcile, type AgentScheduleState, type DeclaredRow, type Observed,
} from "./reconcile";
import type { GeneratedResource } from "./template.generated";
import type { ResolveVars } from "./resolve";

const VARS: ResolveVars = { resourcePrefix: "acme", region: "eu-west-1", accountId: "1234" };

function res(over: Partial<GeneratedResource>): GeneratedResource {
  return {
    logicalId: "X", type: "AWS::Lambda::Function", nameExpression: "${ResourcePrefix}-x",
    nameIsOwn: true, condition: null, agentId: null, kind: "standing", ...over,
  };
}

// "We read successfully and saw nothing", which is the ONLY state that permits a missing verdict.
// Every *Listed flag is true on purpose: they say the read RAN, not that it found anything, and a
// fixture that left them false would quietly turn every "missing" assertion below into an
// assertion about a read we never made. `agentScheduleStates` carries "none" for the one agent the
// rows below belong to, for the same reason: an absent entry means "we made no read for that
// agent", so leaving it empty would turn every schedule assertion into one about a read we skipped.
const NOTHING: Observed = {
  functionNames: [], functionsListed: true,
  referencedRoleNames: [],
  ruleNames: [], rulesListed: true,
  bucketReadable: false, readerRoleAssumed: true,
  managerAssumable: false, anyReadSucceeded: true,
  agentScheduleStates: { "cost-watchdog": "none" },
};

describe("declaredRows", () => {
  it("drops stack actions, which are not standing resources", () => {
    const rows = declaredRows(
      [res({ logicalId: "A" }), res({ logicalId: "B", kind: "stack-action" })],
      null, VARS,
    );
    expect(rows.map((r) => r.logicalId)).toEqual(["A"]);
  });

  it("drops resources for agents the customer did not deploy", () => {
    const rows = declaredRows(
      [res({ logicalId: "Cost", agentId: "cost-watchdog" }),
       res({ logicalId: "Iam", agentId: "iam-auditor" })],
      ["cost-watchdog"], VARS,
    );
    expect(rows.map((r) => r.logicalId)).toEqual(["Cost"]);
  });

  it("keeps every agent's resources when the enabled set is unknown", () => {
    // A null enabledAgents means the control plane does not know, not that none are deployed.
    // Hiding rows on a null would understate the footprint, which is the wrong failure direction
    // for an audit page.
    const rows = declaredRows(
      [res({ logicalId: "Cost", agentId: "cost-watchdog" })], null, VARS,
    );
    expect(rows).toHaveLength(1);
  });

  it("uses the unresolved expression as the display name rather than dropping the row", () => {
    const rows = declaredRows([res({ nameExpression: "${FindingsKey.Arn}" })], null, VARS);
    expect(rows[0]!.displayName).toBe("${FindingsKey.Arn}");
    expect(rows[0]!.nameResolved).toBe(false);
  });

  it("names the KMS key distinctly from the alias beside it", () => {
    const rows = declaredRows(
      [res({ logicalId: "FindingsKey", type: "AWS::KMS::Key", nameExpression: null }),
       res({ logicalId: "FindingsKeyAlias", type: "AWS::KMS::Alias",
             nameExpression: "alias/${ResourcePrefix}-agent-findings" })],
      null, VARS,
    );
    expect(rows[0]!.displayName).toContain("alias/acme-agent-findings");
    expect(rows[0]!.displayName).not.toBe(rows[1]!.displayName);
  });
});

describe("reconcile", () => {
  const fn: DeclaredRow = {
    logicalId: "CostWatchdogFunction", type: "AWS::Lambda::Function",
    displayName: "acme-cost-watchdog", nameResolved: true, agentId: "cost-watchdog",
  };

  it("marks a declared function verified when it is observed", () => {
    const [row] = reconcile([fn], { ...NOTHING, functionNames: ["acme-cost-watchdog"] }, []);
    expect(row!.state).toBe("verified");
  });

  it("marks a declared function missing when it is observable and absent", () => {
    const [row] = reconcile(
      [fn], { ...NOTHING, functionNames: ["acme-other"] }, [], { stackConfirmed: true },
    );
    expect(row!.state).toBe("missing");
  });

  it("marks log groups, invoke configs and permissions not verifiable", () => {
    const rows = reconcile(
      [
        { ...fn, logicalId: "L", type: "AWS::Logs::LogGroup", displayName: "/aws/lambda/acme-x" },
        { ...fn, logicalId: "I", type: "AWS::Lambda::EventInvokeConfig", displayName: "acme-x" },
        { ...fn, logicalId: "P", type: "AWS::Lambda::Permission", displayName: "acme-x" },
      ],
      { ...NOTHING, functionNames: ["acme-x"] },
      [],
    );
    expect(rows.map((r) => r.state)).toEqual(["not-verifiable", "not-verifiable", "not-verifiable"]);
    // The reason is not rendered, but it is this row's provenance and what the exception notice
    // is built from, so it must still actually say why.
    expect(rows[0]!.reason).toMatch(/no permission/i);
  });

  it("verifies the reader role from the read itself and the manager role from its probe", () => {
    const rows = reconcile(
      [
        { ...fn, logicalId: "ConnectAccountRole", type: "AWS::IAM::Role", displayName: "acme-dashboard-reader" },
        { ...fn, logicalId: "ManagerRole", type: "AWS::IAM::Role", displayName: "acme-dashboard-manager" },
      ],
      { ...NOTHING, managerAssumable: true },
      [],
    );
    expect(rows.map((r) => r.state)).toEqual(["verified", "verified"]);
  });

  it("marks the manager role not verifiable, never missing, when its probe failed", () => {
    // managerAvailable() false means "we could not assume it", which is not proof of absence:
    // a pre-v0.5.0 account has no manager role AND a trust misconfiguration looks identical.
    const [row] = reconcile(
      [{ ...fn, logicalId: "ManagerRole", type: "AWS::IAM::Role", displayName: "acme-dashboard-manager" }],
      { ...NOTHING, managerAssumable: false },
      [],
    );
    expect(row!.state).toBe("not-verifiable");
  });

  const readerRole = {
    ...fn, logicalId: "ConnectAccountRole", type: "AWS::IAM::Role",
    displayName: "acme-dashboard-reader",
  };

  it("keeps the reader role verified when a reader read succeeded, above the anyReadSucceeded gate", () => {
    // One successful read on the reader role is proof of the assume even if everything after it
    // failed: the likelier story then is a permissions change on some OTHER API. So this branch
    // stays ABOVE the anyReadSucceeded gate rather than being swept into its "cannot confirm".
    const [row] = reconcile(
      [readerRole],
      { ...NOTHING, readerRoleAssumed: true, anyReadSucceeded: false },
      [],
    );
    expect(row!.state).toBe("verified");
    expect(row!.reason).toMatch(/read your account by assuming it/i);
  });

  it("does NOT claim the reader role is confirmed when no read on it ever succeeded", () => {
    // The premise of the old wording ("this page was rendered by assuming it") is false:
    // contextForAccount builds a LAZY credential provider, so the AssumeRole fires on the first
    // SDK call and every SDK call on this page is inside a catch. The page renders fine with zero
    // successful AWS calls, and on a revoked-role account this row asserted confirmation while
    // the assume was in fact failing.
    const [row] = reconcile(
      [readerRole],
      // Everything else looks healthy, so only readerRoleAssumed can carry this verdict.
      { ...NOTHING, readerRoleAssumed: false, managerAssumable: true, anyReadSucceeded: true },
      [],
    );
    expect(row!.state).toBe("not-verifiable");
    expect(row!.reason).toMatch(/every read we attempted with it failed/i);
  });

  it("does not let an assumable MANAGER role confirm the READER role", () => {
    // Different roles, different trust policies. A working manager probe says nothing about the
    // reader one, and this is the exact account shape (reader revoked, manager still fine) where
    // conflating them puts a false tick on the page.
    const [row] = reconcile(
      [readerRole],
      { ...NOTHING, readerRoleAssumed: false, managerAssumable: true },
      [],
    );
    expect(row!.state).not.toBe("verified");
  });

  it("degrades a function row to not-verifiable when the function listing never succeeded", () => {
    const [row] = reconcile([fn], { ...NOTHING, functionsListed: false }, []);
    expect(row!.state).toBe("not-verifiable");
    expect(row!.reason).toMatch(/could not list this account's functions/i);
  });

  it("degrades a schedule row to not-verifiable when no rule listing ran", () => {
    // The brand-new-account case: the rule listings are per discovered agent, so with none
    // discovered nothing lists rules and ruleNames is empty because we never looked. Calling all
    // nine schedules "Not found" there tells a customer the stack they just applied is not there.
    const [row] = reconcile(
      [{ ...fn, logicalId: "R", type: "AWS::Events::Rule", displayName: "acme-cw-weekly" }],
      { ...NOTHING, rulesListed: false },
      [],
    );
    expect(row!.state).toBe("not-verifiable");
    expect(row!.reason).toMatch(/did not list this account's schedules/i);
  });

  it("still reports a schedule missing when the listing DID run and did not return it", () => {
    // The contrast case: the degrade above must be conditioned on the listing having run, not on
    // the row being a rule. Losing this distinction would make the page unable to report a
    // genuinely deleted schedule at all.
    const [row] = reconcile(
      [{ ...fn, logicalId: "R", type: "AWS::Events::Rule", displayName: "acme-cw-weekly" }],
      { ...NOTHING, rulesListed: true, ruleNames: ["acme-other-weekly"] },
      [],
      { stackConfirmed: true },
    );
    expect(row!.state).toBe("missing");
  });

  it("never reports a rule that belongs to no agent missing, because no listing looks for it", () => {
    // The findings key deletion rule is named <prefix>-findings-key-deletion, outside every
    // agent's listing prefix, so a confirmed stack whose listings all ran still never sees it.
    const [row] = reconcile(
      [{ ...fn, logicalId: "FindingsKeyDeletionRule", type: "AWS::Events::Rule",
         displayName: "acme-findings-key-deletion", agentId: null }],
      { ...NOTHING, rulesListed: true, ruleNames: ["acme-cost-watchdog-weekly"] },
      [],
      { stackConfirmed: true },
    );
    expect(row!.state).toBe("not-verifiable");
    expect(row!.reason).toMatch(/list only the agents' schedules/i);
  });

  it("never reports the findings key alert topic or its policy missing: the reader cannot read SNS", () => {
    for (const type of ["AWS::SNS::Topic", "AWS::SNS::TopicPolicy"]) {
      const [row] = reconcile(
        [{ ...fn, logicalId: "T", type, displayName: "acme-findings-key-alerts", agentId: null }],
        { ...NOTHING, anyReadSucceeded: true, rulesListed: true },
        [],
        { stackConfirmed: true },
      );
      expect(row!.state, type).toBe("not-verifiable");
      expect(row!.reason, type).toMatch(/no permission to read SNS/i);
    }
  });

  it("never reports the findings bucket missing on a listing we could not make", () => {
    // A failed s3:ListBucket is a fact about our access, not proof the bucket is gone, and this
    // row's red "Not found" is the single most alarming thing the page can say to a customer.
    const [row] = reconcile(
      [{ ...fn, logicalId: "FindingsBucket", type: "AWS::S3::Bucket", displayName: "acme-agent-findings" }],
      { ...NOTHING, bucketReadable: false },
      [],
    );
    expect(row!.state).toBe("not-verifiable");
  });

  it("verifies a Lambda-attached role by reference", () => {
    const [row] = reconcile(
      [{ ...fn, logicalId: "CostWatchdogRole", type: "AWS::IAM::Role", displayName: "acme-cost-watchdog" }],
      { ...NOTHING, referencedRoleNames: ["acme-cost-watchdog"] },
      [],
    );
    expect(row!.state).toBe("verified");
    expect(row!.reason).toMatch(/reference/i);
  });

  it("marks a row not verifiable when its name did not resolve, rather than guessing a match", () => {
    // An unresolved name is the raw ${...} expression. Even if it happens to coincide with an
    // observed string, that coincidence must not be reported as a match: this row's real identity
    // is unknown, so neither "missing" nor "verified" is an honest verdict.
    const [row] = reconcile(
      [{ ...fn, nameResolved: false, displayName: "${ResourcePrefix}-cost-watchdog" }],
      { ...NOTHING, functionNames: ["${ResourcePrefix}-cost-watchdog"] },
      [],
    );
    expect(row!.state).toBe("not-verifiable");
    expect(row!.reason).toMatch(/could not determine this resource's name/i);
  });

  it("reports a function seen under the prefix but not declared as unexpected", () => {
    const rows = reconcile(
      [fn],
      { ...NOTHING, functionNames: ["acme-cost-watchdog", "acme-mystery"] },
      [fn.displayName],
    );
    const unexpected = rows.filter((r) => r.state === "unexpected");
    expect(unexpected.map((r) => r.displayName)).toEqual(["acme-mystery"]);
  });

  it("keeps a genuinely undeclared name unexpected, not verified", () => {
    // Contrast case for the fix below: allDeclaredNames must not swallow a name the template
    // never declares at all.
    const rows = reconcile(
      [fn],
      { ...NOTHING, functionNames: ["acme-cost-watchdog", "acme-ghost"] },
      [fn.displayName],
    );
    const unexpected = rows.filter((r) => r.state === "unexpected");
    expect(unexpected.map((r) => r.displayName)).toEqual(["acme-ghost"]);
  });

  it("verifies rather than flags unexpected an observed function the template can declare but enabledAgents currently excludes", () => {
    // Reproduces the false positive the third reconcile() parameter fixes: reconcile only ever
    // saw the already-filtered declared list, so it could not tell "never declared" apart from
    // "declared, but filtered out because the control plane's enabledAgents belief is stale". That
    // must never read as "the vendor planted an undeclared resource".
    const resources = [
      res({ logicalId: "CostFn", nameExpression: "${ResourcePrefix}-cost-watchdog", agentId: "cost-watchdog" }),
      res({ logicalId: "IamFn", nameExpression: "${ResourcePrefix}-iam-auditor", agentId: "iam-auditor" }),
    ];
    const filtered = declaredRows(resources, ["cost-watchdog"], VARS);
    const allNames = declaredRows(resources, null, VARS).map((r) => r.displayName);

    const rows = reconcile(
      filtered,
      { ...NOTHING, functionNames: ["acme-cost-watchdog", "acme-iam-auditor"] },
      allNames,
    );

    const iamRow = rows.find((r) => r.displayName === "acme-iam-auditor");
    expect(iamRow!.state).toBe("verified");
    expect(iamRow!.reason).toMatch(/does not list this agent as deployed/i);
  });

  it("never reports missing when no read succeeded", () => {
    // An unreachable account observes nothing. Reporting every resource as deleted would be the
    // most alarming possible false positive on a page whose job is telling the truth.
    const rows = reconcile(
      [fn, { ...fn, logicalId: "R", type: "AWS::Events::Rule", displayName: "acme-cw-weekly" }],
      { ...NOTHING, anyReadSucceeded: false },
      [],
    );
    expect(rows.map((r) => r.state)).toEqual(["not-verifiable", "not-verifiable"]);
    expect(rows[0]!.reason).toMatch(/could not read/i);
  });

  it("still verifies the bucket when the listing succeeded but returned no runs", () => {
    // A newly connected account has a healthy bucket and zero runs.
    const [row] = reconcile(
      [{ ...fn, logicalId: "FindingsBucket", type: "AWS::S3::Bucket", displayName: "acme-agent-findings" }],
      { ...NOTHING, bucketReadable: true },
      [],
    );
    expect(row!.state).toBe("verified");
  });

  it("does not call an undeployed agent's function missing when the agent is not deployed", () => {
    // declaredRows already filtered it out; this asserts reconcile adds nothing back.
    const rows = reconcile([], { ...NOTHING, functionNames: [] }, []);
    expect(rows).toEqual([]);
  });

  it("does not call a declared function missing when no stack governs the account", () => {
    // The connection record names no CloudFormation stack, so we do not know this account's real
    // resource names and cannot read a name that does not match as an absence.
    const [gapRow] = reconcile([fn], { ...NOTHING, functionNames: ["acme-other"] }, []);
    expect(gapRow!.state).toBe("not-verifiable");
    expect(gapRow!.reason).toMatch(/does not name a CloudFormation stack/);
  });

  it("calls it missing once a stack is confirmed", () => {
    const [gapRow] = reconcile(
      [fn], { ...NOTHING, functionNames: ["acme-other"] }, [], { stackConfirmed: true },
    );
    expect(gapRow!.state).toBe("missing");
  });

  it("still reports an undeclared function as unexpected without a stack", () => {
    // The stack gate guards the MISSING verdict only, and this is the one place that is pinned. A
    // function under our prefix that the template does not declare is a fact about what we saw,
    // not a claim about what should exist, so it stands whether or not a stack is confirmed.
    const rows = reconcile([], { ...NOTHING, functionNames: ["acme-stranger"] }, []);
    expect(rows.map((r) => r.state)).toEqual(["unexpected"]);
  });

  // One of every row type the page can render, with names nothing below observes, so no row has
  // evidence of its own and any "verified" could only have come from a gate.
  const EVERY_TYPE: DeclaredRow[] = [
    fn,
    { ...fn, logicalId: "R", type: "AWS::Events::Rule", displayName: "acme-cw-weekly" },
    { ...fn, logicalId: "FindingsBucket", type: "AWS::S3::Bucket", displayName: "acme-agent-findings" },
    { ...fn, logicalId: "CostWatchdogRole", type: "AWS::IAM::Role", displayName: "acme-cost-watchdog-role" },
    { ...fn, logicalId: "ConnectAccountRole", type: "AWS::IAM::Role", displayName: "acme-dashboard-reader" },
    { ...fn, logicalId: "ManagerRole", type: "AWS::IAM::Role", displayName: "acme-dashboard-manager" },
    { ...fn, logicalId: "L", type: "AWS::Logs::LogGroup", displayName: "/aws/lambda/acme-cost-watchdog" },
    { ...fn, logicalId: "I", type: "AWS::Lambda::EventInvokeConfig", displayName: "acme-cost-watchdog" },
    { ...fn, logicalId: "P", type: "AWS::Lambda::Permission", displayName: "acme-cost-watchdog" },
    { ...fn, logicalId: "U", nameResolved: false, displayName: "${ResourcePrefix}-x" },
  ];

  it("never lets a gate promote a row to verified, across every row type and flag combination", () => {
    // A gate may only DEMOTE. This used to pass ONE input whose row was already not-verifiable,
    // which is close to a tautology: it could not have caught a gate that promoted anything.
    const blind: Observed = {
      ...NOTHING,
      functionNames: ["acme-something-else"],
      ruleNames: ["acme-something-else"],
      referencedRoleNames: ["acme-something-else"],
      bucketReadable: false, readerRoleAssumed: false, managerAssumable: false,
    };
    const schedules: AgentScheduleState[] = ["scheduled", "none", "unknown"];
    for (const stackConfirmed of [true, false]) {
      for (const functionsListed of [true, false]) {
        for (const rulesListed of [true, false]) {
          for (const anyReadSucceeded of [true, false]) {
            for (const schedule of schedules) {
              const out = reconcile(
                EVERY_TYPE,
                {
                  ...blind, functionsListed, rulesListed, anyReadSucceeded,
                  agentScheduleStates: { "cost-watchdog": schedule },
                },
                [],
                { stackConfirmed },
              );
              const flags = JSON.stringify({
                stackConfirmed, functionsListed, rulesListed, anyReadSucceeded, schedule,
              });
              expect(out.filter((r) => r.state === "verified").map((r) => r.logicalId), flags)
                .toEqual([]);
            }
          }
        }
      }
    }
  });

  it("still verifies every type it can, so the sweep above is not green by accident", () => {
    // The contrast case. Without it, deleting every "verified" branch in stateFor would leave the
    // sweep passing and the page unable to confirm anything at all.
    const out = reconcile(
      EVERY_TYPE,
      {
        ...NOTHING,
        functionNames: ["acme-cost-watchdog"],
        ruleNames: ["acme-cw-weekly"],
        referencedRoleNames: ["acme-cost-watchdog-role"],
        bucketReadable: true, readerRoleAssumed: true, managerAssumable: true,
        agentScheduleStates: { "cost-watchdog": "scheduled" },
      },
      [],
      { stackConfirmed: true },
    );
    expect(out.filter((r) => r.state === "verified").map((r) => r.logicalId).sort()).toEqual([
      "ConnectAccountRole", "CostWatchdogFunction", "CostWatchdogRole", "FindingsBucket",
      "ManagerRole", "R",
    ]);
  });

  const rule: DeclaredRow = {
    logicalId: "CostWatchdogSchedule", type: "AWS::Events::Rule",
    displayName: "acme-cost-watchdog-weekly", nameResolved: true, agentId: "cost-watchdog",
  };

  it("does not call a schedule missing while its agent is demonstrably scheduled", () => {
    // An install made with Terraform names the rule per region, the template names it -weekly, and
    // Fleet reports the agent scanning on schedule on the same render. Two pages must not
    // contradict each other.
    const [row] = reconcile(
      [rule],
      {
        ...NOTHING,
        ruleNames: ["acme-cost-watchdog-us-east-1"],
        agentScheduleStates: { "cost-watchdog": "scheduled" },
      },
      [],
      { stackConfirmed: true },
    );
    expect(row!.state).toBe("not-verifiable");
    expect(row!.reason).toMatch(/different rule name/);
  });

  it("still calls a schedule missing when its agent has no schedule at all", () => {
    const [row] = reconcile(
      [rule],
      {
        ...NOTHING,
        ruleNames: ["acme-iam-auditor-weekly"],
        // "none" means we listed this agent's schedules and it has none. Only that permits a
        // missing verdict; "unknown" is covered by its own test above.
        agentScheduleStates: { "cost-watchdog": "none", "iam-auditor": "scheduled" },
      },
      [],
      { stackConfirmed: true },
    );
    expect(row!.state).toBe("missing");
  });

  it("does not call a schedule missing when THIS agent's rule listing failed", () => {
    // The gate's unit of evidence has to be the agent, not the account. `rulesListed` is ORed
    // across every agent, so one agent's successful listing used to satisfy it while the agent
    // whose own listing threw contributed an empty rule list, matched nothing, and read "missing"
    // on a stack-confirmed account purely because a read failed. That is the exact verdict this
    // branch exists to make unfireable.
    const [row] = reconcile(
      [rule],
      {
        ...NOTHING,
        rulesListed: true,
        ruleNames: ["acme-iam-auditor-weekly"],
        agentScheduleStates: { "cost-watchdog": "unknown", "iam-auditor": "scheduled" },
      },
      [],
      { stackConfirmed: true },
    );
    expect(row!.state).toBe("not-verifiable");
    expect(row!.reason).toMatch(/could not list this agent's schedules/i);
  });

  it("treats an agent we never listed rules for as unknown, not as unscheduled", () => {
    // A missing entry means we made no per-agent read for it. "We did not look" is not "it has
    // no schedule", and a record with no entry is the shape that made the old boolean list wrong.
    const [row] = reconcile(
      [rule], { ...NOTHING, rulesListed: true, agentScheduleStates: {} }, [],
      { stackConfirmed: true },
    );
    expect(row!.state).toBe("not-verifiable");
  });

  it("prefers the exact match, so a matching rule still reads verified", () => {
    const [row] = reconcile(
      [rule],
      {
        ...NOTHING,
        ruleNames: ["acme-cost-watchdog-weekly"],
        agentScheduleStates: { "cost-watchdog": "scheduled" },
      },
      [],
      { stackConfirmed: true },
    );
    expect(row!.state).toBe("verified");
  });
});
