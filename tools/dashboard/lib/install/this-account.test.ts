// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { ONBOARDING_AGENTS } from "@/lib/onboarding/agents";
import { accountOfStackArn, parseThisAccount, registrationFor, stackNameOf } from "./this-account";

const AGENTS_ARN = "arn:aws:cloudformation:us-east-1:111122223333:stack/dash-AgentsStack-XYZ/uuid-1";
const DASH_ARN = "arn:aws:cloudformation:us-east-1:111122223333:stack/dash/uuid-2";

function agentsMap(yes: string[]): Record<string, string> {
  return Object.fromEntries(ONBOARDING_AGENTS.map((a) => [a.cfnParam, yes.includes(a.id) ? "yes" : "no"]));
}

const PROPS = {
  ThisAccount: {
    StackId: AGENTS_ARN,
    ResourcePrefix: "opsybots-111122223333",
    ExternalId: "ext-1",
    Regions: "us-east-1, eu-west-1",
    Agents: agentsMap(ONBOARDING_AGENTS.map((a) => a.id)),
    OrgContext: "",
  },
};

describe("parseThisAccount", () => {
  it("parses the template's shape", () => {
    const t = parseThisAccount(PROPS);
    expect(t).toEqual({
      stackId: AGENTS_ARN,
      resourcePrefix: "opsybots-111122223333",
      externalId: "ext-1",
      regions: ["us-east-1", "eu-west-1"],
      agentIds: ONBOARDING_AGENTS.map((a) => a.id),
    });
  });

  it("absent is null", () => {
    expect(parseThisAccount({})).toBeNull();
  });

  it("a missing StackId is invalid", () => {
    const { StackId: _s, ...rest } = PROPS.ThisAccount;
    expect(parseThisAccount({ ThisAccount: rest })).toBe("invalid");
    expect(parseThisAccount({ ThisAccount: "yes" })).toBe("invalid");
  });

  it("agents come back in onboarding order and only the yes ones", () => {
    const ids = ONBOARDING_AGENTS.map((a) => a.id);
    const pick = [ids[2]!, ids[0]!];
    const t = parseThisAccount({ ThisAccount: { ...PROPS.ThisAccount, Agents: agentsMap(pick) } });
    expect(t).not.toBe("invalid");
    expect((t as { agentIds: string[] }).agentIds).toEqual([ids[0], ids[2]]);
  });
});

describe("ARN helpers and registrationFor", () => {
  it("the stack name and the account come from the ARNs", () => {
    expect(stackNameOf(AGENTS_ARN)).toBe("dash-AgentsStack-XYZ");
    expect(accountOfStackArn(DASH_ARN)).toBe("111122223333");
  });

  it("the role is the reader role for the prefix", () => {
    const t = parseThisAccount(PROPS);
    if (t === null || t === "invalid") throw new Error("parse");
    expect(registrationFor(t, { region: "us-east-1", dashboardStackId: DASH_ARN })).toEqual({
      accountId: "111122223333",
      stackName: "dash-AgentsStack-XYZ",
      label: "This account",
      roleArn: "arn:aws:iam::111122223333:role/opsybots-111122223333-dashboard-reader",
      externalId: "ext-1",
      region: "us-east-1",
      resourcePrefix: "opsybots-111122223333",
      enabledAgents: ONBOARDING_AGENTS.map((a) => a.id),
      managedByStack: DASH_ARN,
    });
  });
});
