// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it, expect, vi } from "vitest";
import { refuseUnlessOwnStack } from "./caller";
import { readStack, type CfnEvent, type StackNow } from "./cfn";

const STACK_ID = "arn:aws:cloudformation:us-east-1:111122223333:stack/opsybots-dashboard/abc";
const ADMIN = "admin@acme.example";

function event(type: CfnEvent["RequestType"], props: Record<string, unknown> = {}): CfnEvent {
  return {
    RequestType: type,
    ResponseURL: "https://example.invalid/r",
    StackId: STACK_ID,
    RequestId: "r",
    ResourceType: "Custom::OpsybotsInstall",
    LogicalResourceId: "Install",
    ResourceProperties: { ServiceToken: "arn:x", AdminEmail: ADMIN, ...props },
  };
}

const stackIn = (status: string, parameters: Record<string, string> = { AdminEmail: ADMIN, ScanThisAccount: "no" }) =>
  vi.fn(async (): Promise<StackNow> => ({ status, parameters }));

describe("refuseUnlessOwnStack: the install function acts only for its own stack", () => {
  // A person who may invoke the function can send it any event. Only the stack's own state, which they
  // cannot fake without being able to change the stack, says whether CloudFormation is asking.
  it.each([
    ["Create", "CREATE_IN_PROGRESS"],
    ["Create", "UPDATE_IN_PROGRESS"],
    ["Update", "UPDATE_IN_PROGRESS"],
    ["Update", "UPDATE_ROLLBACK_IN_PROGRESS"],
    ["Delete", "DELETE_IN_PROGRESS"],
    ["Delete", "ROLLBACK_IN_PROGRESS"],
  ] as const)("lets a %s through while the stack is %s", async (type, status) => {
    expect(await refuseUnlessOwnStack("install", event(type), stackIn(status), () => {})).toBeNull();
  });

  it.each([
    ["Create", "CREATE_COMPLETE"],
    ["Create", "UPDATE_COMPLETE"],
    ["Create", "DELETE_IN_PROGRESS"],
    ["Update", "UPDATE_COMPLETE"],
    ["Update", "UPDATE_ROLLBACK_COMPLETE"],
    ["Update", "CREATE_IN_PROGRESS"],
  ] as const)("refuses a %s while the stack is %s", async (type, status) => {
    const out = await refuseUnlessOwnStack("install", event(type), stackIn(status), () => {});
    expect(out).toEqual({
      status: "FAILED",
      reason: `This request did not come from an update of this stack: the stack is ${status}, and this was a ${type} request. Nothing was changed.`,
    });
  });

  it.each(["CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_IN_PROGRESS", "UPDATE_COMPLETE_CLEANUP_IN_PROGRESS"])(
    "ignores a Delete while the stack is %s, so the assets of a running dashboard are never emptied",
    async (status) => {
      const log = vi.fn();
      expect(await refuseUnlessOwnStack("install", event("Delete"), stackIn(status), log)).toEqual({ status: "SUCCESS" });
      expect(log).toHaveBeenCalledWith(`ignored a Delete request: the stack is ${status}, so nothing is being deleted`);
    },
  );

  it("refuses an admin email that is not the stack's own, even while the stack is updating", async () => {
    for (const type of ["Create", "Update"] as const) {
      const out = await refuseUnlessOwnStack(
        "install", event(type, { AdminEmail: "someone@else.example" }),
        stackIn("UPDATE_IN_PROGRESS"),
        () => {},
      );
      expect(out).toEqual({
        status: "FAILED",
        reason: "The admin email in this request is not the one in this stack's parameters. Nothing was changed.",
      });
    }
  });

  describe("the dashboard's own account", () => {
    const thisAccount = (over: Record<string, unknown> = {}) => ({
      ThisAccount: {
        StackId: "arn:aws:cloudformation:us-east-1:111122223333:stack/opsybots-dashboard-AgentsStack-1/def",
        ResourcePrefix: "opsybots-111122223333",
        ExternalId: "abc",
        Regions: "us-east-1",
        Agents: { DeployCostWatchdog: "yes" },
        ...over,
      },
    });
    const scans = { AdminEmail: ADMIN, ScanThisAccount: "yes", AgentsResourcePrefix: "", AgentsExternalId: "" };

    it("accepts the values the template derives when the parameters are empty", async () => {
      expect(await refuseUnlessOwnStack("install", event("Create", thisAccount()), stackIn("CREATE_IN_PROGRESS", scans), () => {})).toBeNull();
    });

    it("accepts the values the parameters give", async () => {
      const given = { ...scans, AgentsResourcePrefix: "opsybots", AgentsExternalId: "adopted-external-id" };
      const e = event("Update", thisAccount({ ResourcePrefix: "opsybots", ExternalId: "adopted-external-id" }));
      expect(await refuseUnlessOwnStack("install", e, stackIn("UPDATE_IN_PROGRESS", given), () => {})).toBeNull();
    });

    it.each([
      ["agents' resource prefix", thisAccount({ ResourcePrefix: "someone-elses" }), scans],
      ["agents' external ID", thisAccount({ ExternalId: "someone-elses" }), scans],
      ["Scan this account choice", {}, scans],
      ["Scan this account choice", thisAccount(), { ...scans, ScanThisAccount: "no" }],
    ])("refuses another %s", async (name, props, parameters) => {
      expect(await refuseUnlessOwnStack("install", event("Update", props), stackIn("UPDATE_IN_PROGRESS", parameters), () => {})).toEqual({
        status: "FAILED",
        reason: `The ${name} in this request is not the one in this stack's parameters. Nothing was changed.`,
      });
    });

    it("lets a rollback register the account again, whatever the update chose for Scan this account", async () => {
      for (const ScanThisAccount of ["yes", "no"]) {
        const rolling = stackIn("UPDATE_ROLLBACK_IN_PROGRESS", { ...scans, ScanThisAccount });
        expect(await refuseUnlessOwnStack("install", event("Update", thisAccount()), rolling, () => {})).toBeNull();
      }
    });

    it("skips that for another role, without failing the rollback", async () => {
      for (const over of [{ ResourcePrefix: "someone-elses" }, { ExternalId: "someone-elses" }]) {
        const log = vi.fn();
        const rolling = stackIn("UPDATE_ROLLBACK_IN_PROGRESS", scans);
        expect(await refuseUnlessOwnStack("install", event("Update", thisAccount(over)), rolling, log)).toEqual({ status: "SUCCESS" });
        expect(String(log.mock.calls[0]![0])).toContain("not registered again");
      }
    });

    // Which step it is comes from the function's own code, so leaving a field out cannot skip the comparison.
    it("compares an Install request that names no admin too", async () => {
      const props = { ...thisAccount({ ExternalId: "someone-elses" }), AdminEmail: undefined };
      const rolling = stackIn("UPDATE_ROLLBACK_IN_PROGRESS", scans);
      expect(await refuseUnlessOwnStack("install", event("Update", props), rolling, () => {})).toEqual({ status: "SUCCESS" });
      expect(await refuseUnlessOwnStack("install", event("Update", props), stackIn("UPDATE_IN_PROGRESS", scans), () => {})).toMatchObject({
        status: "FAILED",
      });
    });

    it("leaves a malformed one to Install, which says what is wrong with it", async () => {
      const e = event("Update", { ThisAccount: "nonsense" });
      expect(await refuseUnlessOwnStack("install", e, stackIn("UPDATE_IN_PROGRESS", scans), () => {})).toBeNull();
    });
  });

  // The check repeats what the template does with its parameters, so the template must keep doing it.
  it("derives the same values as the template", () => {
    const template = readFileSync(join(__dirname, "../../../../cloudformation/opsybots-dashboard.yaml"), "utf8");
    const install = template.slice(template.indexOf("Type: Custom::OpsybotsInstall"));
    for (const line of [
      "AdminEmail: !Ref AdminEmail",
      "- ScansThisAccount",
      'ResourcePrefix: !If [HasAgentsResourcePrefix, !Ref AgentsResourcePrefix, !Sub "opsybots-${AWS::AccountId}"]',
      'ExternalId: !If [HasAgentsExternalId, !Ref AgentsExternalId, !Select [2, !Split ["/", !Ref "AWS::StackId"]]]',
    ]) {
      expect(install).toContain(line);
    }
    expect(template).toContain('ScansThisAccount: !Equals [!Ref ScanThisAccount, "yes"]');
  });

  it("does not compare the admin email on a rollback, which carries the previous one and adds nobody", async () => {
    const out = await refuseUnlessOwnStack(
      "install", event("Update", { AdminEmail: "previous@acme.example" }),
      stackIn("UPDATE_ROLLBACK_IN_PROGRESS"),
      () => {},
    );
    expect(out).toBeNull();
  });

  it("has no email to compare for Prepare, which carries none", async () => {
    const e = event("Update");
    delete e.ResourceProperties.AdminEmail;
    expect(await refuseUnlessOwnStack("prepare", e, stackIn("UPDATE_IN_PROGRESS"), () => {})).toBeNull();
  });

  // readStack throws its own wrapper, which ends with a step that only an update has.
  const denied = "User: arn:aws:sts::123456789012:assumed-role/x/y is not authorized to perform: cloudformation:DescribeStacks";
  const unreadable = () =>
    readStack(STACK_ID, async () => Promise.reject(new Error(denied)), { attempts: 2, delayMs: 0, sleep: async () => {} });

  it("fails a create whose stack cannot be read, naming the cause once and no rollback step", async () => {
    expect(await refuseUnlessOwnStack("install", event("Create"), unreadable, () => {})).toEqual({
      status: "FAILED",
      reason:
        "This install function cannot read its own stack's status (cloudformation:DescribeStacks), which every create and update needs. Nothing was installed. Allow that action for the install function's role (check any permissions boundary or service control policy), then create the stack again. " +
        `The error was: ${denied}`,
    });
  });

  it("fails an update whose stack cannot be read, with the step a rollback needs", async () => {
    await expect(refuseUnlessOwnStack("install", event("Update"), unreadable, () => {})).rejects.toThrow(
      /Could not read this stack's status.*continue the rollback/,
    );
  });

  it("answers a Delete it cannot check without doing anything, so a real deletion is never stranded", async () => {
    const log = vi.fn();
    expect(await refuseUnlessOwnStack("install", event("Delete"), unreadable, log)).toEqual({ status: "SUCCESS" });
    expect(String(log.mock.calls[0]![0])).toContain("ignored a Delete request");
  });
});
