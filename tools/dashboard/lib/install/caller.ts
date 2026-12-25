// SPDX-License-Identifier: Apache-2.0
import { SUCCESS, failed, isRollingBack, messageOf, type CfnEvent, type CfnOutcome, type RequestType, type StackNow } from "./cfn";
import { accountOfStackArn, parseThisAccount, type ThisAccount } from "./this-account";

/**
 * Whether a request to the install function is this stack's own.
 *
 * CloudFormation calls the function with an ordinary Lambda invoke, so anyone in the account who may
 * invoke functions can send it the same event by hand. Install makes the event's AdminEmail an admin of
 * the dashboard, and Prepare's Delete empties the assets a running dashboard serves, so the event alone
 * is never enough. The stack is: DescribeStacks answers for this stack only (the role's grant names it),
 * and nobody can put it in progress, or change its parameters, without the right to change the stack.
 */

/** Which of the function's two resources the caller is about to act for. Never taken from the event. */
export type InstallStep = "prepare" | "install";

/** The stack statuses CloudFormation sends each request under. */
const SENT_UNDER: Record<RequestType, ReadonlySet<string>> = {
  // A resource is also created during an update, when the new template adds it.
  Create: new Set(["CREATE_IN_PROGRESS", "UPDATE_IN_PROGRESS"]),
  Update: new Set(["UPDATE_IN_PROGRESS", "UPDATE_ROLLBACK_IN_PROGRESS"]),
  // ROLLBACK_IN_PROGRESS is a failed create undoing itself. An update never deletes these resources:
  // their physical ids are constant, so nothing is ever replaced.
  Delete: new Set(["DELETE_IN_PROGRESS", "ROLLBACK_IN_PROGRESS"]),
};

/**
 * The answer to give instead of doing the work, or null when the request is the stack's own.
 *
 * A Delete is answered SUCCESS without doing anything, never FAILED: if a real deletion is ever
 * misread, it carries on, and the assets bucket's own deletion says that it is not empty.
 *
 * What the request says is compared as well as the status, because an update that is really running would
 * otherwise let a hand-made request through beside it. A rollback adds no admin and only registers this
 * account again, with the previous values. It is compared on the two that say which role the dashboard
 * uses, which a rolled back update has almost never changed, and answered SUCCESS without registering
 * when they differ: FAILED would strand the rollback.
 */
export async function refuseUnlessOwnStack(
  step: InstallStep,
  event: CfnEvent,
  readStack: () => Promise<StackNow>,
  log: (message: string) => void,
): Promise<CfnOutcome | null> {
  let stack: StackNow;
  try {
    stack = await readStack();
  } catch (e) {
    if (event.RequestType === "Delete") {
      log(`ignored a Delete request: ${messageOf(e)}`);
      return SUCCESS;
    }
    if (event.RequestType === "Update") throw e;
    // readStack's message says "Nothing was changed" and how to continue a rollback, which a create has
    // none to continue: report the cause alone.
    const cause = e instanceof Error && e.cause !== undefined ? e.cause : e;
    return failed(
      "This install function cannot read its own stack's status (cloudformation:DescribeStacks), which every create " +
        "and update needs. Nothing was installed. Allow that action for the install function's role (check any " +
        "permissions boundary or service control policy), then create the stack again. " +
        `The error was: ${messageOf(cause)}`,
    );
  }

  if (!SENT_UNDER[event.RequestType]?.has(stack.status)) {
    if (event.RequestType === "Delete") {
      log(`ignored a Delete request: the stack is ${stack.status}, so nothing is being deleted`);
      return SUCCESS;
    }
    return failed(
      `This request did not come from an update of this stack: the stack is ${stack.status}, and this was a ` +
        `${event.RequestType} request. Nothing was changed.`,
    );
  }

  // Only Install names an admin and registers the account; Prepare reads neither.
  if (step === "prepare" || event.RequestType === "Delete") return null;
  if (isRollingBack(stack)) {
    const account = parseThisAccount(event.ResourceProperties);
    const differs = account && account !== "invalid" ? roleDifference(event, account, stack.parameters) : null;
    if (!differs) return null;
    log(`this account is not registered again: the ${differs} is not the one in this stack's parameters`);
    return SUCCESS;
  }
  const differs = firstDifference(event, stack.parameters);
  return differs
    ? failed(`The ${differs} in this request is not the one in this stack's parameters. Nothing was changed.`)
    : null;
}

/** What the template (cloudformation/opsybots-dashboard.yaml, Install) makes of the stack's parameters, checked against the event. */
function firstDifference(event: CfnEvent, parameters: StackNow["parameters"]): string | null {
  if (event.ResourceProperties.AdminEmail !== parameters.AdminEmail) return "admin email";
  const account = parseThisAccount(event.ResourceProperties);
  if (account === "invalid") return null; // runInstall refuses it, with its own reason
  if ((account !== null) !== (parameters.ScanThisAccount === "yes")) return "Scan this account choice";
  return account && roleDifference(event, account, parameters);
}

/** The two values that decide which role the dashboard assumes in this account, and how. */
function roleDifference(event: CfnEvent, account: ThisAccount, parameters: StackNow["parameters"]): string | null {
  if (account.resourcePrefix !== (parameters.AgentsResourcePrefix || `opsybots-${accountOfStackArn(event.StackId)}`)) {
    return "agents' resource prefix";
  }
  if (account.externalId !== (parameters.AgentsExternalId || event.StackId.split("/")[2])) return "agents' external ID";
  return null;
}
