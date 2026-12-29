// SPDX-License-Identifier: Apache-2.0

/** Whether the dashboard's own stack runs this account's agents (as a nested stack). The marker is
 *  the dashboard stack's ARN on the account's row; absent or null means the account's agents are a
 *  stack of the customer's own, managed from the account page as before. */
export function isStackManaged(a: { managedByStack?: string | null }): boolean {
  return typeof a.managedByStack === "string" && a.managedByStack !== "";
}

/** Shown on the account page in place of the reconfigure, disconnect and teardown panels. */
export const STACK_MANAGED_NOTE =
  "This account's agents are part of your dashboard's stack. To stop one, pause it in the list on this page. To change the regions they scan or what they know about your organization, update the dashboard's stack.";

/** Returned by the four fleet actions when called for a managed account, even directly. */
export const STACK_MANAGED_REFUSAL =
  "This account's agents are part of your dashboard's stack, so change them by updating that stack.";

/** Returned by the connect wizard's two paths for a managed account. */
export const STACK_MANAGED_CONNECT_REFUSAL =
  "This account's agents are already part of your dashboard's stack.";
