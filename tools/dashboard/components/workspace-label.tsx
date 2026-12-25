// SPDX-License-Identifier: Apache-2.0

/** Static workspace label for the top of the rail. It is what makes the workspace name visible
 *  to the people who use it: the install has one organization, so there is nothing to switch
 *  between. */
export function WorkspaceLabel({ name }: { name: string }) {
  return (
    <div className="truncate px-2.5 py-1.5 text-sm font-semibold text-sidebar-fg-strong">
      {name}
    </div>
  );
}
